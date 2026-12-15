package rulepack

// The "fields" match type: a Sigma subset evaluated over endpoint.Record.Raw.
//
// Semantics mirror ThreatDefence's reference runner (tests/sigma/run_tests.py,
// MIT), which evaluates pySigma's parsed condition tree:
//   - a plain value matches the whole field, ignoring case; * and ? are
//     wildcards, \* \? \\ escape them, any other backslash is literal
//   - contains / startswith / endswith add wildcards; all ANDs the values
//   - re is an unanchored, case-sensitive RE2 search; re|i, re|m, re|s set
//     the (?i), (?m), (?s) flags
//   - cased makes plain, contains, startswith and endswith case-sensitive
//   - cidr matches a value that parses as an address inside a prefix
//   - fieldref matches when the field equals the named field
//   - expand resolves %name% placeholders at load (only %home_net%)
//   - windash lets a dash or slash that starts a word be any of - / – — ―
//   - num (set by the generator for YAML numbers) compares as numbers
//   - a missing field never matches; null matches only an absent field
//   - a multi-valued field matches when any of its values does
//
// Anything outside this subset fails validation instead of being evaluated
// loosely.

import (
	"container/list"
	"fmt"
	"math"
	"net/netip"
	"path"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

const (
	maxCondDepth  = 32
	maxCondTokens = 1024
	maxWindash    = 3 // pySigma's own limit per value
)

var knownMods = map[string]bool{"contains": true, "startswith": true, "endswith": true, "all": true, "re": true, "windash": true, "num": true,
	"i": true, "m": true, "s": true, "cased": true, "cidr": true, "fieldref": true, "expand": true}

// defaultPlaceholders are the expand values when the caller sets none.
// home_net is the Suricata default HOME_NET, which the upstream rule tests
// assume.
var defaultPlaceholders = map[string][]string{"home_net": {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}}

// maxExpanded bounds the values one placeholder-bearing value expands to.
const maxExpanded = 256

// fieldsProg is a fields rule compiled once: one matcher per value and the
// parsed condition.
type fieldsProg struct {
	sels   map[string][][]condProg
	names  []string // sorted selection names
	root   *condNode
	expand bool // a value names a placeholder: WithPlaceholders recompiles
}

type condProg struct {
	field  string
	derive func(endpoint.Record) []string // set only for a derived field name
	null   bool
	all    bool
	cased  bool // fieldref: compare exactly
	res    []*regexp.Regexp
	needs  []string // per regex: a literal every match holds (requiredLiteral), or ""
	nums   []float64
	nets   []netip.Prefix // cidr, parsed at load
	refs   []string       // fieldref: the other field names
}

type condNode struct {
	op   byte // 's' selection, '&' and, '|' or, '!' not
	name string
	kids []*condNode
}

// MatchRecord evaluates a "fields" rule against one endpoint record and
// returns whether it matched and the names of the selections that did.
// Records whose source does not carry the rule's logsource are not
// evaluated. A rule with a correlation never matches here: one event is
// not the windowed count it asks for, so callers route it through a
// Correlator.
func (r Rule) MatchRecord(rec endpoint.Record) (bool, []string) {
	if r.Match.Type != "fields" || r.Match.Correlation != nil {
		return false, nil
	}
	return r.matchBase(rec, nil)
}

// Memo keeps the derived fields computed for one record, so the rules that
// name the same derived field share one computation. A caller evaluating
// many rules on one record passes the same Memo (the zero value is ready)
// and a new one for the next record.
type Memo struct{ vals map[string][]string }

// MatchRecordMemo is MatchRecord with derived fields computed once per
// record and memo.
func (r Rule) MatchRecordMemo(rec endpoint.Record, memo *Memo) (bool, []string) {
	if r.Match.Type != "fields" || r.Match.Correlation != nil {
		return false, nil
	}
	return r.matchBase(rec, memo)
}

// NumEquality reports the field and values of a fields rule whose whole
// match is one num equality on one Raw field (TD_SURI_<sid> names a sid
// this way), so a caller with many such rules can index them by value.
// It matches exactly when strconv.ParseFloat of a trimmed Raw value equals
// one of vals.
func (r Rule) NumEquality() (field string, vals []float64, ok bool) {
	m := r.Match
	if m.Type != "fields" || m.Correlation != nil || len(m.Selections) != 1 {
		return "", nil, false
	}
	maps, ok := m.Selections[strings.TrimSpace(m.Condition)]
	if !ok || len(maps) != 1 || len(maps[0]) != 1 {
		return "", nil, false
	}
	fc := maps[0][0]
	if fc.Null || len(fc.Mods) != 1 || fc.Mods[0] != "num" || derivedFields[fc.Field] != nil {
		return "", nil, false
	}
	for _, v := range fc.Values {
		f, err := strconv.ParseFloat(v, 64) // as compileCond reads a num value
		if err != nil {
			return "", nil, false
		}
		vals = append(vals, f)
	}
	return fc.Field, vals, len(vals) > 0
}

func (r Rule) matchBase(rec endpoint.Record, memo *Memo) (bool, []string) {
	if !LogsourceMatches(r.Match.Logsource, rec) {
		return false, nil
	}
	p, err := r.prog()
	if err != nil {
		return false, nil
	}
	hit := make(map[string]bool, len(p.names))
	var matched []string
	for _, n := range p.names {
		if evalSelection(p.sels[n], &rec, memo) {
			hit[n] = true
			matched = append(matched, n)
		}
	}
	if !evalNode(p.root, hit) {
		return false, nil
	}
	return true, matched
}

func evalSelection(maps [][]condProg, rec *endpoint.Record, memo *Memo) bool {
	for _, m := range maps {
		ok := true
		for i := range m {
			if !m[i].eval(rec, memo) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// evalHook, when set by a test, counts condProg.eval calls.
var evalHook func()

func (c *condProg) eval(rec *endpoint.Record, memo *Memo) bool {
	if evalHook != nil {
		evalHook()
	}
	vals, present := rec.Raw[c.field]
	if !present && c.derive != nil {
		var done bool
		if memo != nil {
			vals, done = memo.vals[c.field]
		}
		if !done {
			vals = c.derive(*rec)
			if memo != nil {
				if memo.vals == nil {
					memo.vals = map[string][]string{}
				}
				memo.vals[c.field] = vals
			}
		}
		present = len(vals) > 0
	}
	if c.null {
		return !present
	}
	if !present {
		return false
	}
	n := len(c.res) + len(c.nums) + len(c.nets) + len(c.refs)
	for i := 0; i < n; i++ {
		ok := false
		for _, v := range vals {
			if c.one(i, v, rec) {
				ok = true
				break
			}
		}
		if ok && !c.all {
			return true
		}
		if !ok && c.all {
			return false
		}
	}
	return c.all
}

func (c *condProg) one(i int, v string, rec *endpoint.Record) bool {
	switch {
	case c.nums != nil:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return err == nil && f == c.nums[i]
	case c.nets != nil:
		v = strings.TrimSpace(v)
		if !addrLike(v) {
			return false // also spares ParseAddr's heap-allocated error
		}
		a, err := netip.ParseAddr(v)
		return err == nil && c.nets[i].Contains(a.Unmap())
	case c.refs != nil:
		for _, o := range rec.Raw[c.refs[i]] {
			if o == v || (!c.cased && strings.EqualFold(o, v)) {
				return true
			}
		}
		return false
	}
	if n := c.needs[i]; n != "" && !strings.Contains(v, n) {
		return false // a 64 KiB body costs a substring search, not a regex scan
	}
	return c.res[i].MatchString(v)
}

// requiredLiteral returns a literal that every match of pat contains (the
// longest one a walk of the parsed pattern finds), or "" when it knows
// none. Case-folded literals and U+FFFD (which matches any invalid UTF-8
// byte) are never required.
func requiredLiteral(pat string) string {
	re, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return ""
	}
	var walk func(*syntax.Regexp) string
	walk = func(re *syntax.Regexp) string {
		switch re.Op {
		case syntax.OpLiteral:
			if re.Flags&syntax.FoldCase == 0 && !slices.Contains(re.Rune, utf8.RuneError) {
				return string(re.Rune)
			}
		case syntax.OpCapture, syntax.OpPlus:
			return walk(re.Sub[0])
		case syntax.OpRepeat:
			if re.Min > 0 {
				return walk(re.Sub[0])
			}
		case syntax.OpConcat:
			best := ""
			for _, s := range re.Sub {
				if l := walk(s); len(l) > len(best) {
					best = l
				}
			}
			return best
		}
		return ""
	}
	return walk(re)
}

// addrLike reports whether v holds only the characters of an IPv4 or IPv6
// address without a zone.
func addrLike(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		b := v[i]
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' || b == '.' || b == ':') {
			return false
		}
	}
	return true
}

func evalNode(n *condNode, hit map[string]bool) bool {
	switch n.op {
	case 's':
		return hit[n.name]
	case '!':
		return !evalNode(n.kids[0], hit)
	case '&':
		for _, k := range n.kids {
			if !evalNode(k, hit) {
				return false
			}
		}
		return true
	default:
		for _, k := range n.kids {
			if evalNode(k, hit) {
				return true
			}
		}
		return false
	}
}

// prog is the compiled fields match: from the load, from the first use
// (embedded packs), or per call for a rule built in code.
func (r *Rule) prog() (*fieldsProg, error) {
	if r.fprog != nil {
		return r.fprog, nil
	}
	if l := r.lazy; l != nil {
		m := &r.Match
		l.once.Do(func() { l.p, l.err = compileFields(*m, nil) })
		return l.p, l.err
	}
	return compileFields(r.Match, nil)
}

func expands(m Match) bool {
	for _, maps := range m.Selections {
		for _, conds := range maps {
			for _, fc := range conds {
				if slices.Contains(fc.Mods, "expand") {
					return true
				}
			}
		}
	}
	return false
}

// WithPlaceholders returns r with its expand values resolved from ph
// (names without the % signs) over the defaults. A rule without expand is
// returned as it is.
func (r Rule) WithPlaceholders(ph map[string][]string) (Rule, error) {
	if r.Match.Type != "fields" || (r.fprog != nil && !r.fprog.expand) || (r.lazy != nil && (len(ph) == 0 || !expands(r.Match))) {
		return r, nil // a lazy rule stays lazy unless it has placeholders to resolve
	}
	if r.fprog == nil && r.lazy == nil {
		fp, err := compileFields(r.Match, ph)
		if err != nil {
			return r, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		r.fprog = fp
		return r, nil
	}
	base, err := r.prog()
	if err != nil {
		return r, fmt.Errorf("rule %s: %w", r.ID, err)
	}
	if !base.expand {
		return r, nil
	}
	// Recompile only the conditions that expand; the rest is shared.
	fp := *base
	fp.sels = make(map[string][][]condProg, len(base.sels))
	for name, maps := range base.sels {
		out := make([][]condProg, len(maps))
		for i, m := range maps {
			out[i] = m
			cloned := false
			for j, fc := range r.Match.Selections[name][i] {
				if !slices.Contains(fc.Mods, "expand") {
					continue
				}
				if !cloned {
					out[i], cloned = slices.Clone(m), true
				}
				c, err := compileCond(fc, ph)
				if err != nil {
					return r, fmt.Errorf("rule %s: selection %q: %w", r.ID, name, err)
				}
				out[i][j] = c
			}
		}
		fp.sels[name] = out
	}
	r.fprog = &fp
	return r, nil
}

// compileFields validates and compiles a fields match. ph overrides the
// default placeholders.
func compileFields(m Match, ph map[string][]string) (*fieldsProg, error) {
	if c := m.Correlation; c != nil && len(c.Rules) > 0 {
		if m.Logsource != nil || len(m.Selections) > 0 || m.Condition != "" {
			return nil, fmt.Errorf("a correlation over rules has no logsource, selections or condition of its own")
		}
		return &fieldsProg{}, c.validate()
	}
	if m.Logsource == nil || (m.Logsource.Product == "" && m.Logsource.Category == "" && m.Logsource.Service == "") {
		return nil, fmt.Errorf("fields match needs a logsource")
	}
	if len(m.Selections) == 0 || m.Condition == "" {
		return nil, fmt.Errorf("fields match needs selections and condition")
	}
	p := &fieldsProg{sels: map[string][][]condProg{}}
	for name, maps := range m.Selections {
		if name == "" || len(maps) == 0 {
			return nil, fmt.Errorf("selection %q is empty", name)
		}
		var cm [][]condProg
		for _, conds := range maps {
			if len(conds) == 0 {
				return nil, fmt.Errorf("selection %q has an empty map", name)
			}
			var cs []condProg
			for _, fc := range conds {
				c, err := compileCond(fc, ph)
				if err != nil {
					return nil, fmt.Errorf("selection %q: %w", name, err)
				}
				cs = append(cs, c)
				p.expand = p.expand || slices.Contains(fc.Mods, "expand")
			}
			cm = append(cm, cs)
		}
		p.sels[name] = cm
		p.names = append(p.names, name)
	}
	sort.Strings(p.names)
	root, err := parseCondition(m.Condition, p.names)
	if err != nil {
		return nil, fmt.Errorf("condition %q: %w", m.Condition, err)
	}
	p.root = root
	if c := m.Correlation; c != nil {
		if err := c.validate(); err != nil {
			return nil, err
		}
	}
	return p, nil
}

var corrTypes = map[string]bool{"event_count": true, "value_count": true, "temporal": true, "temporal_ordered": true,
	"value_sum": true, "value_avg": true, "value_percentile": true}

var corrOps = map[string]func(x, t float64) bool{
	"gt": func(x, t float64) bool { return x > t }, "gte": func(x, t float64) bool { return x >= t },
	"lt": func(x, t float64) bool { return x < t }, "lte": func(x, t float64) bool { return x <= t },
	"eq": func(x, t float64) bool { return x == t }, "neq": func(x, t float64) bool { return x != t },
}

// validate checks one correlation on its own; references are checked per
// pack (checkCorrelationRefs).
func (c *Correlation) validate() error {
	if !corrTypes[c.Type] {
		return fmt.Errorf("correlation type %q unsupported", c.Type)
	}
	if _, err := parseTimespan(c.Timespan); err != nil {
		return err
	}
	temporal := strings.HasPrefix(c.Type, "temporal")
	if c.Type == "event_count" || c.Type == "value_count" {
		// The v5 check and message, kept for v5 packs.
		if len(c.GroupBy) == 0 || (c.GTE < 1 && c.Condition == nil) || (c.Type == "value_count" && c.Field == "") {
			return fmt.Errorf("correlation needs group_by, gte >= 1 and, for value_count, a field")
		}
	}
	if len(c.GroupBy) == 0 {
		return fmt.Errorf("correlation needs group_by")
	}
	if c.GTE < 0 || (c.GTE > 0 && c.Condition != nil) || (c.Condition != nil && len(c.Condition) == 0) {
		return fmt.Errorf("correlation: use gte or a non-empty condition, not both")
	}
	for op := range c.Condition {
		if corrOps[op] == nil {
			return fmt.Errorf("correlation condition operator %q unsupported", op)
		}
	}
	switch {
	case c.Type == "temporal_ordered" && (c.GTE > 0 || c.Condition != nil):
		return fmt.Errorf("temporal_ordered takes no condition: every rule must match, in order")
	case temporal && len(c.Rules) < 2:
		return fmt.Errorf("%s needs at least 2 rules", c.Type)
	case !temporal && c.GTE == 0 && len(c.Condition) == 0:
		return fmt.Errorf("%s needs a condition", c.Type)
	case strings.HasPrefix(c.Type, "value_") && c.Field == "", temporal && c.Field != "":
		return fmt.Errorf("%s: field is required for value_* and not allowed for temporal", c.Type)
	case c.Field == "_rule" && (c.Type != "value_count" || len(c.Rules) == 0):
		return fmt.Errorf("field _rule needs value_count over rules")
	case (c.Type == "value_percentile") != (c.Percentile != 0) || c.Percentile < 0 || c.Percentile > 100:
		return fmt.Errorf("percentile 0 < p <= 100 is required for value_percentile and not allowed otherwise")
	case len(c.Aliases) > 0 && len(c.Rules) == 0:
		return fmt.Errorf("aliases need rules")
	case c.Generate && len(c.Rules) == 0:
		return fmt.Errorf("generate needs rules")
	}
	seen := map[string]bool{}
	for _, id := range c.Rules {
		if id == "" || seen[id] {
			return fmt.Errorf("correlation rules: empty or repeated id %q", id)
		}
		seen[id] = true
	}
	for a, m := range c.Aliases {
		for id, f := range m {
			if !seen[id] || f == "" {
				return fmt.Errorf("alias %s: rule %q is not in rules, or the field is empty", a, id)
			}
		}
	}
	return nil
}

// met reports whether x satisfies the condition (v5: x >= GTE).
func (c *Correlation) met(x float64) bool {
	if c.Condition == nil {
		return x >= float64(c.GTE)
	}
	for op, t := range c.Condition {
		if !corrOps[op](x, t) {
			return false
		}
	}
	return true
}

func compileCond(fc FieldCond, ph map[string][]string) (condProg, error) {
	c := condProg{field: fc.Field, derive: derivedFields[fc.Field], null: fc.Null}
	if fc.Field == "" {
		return c, fmt.Errorf("keyword (field-less) values are not supported")
	}
	var re, num, windash, cidr, ref, expand bool
	wild, reFlags := "", ""
	for _, m := range fc.Mods {
		if !knownMods[m] {
			return c, fmt.Errorf("field %s: unsupported modifier %q", fc.Field, m)
		}
		switch m {
		case "all":
			c.all = true
		case "re":
			re = true
		case "i", "m", "s":
			reFlags += m
		case "num":
			num = true
		case "windash":
			windash = true
		case "cased":
			c.cased = true
		case "cidr":
			cidr = true
		case "fieldref":
			ref = true
		case "expand":
			expand = true
		default:
			wild += m[:1] // c, s, e
		}
	}
	if fc.Null {
		if len(fc.Mods) > 0 || len(fc.Values) > 0 {
			return c, fmt.Errorf("field %s: null takes no modifiers or values", fc.Field)
		}
		return c, nil
	}
	if len(fc.Values) == 0 {
		return c, fmt.Errorf("field %s: no values", fc.Field)
	}
	if (re || num) && (wild != "" || windash || (re && num) || c.cased || cidr || ref || expand) {
		return c, fmt.Errorf("field %s: re and num do not combine with other string modifiers", fc.Field)
	}
	if reFlags != "" && !re {
		return c, fmt.Errorf("field %s: modifiers i, m and s go only with re", fc.Field)
	}
	if cidr && (wild != "" || windash || c.cased || ref) {
		return c, fmt.Errorf("field %s: cidr combines only with all and expand", fc.Field)
	}
	if ref && (wild != "" || windash || expand) {
		return c, fmt.Errorf("field %s: fieldref combines only with all and cased", fc.Field)
	}
	vals := fc.Values
	if expand {
		vals = nil
		for _, v := range fc.Values {
			x, err := expandValue(v, ph)
			if err != nil {
				return c, fmt.Errorf("field %s: %w", fc.Field, err)
			}
			if vals = append(vals, x...); len(vals) > maxExpanded {
				return c, fmt.Errorf("field %s: expands to more than %d values", fc.Field, maxExpanded)
			}
		}
		if len(vals) == 0 {
			return c, fmt.Errorf("field %s: expands to no values", fc.Field)
		}
	}
	for _, v := range vals {
		if len(v) > maxRegexLen {
			return c, fmt.Errorf("field %s: value exceeds %d bytes", fc.Field, maxRegexLen)
		}
		switch {
		case num:
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || math.IsNaN(f) {
				return c, fmt.Errorf("field %s: %q is not a number", fc.Field, v)
			}
			c.nums = append(c.nums, f)
		case cidr:
			pfx, err := parseCIDR(v)
			if err != nil {
				return c, fmt.Errorf("field %s: %q is not a CIDR", fc.Field, v)
			}
			c.nets = append(c.nets, pfx)
		case ref:
			c.refs = append(c.refs, v)
		case re:
			if reFlags != "" {
				v = "(?" + reFlags + ")" + v
			}
			x, err := regexp.Compile(v)
			if err != nil {
				return c, fmt.Errorf("field %s: bad regex: %w", fc.Field, err)
			}
			c.res, c.needs = append(c.res, x), append(c.needs, requiredLiteral(v))
		default:
			pat, err := sigmaPattern(v, wild, windash, c.cased)
			if err != nil {
				return c, fmt.Errorf("field %s: %w", fc.Field, err)
			}
			x, err := regexp.Compile(pat)
			if err != nil {
				return c, fmt.Errorf("field %s: %w", fc.Field, err)
			}
			c.res, c.needs = append(c.res, x), append(c.needs, requiredLiteral(pat))
		}
	}
	return c, nil
}

// parseCIDR parses a prefix, or a bare address as a one-address prefix (as
// Python's ip_network does), and stores IPv4-mapped prefixes as IPv4 so
// they compare with unmapped addresses.
func parseCIDR(v string) (netip.Prefix, error) {
	pfx, err := netip.ParsePrefix(v)
	if err != nil {
		a, aerr := netip.ParseAddr(v)
		if aerr != nil || a.Zone() != "" {
			return pfx, err
		}
		pfx = netip.PrefixFrom(a, a.BitLen())
	}
	if a := pfx.Addr(); a.Is4In6() && pfx.Bits() >= 96 {
		pfx = netip.PrefixFrom(a.Unmap(), pfx.Bits()-96)
	}
	return pfx.Masked(), nil
}

// expandValue replaces each %name% in v with every value of placeholder
// name (ph first, then the defaults); several placeholders multiply.
func expandValue(v string, ph map[string][]string) ([]string, error) {
	i := strings.IndexByte(v, '%')
	if i < 0 {
		return []string{v}, nil
	}
	j := strings.IndexByte(v[i+1:], '%')
	if j < 0 {
		return []string{v}, nil
	}
	name := v[i+1 : i+1+j]
	sub, ok := ph[name]
	if !ok {
		sub, ok = defaultPlaceholders[name]
	}
	if !ok {
		return nil, fmt.Errorf("unknown placeholder %%%s%%", name)
	}
	rest, err := expandValue(v[i+2+j:], ph)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range sub {
		for _, r := range rest {
			if out = append(out, v[:i]+s+r); len(out) > maxExpanded {
				return nil, fmt.Errorf("expands to more than %d values", maxExpanded)
			}
		}
	}
	return out, nil
}

// sigma string parts: literal text, or one of these markers.
const (
	partStar = iota + 1
	partOne
)

type sigPart struct {
	lit  string
	kind int
}

// sigmaPattern turns a Sigma string value into an anchored regex,
// case-insensitive unless cased, the way pySigma's SigmaString and the
// reference runner do.
func sigmaPattern(v, wild string, windash, cased bool) (string, error) {
	var parts []sigPart
	var acc strings.Builder
	flush := func() {
		if acc.Len() > 0 {
			parts = append(parts, sigPart{lit: acc.String()})
			acc.Reset()
		}
	}
	esc := false
	for _, ch := range v {
		switch {
		case esc:
			if ch != '*' && ch != '?' && ch != '\\' {
				acc.WriteByte('\\')
			}
			acc.WriteRune(ch)
			esc = false
		case ch == '\\':
			esc = true
		case ch == '*' || ch == '?':
			flush()
			k := partStar
			if ch == '?' {
				k = partOne
			}
			parts = append(parts, sigPart{kind: k})
		default:
			acc.WriteRune(ch)
		}
	}
	if esc {
		acc.WriteByte('\\')
	}
	flush()
	star := sigPart{kind: partStar}
	if strings.Contains(wild, "c") || strings.Contains(wild, "e") {
		if len(parts) == 0 || parts[0].kind != partStar {
			parts = append([]sigPart{star}, parts...)
		}
	}
	if strings.Contains(wild, "c") || strings.Contains(wild, "s") {
		if len(parts) == 0 || parts[len(parts)-1].kind != partStar {
			parts = append(parts, star)
		}
	}
	var b strings.Builder
	if cased {
		b.WriteString("(?s)^")
	} else {
		b.WriteString("(?is)^")
	}
	dashes := 0
	for _, p := range parts {
		switch p.kind {
		case partStar:
			b.WriteString(".*")
		case partOne:
			b.WriteString(".")
		default:
			if !windash {
				b.WriteString(regexp.QuoteMeta(p.lit))
				continue
			}
			rs := []rune(p.lit)
			for i, ch := range rs {
				// Python \B[-/]\b inside one literal part: not after a word
				// character, and followed by one.
				if (ch == '-' || ch == '/') && (i == 0 || !isWord(rs[i-1])) && i+1 < len(rs) && isWord(rs[i+1]) {
					b.WriteString("(?:-|/|–|—|―)")
					dashes++
					continue
				}
				b.WriteString(regexp.QuoteMeta(string(ch)))
			}
		}
	}
	if dashes > maxWindash {
		return "", fmt.Errorf("windash expands at most %d dashes per value", maxWindash)
	}
	b.WriteString("$")
	return b.String(), nil
}

func isWord(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// parseCondition parses a Sigma condition: selection names, "1 of X*",
// "any of X*", "all of X*", "them", and/or/not and parentheses, with not >
// and > or. Depth and length are bounded.
func parseCondition(s string, names []string) (*condNode, error) {
	toks := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s))
	if len(toks) > maxCondTokens {
		return nil, fmt.Errorf("more than %d tokens", maxCondTokens)
	}
	cp := &condParser{toks: toks, names: names}
	n, err := cp.or(0)
	if err != nil {
		return nil, err
	}
	if cp.i != len(toks) {
		return nil, fmt.Errorf("unexpected %q", toks[cp.i])
	}
	return n, nil
}

type condParser struct {
	toks  []string
	i     int
	names []string
}

func (p *condParser) peek() string {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return ""
}

func (p *condParser) or(d int) (*condNode, error) {
	return p.chain(d, "or", '|', p.and)
}

func (p *condParser) and(d int) (*condNode, error) {
	return p.chain(d, "and", '&', p.unary)
}

func (p *condParser) chain(d int, word string, op byte, next func(int) (*condNode, error)) (*condNode, error) {
	n, err := next(d)
	if err != nil {
		return nil, err
	}
	if p.peek() != word {
		return n, nil
	}
	out := &condNode{op: op, kids: []*condNode{n}}
	for p.peek() == word {
		p.i++
		k, err := next(d)
		if err != nil {
			return nil, err
		}
		out.kids = append(out.kids, k)
	}
	return out, nil
}

func (p *condParser) unary(d int) (*condNode, error) {
	if d > maxCondDepth {
		return nil, fmt.Errorf("nested deeper than %d", maxCondDepth)
	}
	t := p.peek()
	p.i++
	switch {
	case t == "":
		return nil, fmt.Errorf("unexpected end")
	case t == "not":
		k, err := p.unary(d + 1)
		if err != nil {
			return nil, err
		}
		return &condNode{op: '!', kids: []*condNode{k}}, nil
	case t == "(":
		n, err := p.or(d + 1)
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing )")
		}
		p.i++
		return n, nil
	case t == "1" || t == "any" || t == "all":
		if p.peek() != "of" {
			return nil, fmt.Errorf("%q must be followed by of", t)
		}
		p.i++
		pat := p.peek()
		p.i++
		var kids []*condNode
		for _, n := range p.names {
			var ok bool
			if pat == "them" {
				ok = !strings.HasPrefix(n, "_")
			} else {
				ok, _ = path.Match(pat, n)
			}
			if ok {
				kids = append(kids, &condNode{op: 's', name: n})
			}
		}
		if len(kids) == 0 {
			return nil, fmt.Errorf("%q matches no selection", pat)
		}
		op := byte('|')
		if t == "all" {
			op = '&'
		}
		return &condNode{op: op, kids: kids}, nil
	case t == ")" || t == "and" || t == "or" || t == "of" || t == "|":
		return nil, fmt.Errorf("unexpected %q", t)
	}
	i := sort.SearchStrings(p.names, t)
	if i == len(p.names) || p.names[i] != t {
		return nil, fmt.Errorf("unknown selection %q", t)
	}
	return &condNode{op: 's', name: t}, nil
}

// parseTimespan reads a Sigma timespan: a positive integer and s, m, h or d.
func parseTimespan(s string) (time.Duration, error) {
	if len(s) < 2 {
		return 0, fmt.Errorf("bad timespan %q", s)
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	unit := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[s[len(s)-1]]
	if err != nil || n < 1 || unit == 0 || n > 366*24*3600 {
		return 0, fmt.Errorf("bad timespan %q", s)
	}
	return time.Duration(n) * unit, nil
}

// AlertCategory routes a rule to alert records (kind external-alert) of
// its product's source, e.g. TD_SURI_<sid> on Suricata EVE alerts. The
// ExternalEngine gives such a match the alert's standing: a lead.
const AlertCategory = "external_alert"

// Logsource routing. A rule runs only on records from an adapter that
// carries its logsource. Products name the adapters for that OS; generic
// JSONL ("export") carries no OS, so it is allowed for every OS product
// and the rule's field names do the rest.
var (
	categoryKinds = map[string]string{
		"process_creation": "process",
		"file_event":       "file",
		"dns_query":        "dns",
		"registry_set":     "registry",
		AlertCategory:      endpoint.KindExternalAlert,
		// Host connection records (Sysmon EventID 3). Web, proxy and sensor
		// records are kind network too, so a rule names its OS product.
		"network_connection": "network",
	}
	// A network sensor (or a capture) cannot tell inbound from outbound,
	// so its http records carry both logsources. Azure App Gateway and
	// Front Door access logs and IIS W3C logs are the web server's own
	// record of a request.
	categorySources = map[string][]string{
		"webserver": {"webaccess", "zeek-http", "suricata", "azure-appgw", "azure-frontdoor", "iis-w3c", "pcap"},
		"proxy":     {"squid", "proxy-json", "zeek-http", "suricata", "pcap"},
	}
	productSources = map[string][]string{
		"windows": {"sysmon", "security", "eventlog", "export"},
		"linux":   {"auditd", "linux-sysmon", "tetragon", "falco", "bpftrace", "export"},
		"macos":   {"eslogger", "export"},
		// Network sensors: only their alert records route by kind today.
		"suricata": {"suricata"},
		// Zeek notice.log lines are alerts too (endpoint/zeek.go).
		"zeek-notice": {"zeek-notice"},
	}
	// Cloud, identity and SaaS products are matched by service; an empty
	// service accepts every source listed for the product. For an OS
	// product (productSources) a service is consulted only when the rule
	// names one, so its product-only and category routing stay as above.
	// osquery result logs name no service.
	serviceSources = map[string]map[string][]string{
		"aws": {"cloudtrail": {"cloudtrail"}},
		"azure": {"signinlogs": azureAll, "auditlogs": azureAll, "activitylogs": azureAll,
			"keyvault": {"azure-keyvault"}, "storage": {"azure-storage-log"},
			"applicationgateway": {"azure-appgw"}, "frontdoor": {"azure-frontdoor"},
			// Resource-log categories without a source of their own: the rule
			// names the category field.
			"graphactivitylogs": {"azure-activity"}, "mysqlauditlogs": {"azure-activity"}},
		"okta":    {"okta": {"okta"}},
		"windows": {"security": {"security"}},
		"linux":   {"auditd": {"auditd"}},
		"m365":    {"audit": {"m365"}},
		"osquery": {"": {"osquery"}},
		// Imported yara/yr match output (endpoint/yara.go) and AgentDFIR's
		// own YARA subset scanner (endpoint/yaranative.go).
		"yara": {"": {"yara", "yara-native"}},
	}
	// networkSources route category "network" rules (TD_SURI_<sid>_NATIVE,
	// the Zeek ports) by product to a sensor's traffic records, never to its
	// alerts (TD_SURI_<sid>, TD_ZEEK_META_NOTICE name those).
	networkSources = map[string][]string{"suricata": {"suricata", "pcap"},
		"zeek": {"zeek-conn", "zeek-http", "zeek-dns", "zeek-ssl", "zeek-x509", "zeek-files", "zeek-ssh", "zeek-kerberos"},
		"pcap": {"pcap"}} // pcap alone holds bodies and payloads (product pcap)
	// azureAll: until v6 every Azure diagnostic record was azure-activity,
	// so the v5 services keep matching the sources split out of it.
	azureAll = []string{"azure-activity", "azure-keyvault", "azure-storage-log", "azure-appgw", "azure-frontdoor"}
)

// EngineSources lists the record Sources a logsource product names as its
// own engine: the product itself, its productSources, and its
// service-less serviceSources entry (yara: yara and yara-native).
// Category routes (webserver on a Suricata record) are not included.
func EngineSources(product string) []string {
	out := []string{product}
	for _, s := range append(slices.Clone(productSources[product]), serviceSources[product][""]...) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// IsEngineSource is slices.Contains(EngineSources(product), src) without
// allocating (it runs per alert and rule).
func IsEngineSource(product, src string) bool {
	return src == product || slices.Contains(productSources[product], src) || slices.Contains(serviceSources[product][""], src)
}

// LogsourceMatches reports whether rec comes from a source that carries
// the Sigma logsource ls. Unknown logsources match nothing.
func LogsourceMatches(ls *Logsource, rec endpoint.Record) bool {
	if ls == nil {
		return false
	}
	if ls.Category == "network" {
		return ls.Service == "" && rec.Kind != endpoint.KindExternalAlert && contains(networkSources[ls.Product], rec.Source)
	}
	if svc, ok := serviceSources[ls.Product]; ok && (ls.Service != "" || productSources[ls.Product] == nil) {
		if ls.Category != "" {
			return false
		}
		if ls.Service == "" {
			for _, srcs := range svc {
				if contains(srcs, rec.Source) {
					return true
				}
			}
			return false
		}
		return contains(svc[ls.Service], rec.Source)
	}
	if ls.Service != "" {
		return false
	}
	if srcs, ok := categorySources[ls.Category]; ok {
		return ls.Product == "" && contains(srcs, rec.Source)
	}
	kind, ok := categoryKinds[ls.Category]
	// A read (Security 4663, auditd read-open) is not a file_event, which
	// Sigma defines as a file creation.
	if !ok || rec.Kind != kind || rec.FileOp == "read" {
		return false
	}
	if rec.Source == "zeek-files" { // a transfer the sensor saw, not a host file_event
		return false
	}
	if ls.Product == "" {
		return true
	}
	return contains(productSources[ls.Product], osSource(rec))
}

// osSource tells Sysmon for Linux apart from Windows Sysmon: both adapters
// say "sysmon", but Linux Sysmon names itself in Channel and Provider.
func osSource(rec endpoint.Record) string {
	if rec.Source == "sysmon" {
		for _, k := range []string{"Channel", "Provider_Name"} {
			for _, v := range rec.Raw[k] {
				if strings.HasPrefix(strings.ToLower(v), "linux-sysmon") {
					return "linux-sysmon"
				}
			}
		}
	}
	return rec.Source
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Correlator evaluates Sigma 2.1.0 correlation rules over a time-ordered
// record stream: a sliding window of Timespan per group-by key. It fires
// on the event that meets the condition, then clears that key so the next
// alert needs fresh events. Memory is bounded: a v5 rule's key (own
// selection, gte) holds at most gte entries, as in v5; a temporal key one
// time per referenced rule; every other key at most maxValuesPerKey events
// (past that the oldest go and Truncated counts them), and all of those
// together at most maxStored, past which the least recently updated key
// is evicted. Past maxKeys a key whose window has passed is dropped, else
// the least recently updated key is evicted (in input order, so runs are
// deterministic), in O(1). Records missing a group-by field, or the
// counted field, are not counted.
type Correlator struct {
	maxKeys int
	keys    map[string]*list.Element // of *corrKey, most recently updated first
	order   *list.List
	// stored is the events held in evs over all keys, at most maxStored.
	stored, maxStored int
	// Evicted counts keys dropped at a cap; Late counts records older
	// than their key's window, which are ignored; Truncated counts events
	// dropped at maxValuesPerKey.
	Evicted, Late, Truncated int
}

// maxValuesPerKey bounds the events a key keeps (all but v5 and temporal
// keys); a sum, average or percentile is then over the newest ones.
const maxValuesPerKey = 4096

// maxStoredValues bounds the events held over all keys of a Correlator.
// One held event is a timedEv (a 24 B time.Time, a 16 B string header and
// an 8 B float, 48 B) plus, for value_percentile, an 8 B sorted copy, and
// for value_count a map entry of about 40 B: under 100 B. Slices re-sliced
// from the front keep up to twice their live length, so 500,000 events
// cost at most about 500,000 x 200 B = 100 MB, under the 128 MiB the Task
// 10.2 W3 gate leaves for them (the value strings themselves are shared
// with the records' Raw maps).
const maxStoredValues = 500_000

type corrKey struct {
	key    string
	span   time.Duration
	last   time.Time
	times  []time.Time          // v5 event_count
	values map[string]time.Time // v5 value_count: value -> last seen
	evs    []timedEv            // other count and value_* keys: events in the window, oldest first
	cnt    map[string]int       // value_count over evs: value -> events
	sorted []float64            // value_percentile: the values of evs, ascending
	steps  []time.Time          // temporal: last match per rule; temporal_ordered: (chain start, step time) per rule
	trunc  bool
}

type timedEv struct {
	t time.Time
	s string  // value_count value
	v float64 // value_* number
}

// Hit is a fired correlation.
type Hit struct {
	Key       string  // the group-by values, joined by ","
	Value     float64 // the count, distinct count or aggregate that met the condition
	Truncated bool    // value_*: older values in the window were dropped at maxValuesPerKey
	// Rec stands for the fired correlation in correlations that reference
	// it: Kind "correlation", Source "rulepack", the group-by fields and
	// _rule, with the time, host and reference of the record that fired it.
	Rec endpoint.Record
}

// NewCorrelator returns a Correlator holding at most maxKeys group keys.
func NewCorrelator(maxKeys int) *Correlator {
	if maxKeys < 1 {
		maxKeys = 1
	}
	return &Correlator{maxKeys: maxKeys, maxStored: maxStoredValues, keys: map[string]*list.Element{}, order: list.New()}
}

// Keys reports how many group keys are held.
func (c *Correlator) Keys() int { return len(c.keys) }

// Observe feeds one record to a correlation rule over its own selection.
// It returns true and the group key when this record meets the condition.
func (c *Correlator) Observe(r Rule, rec endpoint.Record) (bool, string) {
	h, ok := c.ObserveRef(r, "", rec)
	return ok, h.Key
}

// ObserveRef feeds a record that matched refID, one of r's rules, to the
// correlation r (refID "" means r's own selection, which is tested here).
// Fields of a referenced rule's record are read through r's aliases, and a
// derived field is computed when the record lacks it.
func (c *Correlator) ObserveRef(r Rule, refID string, rec endpoint.Record) (Hit, bool) {
	cr := r.Match.Correlation
	if r.Match.Type != "fields" || cr == nil {
		return Hit{}, false
	}
	span, err := parseTimespan(cr.Timespan)
	if err != nil {
		return Hit{}, false
	}
	step := slices.Index(cr.Rules, refID)
	if refID == "" {
		if len(cr.Rules) > 0 {
			return Hit{}, false
		}
		if ok, _ := r.matchBase(rec, nil); !ok {
			return Hit{}, false
		}
	} else if step < 0 {
		return Hit{}, false
	}
	if step < 0 && strings.HasPrefix(cr.Type, "temporal") {
		return Hit{}, false // a temporal rule built in code without rules
	}
	parts := []string{r.ID}
	for _, g := range cr.GroupBy {
		v, ok := cr.field(g, refID, rec)
		if !ok {
			return Hit{}, false
		}
		parts = append(parts, strings.Join(v, ","))
	}
	var val string
	var num float64
	if cr.Field != "" && !strings.HasPrefix(cr.Type, "temporal") && cr.Type != "event_count" {
		v, ok := cr.field(cr.Field, refID, rec)
		if !ok {
			return Hit{}, false
		}
		val = strings.Join(v, ",")
		if cr.Type != "value_count" {
			// A value that is not a number is not counted (as pySigma's matcher).
			if num, err = strconv.ParseFloat(strings.TrimSpace(val), 64); err != nil || math.IsNaN(num) || math.IsInf(num, 0) {
				return Hit{}, false
			}
		}
	}
	key := strings.Join(parts, "\x00")
	t := rec.Time
	var k *corrKey
	if el := c.keys[key]; el != nil {
		k = el.Value.(*corrKey)
		c.order.MoveToFront(el)
	} else {
		if len(c.keys) >= c.maxKeys {
			c.evict(t)
		}
		k = &corrKey{key: key, span: span, values: map[string]time.Time{}}
		c.keys[key] = c.order.PushFront(k)
	}
	if t.Before(k.last.Add(-span)) {
		c.Late++
		return Hit{}, false
	}
	if t.After(k.last) {
		k.last = t
	}
	cut := k.last.Add(-span)
	held := len(k.evs)
	defer func() { c.stored += len(k.evs) - held }()
	var n float64
	v5 := len(cr.Rules) == 0 && cr.Condition == nil
	switch {
	case !v5 && !strings.HasPrefix(cr.Type, "temporal"):
		n = k.window(cr, timedEv{t, val, num}, cut, &c.Truncated)
		c.stored += len(k.evs) - held
		held = len(k.evs)
		for c.stored > c.maxStored && c.order.Len() > 1 {
			c.evict(t) // the back: k is at the front
		}
	case cr.Type == "event_count":
		kept := k.times[:0]
		for _, x := range k.times {
			if !x.Before(cut) {
				kept = append(kept, x)
			}
		}
		k.times = append(kept, t)
		n = float64(len(k.times))
	case cr.Type == "value_count":
		for v, x := range k.values {
			if x.Before(cut) {
				delete(k.values, v)
			}
		}
		if t.After(k.values[val]) || k.values[val].IsZero() {
			k.values[val] = t
		}
		n = float64(len(k.values))
	case cr.Type == "temporal":
		if k.steps == nil {
			k.steps = make([]time.Time, len(cr.Rules))
		}
		if t.After(k.steps[step]) {
			k.steps[step] = t
		}
		for _, x := range k.steps {
			if !x.IsZero() && !x.Before(cut) {
				n++
			}
		}
		if cr.GTE == 0 && cr.Condition == nil && n < float64(len(cr.Rules)) {
			return Hit{}, false
		}
	case cr.Type == "temporal_ordered":
		if k.steps == nil {
			k.steps = make([]time.Time, 2*len(cr.Rules))
		}
		if !k.ordered(step, t, cut) {
			return Hit{}, false
		}
		n = float64(len(cr.Rules))
	}
	if !cr.met(n) {
		return Hit{}, false
	}
	h := Hit{Key: strings.Join(parts[1:], ","), Value: n, Truncated: k.trunc}
	h.Rec = endpoint.Record{Time: rec.Time, Kind: "correlation", Source: "rulepack", Host: rec.Host, Ref: rec.Ref}
	for i, g := range cr.GroupBy {
		h.Rec.SetRaw(g, parts[i+1])
	}
	h.Rec.SetRaw("_rule", r.ID)
	k.times, k.values, k.evs, k.cnt, k.sorted, k.steps, k.trunc = nil, map[string]time.Time{}, nil, nil, nil, nil, false
	return h, true
}

// field reads a group-by or counted field of a record that matched refID:
// _rule is refID, an alias names the referenced rule's own field, and a
// derived field is computed when the record lacks it. A record of the
// rule's own selection (refID "") reads Raw only, as in v5.
func (c *Correlation) field(name, refID string, rec endpoint.Record) ([]string, bool) {
	if refID == "" {
		v, ok := rec.Raw[name]
		return v, ok
	}
	if name == "_rule" {
		return []string{refID}, true
	}
	if f := c.Aliases[name][refID]; f != "" {
		name = f
	}
	if v, ok := rec.Raw[name]; ok {
		return v, true
	}
	if d := derivedFields[name]; d != nil {
		v := d(rec)
		return v, len(v) > 0
	}
	return nil, false
}

// ordered advances a temporal_ordered key on a match of rule step at t.
// steps holds, per rule, the start of the newest chain that reached it
// and when it did. A step follows the previous one only at a later time:
// two events with the same timestamp have no order to prove.
func (k *corrKey) ordered(step int, t, cut time.Time) bool {
	n := len(k.steps)
	if n == 0 {
		return false
	}
	if step == 0 {
		k.steps[0], k.steps[1] = t, t
	} else if at := k.steps[2*step-1]; !at.IsZero() && at.Before(t) && !k.steps[2*step-2].Before(cut) {
		k.steps[2*step], k.steps[2*step+1] = k.steps[2*step-2], t
	} else {
		return false
	}
	return 2*step+2 == n
}

// window adds one event to a bounded key and returns its count, distinct
// count, sum, average or percentile over the events in the window. Events
// are kept in time order, so expiry pops from the front: O(1) amortised
// for a time-ordered stream, and bounded by maxValuesPerKey otherwise.
func (k *corrKey) window(cr *Correlation, e timedEv, cut time.Time, truncated *int) float64 {
	pop := func() {
		x := k.evs[0]
		k.evs = k.evs[1:]
		if k.cnt != nil {
			if k.cnt[x.s]--; k.cnt[x.s] <= 0 {
				delete(k.cnt, x.s)
			}
		}
		if k.sorted != nil {
			j, _ := slices.BinarySearch(k.sorted, x.v)
			k.sorted = slices.Delete(k.sorted, j, j+1)
		}
	}
	for len(k.evs) > 0 && k.evs[0].t.Before(cut) {
		pop()
	}
	if len(k.evs) >= maxValuesPerKey {
		pop()
		*truncated++
		k.trunc = true
	}
	i := len(k.evs)
	for i > 0 && k.evs[i-1].t.After(e.t) {
		i-- // a late event inside the window
	}
	k.evs = slices.Insert(k.evs, i, e)
	switch cr.Type {
	case "event_count":
		return float64(len(k.evs))
	case "value_count":
		if k.cnt == nil {
			k.cnt = map[string]int{}
		}
		k.cnt[e.s]++
		return float64(len(k.cnt))
	case "value_percentile":
		j, _ := slices.BinarySearch(k.sorted, e.v)
		k.sorted = slices.Insert(k.sorted, j, e.v)
		// The Sigma 2.1.0 specification does not define how the percentile
		// is computed; it says only "Check when a certain percentage of
		// observed values occur. Hint: median is a percentile 50". This is
		// the definition of pySigma 2.2.0's correlation matcher (SigmaHQ,
		// sigma/matching/correlation_matcher.py, the version locked in
		// tools/sigma-import/requirements.lock):
		//   idx = int(len(sorted_vals) * percentile / 100)
		//   idx = min(idx, len(sorted_vals) - 1)
		//   result = sorted_vals[idx]
		return k.sorted[min(int(float64(len(k.sorted))*cr.Percentile/100), len(k.sorted)-1)]
	}
	sum := 0.0
	for _, x := range k.evs {
		sum += x.v
	}
	if cr.Type == "value_avg" {
		return sum / float64(len(k.evs))
	}
	return sum
}

// evict makes room for one key by dropping the least recently updated
// one. Its window may have ended before now (nothing lost); otherwise it
// is a live key and counts in Evicted.
// shortcut: only the tail is checked for expiry, so an expired key that
// was updated recently is not preferred over a live tail; a time-ordered
// stream keeps the oldest windows at the tail.
func (c *Correlator) evict(now time.Time) {
	el := c.order.Back()
	if el == nil {
		return
	}
	k := el.Value.(*corrKey)
	c.order.Remove(el)
	delete(c.keys, k.key)
	c.stored -= len(k.evs)
	if !k.last.Add(k.span).Before(now) {
		c.Evicted++
	}
}
