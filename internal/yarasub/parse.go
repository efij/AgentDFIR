// Package yarasub is a stdlib YARA scanner for exactly the subset of the
// YARA language that the vendored ThreatDefence rules use
// (rules/upstream/yara). It is written from the YARA documentation, not
// from YARA or YARA-X source. Anything outside the subset fails to parse
// with the file, line and construct, so a new upstream rule that needs more
// breaks loudly instead of being skipped.
//
// Subset:
//
//	rule NAME { [meta: k = "v" ...] [strings: ...] condition: EXPR }
//	strings  text "..." (escapes \" \\ \n \r \t \xHH) with ascii, wide, nocase
//	         hex { 41 42 } (plain bytes only)
//	         regex /.../ with ascii, wide (no flags, no \b \B)
//	EXPR     and, or, ( ), $a, $a at N, $a in (N..M), #a OP N,
//	         any|all|N of them|($a, $b*), A OP B with OP in < <= > >= ==,
//	         integer + and - over filesize, N[KB|MB], uint8/16/32[be](A)
package yarasub

import (
	"bytes"
	"fmt"
	"io/fs"
	"math"
	"path"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
)

// Ruleset is a set of compiled rules: one Aho-Corasick automaton for the
// case-sensitive literals, one over ASCII-folded literals for nocase, and
// the regexes.
type Ruleset struct {
	rules  []rule
	strs   []yString
	names  map[string]bool
	ac     *automaton // case-sensitive literals and regex atoms
	acFold *automaton // nocase literals
	maxOff int64      // largest at/in offset any rule references
}

type rule struct {
	name, ns string
	strs     []int // indexes into Ruleset.strs
	cond     node
	min, max int64 // top-level filesize bounds
}

type yString struct {
	id     string
	pats   [][]byte // literal forms (ascii and/or wide)
	nocase bool
	re     *rx
	cap    int // counts stop at cap: max(threshold)+1
}

// rx is a regex string. YARA's ^ and $ mean the start and end of the
// file, so a window that does not start (end) there uses a variant where
// ^ ($) never matches.
type rx struct {
	src   string
	vars  [4]*regexp.Regexp // indexed by noStart | noEnd<<1
	atoms [][]byte          // literals one of which every match contains; nil runs always
}

// Rules lists the rule names in source order.
func (rs *Ruleset) Rules() []string {
	out := make([]string, len(rs.rules))
	for i, r := range rs.rules {
		out[i] = r.name
	}
	return out
}

// Parse compiles one source file.
func Parse(name string, src []byte) (*Ruleset, error) {
	rs := &Ruleset{}
	if err := rs.add(name, src); err != nil {
		return nil, err
	}
	rs.compile()
	return rs, nil
}

// ParseFS compiles every file matching pattern in fsys into one ruleset,
// in lexical order. Rule names are unique across the whole ruleset (they
// name the TD_YARA_* rules).
func ParseFS(fsys fs.FS, pattern string) (*Ruleset, error) {
	files, err := fs.Glob(fsys, pattern)
	if err != nil {
		return nil, err
	}
	rs := &Ruleset{}
	for _, f := range files {
		src, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		if err := rs.add(path.Base(f), src); err != nil {
			return nil, err
		}
	}
	rs.compile()
	return rs, nil
}

// add parses one source file into rs; the caller compiles.
func (rs *Ruleset) add(name string, src []byte) error {
	p := &parser{src: src, file: name, rs: rs, strs: len(rs.strs), names: map[string]bool{}}
	var rules []rule
	var strs []yString
	for {
		p.skip()
		if p.open > 0 {
			p.pos, p.cur = p.open-1, ""
			return p.errf("unterminated /* comment")
		}
		if p.pos >= len(p.src) {
			break
		}
		r, s, err := p.rule()
		if p.open > 0 {
			p.pos, p.cur = p.open-1, ""
			return p.errf("unterminated /* comment")
		}
		if err != nil {
			return err
		}
		rules = append(rules, r)
		strs = append(strs, s...)
		p.strs += len(s)
	}
	rs.rules = append(rs.rules, rules...)
	rs.strs = append(rs.strs, strs...)
	if rs.names == nil {
		rs.names = map[string]bool{}
	}
	for n := range p.names {
		rs.names[n] = true
	}
	rs.maxOff = max(rs.maxOff, p.maxOff)
	return nil
}

const (
	maxDepth = 64
	// maxAtOffset bounds at/in offsets, and so the hit offsets kept per
	// string (upstream uses at most 400).
	maxAtOffset = 4096
)

type parser struct {
	src    []byte
	pos    int
	file   string
	cur    string
	rs     *Ruleset
	strs   int // index the next string gets
	names  map[string]bool
	ids    map[string]int // string id -> Ruleset index, current rule
	used   map[string]bool
	caps   map[int]int
	maxOff int64
	depth  int
	open   int            // 1 + offset of an unterminated /*, or 0
	defs   map[string]int // string id -> offset of its definition
}

func (p *parser) errf(format string, a ...any) error {
	line := 1 + bytes.Count(p.src[:min(p.pos, len(p.src))], []byte{'\n'})
	in := ""
	if p.cur != "" {
		in = "rule " + p.cur + ": "
	}
	return fmt.Errorf("%s:%d: %s%s", p.file, line, in, fmt.Sprintf(format, a...))
}

func (p *parser) unsupported(what string) error {
	return p.errf("unsupported construct %q", what)
}

// skip passes whitespace and comments.
func (p *parser) skip() {
	for p.pos < len(p.src) {
		switch c := p.src[p.pos]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			p.pos++
		case bytes.HasPrefix(p.src[p.pos:], []byte("//")):
			if i := bytes.IndexByte(p.src[p.pos:], '\n'); i >= 0 {
				p.pos += i
			} else {
				p.pos = len(p.src)
			}
		case bytes.HasPrefix(p.src[p.pos:], []byte("/*")):
			if i := bytes.Index(p.src[p.pos+2:], []byte("*/")); i >= 0 {
				p.pos += i + 4
			} else {
				p.open = p.pos + 1 // reported by add, as YARA rejects it
				p.pos = len(p.src)
			}
		default:
			return
		}
	}
}

func isIdent(c byte, first bool) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || !first && c >= '0' && c <= '9'
}

// word reads an identifier (with dots, so "pe.is_pe" is named whole).
func (p *parser) word() string {
	p.skip()
	s := p.pos
	for p.pos < len(p.src) && (isIdent(p.src[p.pos], p.pos == s) || p.pos > s && p.src[p.pos] == '.') {
		p.pos++
	}
	return string(p.src[s:p.pos])
}

// peekWord returns the next identifier without consuming it.
func (p *parser) peekWord() string {
	s := p.pos
	w := p.word()
	p.pos = s
	return w
}

func (p *parser) kw(w string) bool {
	if p.peekWord() == w {
		p.word()
		return true
	}
	return false
}

func (p *parser) peek(s string) bool {
	p.skip()
	return bytes.HasPrefix(p.src[p.pos:], []byte(s))
}

func (p *parser) eat(s string) bool {
	if p.peek(s) {
		p.pos += len(s)
		return true
	}
	return false
}

func (p *parser) expect(s string) error {
	if !p.eat(s) {
		return p.errf("expected %q, found %s", s, p.next())
	}
	return nil
}

// next describes the next token for an error message.
func (p *parser) next() string {
	p.skip()
	if p.pos >= len(p.src) {
		return "end of file"
	}
	if w := p.peekWord(); w != "" {
		return strconv.Quote(w)
	}
	return strconv.Quote(string(p.src[p.pos : p.pos+1]))
}

func (p *parser) rule() (rule, []yString, error) {
	p.cur = ""
	switch w := p.peekWord(); w {
	case "rule":
		p.word()
	case "":
		return rule{}, nil, p.errf("expected rule, found %s", p.next())
	default:
		return rule{}, nil, p.unsupported(w)
	}
	r := rule{name: p.word(), ns: p.file}
	if r.name == "" || strings.Contains(r.name, ".") {
		return r, nil, p.errf("bad rule name %s", p.next())
	}
	p.cur = r.name
	if p.names[r.name] || p.rs.names[r.name] {
		return r, nil, p.errf("duplicate rule %q", r.name)
	}
	p.names[r.name] = true
	if p.peek(":") {
		return r, nil, p.errf("unsupported construct: rule tags")
	}
	if err := p.expect("{"); err != nil {
		return r, nil, err
	}
	if p.kw("meta") {
		if err := p.expect(":"); err != nil {
			return r, nil, err
		}
		for w := p.peekWord(); w != "" && w != "strings" && w != "condition"; w = p.peekWord() {
			p.word()
			if err := p.expect("="); err != nil {
				return r, nil, err
			}
			if !p.peek(`"`) {
				return r, nil, p.errf("unsupported meta value %s", p.next())
			}
			if _, err := p.text(); err != nil {
				return r, nil, err
			}
		}
	}
	p.ids, p.used, p.caps, p.defs = map[string]int{}, map[string]bool{}, map[int]int{}, map[string]int{}
	var strs []yString
	if p.kw("strings") {
		if err := p.expect(":"); err != nil {
			return r, nil, err
		}
		for p.peek("$") {
			at := p.pos
			s, err := p.str()
			if err != nil {
				return r, nil, err
			}
			if _, dup := p.ids[s.id]; dup {
				return r, nil, p.errf("duplicate string %q", s.id)
			}
			p.ids[s.id], p.defs[s.id] = p.strs+len(strs), at
			r.strs = append(r.strs, p.strs+len(strs))
			strs = append(strs, s)
		}
	}
	if !p.kw("condition") {
		return r, nil, p.errf("expected condition, found %s", p.next())
	}
	if err := p.expect(":"); err != nil {
		return r, nil, err
	}
	cond, err := p.or()
	if err != nil {
		return r, nil, err
	}
	if err := p.expect("}"); err != nil {
		return r, nil, err
	}
	for _, s := range strs {
		if !p.used[s.id] {
			p.pos = p.defs[s.id]
			return r, nil, p.errf("unreferenced string %q", s.id)
		}
	}
	for i, c := range p.caps {
		strs[i-p.strs].cap = c
	}
	r.cond = cond
	r.min, r.max = sizeBounds(cond)
	return r, strs, nil
}

// text reads a double-quoted string with the YARA escapes.
func (p *parser) text() ([]byte, error) {
	if err := p.expect(`"`); err != nil {
		return nil, err
	}
	var out []byte
	for {
		if p.pos >= len(p.src) || p.src[p.pos] == '\n' {
			return nil, p.errf("unterminated string")
		}
		c := p.src[p.pos]
		p.pos++
		switch c {
		case '"':
			return out, nil
		case '\\':
			if p.pos >= len(p.src) {
				return nil, p.errf("unterminated string")
			}
			e := p.src[p.pos]
			p.pos++
			switch e {
			case '"', '\\':
				out = append(out, e)
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'x':
				if p.pos+2 > len(p.src) {
					return nil, p.errf("bad escape")
				}
				v, err := strconv.ParseUint(string(p.src[p.pos:p.pos+2]), 16, 8)
				if err != nil {
					return nil, p.errf("bad escape %q", "\\x"+string(p.src[p.pos:p.pos+2]))
				}
				out = append(out, byte(v))
				p.pos += 2
			default:
				return nil, p.errf("unsupported escape %q", "\\"+string(e))
			}
		default:
			out = append(out, c)
		}
	}
}

func (p *parser) str() (yString, error) {
	p.pos++ // $
	s := yString{id: "$" + p.word(), cap: 1}
	if s.id == "$" {
		return s, p.unsupported("anonymous string")
	}
	if err := p.expect("="); err != nil {
		return s, err
	}
	var lit []byte
	var err error
	kind := "text"
	switch {
	case p.peek(`"`):
		if lit, err = p.text(); err == nil && len(lit) == 0 {
			err = p.errf("empty string %q", s.id)
		}
	case p.eat("{"):
		kind = "hex"
		lit, err = p.hex()
	case p.peek("/"):
		kind = "regex"
		s.re, err = p.regex()
	default:
		err = p.errf("expected a string value, found %s", p.next())
	}
	if err != nil {
		return s, err
	}
	ascii, wide := false, false
	for {
		m := p.peekWord()
		if m == "" || m == "condition" {
			break
		}
		p.word()
		switch {
		case m == "ascii" && kind != "hex":
			ascii = true
		case m == "wide" && kind != "hex":
			wide = true
		case m == "nocase" && kind == "text":
			s.nocase = true
		default:
			return s, p.unsupported(m)
		}
	}
	if !wide {
		ascii = true
	}
	if s.re != nil {
		return s, s.re.compile(p, ascii, wide)
	}
	if s.nocase {
		lit = foldASCII(lit) // ASCII-only folding, as in YARA
	}
	if ascii {
		s.pats = append(s.pats, lit)
	}
	if wide {
		s.pats = append(s.pats, widen(lit))
	}
	return s, nil
}

// foldASCII lower-cases A-Z only (bytes.ToLower also folds UTF-8).
func foldASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = lower[c]
	}
	return out
}

var lower = func() (t [256]byte) {
	for i := range t {
		t[i] = byte(i)
		if i >= 'A' && i <= 'Z' {
			t[i] = byte(i) + 32
		}
	}
	return
}()

// widen is YARA's wide form: every byte followed by 0x00.
func widen(b []byte) []byte {
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, c, 0)
	}
	return out
}

func (p *parser) hex() ([]byte, error) {
	var out []byte
	for {
		p.skip()
		if p.eat("}") {
			if len(out) == 0 {
				return nil, p.errf("empty hex string")
			}
			return out, nil
		}
		if p.pos+2 > len(p.src) {
			return nil, p.errf("unterminated hex string")
		}
		v, err := strconv.ParseUint(string(p.src[p.pos:p.pos+2]), 16, 8)
		if err != nil {
			tok := string(p.src[p.pos : p.pos+1])
			if strings.Contains("?~", tok) || p.src[p.pos+1] == '?' {
				tok = string(p.src[p.pos : p.pos+2])
			}
			return nil, p.unsupported(tok)
		}
		out = append(out, byte(v))
		p.pos += 2
	}
}

func (p *parser) regex() (*rx, error) {
	p.pos++ // opening /
	s := p.pos
	for ; p.pos < len(p.src) && p.src[p.pos] != '/'; p.pos++ {
		switch p.src[p.pos] {
		case '\\':
			p.pos++
		case '\n':
			return nil, p.errf("unterminated regex")
		}
	}
	if p.pos >= len(p.src) {
		return nil, p.errf("unterminated regex")
	}
	body := string(p.src[s:p.pos])
	p.pos++
	if p.pos < len(p.src) && isIdent(p.src[p.pos], true) {
		return nil, p.errf("unsupported construct: regex flag %q", p.src[p.pos:p.pos+1])
	}
	return &rx{src: body}, nil
}

// compile checks the regex is in the subset and builds its variants.
func (x *rx) compile(p *parser, ascii, wide bool) error {
	// src is x.src with YARA's \s (space, \t, \n, \v, \f, \r) spelled out:
	// Go's \s has no \v.
	var src strings.Builder
	inClass := false
	for i := 0; i < len(x.src); i++ {
		c := x.src[i]
		switch {
		case c >= 0x80:
			return p.unsupported("non-ASCII regex")
		case c == '(' && i+1 < len(x.src) && x.src[i+1] == '?':
			return p.unsupported("(?")
		case c == '[' && !inClass:
			inClass = true
			src.WriteByte(c)
			if i+1 < len(x.src) && x.src[i+1] == '^' {
				i++
				src.WriteByte('^')
			}
			if i+1 < len(x.src) && x.src[i+1] == ']' {
				i++
				src.WriteByte(']')
			}
			continue
		case c == ']' && inClass:
			inClass = false
		case c == '\\' && i+1 < len(x.src):
			i++
			e := x.src[i]
			switch {
			case strings.IndexByte("bBApPzQE", e) >= 0:
				return p.unsupported(x.src[i-1 : i+1])
			case inClass && strings.IndexByte("sSdDwW", e) >= 0:
				return p.errf("unsupported construct %q inside a class", x.src[i-1:i+1])
			case e == 's':
				src.WriteString(`[\t\n\v\f\r ]`)
			case e == 'S':
				src.WriteString(`[^\t\n\v\f\r ]`)
			default:
				src.WriteString(x.src[i-1 : i+1])
			}
			continue
		}
		src.WriteByte(c)
	}
	// Perl flags: ^ and $ are start and end of text only, negated classes
	// match newline, . does not: YARA's defaults.
	//
	// shortcut: Go regexes read UTF-8, so a class or . over valid
	// non-ASCII text consumes a whole rune where YARA consumes one byte,
	// and a bounded repeat can then match where YARA would not. For the 23
	// upstream regexes this can only add matches, never lose one: every
	// class with a repeat count is ASCII-only or a negated ASCII class, and
	// what follows each is ASCII, so no YARA match splits a rune. Upgrade
	// to a byte-level matcher if the YARA-X oracle (PR 10) ever disagrees.
	re, err := syntax.Parse(src.String(), syntax.Perl)
	if err != nil {
		return p.errf("bad regex /%s/: %v", x.src, err)
	}
	var forms []*syntax.Regexp
	if ascii {
		forms = append(forms, re)
	}
	if wide {
		forms = append(forms, widenRe(re))
	}
	if a := atom(re); len(a) >= 2 {
		if ascii {
			x.atoms = append(x.atoms, a)
		}
		if wide {
			x.atoms = append(x.atoms, widen(a))
		}
	}
	all := forms[0]
	if len(forms) == 2 {
		all = &syntax.Regexp{Op: syntax.OpAlternate, Sub: forms}
	}
	goSrc := src.String()
	if wide {
		goSrc = all.String()
	}
	if x.vars[0], err = regexp.Compile(goSrc); err != nil {
		return p.errf("bad regex /%s/: %v", x.src, err)
	}
	for v := 1; v < len(x.vars); v++ {
		x.vars[v] = x.vars[0]
		if t := replaceOp(all, v&1 != 0, v&2 != 0); !t.Equal(all) {
			if x.vars[v], err = regexp.Compile(t.String()); err != nil {
				return p.errf("bad regex /%s/: %v", x.src, err)
			}
		}
	}
	return nil
}

// atom is the longest literal in the top-level concatenation.
func atom(re *syntax.Regexp) []byte {
	subs := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		subs = re.Sub
	}
	var best []byte
	for _, s := range subs {
		if s.Op == syntax.OpLiteral && s.Flags&syntax.FoldCase == 0 && len(string(s.Rune)) > len(best) {
			best = []byte(string(s.Rune))
		}
	}
	return best
}

// widenRe follows every character the regex consumes with 0x00.
func widenRe(re *syntax.Regexp) *syntax.Regexp {
	z := func() *syntax.Regexp { return &syntax.Regexp{Op: syntax.OpLiteral, Rune: []rune{0}} }
	switch re.Op {
	case syntax.OpLiteral:
		c := &syntax.Regexp{Op: syntax.OpConcat}
		for _, r := range re.Rune {
			c.Sub = append(c.Sub, &syntax.Regexp{Op: syntax.OpLiteral, Rune: []rune{r}, Flags: re.Flags}, z())
		}
		return c
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return &syntax.Regexp{Op: syntax.OpConcat, Sub: []*syntax.Regexp{re, z()}}
	}
	return mapSub(re, widenRe)
}

// replaceOp makes ^ (noStart) or $ (noEnd) never match.
func replaceOp(re *syntax.Regexp, noStart, noEnd bool) *syntax.Regexp {
	if noStart && re.Op == syntax.OpBeginText || noEnd && re.Op == syntax.OpEndText {
		return &syntax.Regexp{Op: syntax.OpNoMatch}
	}
	return mapSub(re, func(s *syntax.Regexp) *syntax.Regexp { return replaceOp(s, noStart, noEnd) })
}

func mapSub(re *syntax.Regexp, f func(*syntax.Regexp) *syntax.Regexp) *syntax.Regexp {
	c := *re
	c.Sub = make([]*syntax.Regexp, len(re.Sub))
	for i, s := range re.Sub {
		c.Sub[i] = f(s)
	}
	return &c
}

func (p *parser) or() (node, error) {
	if p.depth++; p.depth > maxDepth {
		return nil, p.errf("condition nested deeper than %d", maxDepth)
	}
	defer func() { p.depth-- }()
	var subs []node
	for {
		a, err := p.and()
		if err != nil {
			return nil, err
		}
		subs = append(subs, a)
		if !p.kw("or") {
			break
		}
	}
	if len(subs) == 1 {
		return subs[0], nil
	}
	return boolN{subs: subs}, nil
}

func (p *parser) and() (node, error) {
	var subs []node
	for {
		a, err := p.prim()
		if err != nil {
			return nil, err
		}
		subs = append(subs, a)
		if !p.kw("and") {
			break
		}
	}
	if len(subs) == 1 {
		return subs[0], nil
	}
	return boolN{and: true, subs: subs}, nil
}

func (p *parser) prim() (node, error) {
	p.skip()
	switch {
	case p.eat("("):
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		return n, p.expect(")")
	case p.peek("$"):
		return p.strExpr()
	case p.peek("@") || p.peek("!"):
		c := string(p.src[p.pos])
		p.pos++
		return nil, p.unsupported(c + p.word())
	}
	switch w := p.peekWord(); w {
	case "any", "all":
		p.word()
		return p.of(w)
	}
	save := p.pos
	if _, ok, _ := p.intLit(); ok && p.kw("of") {
		p.pos = save
		n, _, _ := p.intLit()
		return p.of(strconv.FormatInt(n, 10))
	}
	p.pos = save
	a, err := p.arith()
	if err != nil {
		return nil, err
	}
	var op string
	for _, o := range []string{"==", "<=", ">=", "<", ">"} {
		if p.eat(o) {
			op = o
			break
		}
	}
	if op == "" {
		if p.peek("!=") {
			return nil, p.unsupported("!=")
		}
		return nil, p.errf("unsupported construct %s (expected a comparison)", p.next())
	}
	b, err := p.arith()
	if err != nil {
		return nil, err
	}
	for _, s := range [][2]expr{{a, b}, {b, a}} {
		if c, ok := s[0].(countE); ok {
			n, ok := s[1].(constE)
			if !ok {
				return nil, p.errf("count of %s must be compared with an integer constant", p.idOf(int(c)))
			}
			p.caps[int(c)] = max(p.caps[int(c)], int(min(int64(n), 1<<20))+1)
		}
	}
	return cmpN{op: op, a: a, b: b}, nil
}

// idOf names string index i of the current rule.
func (p *parser) idOf(i int) string {
	for id, j := range p.ids {
		if j == i {
			return id
		}
	}
	return "?"
}

func (p *parser) ref() (int, error) {
	p.pos++ // $ or #
	id := "$" + p.word()
	i, ok := p.ids[id]
	if !ok {
		return 0, p.errf("undefined string %q", id)
	}
	p.used[id] = true
	return i, nil
}

func (p *parser) strExpr() (node, error) {
	i, err := p.ref()
	if err != nil {
		return nil, err
	}
	switch {
	case p.kw("at"):
		n, ok, err := p.intLit()
		if !ok || err != nil {
			return nil, p.errf("%s at: only an integer constant offset is supported", p.idOf(i))
		}
		if n > maxAtOffset {
			return nil, p.errf("%s at %d: offsets past %d are not supported", p.idOf(i), n, maxAtOffset)
		}
		p.maxOff = max(p.maxOff, n)
		return atN{s: i, off: n}, nil
	case p.kw("in"):
		if err := p.expect("("); err != nil {
			return nil, err
		}
		lo, ok1, _ := p.intLit()
		err1 := p.expect("..")
		hi, ok2, _ := p.intLit()
		if !ok1 || !ok2 || err1 != nil {
			return nil, p.errf("%s in: only an integer constant range is supported", p.idOf(i))
		}
		if hi > maxAtOffset {
			return nil, p.errf("%s in: offsets past %d are not supported", p.idOf(i), maxAtOffset)
		}
		p.maxOff = max(p.maxOff, hi)
		return inN{s: i, lo: lo, hi: hi}, p.expect(")")
	case p.peekWord() == "matches" || p.peekWord() == "contains":
		return nil, p.unsupported(p.peekWord())
	}
	return strN(i), nil
}

func (p *parser) of(quant string) (node, error) {
	if !p.kw("of") {
		return nil, p.errf("expected of, found %s", p.next())
	}
	seen := map[int]bool{}
	var set []int
	add := func(i int) {
		if !seen[i] {
			seen[i] = true
			set = append(set, i)
		}
	}
	if p.kw("them") {
		for id, i := range p.ids {
			p.used[id] = true
			add(i)
		}
	} else {
		if err := p.expect("("); err != nil {
			return nil, err
		}
		for {
			if !p.peek("$") {
				return nil, p.errf("expected a string, found %s", p.next())
			}
			s := p.pos
			p.pos++
			pre := "$" + p.word()
			if p.eat("*") {
				n := 0
				for id, i := range p.ids {
					if strings.HasPrefix(id, pre) {
						p.used[id] = true
						add(i)
						n++
					}
				}
				if n == 0 {
					return nil, p.errf("undefined string %q", pre+"*")
				}
			} else {
				p.pos = s
				i, err := p.ref()
				if err != nil {
					return nil, err
				}
				add(i)
			}
			if !p.eat(",") {
				break
			}
		}
		if err := p.expect(")"); err != nil {
			return nil, err
		}
	}
	if len(set) == 0 {
		return nil, p.errf("%s of an empty set", quant)
	}
	slices.Sort(set)
	n := len(set)
	switch quant {
	case "any":
		n = 1
	case "all":
	default:
		n, _ = strconv.Atoi(quant)
	}
	return ofN{n: n, set: set}, nil
}

func (p *parser) arith() (expr, error) {
	if p.depth++; p.depth > maxDepth { // uintN(...) nests arith
		return nil, p.errf("condition nested deeper than %d", maxDepth)
	}
	defer func() { p.depth-- }()
	a, err := p.term()
	if err != nil {
		return nil, err
	}
	for {
		var op byte
		switch {
		case p.peek(".."):
			return a, nil
		case p.eat("+"):
			op = '+'
		case p.eat("-"):
			op = '-'
		default:
			return a, nil
		}
		b, err := p.term()
		if err != nil {
			return nil, err
		}
		_, ca := a.(countE)
		_, cb := b.(countE)
		if ca || cb {
			return nil, p.errf("unsupported construct: count in arithmetic")
		}
		a = binE{op: op, a: a, b: b}
	}
}

func (p *parser) term() (expr, error) {
	p.skip()
	if p.peek("#") {
		i, err := p.ref()
		return countE(i), err
	}
	if n, ok, err := p.intLit(); ok || err != nil {
		return constE(n), err
	}
	w := p.word()
	switch w {
	case "filesize":
		return sizeE{}, nil
	case "uint8", "uint16", "uint32", "uint8be", "uint16be", "uint32be":
		if err := p.expect("("); err != nil {
			return nil, err
		}
		a, err := p.arith()
		if err != nil {
			return nil, err
		}
		if _, ok := a.(countE); ok {
			return nil, p.errf("unsupported construct: count as an offset")
		}
		width, _ := strconv.Atoi(strings.TrimSuffix(w[4:], "be"))
		return uintE{n: width / 8, be: strings.HasSuffix(w, "be"), off: a}, p.expect(")")
	case "":
		return nil, p.errf("unsupported construct %s", p.next())
	}
	return nil, p.unsupported(w)
}

// intLit reads a decimal or 0x integer with an optional KB or MB suffix.
func (p *parser) intLit() (int64, bool, error) {
	p.skip()
	s := p.pos
	if s >= len(p.src) || p.src[s] < '0' || p.src[s] > '9' {
		return 0, false, nil
	}
	base, e := 10, s
	if bytes.HasPrefix(p.src[s:], []byte("0x")) {
		base, s, e = 16, s+2, s+2
	}
	for e < len(p.src) && (p.src[e] >= '0' && p.src[e] <= '9' || base == 16 && strings.IndexByte("abcdefABCDEF", p.src[e]) >= 0) {
		e++
	}
	n, err := strconv.ParseInt(string(p.src[s:e]), base, 64)
	p.pos = e
	if err != nil {
		return 0, true, p.errf("bad integer: %v", err)
	}
	for suf, m := range map[string]int64{"KB": 1 << 10, "MB": 1 << 20} {
		if bytes.HasPrefix(p.src[e:], []byte(suf)) {
			p.pos += 2
			if n > (1<<62)/m {
				return 0, true, p.errf("integer overflow")
			}
			n *= m
		}
	}
	if p.pos < len(p.src) && isIdent(p.src[p.pos], false) {
		return 0, true, p.errf("bad integer suffix %s", p.next())
	}
	return n, true, nil
}

// sizeBounds reads the top-level filesize bounds: a file outside them
// cannot match, so it is skipped before any read.
func sizeBounds(n node) (lo, hi int64) {
	hi = math.MaxInt64
	subs := []node{n}
	if b, ok := n.(boolN); ok && b.and {
		subs = b.subs
	}
	for _, s := range subs {
		c, ok := s.(cmpN)
		if !ok {
			continue
		}
		op := c.op
		k, ok1 := c.b.(constE)
		_, ok2 := c.a.(sizeE)
		if !ok1 || !ok2 {
			k, ok1 = c.a.(constE)
			_, ok2 = c.b.(sizeE)
			op = map[string]string{"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "=="}[op]
		}
		if !ok1 || !ok2 {
			continue
		}
		switch v := int64(k); op {
		case "<":
			hi = min(hi, v-1)
		case "<=":
			hi = min(hi, v)
		case ">":
			lo = max(lo, v+1)
		case ">=":
			lo = max(lo, v)
		case "==":
			lo, hi = max(lo, v), min(hi, v)
		}
	}
	return lo, hi
}
