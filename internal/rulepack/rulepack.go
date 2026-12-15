// Package rulepack implements declarative, shareable detection rules
// (plan §14, killer feature #4 — Sigma-style shareability). Rules are
// JSON documents loadable at triage time (`--rules <dir>`); no code
// changes are needed to add org- or community-specific detections.
//
// Rule inputs follow the whole-package contract: rules can match
// normalized event fields (command, summary) or raw artifact content
// (config, transcript). All matching is deterministic; matched VALUES
// from secret-like rules are never echoed into findings.
package rulepack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/efij/AgentDFIR/v5/internal/shellshape"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/artmemo"
	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// Rule is one declarative detection.
type Rule struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	Description   string   `json:"description"`
	Severity      string   `json:"severity"`   // INFO|LOW|MEDIUM|HIGH|CRITICAL
	Confidence    string   `json:"confidence"` // low|medium|high
	Match         Match    `json:"match"`
	FalsePositive string   `json:"false_positive_notes"`
	References    []string `json:"references,omitempty"`
	MitreATLAS    string   `json:"mitre_atlas,omitempty"`
	MitreATTACK   string   `json:"mitre_attack,omitempty"`

	re        *regexp.Regexp
	targetRe  *regexp.Regexp
	excludeRe *regexp.Regexp
	// need is the regex's literal prefilter (see prefilter.go): nil when
	// no set of required literals could be proven.
	need []string
	// fprog is the compiled fields match (fields.go); lazy, for an
	// embedded pack, compiles it on first use instead (prog).
	fprog *fieldsProg
	lazy  *lazyProg
}

// lazyProg compiles one embedded fields rule once, when a record first
// reaches it: a hunt pays only for the rules its sources route to.
// TestEmbeddedPacksCompileEagerly keeps every embedded rule compilable.
type lazyProg struct {
	once sync.Once
	p    *fieldsProg
	err  error
}

// Match declares what a rule inspects.
//
//	type: "command"    — tool-call command lines (normalized events)
//	      "summary"    — event summaries
//	      "config"     — raw config-category artifact content
//	      "transcript" — raw agent_session / prompt_history content
//	      "fields"     — named source fields of endpoint records (Sigma subset)
type Match struct {
	Type     string   `json:"type"`
	Contains []string `json:"contains,omitempty"` // any-of, case-insensitive
	Regex    string   `json:"regex,omitempty"`
	// Scope "shell" matches command rules against the command as the shell
	// runs it: heredoc bodies and quoted strings removed. A pipe-to-shell
	// quoted inside `git commit -m` is a message, not a pipeline.
	// Scope "no_heredoc" removes only heredoc bodies, for rules whose
	// payload is a quoted argument (SQL passed to psql -c).
	Scope string `json:"scope,omitempty"`
	// TargetRegex captures (group 1) the file a matched command acts on;
	// with SkipScratchTarget the rule stays quiet when every captured
	// target is scratch space the session itself owns.
	TargetRegex string `json:"target_regex,omitempty"`
	// ExcludeRegex: a subject that also matches it is not a hit (known
	// benign forms such as Apple's debug malloc in DYLD_INSERT_LIBRARIES).
	ExcludeRegex      string `json:"exclude_regex,omitempty"`
	SkipScratchTarget bool   `json:"skip_scratch_target,omitempty"`
	// Type "fields" only: the source a rule applies to, named selections
	// of field conditions, the boolean condition over them, and an
	// optional windowed count.
	Logsource   *Logsource               `json:"logsource,omitempty"`
	Selections  map[string][][]FieldCond `json:"selections,omitempty"` // outer list OR, inner list AND
	Condition   string                   `json:"condition,omitempty"`
	Correlation *Correlation             `json:"correlation,omitempty"`
}

// Logsource names the telemetry a fields rule applies to.
type Logsource struct {
	Product  string `json:"product,omitempty"`
	Category string `json:"category,omitempty"`
	Service  string `json:"service,omitempty"`
}

// FieldCond tests one source field. Values are alternatives unless Mods
// holds "all". Null matches only when the field is absent.
type FieldCond struct {
	Field  string   `json:"field,omitempty"`
	Mods   []string `json:"mods,omitempty"`
	Values []string `json:"values,omitempty"`
	Null   bool     `json:"null,omitempty"`
}

// Correlation is a Sigma 2.1.0 correlation per GroupBy key within
// Timespan. Without Rules it counts the rule's own selection (v5). With
// Rules it is fed the matches of those rules of the same pack, fields rules
// or correlations, and has no logsource or selection of its own.
type Correlation struct {
	Type     string   `json:"type,omitempty"`  // event_count value_count temporal temporal_ordered value_sum value_avg value_percentile
	Rules    []string `json:"rules,omitempty"` // referenced rule IDs
	GroupBy  []string `json:"group_by,omitempty"`
	Timespan string   `json:"timespan,omitempty"`
	// Field is the counted or aggregated field. "_rule" (value_count with
	// Rules, an AgentDFIR extension) is the ID of the referenced rule that
	// matched, so the count is of distinct rules.
	Field string `json:"field,omitempty"`
	GTE   int    `json:"gte,omitempty"` // v5 form of Condition {"gte": GTE}
	// Condition maps gt gte lt lte eq neq to a threshold; several are ANDed.
	Condition  map[string]float64 `json:"condition,omitempty"`
	Percentile float64            `json:"percentile,omitempty"` // value_percentile, 0 < p <= 100
	// Aliases: alias name (used in GroupBy) -> referenced rule ID -> field.
	Aliases map[string]map[string]string `json:"aliases,omitempty"`
	// Generate (Sigma 2.1): the referenced rules also report on their own.
	// Without it (Sigma's default) they only feed this correlation; a rule
	// reports when it is referenced by no correlation or by one that sets it.
	Generate bool `json:"generate,omitempty"`
}

// Pack is a versioned collection of rules.
type Pack struct {
	Pack        string       `json:"pack"`
	Version     string       `json:"version"`
	Attribution *Attribution `json:"attribution,omitempty"`
	Rules       []Rule       `json:"rules"`
}

// Attribution names the upstream a generated pack was converted from. It
// travels inside the pack so the notice follows the JSON wherever it is
// mirrored.
type Attribution struct {
	Name         string `json:"name"`
	Repository   string `json:"repository"`
	Commit       string `json:"commit"`
	SnapshotDate string `json:"snapshot_date"` // upstream commit date, YYYY-MM-DD
	License      string `json:"license"`
	Copyright    string `json:"copyright,omitempty"`
	Notice       string `json:"notice,omitempty"`
}

// StaleAfterDays is how old an upstream snapshot may get before `rules
// list` marks its pack stale.
const StaleAfterDays = 30

// SnapshotAge reports the age in whole days of the upstream snapshot a
// pack was generated from; ok is false for hand-written packs.
func (p Pack) SnapshotAge(now time.Time) (days int, ok bool) {
	if p.Attribution == nil {
		return 0, false
	}
	t, err := time.Parse("2006-01-02", p.Attribution.SnapshotDate)
	if err != nil {
		return 0, false
	}
	return int(now.Sub(t).Hours() / 24), true
}

const maxRegexLen = 2048 // hostile-pack guard

var validSev = map[string]bool{"INFO": true, "LOW": true, "MEDIUM": true, "HIGH": true, "CRITICAL": true}

// Match types and the artifacts they read:
//
//	command / summary  normalized events
//	config             product_config, managed_config — settings and MCP files
//	instructions       agent_instructions — CLAUDE.md, memory, rules
//	transcript         agent_session, prompt_history
//
// `config` used to include agent_definitions too, so a plugin's README that
// documented `"hooks": "curl … | sh"` was reported as a hook that runs it.
//
//	fields             endpoint.Record source fields, via Rule.MatchRecord
var validType = map[string]bool{"command": true, "summary": true, "config": true, "instructions": true, "transcript": true, "fields": true}

// LoadDir loads and validates every *.json pack in dir.
func LoadDir(dir string) ([]Pack, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var packs []Pack
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p, err := LoadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		packs = append(packs, *p)
	}
	return packs, nil
}

// LoadFile loads and validates one pack.
func LoadFile(path string) (*Pack, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parsePack(data, false)
}

// validatePack checks one pack's rules and compiles their regexes. Shared
// by the filesystem and embedded loaders so a pack cannot pass one and fail
// the other.
func validatePack(p *Pack) error { return checkPack(p, false) }

// checkPack is validatePack; with lazy (embedded packs) fields rules
// compile on first use.
func checkPack(p *Pack, lazy bool) error {
	seen := map[string]bool{}
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.ID == "" || r.Title == "" {
			return fmt.Errorf("rule %d: id and title are required", i)
		}
		if seen[r.ID] {
			return fmt.Errorf("rule %s: duplicate id in pack %s", r.ID, p.Pack)
		}
		seen[r.ID] = true
		for _, ref := range r.References {
			if badReference(ref) {
				return fmt.Errorf("rule %s: reference %q looks like a filesystem path or traversal", r.ID, ref)
			}
		}
		if !validSev[r.Severity] {
			return fmt.Errorf("rule %s: invalid severity %q", r.ID, r.Severity)
		}
		if !validType[r.Match.Type] {
			return fmt.Errorf("rule %s: invalid match.type %q", r.ID, r.Match.Type)
		}
		if r.FalsePositive == "" {
			return fmt.Errorf("rule %s: false_positive_notes is mandatory", r.ID)
		}
		if r.Match.Type == "fields" && lazy {
			r.lazy = &lazyProg{}
		} else if r.Match.Type == "fields" {
			fp, err := compileFields(r.Match, nil)
			if err != nil {
				return fmt.Errorf("rule %s: %w", r.ID, err)
			}
			r.fprog = fp
		} else if len(r.Match.Contains) == 0 && r.Match.Regex == "" {
			return fmt.Errorf("rule %s: match needs contains or regex", r.ID)
		}
		if r.Match.Regex != "" {
			if len(r.Match.Regex) > maxRegexLen {
				return fmt.Errorf("rule %s: regex exceeds %d bytes", r.ID, maxRegexLen)
			}
			re, err := regexp.Compile(r.Match.Regex)
			if err != nil {
				return fmt.Errorf("rule %s: bad regex: %w", r.ID, err)
			}
			r.re = re
			r.need = requiredLiterals(r.Match.Regex)
		}
		if r.Match.TargetRegex != "" {
			tre, err := regexp.Compile(r.Match.TargetRegex)
			if err != nil || tre.NumSubexp() < 1 {
				return fmt.Errorf("rule %s: target_regex must compile and capture the target", r.ID)
			}
			r.targetRe = tre
		}
		if r.Match.ExcludeRegex != "" {
			if len(r.Match.ExcludeRegex) > maxRegexLen {
				return fmt.Errorf("rule %s: exclude_regex too long", r.ID)
			}
			xre, err := regexp.Compile(r.Match.ExcludeRegex)
			if err != nil {
				return fmt.Errorf("rule %s: exclude_regex: %w", r.ID, err)
			}
			r.excludeRe = xre
		}
		if r.Match.Scope != "" && r.Match.Scope != "shell" && r.Match.Scope != "no_heredoc" {
			return fmt.Errorf("rule %s: invalid match.scope %q", r.ID, r.Match.Scope)
		}
	}
	return checkCorrelationRefs(p)
}

// checkCorrelationRefs requires every correlation's rules to name fields
// rules of the same pack, and the references to be acyclic, so chaining
// terminates.
func checkCorrelationRefs(p *Pack) error {
	byID := map[string]*Rule{}
	for i := range p.Rules {
		byID[p.Rules[i].ID] = &p.Rules[i]
	}
	state := map[string]int{} // 1 on the DFS path, 2 done
	var visit func(id string) error
	visit = func(id string) error {
		switch state[id] {
		case 1:
			return fmt.Errorf("rule %s: correlation rules form a cycle", id)
		case 2:
			return nil
		}
		state[id] = 1
		if c := byID[id].Match.Correlation; c != nil {
			for _, ref := range c.Rules {
				t, ok := byID[ref]
				if !ok || t.Match.Type != "fields" {
					return fmt.Errorf("rule %s: correlation references %q, which is not a fields rule in pack %s", id, ref, p.Pack)
				}
				if err := visit(ref); err != nil {
					return err
				}
			}
		}
		state[id] = 2
		return nil
	}
	for i := range p.Rules {
		if err := visit(p.Rules[i].ID); err != nil {
			return err
		}
	}
	return nil
}

// badReference flags references that read as local paths: absolute,
// home-relative, or with a ".." segment. References are links and IDs.
func badReference(ref string) bool {
	if strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "\\") || strings.HasPrefix(ref, "~") {
		return true
	}
	for ref != "" { // each segment between / or \, without allocating (it runs per reference at every start)
		seg := ref
		if i := strings.IndexAny(ref, `/\`); i >= 0 {
			seg, ref = ref[:i], ref[i+1:]
		} else {
			ref = ""
		}
		if seg == ".." {
			return true
		}
	}
	return false
}

// CheckIDCollisions rejects pack rule IDs that reuse a built-in rule ID,
// and fields rules (imported content) whose ID appears in another pack.
// Hand-written packs may still carry the same rule twice (a rule promoted
// from starter to community); Dedupe keeps the first.
func CheckIDCollisions(packs []Pack, builtin []string) error {
	bi := map[string]bool{}
	for _, id := range builtin {
		bi[id] = true
	}
	owner := map[string]Pack{}
	for _, p := range packs {
		for _, r := range p.Rules {
			if bi[r.ID] {
				return fmt.Errorf("pack %s: rule %s reuses a built-in rule ID", p.Pack, r.ID)
			}
			if o, ok := owner[r.ID]; ok && o.Pack != p.Pack {
				for _, q := range o.Rules {
					if q.ID == r.ID && (q.Match.Type == "fields" || r.Match.Type == "fields") {
						return fmt.Errorf("rule %s is in both %s and %s", r.ID, o.Pack, p.Pack)
					}
				}
			}
			if _, ok := owner[r.ID]; !ok {
				owner[r.ID] = p
			}
		}
	}
	return nil
}

// artifactReads counts artifacts read by Apply. A test pins it to one per
// artifact: the store used to be read once per artifact-scoped rule, ten
// full passes with the shipped packs.
var artifactReads atomic.Int64

// matchWorkers bounds the artifacts matched at once. Each holds one
// artifact (16 MB at most) and its lowercase copy.
func matchWorkers() int {
	n := runtime.GOMAXPROCS(0)
	if n > 8 {
		n = 8
	}
	if n < 1 {
		n = 1
	}
	return n
}

// Apply evaluates packs against a normalized result + sealed package.
func Apply(packs []Pack, res *schema.Normalized, pkgDir string) ([]schema.Finding, error) {
	var out []schema.Finding
	var artRules []*Rule
	dec := decodeEvents(res.Events)
	subj := newSubjects(res.Events)
	for _, p := range packs {
		for i := range p.Rules {
			r := &p.Rules[i]
			switch r.Match.Type {
			case "command", "summary":
				out = append(out, matchEvents(r, res, dec, subj)...)
			case "config", "instructions", "transcript":
				artRules = append(artRules, r)
			}
		}
	}
	out = append(out, dec.findings(res.Events)...)
	if len(artRules) > 0 {
		man, err := readManifest(pkgDir)
		if err != nil {
			return out, err
		}
		memo := artmemo.Open[[]schema.Finding](pkgDir, "rulepack-artifacts", rulesDigest(artRules))
		out = append(out, matchArtifacts(artRules, man, casepkg.NewStore(pkgDir, man), memo)...)
		_ = memo.Save() // advisory: a memo that cannot be written costs the next run a re-scan
		ArtifactMemoHits = memo.Hits()
	}
	return out, nil
}

func matchEvents(r *Rule, res *schema.Normalized, dec *decoded, subj *subjects) []schema.Finding {
	var out []schema.Finding
	kind := subjectKind(r)
	for i := range res.Events {
		ev := &res.Events[i]
		subject := subj.text(kind, i)
		if subject == "" {
			continue
		}
		evidence := fmt.Sprintf("%s:%d (artifact %.12s)", ev.SourcePath, ev.SourceLine, ev.SourceArtifact)
		if matchesPrepared(r, subject, subj.lower(kind, i), subj.folded(kind, i)) && !excluded(r, subject) {
			if r.Match.SkipScratchTarget && r.targetRe != nil && onlyScratchTargets(r.targetRe, shellshape.ExpandVars(ev.FullCommand())) {
				continue
			}
			out = append(out, finding(r, ev.SessionID, ev.AgentID, ev.Corroboration, evidence))
			dec.rawHit(i, r)
			continue
		}
		if r.Match.Type != "command" {
			continue
		}
		// Second look: what the command decodes to. The rule ID stays the
		// rule's own; the description says it only matched after decoding.
		for _, d := range dec.byEvent[i] {
			text := d.Text
			if r.Match.Scope == "shell" {
				text = shellshape.Strip(shellshape.ExpandVars(text))
			}
			if !matches(r, text) {
				continue
			}
			f := finding(r, ev.SessionID, ev.AgentID, ev.Corroboration, evidence)
			f.Description += fmt.Sprintf(" Matched only after decoding the command's payload (%s, decoded sha256 %s); the command line as written does not show it.", d.ChainString(), shortSum(d.Text))
			f.Related = append(f.Related, "decoded: "+d.ChainString())
			out = append(out, f)
			dec.decodedHit(i, r, d)
			break
		}
	}
	return out
}

// onlyScratchTargets reports whether every target the rule's target_regex
// captures is scratch space — a cache the session wrote a minute earlier is
// not an untrusted artifact.
func onlyScratchTargets(re *regexp.Regexp, cmd string) bool {
	ms := re.FindAllStringSubmatch(cmd, -1)
	if len(ms) == 0 {
		return false
	}
	for _, m := range ms {
		if !shellshape.IsScratchPath(m[1]) {
			return false
		}
	}
	return true
}

// artifactClass names the match type whose rules inspect this artifact.
func artifactClass(a casepkg.ArtifactRecord) string {
	switch a.ArtifactType {
	case "product_config", "managed_config":
		return "config"
	case "agent_instructions":
		return "instructions"
	case "agent_session", "prompt_history":
		return "transcript"
	}
	return ""
}

// matchArtifacts reads each artifact once and evaluates every rule of its
// class against it. The lowercased copy for "contains" rules is made once
// per artifact too, not once per rule. Binaries are skipped: a content
// rule's phrase or regex inside a .pptx or a node_modules blob is noise,
// and the other content rules already stay off them.
func matchArtifacts(rules []*Rule, man *casepkg.Manifest, store *casepkg.Store, memo *artmemo.Memo[[]schema.Finding]) []schema.Finding {
	cur := man.Current()
	results := make([][]schema.Finding, len(cur))
	var wg sync.WaitGroup
	next := make(chan int)
	for w := 0; w < matchWorkers(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				// An artifact's matches depend only on its bytes, its
				// record and the rules, so an unchanged artifact is not
				// read again (see internal/artmemo).
				if f, ok := memo.Get(cur[i]); ok {
					results[i] = f
					continue
				}
				results[i] = matchOneArtifact(rules, cur[i], store)
				memo.Put(cur[i], results[i])
			}
		}()
	}
	for i := range cur {
		next <- i
	}
	close(next)
	wg.Wait()
	var out []schema.Finding
	for _, r := range results {
		out = append(out, r...)
	}
	return out
}

// matchOneArtifact evaluates every rule of the artifact's class against it.
func matchOneArtifact(rules []*Rule, a casepkg.ArtifactRecord, store *casepkg.Store) []schema.Finding {
	if a.Status != casepkg.StatusOK {
		return nil
	}
	class := artifactClass(a)
	if class == "" || shellshape.SelfReferentialPath(a.LogicalPath) {
		// agentdfir's own rules, fixtures and development transcripts
		// contain every phrase and marker the rules look for.
		return nil
	}
	var applicable []*Rule
	for _, r := range rules {
		if r.Match.Type == class {
			applicable = append(applicable, r)
		}
	}
	if len(applicable) == 0 || !store.IsText(a) {
		return nil
	}
	data, err := store.ReadAll(a.ArtifactID, 16<<20)
	if err != nil {
		return nil
	}
	artifactReads.Add(1)
	s := string(data)
	low, folded := "", ""
	var out []schema.Finding
	for _, r := range applicable {
		if len(r.Match.Contains) > 0 && low == "" {
			low = strings.ToLower(s)
		}
		if r.need != nil && folded == "" {
			folded = fold(s)
		}
		if !matchesPrepared(r, s, low, folded) {
			continue
		}
		out = append(out, finding(r, "", "", schema.StateObserved,
			fmt.Sprintf("%s (artifact %.12s)", a.LogicalPath, a.ArtifactID)))
	}
	return out
}

func matches(r *Rule, s string) bool {
	if excluded(r, s) {
		return false
	}
	low, folded := "", ""
	if len(r.Match.Contains) > 0 {
		low = strings.ToLower(s)
	}
	if r.need != nil {
		folded = fold(s)
	}
	return matchesPrepared(r, s, low, folded)
}

func excluded(r *Rule, s string) bool {
	return r.excludeRe != nil && r.excludeRe.MatchString(s)
}

// matchesPrepared is matches with the lowercased and case-folded subject
// supplied by the caller, so a subject is prepared once for all rules.
// folded may be "" only when the rule has no prefilter.
func matchesPrepared(r *Rule, s, low, folded string) bool {
	if r.re != nil && (r.need == nil || mayMatch(r.need, folded)) && r.re.MatchString(s) {
		return true
	}
	for _, c := range r.Match.Contains {
		if strings.Contains(low, strings.ToLower(c)) {
			return true
		}
	}
	return false
}

// ArtifactMemoHits is how many artifacts the last Apply served from the
// memo instead of scanning (for tests and progress reporting).
var ArtifactMemoHits int

// rulesDigest identifies a rule set by its full definitions, so remembered
// results are never reused under a rule that changed.
func rulesDigest(rules []*Rule) string {
	h := sha256.New()
	for _, r := range rules {
		data, _ := json.Marshal(r)
		h.Write(data)
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func finding(r *Rule, session, agent, status, evidence string) schema.Finding {
	return schema.Finding{
		RuleID:        r.ID,
		Severity:      r.Severity,
		Title:         r.Title,
		Description:   r.Description,
		SessionID:     session,
		AgentID:       agent,
		EvidenceRefs:  []string{evidence},
		Status:        status,
		Endpoint:      schema.StateUnknown,
		MitreATLAS:    r.MitreATLAS,
		MitreATTACK:   r.MitreATTACK,
		FalsePositive: r.FalsePositive,
	}
}

// readManifest reads the package manifest in whichever form it was
// written (append-only manifest.jsonl, or the legacy manifest.json array).
func readManifest(pkgDir string) (*casepkg.Manifest, error) {
	return casepkg.ReadManifest(pkgDir)
}
