package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/analysis"
	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/catalog"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/fingerprint"
	"github.com/efij/AgentDFIR/v5/internal/journal"
	"github.com/efij/AgentDFIR/v5/internal/realtime"
	"github.com/efij/AgentDFIR/v5/internal/recorder"
	"github.com/efij/AgentDFIR/v5/internal/redact"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
	"github.com/efij/AgentDFIR/v5/internal/schema"
	"github.com/efij/AgentDFIR/v5/internal/version"
)

// AutoFreeze limits that are not flags.
const (
	freezeMaxActive   = 2       // open incident windows at once
	freezeTotalBudget = 2 << 30 // bytes under --freeze-dir before new incidents are refused
	freezeMaxPre      = 24 * time.Hour
	freezeMaxPost     = time.Hour
	freezeRecordType  = "freeze_record"
	freezeRecordRule  = "autofreeze.trigger"
	// freezeAnalyzeMax bounds the evidence the monitor analyzes in-process
	// after sealing; larger cases are left for `agentdfir analyze`.
	// shortcut: fixed size bound, make it a flag if users need it.
	freezeAnalyzeMax = 32 << 20
)

// freezeReserve is the free space kept on the incident volume beyond the
// copy itself (a var so tests can force the disk-pressure path).
var freezeReserve int64 = 64 << 20

var sevOrder = map[string]int{"INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}

var ruleIDRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// freezeCriteria is a parsed --freeze-on: a minimum severity, rule ids, or
// both.
type freezeCriteria struct {
	minSev string
	rules  map[string]bool
}

// parseFreezeOn reads "HIGH", "RULE_A,RULE_B" or "HIGH,RULE_A".
func parseFreezeOn(spec string) (freezeCriteria, error) {
	c := freezeCriteria{rules: map[string]bool{}}
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		switch {
		case tok == "":
		case sevOrder[strings.ToUpper(tok)] > 0:
			if c.minSev != "" {
				return c, fmt.Errorf("--freeze-on: give one severity, not %s and %s", c.minSev, strings.ToUpper(tok))
			}
			c.minSev = strings.ToUpper(tok)
		case ruleIDRe.MatchString(tok):
			c.rules[tok] = true
		default:
			return c, fmt.Errorf("--freeze-on: %q is neither a severity (INFO..CRITICAL) nor a rule id", tok)
		}
	}
	if c.minSev == "" && len(c.rules) == 0 {
		return c, fmt.Errorf("--freeze-on: empty; give a severity (HIGH) and/or rule ids")
	}
	return c, nil
}

// match says whether a finding triggers a freeze, and why. Context
// (building-block) findings only trigger when listed by rule id.
func (c freezeCriteria) match(f schema.Finding) (bool, string) {
	if c.rules[f.RuleID] {
		return true, "rule " + f.RuleID + " is listed in --freeze-on"
	}
	if c.minSev == "" || sevOrder[strings.ToUpper(f.Severity)] < sevOrder[c.minSev] {
		return false, ""
	}
	if f.Class == catalog.ClassBuildingBlock || catalog.IsBuildingBlock(f.RuleID) {
		return false, ""
	}
	return true, fmt.Sprintf("severity %s at or above %s", strings.ToUpper(f.Severity), c.minSev)
}

// findingTrigger turns a matched finding into a trigger. Its id is stable
// for the same host, rule, event time, evidence and ruleset, so the same
// detection raised twice is recognized as a duplicate.
func findingTrigger(host string, f schema.Finding, recv time.Time, ruleset, reason string) recorder.Trigger {
	refs := append([]string(nil), f.EvidenceRefs...)
	sort.Strings(refs)
	if len(refs) > 10 {
		refs = refs[:10]
	}
	h := sha256.New()
	for _, p := range append([]string{host, f.RuleID, f.Timestamp, ruleset}, refs...) {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	red, _ := redact.Parse("secrets")
	clean := func(s string, n int) string {
		if red != nil {
			s = red.String(s, "autofreeze")
		}
		if len(s) > n {
			s = s[:n]
		}
		return s
	}
	for i := range refs {
		refs[i] = clean(refs[i], 300)
	}
	t := recorder.Trigger{ID: hex.EncodeToString(h.Sum(nil))[:32], Source: "detection", RuleID: f.RuleID, Severity: strings.ToUpper(f.Severity),
		Summary: clean(f.Title, 300), Reason: reason, Refs: refs, ReceivedUTC: recv.UTC().Format(time.RFC3339Nano), Host: host, Ruleset: ruleset}
	if ev, err := time.Parse(time.RFC3339Nano, f.Timestamp); err == nil {
		t.EventUTC = ev.UTC().Format(time.RFC3339Nano)
	}
	return t
}

// checkFreezeDir resolves --freeze-dir and refuses a directory the monitor
// would watch (it would see its own copies), the recorder state dir, or a
// symlink; it is created 0700 when absent.
func checkFreezeDir(dir, stateDir string, watched []string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	within := func(p, root string) bool {
		rel, err := filepath.Rel(root, p)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	if sd, err := filepath.Abs(stateDir); err == nil && (within(abs, sd) || within(sd, abs)) {
		return "", fmt.Errorf("--freeze-dir %s overlaps the recorder state directory %s", abs, sd)
	}
	for _, w := range watched {
		if wa, err := filepath.Abs(w); err == nil && within(abs, wa) {
			return "", fmt.Errorf("--freeze-dir %s is inside the watched path %s; the monitor would read its own evidence copies", abs, wa)
		}
	}
	fi, err := os.Lstat(abs)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return abs, recorder.CheckDir(abs)
	case err != nil:
		return "", err
	case fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir():
		return "", fmt.Errorf("--freeze-dir %s is not a plain directory (symlinks are refused)", abs)
	}
	return abs, recorder.CheckDir(abs)
}

// freezeConfig is the validated --freeze-* flags.
type freezeConfig struct {
	on        string
	crit      freezeCriteria
	pre, post time.Duration
	budget    int64
}

func (f *recordFlags) freezeConfig() (*freezeConfig, error) {
	if *f.freezeOn == "" {
		return nil, nil
	}
	c := &freezeConfig{on: *f.freezeOn, pre: *f.freezePre, post: *f.freezePost}
	var err error
	if c.crit, err = parseFreezeOn(*f.freezeOn); err != nil {
		return nil, err
	}
	if c.pre <= 0 || c.pre > freezeMaxPre {
		return nil, fmt.Errorf("--freeze-pre %s: must be above 0 and at most %s", c.pre, freezeMaxPre)
	}
	if c.post <= 0 || c.post > freezeMaxPost {
		return nil, fmt.Errorf("--freeze-post %s: must be above 0 and at most %s", c.post, freezeMaxPost)
	}
	r, err := recorder.ParseRetention(*f.freezeBudget)
	if err != nil || r.MaxBytes == 0 || r.MaxAge != 0 {
		return nil, fmt.Errorf("--freeze-budget %q: a size such as 512MiB", *f.freezeBudget)
	}
	if c.budget = r.MaxBytes; c.budget < 1<<20 || c.budget > freezeTotalBudget {
		return nil, fmt.Errorf("--freeze-budget %s: between 1MiB and 2GiB", *f.freezeBudget)
	}
	return c, nil
}

// startFreeze wires AutoFreeze into a running recorder: detections from
// eng that match the criteria place holds; closed windows become cases.
func startFreeze(cfg *freezeConfig, r *recorder.Recorder, jn *journal.Journal, eng *realtime.Engine, home, dir string, watched []string) (*recorder.Freezer, error) {
	if dir == "" {
		dir = filepath.Join(home, ".agentdfir", "incidents")
	}
	caseDir, err := checkFreezeDir(dir, r.Dir, watched)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(caseDir, 0o700); err != nil {
		return nil, err
	}
	if r.Holds == nil {
		return nil, errors.New("autofreeze: hold registry unavailable")
	}
	host, _ := os.Hostname()
	fb := &freezeBuilder{caseDir: caseDir, budget: cfg.budget, journal: journal.DefaultPath(home), stateDir: r.Dir, home: home}
	fz := &recorder.Freezer{Dir: r.Dir, CaseDir: caseDir, On: cfg.on, Holds: r.Holds, Pre: cfg.pre, Post: cfg.post, Budget: cfg.budget,
		TotalBudget: freezeTotalBudget, MaxActive: freezeMaxActive, Host: host, Build: fb.build, Flush: r.FlushCaptures, Analyze: fb.analyze}
	if jn != nil {
		fz.Journal = jn
	}
	r.Freezer = fz
	ruleset := fingerprint.Analysis()
	crit := cfg.crit
	eng.OnFinding = func(f schema.Finding) {
		if ok, why := crit.match(f); ok {
			fz.Offer(findingTrigger(host, f, time.Now(), ruleset, why))
		}
	}
	fz.Start()
	fmt.Printf("autofreeze: on %s, window -%s/+%s, %s per incident, cases in %s (holds: %s)\n",
		cfg.on, cfg.pre, cfg.post, humanBytes(cfg.budget), sanitize.Terminal(caseDir), filepath.Join(r.Dir, recorder.HoldsFile))
	return fz, nil
}

// freezeBuilder copies one incident's evidence into a sealed case through
// the ordinary acquisition path (casepkg.Builder.PrepareFile: no symlinks
// followed, hash while copying, growth detected), seals and signs it like
// any collection round, verifies it, and runs the analysis.
type freezeBuilder struct {
	caseDir  string
	budget   int64
	journal  string // journal.jsonl the captures are checked against
	stateDir string
	home     string
}

// freezeRecord is the sealed trigger record (freeze/incident.json).
type freezeRecord struct {
	Schema      string            `json:"schema"`
	Incident    recorder.Incident `json:"incident"`
	BudgetBytes int64             `json:"budget_bytes"`
	Tool        string            `json:"tool"`
	Ruleset     string            `json:"ruleset_digest"`
	CopiedUTC   string            `json:"copied_utc"`
}

func freezeFail(inc recorder.Incident, format string, a ...any) recorder.Incident {
	inc.State, inc.Error = recorder.FreezeFailed, fmt.Sprintf(format, a...)
	return inc
}

func (fb *freezeBuilder) build(inc recorder.Incident) recorder.Incident {
	dest := filepath.Join(fb.caseDir, inc.ID)
	inc.Case, inc.Error, inc.Missing, inc.SealSHA256 = dest, "", nil, ""
	if fi, err := os.Lstat(dest); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return freezeFail(inc, "%s exists and is not a directory; left untouched", dest)
		}
		if _, err := os.Stat(filepath.Join(dest, "SHA256SUMS")); err == nil {
			return fb.readBack(inc, dest) // sealed by an attempt that died before recording it
		}
		// Unsealed: a copy an earlier attempt never finished. It holds only
		// this tool's copies; the originals are still held.
		if err := os.RemoveAll(dest); err != nil {
			return freezeFail(inc, "remove the unfinished copy %s: %v", dest, err)
		}
	}

	// Choose what fits the budget: captures nearest the first trigger first.
	first, _ := time.Parse(time.RFC3339Nano, inc.Triggers[0].ReceivedUTC)
	segs := append([]recorder.Segment(nil), inc.Segments...)
	dist := func(s recorder.Segment) time.Duration {
		c, _ := time.Parse(time.RFC3339, s.CreatedUTC)
		if d := first.Sub(c); d >= 0 {
			return d
		}
		return c.Sub(first)
	}
	sort.SliceStable(segs, func(i, j int) bool { return dist(segs[i]) < dist(segs[j]) })
	var planned int64
	var take []string
	for _, s := range segs {
		fi, err := os.Lstat(s.Path)
		if err != nil {
			inc.Missing = append(inc.Missing, fmt.Sprintf("held segment %s is gone before the copy (%v)", filepath.Base(s.Path), err))
			continue
		}
		if planned+fi.Size() > fb.budget {
			inc.Missing = append(inc.Missing, fmt.Sprintf("segment %s (%d bytes) not copied: over the %d-byte incident budget (--freeze-budget)", filepath.Base(s.Path), fi.Size(), fb.budget))
			continue
		}
		planned += fi.Size()
		take = append(take, s.Path)
	}
	var transcripts []string
	from, _ := time.Parse(time.RFC3339Nano, inc.WindowFromUTC)
	to, _ := time.Parse(time.RFC3339Nano, inc.WindowToUTC)
	files, stores, _ := journal.WindowPaths(fb.journal, from, to)
	for _, p := range files {
		if filepath.Dir(p) == fb.stateDir {
			continue
		}
		fi, err := os.Lstat(p)
		switch {
		case err != nil:
			inc.Coverage = append(inc.Coverage, fmt.Sprintf("transcript %s journaled in the window is gone (%v); its journaled hashes are in the sealed journal", p, err))
		case planned+fi.Size() > fb.budget:
			inc.Missing = append(inc.Missing, fmt.Sprintf("transcript %s (%d bytes) not copied: over the incident budget", p, fi.Size()))
		default:
			planned += fi.Size()
			transcripts = append(transcripts, p)
		}
	}
	for _, s := range stores {
		inc.Coverage = append(inc.Coverage, "agent store "+s+" was snapshotted in the window; stores are not copied while live (collect it with `agentdfir collect`)")
	}
	// The journal is always copied (it is what proves the captures) and is
	// counted for free space, not against the evidence budget.
	jfi, jerr := os.Lstat(fb.journal)
	if jerr == nil {
		planned += jfi.Size()
	}
	if err := os.MkdirAll(fb.caseDir, 0o700); err != nil {
		return freezeFail(inc, "create %s: %v", fb.caseDir, err)
	}
	if free, ok := freeSpace(fb.caseDir); ok && free < planned+freezeReserve {
		return freezeFail(inc, "not enough free space in %s: %d bytes free, the copy needs %d plus a %d-byte reserve; nothing was copied, the holds stay", fb.caseDir, free, planned, freezeReserve)
	}

	osUser := ""
	if u, err := user.Current(); err == nil {
		osUser = u.Username
	}
	host, _ := os.Hostname()
	info := casepkg.CaseInfo{OperatorOSUser: osUser, CollectionArgs: []string{"monitor", "--freeze-on"},
		Notes: map[string]string{"mode": "autofreeze", "incident": inc.ID, "window_from_utc": inc.WindowFromUTC, "window_to_utc": inc.WindowToUTC}}
	b, err := casepkg.New(dest, inc.ID, info)
	if err != nil {
		return freezeFail(inc, "create case: %v", err)
	}
	defer b.Close() // removes the directory unless sealed
	bySeg := map[string]*recorder.Segment{}
	for i := range inc.Segments {
		bySeg[inc.Segments[i].Path] = &inc.Segments[i]
	}
	ingest := func(path string, rec casepkg.ArtifactRecord) (casepkg.ArtifactRecord, error) {
		p, err := b.PrepareFile(path, rec)
		if err != nil {
			return rec, err
		}
		r := p.Record()
		return r, b.CommitPending(p)
	}
	for _, path := range take {
		format := "unknown"
		if f, err := endpoint.Sniff(path); err == nil {
			format = string(f)
		}
		r, err := ingest(path, casepkg.ArtifactRecord{SourcePath: path, LogicalPath: "recorder/" + filepath.Base(path), Host: host, User: osUser,
			Product: "agentdfir-recorder", CollectorRule: analysis.ExternalLogRule(format), ArtifactType: casepkg.TypeExternalLog, Sensitivity: "high"})
		if err != nil {
			return freezeFail(inc, "copy %s: %v", filepath.Base(path), err)
		}
		s := bySeg[path]
		if r.Status != casepkg.StatusOK {
			inc.Missing = append(inc.Missing, fmt.Sprintf("segment %s: %s %s", filepath.Base(path), r.Status, r.Error))
			continue
		}
		s.ArtifactID, s.CopiedBytes = r.ArtifactID, r.Size
		if r.Size < s.SizeAtHold {
			inc.Missing = append(inc.Missing, fmt.Sprintf("segment %s shrank from %d bytes at the hold to %d at the copy; the cut bytes are lost", filepath.Base(path), s.SizeAtHold, r.Size))
		}
		switch want, ok, err := journal.PrefixAt(fb.journal, path, r.Size); {
		case err != nil:
			s.JournalCheck = "unverifiable: journal unreadable (" + err.Error() + ")"
		case !ok:
			s.JournalCheck = fmt.Sprintf("unverifiable: no journal record ends at the %d bytes copied", r.Size)
		case want == r.ArtifactID:
			s.JournalCheck = fmt.Sprintf("verified: matches the journal at %d bytes", r.Size)
		default:
			s.JournalCheck = "MISMATCH: the copied bytes differ from what the journal recorded"
			inc.Missing = append(inc.Missing, fmt.Sprintf("segment %s was changed after it was journaled; the original bytes are lost", filepath.Base(path)))
		}
	}
	for _, p := range transcripts {
		rule, product := "archive.sessions", "ci-archive"
		switch slash := filepath.ToSlash(p); {
		case strings.Contains(slash, "/.claude/"):
			rule, product = "claude.sessions", "claude-code"
		case strings.Contains(slash, "/.codex/sessions/"):
			rule, product = "codex.sessions", "codex-cli"
		}
		lp := filepath.ToSlash(p)
		if rel, err := filepath.Rel(fb.home, p); err == nil && !strings.HasPrefix(rel, "..") {
			lp = filepath.ToSlash(rel)
		}
		r, err := ingest(p, casepkg.ArtifactRecord{SourcePath: p, LogicalPath: lp, Host: host, User: osUser, Product: product,
			CollectorRule: rule, ArtifactType: "agent_session", Sensitivity: "high"})
		if err != nil {
			return freezeFail(inc, "copy %s: %v", p, err)
		}
		if r.Status != casepkg.StatusOK {
			inc.Missing = append(inc.Missing, fmt.Sprintf("transcript %s: %s %s", p, r.Status, r.Error))
		}
	}
	if jerr == nil {
		r, err := ingest(fb.journal, casepkg.ArtifactRecord{SourcePath: fb.journal, LogicalPath: "recorder/journal.jsonl", Host: host, User: osUser,
			Product: "agentdfir-recorder", CollectorRule: "autofreeze.journal", ArtifactType: "monitor_journal", Sensitivity: "high"})
		if err != nil {
			return freezeFail(inc, "copy the journal: %v", err)
		}
		if r.Status != casepkg.StatusOK {
			inc.Missing = append(inc.Missing, "monitor journal: "+r.Status+" "+r.Error)
		}
	} else {
		inc.Missing = append(inc.Missing, "monitor journal unreadable: "+jerr.Error())
	}

	// The trigger record, sealed with the evidence it explains.
	rec := freezeRecord{Schema: recorder.FreezeSchema, Incident: inc, BudgetBytes: fb.budget, Tool: "agentdfir " + version.Version,
		Ruleset: fingerprint.Analysis(), CopiedUTC: time.Now().UTC().Format(time.RFC3339Nano)}
	rec.Incident.State = recorder.FreezeSealed
	if len(inc.Missing) > 0 {
		rec.Incident.State = recorder.FreezeIncomplete
	}
	data, _ := json.MarshalIndent(rec, "", "  ")
	tmp, err := os.CreateTemp(fb.caseDir, ".incident-*.json")
	if err != nil {
		return freezeFail(inc, "write the trigger record: %v", err)
	}
	_, werr := tmp.Write(data)
	if err := errors.Join(werr, tmp.Close()); err != nil {
		_ = os.Remove(tmp.Name())
		return freezeFail(inc, "write the trigger record: %v", err)
	}
	r, err := ingest(tmp.Name(), casepkg.ArtifactRecord{SourcePath: "autofreeze:" + inc.ID, LogicalPath: "freeze/incident.json", Host: host, User: osUser,
		Product: "agentdfir", CollectorRule: freezeRecordRule, ArtifactType: freezeRecordType, Sensitivity: "high"})
	_ = os.Remove(tmp.Name())
	if err != nil || r.Status != casepkg.StatusOK {
		return freezeFail(inc, "seal the trigger record: %v %s", err, r.Error)
	}
	_ = b.Log("autofreeze", map[string]any{"incident": inc.ID, "triggers": len(inc.Triggers), "window_from_utc": inc.WindowFromUTC,
		"window_to_utc": inc.WindowToUTC, "segments": len(take), "transcripts": len(transcripts), "missing": len(inc.Missing)})
	signing := prepareSigning(b, "", false)
	if err := b.Seal(); err != nil {
		return freezeFail(inc, "seal: %v", err)
	}
	if _, err := finishSeal(io.Discard, dest, signing, b.CaseID(), b.Round(), true); err != nil {
		inc.Coverage = append(inc.Coverage, "sealed but not signed: "+err.Error())
	}
	return fb.readBack(inc, dest)
}

// readBack verifies a sealed case, takes the incident's result from its
// sealed trigger record, analyzes it and writes the derived overlay record.
// A case that does not verify is FAILED and left untouched.
func (fb *freezeBuilder) readBack(inc recorder.Incident, dest string) recorder.Incident {
	inc.Case = dest
	res, err := casepkg.Verify(dest)
	if err != nil || len(res.Problems) > 0 {
		var probs []string
		if res != nil {
			probs = res.Problems
		}
		return freezeFail(inc, "case %s does not verify (%v %s); left untouched", dest, err, strings.Join(probs, "; "))
	}
	man, err := casepkg.ReadManifest(dest)
	if err != nil {
		return freezeFail(inc, "read the sealed manifest: %v", err)
	}
	st := casepkg.NewStore(dest, man)
	var rec freezeRecord
	found := false
	for _, a := range man.Current() {
		if a.CollectorRule == freezeRecordRule && a.Status == casepkg.StatusOK {
			if data, err := st.ReadAll(a.ArtifactID, 16<<20); err == nil && json.Unmarshal(data, &rec) == nil {
				found = true
			}
		}
	}
	if !found {
		return freezeFail(inc, "sealed case %s has no readable trigger record", dest)
	}
	sealed := rec.Incident
	inc.Segments, inc.Missing = sealed.Segments, sealed.Missing
	inc.Coverage = mergeNotes(inc.Coverage, sealed.Coverage)
	inc.State = recorder.FreezeSealed
	if len(inc.Missing) > 0 {
		inc.State = recorder.FreezeIncomplete
	}
	if sums, err := os.ReadFile(filepath.Join(dest, "SHA256SUMS")); err == nil {
		h := sha256.Sum256(sums)
		inc.SealSHA256 = hex.EncodeToString(h[:])
	}
	inc.CaseBytes = dirSize(dest)
	writeFreezeOverlay(inc, "not run yet")
	return inc
}

// analyze runs the ordinary analysis on a sealed incident case (overlay
// only; the sealed zone is untouched) and records the outcome in the
// overlay record.
func (fb *freezeBuilder) analyze(inc recorder.Incident) {
	var in int64
	for _, s := range inc.Segments {
		in += s.CopiedBytes
	}
	if in > freezeAnalyzeMax {
		writeFreezeOverlay(inc, fmt.Sprintf("not run in the monitor: %d bytes of captures, over the %d-byte in-process bound; run agentdfir analyze %s", in, freezeAnalyzeMax, inc.Case))
		return
	}
	start := time.Now()
	var res string
	if _, err := analysis.Ensure(inc.Case, io.Discard); err != nil {
		res = "failed: " + err.Error() + " (run agentdfir analyze " + inc.Case + ")"
	} else {
		res = fmt.Sprintf("done in %d ms", time.Since(start).Milliseconds())
	}
	writeFreezeOverlay(inc, res)
}

// writeFreezeOverlay writes the derived record reports/autofreeze.json.
func writeFreezeOverlay(inc recorder.Incident, analysisState string) {
	if err := os.MkdirAll(filepath.Join(inc.Case, "reports"), 0o700); err != nil {
		return
	}
	b, _ := json.MarshalIndent(map[string]any{"schema": recorder.FreezeSchema, "derived": true, "incident": inc, "analysis": analysisState,
		"verified_utc": time.Now().UTC().Format(time.RFC3339Nano), "tool": "agentdfir " + version.Version}, "", "  ")
	_ = os.WriteFile(filepath.Join(inc.Case, "reports", "autofreeze.json"), b, 0o600)
}

func mergeNotes(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string(nil), a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func dirSize(dir string) int64 {
	var n int64
	_ = filepath.Walk(dir, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			n += fi.Size()
		}
		return nil
	})
	return n
}

// ---- monitor freeze [status | release] ----

func cmdMonitorFreeze(args []string) int {
	sub := ""
	if len(args) > 0 && (args[0] == "status" || args[0] == "release") {
		sub, args = args[0], args[1:]
	}
	var id string
	if sub == "release" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("monitor freeze", flag.ContinueOnError)
	dir := fs.String("dir", "", "monitor state directory (default ~/.agentdfir/monitor)")
	asJSON := fs.Bool("json", false, "with status: machine-readable output (the holds.json document)")
	reason := fs.String("reason", "", "why: recorded in the journal and the trigger record")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (sub == "release" && (id == "" || *reason == "")) {
		fmt.Fprintln(os.Stderr, "usage: agentdfir monitor freeze [--reason text] | monitor freeze status [--json] | monitor freeze release <incident-id> --reason text   [--dir <state-dir>]")
		return 2
	}
	if *dir == "" {
		home, _ := recorder.Home()
		*dir = recorder.Dir(home)
	}
	operator := ""
	if u, err := user.Current(); err == nil {
		operator = u.Username
	}
	st, _ := recorder.LoadStatus(*dir)
	live := st != nil && st.Live(time.Now())
	switch sub {
	case "status":
		h, err := recorder.OpenHolds(*dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "monitor freeze:", err)
			return 1
		}
		doc := recorder.FreezeDoc{Schema: recorder.FreezeSchema, Incidents: h.Incidents()}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(doc)
			return 0
		}
		printFreezeIncidents(doc.Incidents, live)
		return 0
	case "release":
		if live {
			if err := recorder.WriteFreezeRequest(*dir, recorder.FreezeRequest{Action: "release", Incident: id, Reason: *reason, Operator: operator}); err != nil {
				fmt.Fprintln(os.Stderr, "monitor freeze release:", err)
				return 1
			}
			fmt.Println("release requested; the running monitor applies it within a second (check: agentdfir monitor freeze status)")
			return 0
		}
		h, err := recorder.OpenHolds(*dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "monitor freeze release:", err)
			return 1
		}
		if err := h.Release(id, *reason, time.Now()); err != nil {
			fmt.Fprintln(os.Stderr, "monitor freeze release:", err)
			return 1
		}
		if jn, err := journal.Open(filepath.Join(*dir, "journal.jsonl")); err == nil {
			jn.Freeze("freeze_release", map[string]any{"incident": id, "reason": *reason, "by": "operator", "operator": operator})
			_ = jn.Close()
		}
		fmt.Printf("released %s: its captures follow the retention policy again\n", sanitize.Terminal(id))
		return 0
	}
	switch {
	case !live:
		fmt.Println("monitor freeze: no running monitor in " + sanitize.Terminal(*dir) + "; start one with `agentdfir monitor --record --freeze-on <severity>`. Nothing was queued.")
		return 1
	case st.Freeze == nil:
		fmt.Println("monitor freeze: the running monitor was started without --freeze-on; nothing was queued")
		return 1
	}
	if err := recorder.WriteFreezeRequest(*dir, recorder.FreezeRequest{Action: "freeze", Reason: *reason, Operator: operator}); err != nil {
		fmt.Fprintln(os.Stderr, "monitor freeze:", err)
		return 1
	}
	fmt.Println("freeze requested; the running monitor places the hold within a second (check: agentdfir monitor freeze status)")
	return 0
}

// freezeResumeHint says how an incident left in its post-window is closed.
const freezeResumeHint = "To seal it, start the monitor again on the same state directory: agentdfir monitor <paths> --record --freeze-on <severity>"

func printFreezeIncidents(incs []recorder.Incident, live bool) {
	if len(incs) == 0 {
		fmt.Println("no preserved incidents")
		return
	}
	fmt.Printf("%-44s %-11s %-21s %-21s %8s %s\n", "INCIDENT", "STATE", "WINDOW FROM (UTC)", "WINDOW TO (UTC)", "TRIGGERS", "CASE")
	for _, inc := range incs {
		state := inc.State
		if inc.Phase != "" {
			state += " (" + inc.Phase + ")"
		}
		fmt.Printf("%-44s %-11s %-21.19s %-21.19s %8d %s\n", sanitize.Terminal(inc.ID), state, inc.WindowFromUTC, inc.WindowToUTC, len(inc.Triggers), sanitize.Terminal(orDash(inc.Case)))
		for _, t := range inc.Triggers {
			fmt.Printf("    trigger %.12s %s %s: %s\n", t.ID, t.Source, sanitize.Terminal(firstNonEmptyStr(t.RuleID, t.Operator)), sanitize.Terminal(t.Reason))
		}
		if inc.HeldUTC != "" {
			fmt.Printf("    hold: %d segment(s), placed %d ms after the trigger; %s\n", len(inc.Segments), inc.HoldLatencyMS, heldWord(inc))
		}
		for _, m := range inc.Missing {
			fmt.Println("    MISSING " + sanitize.Terminal(m))
		}
		for _, c := range inc.Coverage {
			fmt.Println("    coverage: " + sanitize.Terminal(c))
		}
		if inc.Error != "" {
			fmt.Println("    error: " + sanitize.Terminal(inc.Error))
		}
		if !live && inc.State == recorder.FreezePending && inc.Phase == recorder.PhasePostWindow {
			fmt.Println("    next: no monitor is running, so this window is not closed and nothing is sealed yet. " + freezeResumeHint)
		}
		if inc.Case != "" && (inc.State == recorder.FreezeSealed || inc.State == recorder.FreezeIncomplete) {
			fmt.Println("    open: agentdfir verify " + sanitize.Terminal(inc.Case) + " && agentdfir serve " + sanitize.Terminal(inc.Case))
		}
	}
}

func heldWord(inc recorder.Incident) string {
	if inc.ReleasedUTC != "" {
		return "released " + inc.ReleasedUTC + " (" + inc.ReleaseReason + ")"
	}
	return "HELD: retention keeps these captures until `agentdfir monitor freeze release " + inc.ID + " --reason ...`"
}
