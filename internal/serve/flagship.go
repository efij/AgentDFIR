package serve

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/efij/AgentDFIR/v5/internal/custody"
	"github.com/efij/AgentDFIR/v5/internal/export"
	"github.com/efij/AgentDFIR/v5/internal/overlay"
	"github.com/efij/AgentDFIR/v5/internal/proof"
	"github.com/efij/AgentDFIR/v5/internal/recorder"
	"github.com/efij/AgentDFIR/v5/internal/redact"
	"github.com/efij/AgentDFIR/v5/internal/report"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
)

// The v5.5 views: preserved incidents (the AutoFreeze holds.json of this
// machine, docs/incident-autofreeze.md), the proof-capsule preview of one
// finding (docs/proof-capsule.md) and the impact ledger
// (docs/impact-ledger.md). All three are read-only: releasing a hold and
// writing a capsule stay CLI actions, and the page shows the exact command.
// Every string goes through sanitizeJSON and redactSecrets before it
// leaves; the page renders it as text.

// impactMaxRows bounds the ledger rows the explorer lists; the CLI's
// default is larger and the page says how to get every row.
const impactMaxRows = 5000

// shellArg quotes a case-derived command argument for a POSIX shell.
// It refuses a value with control or invisible characters: a command whose
// visible text differs from what the shell would run is never offered.
// shortcut: POSIX quoting only; PowerShell users re-quote a path that holds a single quote.
func shellArg(s string) (string, bool) {
	if s == "" || sanitize.Terminal(s) != s {
		return "", false
	}
	if s[0] == '-' {
		s = "./" + s // a path, never an option
	}
	if s[0] != '~' && plainArg.MatchString(s) { // a quoted ~ is not expanded
		return s, true
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'", true
}

var plainArg = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,~-]+$`)

// caseArg is the open case as a command argument, or a placeholder.
func (s *Server) caseArg() string {
	if a, ok := shellArg(s.pkg); ok {
		return a
	}
	return "<case>"
}

// toMap turns a typed document into its sanitized, secret-masked JSON form.
func toMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return redactSecrets(sanitizeJSON(m)).(map[string]any), nil
}

// ---- /api/incidents ----

// apiIncidents lists the AutoFreeze incidents in this machine's holds.json
// (the document `monitor freeze status --json` prints), plus the open
// case's own incident record when it is a preserved case the local file
// does not list (a case opened on another machine).
func (s *Server) apiIncidents(w http.ResponseWriter, r *http.Request) {
	holds := filepath.Join(s.freezeDir, recorder.HoldsFile)
	out := map[string]any{"holds_file": sanitize.Terminal(holds), "status_cmd": "agentdfir monitor freeze status"}
	h, err := recorder.OpenHolds(s.freezeDir)
	if err != nil {
		out["available"] = false
		out["reason"] = "The incident list on this machine could not be read: " + sanitize.Terminal(trimTo(err.Error(), 400))
		writeJSON(w, out)
		return
	}
	incs := h.Incidents()
	rows := make([]map[string]any, 0, len(incs)+1)
	listed := map[string]bool{}
	for _, inc := range incs {
		listed[inc.ID] = true
		if row := s.incidentRow(inc, false); row != nil {
			rows = append(rows, row)
		}
	}
	if own := s.caseIncident(); own != nil && !listed[own.ID] {
		if row := s.incidentRow(*own, true); row != nil {
			rows = append(rows, row)
		}
	}
	out["available"] = true
	out["incidents"] = rows
	writeJSON(w, out)
}

// caseIncident reads the open case's derived incident record
// (reports/autofreeze.json), or nil when the case is not a preserved one.
func (s *Server) caseIncident() *recorder.Incident {
	data, err := overlay.ReadFile(filepath.Join(s.pkg, "reports", "autofreeze.json"))
	if err != nil {
		return nil
	}
	var doc struct {
		Incident *recorder.Incident `json:"incident"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.Incident == nil || doc.Incident.ID == "" {
		return nil
	}
	return doc.Incident
}

// incidentRow is one incident as the page shows it, with the commands that
// open, verify or release it. The release command is offered only while
// the hold stands.
func (s *Server) incidentRow(inc recorder.Incident, fromCase bool) map[string]any {
	held := inc.ReleasedUTC == ""
	m, err := toMap(inc)
	if err != nil {
		return nil
	}
	m = boundLists(m, 200, 0).(map[string]any)
	m["held"] = held
	m["from_case"] = fromCase
	m["this_case"] = fromCase || sameDir(inc.Case, s.pkg)
	if a, ok := shellArg(inc.Case); ok {
		m["open_cmd"] = "agentdfir serve " + a
		m["verify_cmd"] = "agentdfir verify " + a
	}
	if id, ok := shellArg(inc.ID); ok && held && !fromCase {
		m["release_cmd"] = "agentdfir monitor freeze release " + id + ` --reason "<why>"`
	}
	return m
}

func sameDir(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	x, err1 := filepath.Abs(a)
	y, err2 := filepath.Abs(b)
	return err1 == nil && err2 == nil && x == y
}

// ---- /api/capsule ----

var (
	binOnce sync.Once
	binSHA  string
)

// binarySHA is this executable's SHA-256: the capsule manifest names the
// tool binary, so the digest shown here equals the CLI's --preview digest
// only when the same agentdfir binary runs the export.
func binarySHA() string {
	binOnce.Do(func() {
		if exe, err := os.Executable(); err == nil {
			binSHA, _ = custody.FileSHA256(exe)
		}
	})
	return binSHA
}

// apiCapsule previews the proof capsule of one finding (?finding=<index>),
// redacted by default and with exact excerpts when ?exact=1. It plans the
// capsule exactly as `export --proof-capsule --preview` does and writes
// nothing; the page shows the command that writes it, with the approval
// digest whenever the capsule would disclose unredacted bytes.
func (s *Server) apiCapsule(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("finding")
	n, err := strconv.Atoi(q)
	if err != nil || strconv.Itoa(n) != q || n < 0 || n >= len(s.findings) {
		http.Error(w, "finding must be an index into the findings", http.StatusBadRequest)
		return
	}
	exact := r.URL.Query().Get("exact") == "1"
	base := "agentdfir export " + s.caseArg() + " --proof-capsule --finding " + strconv.Itoa(n)
	if exact {
		base += " --redact none"
	}
	out := map[string]any{"finding": n, "exact": exact, "preview_cmd": base + " --preview"}
	var red *redact.Redactor
	if !exact {
		if red, err = redact.Parse("all"); err != nil {
			http.Error(w, "redaction policy unavailable", http.StatusInternalServerError)
			return
		}
	}
	s.mu.RLock()
	vr := s.verify
	s.mu.RUnlock()
	plan, err := planCapsule(s.pkg, &report.Case{Manifest: s.man, Verify: vr, Findings: s.findings}, export.CapsuleOptions{
		Findings: []string{strconv.Itoa(n)}, Redactor: red, BinarySHA256: binarySHA()})
	if err != nil {
		out["available"] = false
		out["reason"] = "No proof capsule can be cut from this finding: " + sanitize.Terminal(trimTo(err.Error(), 400))
		writeJSON(w, out)
		return
	}
	man, err := toMap(plan.Manifest)
	if err != nil {
		http.Error(w, "capsule manifest could not be encoded", http.StatusInternalServerError)
		return
	}
	excerpts := map[string]string{}
	var total int64
	for _, f := range plan.Manifest.Files {
		total += f.Size
		if strings.HasPrefix(f.Path, "excerpts/") {
			excerpts[f.Path] = redactSecrets(sanitize.Terminal(trimTo(string(plan.Files[f.Path]), 4000))).(string)
		}
	}
	out["available"] = true
	out["manifest"] = man
	out["excerpt_text"] = excerpts
	out["files"] = len(plan.Manifest.Files)
	out["bytes"] = total
	out["raw"] = plan.Raw
	// Set after redaction: a digest is hex, never a secret, and must stay exact.
	out["digest"] = plan.Digest
	if plan.Raw {
		out["export_cmd"] = base + " --approve " + plan.Digest
	} else {
		out["export_cmd"] = base
	}
	if dst, ok := shellArg(strings.TrimRight(s.pkg, `/\`) + ".capsule"); ok {
		out["verify_cmd"] = "agentdfir verify " + dst + " --pubkey <issuer key>"
	}
	writeJSON(w, out)
}

// planCapsule runs export.PlanCapsule, turning a panic into an error.
func planCapsule(pkg string, c *report.Case, o export.CapsuleOptions) (p *export.CapsulePlan, err error) {
	defer func() {
		if x := recover(); x != nil {
			p, err = nil, fmt.Errorf("internal error while planning the capsule: %v", x)
		}
	}()
	return export.PlanCapsule(pkg, c, o)
}

// ---- /api/impact ----

// apiImpact serves the impact ledger of the case (proof.LoadImpact, the
// same document as `report --format impact --json`), built once and kept.
func (s *Server) apiImpact(w http.ResponseWriter, r *http.Request) {
	cli := "agentdfir report " + s.caseArg() + " --format impact"
	s.pmu.Lock()
	cached := s.icache
	s.pmu.Unlock()
	if cached == nil {
		led, err := buildImpact(s.pkg)
		if err != nil {
			writeJSON(w, map[string]any{"available": false, "reason": "The impact ledger could not be built: " + sanitize.Terminal(trimTo(err.Error(), 300)), "cli": cli})
			return
		}
		m, err := toMap(led)
		if err != nil {
			s.missing(w, "The impact ledger could not be encoded.")
			return
		}
		cached = map[string]any{"available": true, "ledger": m, "cli": cli}
		s.pmu.Lock()
		s.icache = cached
		s.pmu.Unlock()
	}
	writeJSON(w, cached)
}

func buildImpact(pkg string) (l *proof.Impact, err error) {
	defer func() {
		if x := recover(); x != nil {
			l, err = nil, fmt.Errorf("internal error while building the ledger: %v", x)
		}
	}()
	return proof.LoadImpact(pkg, proof.Options{MaxActions: proof.DefaultMaxActions}, proof.ImpactOptions{MaxRows: impactMaxRows})
}
