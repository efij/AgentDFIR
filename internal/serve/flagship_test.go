package serve

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/export"
	"github.com/efij/AgentDFIR/v5/internal/proof"
	"github.com/efij/AgentDFIR/v5/internal/recorder"
	"github.com/efij/AgentDFIR/v5/internal/redact"
	"github.com/efij/AgentDFIR/v5/internal/report"
)

func TestShellArg(t *testing.T) {
	for in, want := range map[string]string{
		"inc-20261202T101500Z-1a2b3c4d": "inc-20261202T101500Z-1a2b3c4d",
		"/home/u/my case.adfir":         `'/home/u/my case.adfir'`,
		"x'; rm -rf ~; echo '":          `'x'\''; rm -rf ~; echo '\'''`,
		"$(id)":                         `'$(id)'`,
		// a leading - stays a path, never a flag; a leading ~ is not expanded
		"--flag=x": "./--flag=x",
		"-x y":     `'./-x y'`,
		"~user/x":  `'~user/x'`,
	} {
		if got, ok := shellArg(in); !ok || got != want {
			t.Errorf("shellArg(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "a\x1b[2Jb", "inc‮exe", "a\nb"} {
		if _, ok := shellArg(bad); ok {
			t.Errorf("shellArg(%q) offered a command", bad)
		}
	}
}

// TestIncidentsRoute: holds.json with hostile ids, paths and trigger text
// reaches the page sanitized; the release command is offered only for a
// held incident whose id can be shown exactly, and is shell-quoted; a
// missing file is an empty list and an unreadable one a stated reason.
func TestIncidentsRoute(t *testing.T) {
	pkg := buildPkg(t)
	s, srv := loadSrv(t, pkg)
	dir := t.TempDir()
	s.freezeDir = dir

	code, v := getJSON(t, srv, "/api/incidents")
	if code != 200 || v["available"] != true || len(v["incidents"].([]any)) != 0 {
		t.Fatalf("no holds.json: %d %v", code, v)
	}

	doc := recorder.FreezeDoc{Schema: recorder.FreezeSchema, Incidents: []recorder.Incident{
		{ID: "inc-20261202T101500Z-1a2b3c4d", State: recorder.FreezeIncomplete, Host: "lab1" + hostile,
			Triggers: []recorder.Trigger{{ID: "t1", Source: "detection", RuleID: "TD_X", Severity: "HIGH", Summary: hostile, Reason: "severity HIGH"}},
			Missing:  []string{"capture " + hostile + " gone"}, Case: pkg},
		{ID: "inc-x'; touch /tmp/pwned; '", State: recorder.FreezePending, Phase: recorder.PhasePostWindow, Case: "/tmp/a b"},
		{ID: "inc-\x1b]0;owned\x07", State: recorder.FreezeFailed, Error: hostile},
		{ID: "inc-released", State: recorder.FreezeReleased, ReleasedUTC: "2026-12-02T10:30:00Z", ReleaseReason: "done"},
	}}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(dir, recorder.HoldsFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	resp, body := get(t, srv, "/api/incidents", "")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	assertClean(t, "incidents", body)
	_ = json.Unmarshal(body, &v)
	rows := v["incidents"].([]any)
	if len(rows) != 4 {
		t.Fatalf("want 4 incidents, got %d", len(rows))
	}
	r0, r1, r2, r3 := rows[0].(map[string]any), rows[1].(map[string]any), rows[2].(map[string]any), rows[3].(map[string]any)
	if r0["release_cmd"] != `agentdfir monitor freeze release inc-20261202T101500Z-1a2b3c4d --reason "<why>"` || r0["this_case"] != true || r0["held"] != true {
		t.Fatalf("incomplete incident: %v", r0)
	}
	if r1["release_cmd"] != `agentdfir monitor freeze release 'inc-x'\''; touch /tmp/pwned; '\''' --reason "<why>"` || r1["open_cmd"] != `agentdfir serve '/tmp/a b'` {
		t.Fatalf("hostile id not quoted: %v", r1)
	}
	if _, ok := r2["release_cmd"]; ok {
		t.Fatalf("an id with control characters got a command: %v", r2["release_cmd"])
	}
	if _, ok := r3["release_cmd"]; ok || r3["held"] != false {
		t.Fatalf("released incident offered a release: %v", r3)
	}

	if err := os.WriteFile(filepath.Join(dir, recorder.HoldsFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, v = getJSON(t, srv, "/api/incidents"); v["available"] != false || !strings.Contains(v["reason"].(string), "could not be read") {
		t.Fatalf("unreadable holds.json: %v", v)
	}
}

// TestIncidentsFromCase: a preserved case opened where holds.json does not
// list it shows its own record (reports/autofreeze.json), with no release
// command (the hold lives on the machine that recorded it).
func TestIncidentsFromCase(t *testing.T) {
	pkg := buildPkg(t)
	s, srv := loadSrv(t, pkg)
	s.freezeDir = t.TempDir()
	rec := map[string]any{"schema": recorder.FreezeSchema, "derived": true,
		"incident": recorder.Incident{ID: "inc-own", State: recorder.FreezeSealed, Case: "/elsewhere/inc-own"}}
	b, _ := json.Marshal(rec)
	if err := os.MkdirAll(filepath.Join(pkg, "reports"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "reports", "autofreeze.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	_, v := getJSON(t, srv, "/api/incidents")
	rows := v["incidents"].([]any)
	if len(rows) != 1 {
		t.Fatalf("want the case's own incident, got %v", v)
	}
	r := rows[0].(map[string]any)
	if r["incident_id"] != "inc-own" || r["from_case"] != true || r["this_case"] != true {
		t.Fatalf("own incident: %v", r)
	}
	if _, ok := r["release_cmd"]; ok {
		t.Fatal("release offered for an incident not held on this machine")
	}
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TestCapsuleRoute: the preview is the CLI's plan (same digest), redacted
// by default with a command that needs no approval; exact excerpts carry
// the --approve digest; the selector must be a plain index; nothing is
// written to the case.
func TestCapsuleRoute(t *testing.T) {
	pkg := buildPkg(t)
	s, srv := loadSrv(t, pkg)
	before := listTree(t, pkg)
	for _, bad := range []string{"", "-1", "01", "x", strconv.Itoa(len(s.findings)), "SHELL_EXECUTION"} {
		if resp, _ := get(t, srv, "/api/capsule?finding="+bad, ""); resp.StatusCode != 400 {
			t.Fatalf("finding=%q: status %d", bad, resp.StatusCode)
		}
	}
	resp, body := get(t, srv, "/api/capsule?finding=0", "")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if strings.ContainsAny(string(body), "\x1b\x07") || strings.Contains(string(body), "<script>") {
		t.Fatalf("control bytes or markup reached the page: %.300s", body)
	}
	var v map[string]any
	_ = json.Unmarshal(body, &v)
	if v["available"] != true || v["raw"] != false || !hex64.MatchString(v["digest"].(string)) {
		t.Fatalf("redacted preview: %v", v)
	}
	if cmd := v["export_cmd"].(string); strings.Contains(cmd, "--approve") || !strings.HasSuffix(cmd, "--proof-capsule --finding 0") {
		t.Fatalf("redacted export command: %q", cmd)
	}
	red, _ := redact.Parse("all")
	plan, err := export.PlanCapsule(pkg, &report.Case{Manifest: s.man, Verify: s.verify, Findings: s.findings},
		export.CapsuleOptions{Findings: []string{"0"}, Redactor: red, BinarySHA256: binarySHA()})
	if err != nil || plan.Digest != v["digest"] {
		t.Fatalf("digest differs from the CLI plan: %v %v / %v", err, plan, v["digest"])
	}

	_, v = getJSON(t, srv, "/api/capsule?finding=0&exact=1")
	d, _ := v["digest"].(string)
	if v["raw"] != true || !hex64.MatchString(d) || !strings.HasSuffix(v["export_cmd"].(string), "--redact none --approve "+d) ||
		!strings.HasSuffix(v["preview_cmd"].(string), "--redact none --preview") {
		t.Fatalf("exact preview: %v", v)
	}
	if after := listTree(t, pkg); after != before {
		t.Fatalf("the preview wrote to the case:\n%s\nvs\n%s", before, after)
	}
}

func listTree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() && !strings.Contains(p, string(filepath.Separator)+"index"+string(filepath.Separator)) {
			b.WriteString(p + " " + strconv.FormatInt(fi.Size(), 10) + "\n")
		}
		return nil
	})
	return b.String()
}

// TestImpactRoute: the ledger is proof.LoadImpact's document, sanitized,
// with the CLI command for the full output.
func TestImpactRoute(t *testing.T) {
	pkg := buildPkg(t)
	_, srv := loadSrv(t, pkg)
	resp, body := get(t, srv, "/api/impact", "")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var v map[string]any
	_ = json.Unmarshal(body, &v)
	led, _ := v["ledger"].(map[string]any)
	if v["available"] != true || led["schema"] != proof.ImpactSchema || !strings.HasSuffix(v["cli"].(string), "--format impact") {
		t.Fatalf("impact: %.400s", body)
	}
	if _, ok := led["rows"].([]any); !ok {
		t.Fatalf("no rows array: %v", led)
	}
	if _, ok := led["truncated"]; !ok {
		t.Fatal("no truncation flag")
	}
}

// TestFlagshipViewsReachable: the three views are wired into the page.
func TestFlagshipViewsReachable(t *testing.T) {
	ui := string(uiHTML)
	for _, want := range []string{
		`data-m="incidents"`, `data-m="impact"`, `['incidents','Preserved incidents',`, `['impact','Impact',`,
		"if(moreTab==='incidents') return renderIncidents(box);", "if(moreTab==='impact') return renderImpact(box);",
		"api('/api/incidents')", "api('/api/impact')", "'/api/capsule?finding='", "openCapsule(f.index)",
	} {
		if !strings.Contains(ui, want) {
			t.Errorf("ui.html lacks %q", want)
		}
	}
}
