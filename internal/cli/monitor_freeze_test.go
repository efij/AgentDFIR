package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/analysis"
	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/journal"
	"github.com/efij/AgentDFIR/v5/internal/recorder"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

func TestFreezeCriteria(t *testing.T) {
	for _, bad := range []string{"", "HIGH,LOW", "bad id!", ","} {
		if _, err := parseFreezeOn(bad); err == nil {
			t.Errorf("parseFreezeOn(%q) accepted", bad)
		}
	}
	c, err := parseFreezeOn("high")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		f    schema.Finding
		want bool
	}{
		{schema.Finding{RuleID: "X", Severity: "CRITICAL"}, true},
		{schema.Finding{RuleID: "X", Severity: "HIGH"}, true},
		{schema.Finding{RuleID: "X", Severity: "MEDIUM"}, false},
		{schema.Finding{RuleID: "X", Severity: "HIGH", Class: "building_block"}, false}, // context only
		{schema.Finding{RuleID: "SHELL_EXECUTION", Severity: "HIGH"}, false},            // a catalog building block
	}
	for _, tc := range cases {
		if got, _ := c.match(tc.f); got != tc.want {
			t.Errorf("HIGH vs %+v: %v, want %v", tc.f, got, tc.want)
		}
	}
	// Context fires only when the operator lists it by id.
	c, _ = parseFreezeOn("SHELL_EXECUTION,TD_X")
	if ok, why := c.match(schema.Finding{RuleID: "SHELL_EXECUTION", Severity: "INFO", Class: "building_block"}); !ok || !strings.Contains(why, "listed") {
		t.Fatalf("listed context rule: %v %q", ok, why)
	}
	if ok, _ := c.match(schema.Finding{RuleID: "OTHER", Severity: "CRITICAL"}); ok {
		t.Fatal("unlisted rule fired with a rule-only criterion")
	}
}

func TestFindingTriggerStableAndRedacted(t *testing.T) {
	f := schema.Finding{RuleID: "R", Severity: "HIGH", Title: "token ghp_abcdefghijklmnopqrstuvwxyz0123456789 leaked",
		Timestamp: "2026-12-01T10:00:00Z", EvidenceRefs: []string{"b@2", "a@1"}}
	now := time.Now()
	a := findingTrigger("h", f, now, "rs", "why")
	b := findingTrigger("h", f, now.Add(time.Second), "rs", "why")
	if a.ID != b.ID || len(a.ID) != 32 {
		t.Fatalf("equivalent triggers differ: %s %s", a.ID, b.ID)
	}
	f.EvidenceRefs = []string{"c@3"}
	if c := findingTrigger("h", f, now, "rs", "why"); c.ID == a.ID {
		t.Fatal("different evidence, same trigger id")
	}
	if strings.Contains(a.Summary, "ghp_abcdef") {
		t.Fatalf("summary not redacted: %s", a.Summary)
	}
	if a.EventUTC != "2026-12-01T10:00:00Z" || a.Source != "detection" {
		t.Fatalf("trigger %+v", a)
	}
}

// writeCaptures makes a recorder state dir with n captures of one source,
// each size bytes of JSONL, journaled.
func writeCaptures(t *testing.T, dir string, n, size int) (*journal.Journal, []string) {
	t.Helper()
	jn, err := journal.Open(filepath.Join(dir, "journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	c := recorder.NewCapture(dir, "tail-procs", ".jsonl", jn, nil)
	c.RollBytes = int64(size)
	line := fmt.Sprintf(tmuxHit, 1)
	for w := 0; w < n*size; w += len(line) {
		_, _ = c.Write([]byte(line))
	}
	_ = c.Close()
	return jn, c.Paths()
}

func testIncident(t *testing.T, dir string) (recorder.Incident, *recorder.Holds) {
	t.Helper()
	h, err := recorder.OpenHolds(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	inc, err := h.Place(recorder.Incident{ID: "inc-test", Host: "h", Triggers: []recorder.Trigger{{ID: "t1", Source: "operator", ReceivedUTC: now.UTC().Format(time.RFC3339Nano)}}},
		now.Add(-time.Hour), now.Add(time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	return inc, h
}

func TestFreezeBuildSealsVerifiesAndResumes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	state := filepath.Join(home, "state")
	jn, caps := writeCaptures(t, state, 3, 4096)
	_ = jn.Close()
	inc, _ := testIncident(t, state)
	if len(inc.Segments) != len(caps) {
		t.Fatalf("held %d of %d captures", len(inc.Segments), len(caps))
	}
	cases := filepath.Join(home, "incidents")
	fb := &freezeBuilder{caseDir: cases, budget: 64 << 20, journal: filepath.Join(state, "journal.jsonl"), stateDir: state, home: home}

	// A crash mid-copy left an unsealed partial case behind.
	partial := filepath.Join(cases, inc.ID)
	_ = os.MkdirAll(filepath.Join(partial, "raw"), 0o700)
	_ = os.WriteFile(filepath.Join(partial, "raw", "deadbeef"), []byte("half a copy"), 0o600)

	out := fb.build(inc)
	if out.State != recorder.FreezeSealed || out.Error != "" || len(out.Missing) != 0 || out.SealSHA256 == "" {
		t.Fatalf("build: %+v", out)
	}
	for _, s := range out.Segments {
		if !strings.HasPrefix(s.JournalCheck, "verified") || s.ArtifactID == "" {
			t.Fatalf("segment not checked against the journal: %+v", s)
		}
	}
	if code, o := capture(t, "verify", out.Case); code != 0 {
		t.Fatalf("verify %d:\n%s", code, o)
	}
	// Analysis runs on the sealed case: the tailed findings are there.
	fb.analyze(out)
	got := false
	for _, f := range analysis.LoadFindings(out.Case) {
		if f.RuleID == "TD_PROC_CREATION_HACKINGBUDDYGPT_TMUX_SHELL_MARKERS" {
			got = true
		}
	}
	if !got {
		t.Fatal("analysis of the frozen case lacks the tailed finding")
	}
	if _, err := os.Stat(filepath.Join(out.Case, "reports", "autofreeze.json")); err != nil {
		t.Fatalf("overlay record: %v", err)
	}

	// Crash after sealing, before the result was recorded: a second build
	// reads the sealed case back and seals nothing twice.
	again := fb.build(inc)
	info, _ := casepkg.ReadCaseInfo(out.Case)
	if again.State != recorder.FreezeSealed || again.SealSHA256 != out.SealSHA256 || len(info.Rounds) != 1 {
		t.Fatalf("resume of a sealed case: %+v rounds %d", again, len(info.Rounds))
	}
}

func TestFreezeBuildNeverClaimsCompleteOnLoss(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	state := filepath.Join(home, "state")
	jn, caps := writeCaptures(t, state, 3, 8192)
	_ = jn.Close()
	inc, _ := testIncident(t, state)
	cases := filepath.Join(home, "incidents")

	// Budget for one segment: the rest is missing, the case INCOMPLETE.
	fb := &freezeBuilder{caseDir: cases, budget: 9000, journal: filepath.Join(state, "journal.jsonl"), stateDir: state, home: home}
	out := fb.build(inc)
	if out.State != recorder.FreezeIncomplete || !strings.Contains(strings.Join(out.Missing, "\n"), "budget") {
		t.Fatalf("over budget: %+v", out)
	}
	if code, o := capture(t, "verify", out.Case); code != 0 {
		t.Fatalf("an incomplete case still verifies: %d\n%s", code, o)
	}

	// A held segment that vanished before the copy.
	_ = os.RemoveAll(cases)
	_ = os.Remove(caps[0])
	fb.budget = 64 << 20
	out = fb.build(inc)
	if out.State != recorder.FreezeIncomplete || !strings.Contains(strings.Join(out.Missing, "\n"), filepath.Base(caps[0])) {
		t.Fatalf("vanished segment: %+v", out)
	}

	// A held segment truncated after the hold: the cut is reported.
	_ = os.RemoveAll(cases)
	_ = os.Truncate(caps[1], 100)
	out = fb.build(inc)
	if out.State != recorder.FreezeIncomplete || !strings.Contains(strings.Join(out.Missing, "\n"), "shrank") {
		t.Fatalf("truncated segment: %+v", out)
	}

	// Not enough free space for the copy plus the reserve: FAILED, and no
	// case directory is left claiming anything.
	_ = os.RemoveAll(cases)
	old := freezeReserve
	freezeReserve = 1 << 60
	out = fb.build(inc)
	freezeReserve = old
	if runtime.GOOS != "windows" {
		if out.State != recorder.FreezeFailed || !strings.Contains(out.Error, "free space") {
			t.Fatalf("disk reserve: %+v", out)
		}
		if _, err := os.Stat(filepath.Join(cases, inc.ID)); err == nil {
			t.Fatal("a failed build left a case directory")
		}
	}

	// An unwritable incident directory: FAILED, never SEALED.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		_ = os.RemoveAll(cases)
		_ = os.Mkdir(cases, 0o500)
		defer os.Chmod(cases, 0o700)
		out = fb.build(inc)
		if out.State != recorder.FreezeFailed {
			t.Fatalf("unwritable dir: %+v", out)
		}
	}
}

func TestFreezeDirValidation(t *testing.T) {
	home := t.TempDir()
	watched := filepath.Join(home, "sessions")
	_ = os.MkdirAll(watched, 0o700)
	state := filepath.Join(home, ".agentdfir", "monitor")
	if _, err := checkFreezeDir(filepath.Join(watched, "inc"), state, []string{watched}); err == nil {
		t.Fatal("freeze dir inside a watched path accepted")
	}
	if _, err := checkFreezeDir(filepath.Join(state, "inc"), state, nil); err == nil {
		t.Fatal("freeze dir inside the state dir accepted")
	}
	link := filepath.Join(home, "link")
	_ = os.Symlink(t.TempDir(), link)
	if _, err := checkFreezeDir(link, state, nil); err == nil {
		t.Fatal("symlinked freeze dir accepted")
	}
	if d, err := checkFreezeDir(filepath.Join(home, "incidents"), state, []string{watched}); err != nil || !filepath.IsAbs(d) {
		t.Fatalf("plain dir: %q %v", d, err)
	}
}

// monitor --freeze-on: a tailed detection, with the only alert sink
// offline, holds the recording, keeps recording the post-window, and
// seals a case that verifies. Repeated and overlapping hits coalesce into
// one incident.
func TestMonitorFreezeEndToEnd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	empty := filepath.Join(home, "no-transcripts")
	_ = os.MkdirAll(empty, 0o700)
	procs := filepath.Join(home, "procs.jsonl")
	var pb strings.Builder
	for i := 0; i < 8; i++ {
		fmt.Fprintf(&pb, tmuxHit, i)
	}
	_ = os.WriteFile(procs, []byte(pb.String()), 0o600)
	cases := filepath.Join(home, "incidents")
	code, out := capture(t, "monitor", empty, "--record", "--no-mcp-config", "--tail", procs, "--tail-from-start",
		"--alert", "http://127.0.0.1:9/offline", "--freeze-on", "MEDIUM", "--freeze-pre", "1m", "--freeze-post", "1s",
		"--freeze-dir", cases, "--quiet", "--cycles", "40", "--interval", "100ms")
	if code != 0 {
		t.Fatalf("monitor exit %d:\n%s", code, out)
	}
	code, out = capture(t, "monitor", "freeze", "status", "--json")
	var doc recorder.FreezeDoc
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil {
		t.Fatalf("freeze status exit %d:\n%s", code, out)
	}
	// Coalescing depends on arrival timing (covered exactly in the recorder
	// tests); here every distinct hit must be in exactly one sealed case.
	triggers := map[string]bool{}
	for _, inc := range doc.Incidents {
		if inc.State != recorder.FreezeSealed || inc.Case == "" || inc.ReleasedUTC == "" {
			t.Fatalf("incident: %+v", inc)
		}
		for _, tr := range inc.Triggers {
			if triggers[tr.ID] {
				t.Fatalf("trigger %s in two incidents", tr.ID)
			}
			triggers[tr.ID] = true
		}
		if code, o := capture(t, "verify", inc.Case); code != 0 {
			t.Fatalf("verify %d:\n%s", code, o)
		}
	}
	if len(triggers) != 8 || len(doc.Incidents) > 2 {
		t.Fatalf("%d distinct triggers in %d incidents, want 8 in at most 2", len(triggers), len(doc.Incidents))
	}
	inc := doc.Incidents[0]
	code, out = capture(t, "monitor", "status")
	if code != 0 || !strings.Contains(out, "autofreeze: on MEDIUM") || !strings.Contains(out, "sealed") {
		t.Fatalf("status:\n%s", out)
	}
	jb, _ := os.ReadFile(filepath.Join(recorder.Dir(home), "journal.jsonl"))
	for _, k := range []string{"freeze_trigger", "freeze_hold", "freeze_collect", "freeze_result", "freeze_release"} {
		if !strings.Contains(string(jb), `"kind":"`+k+`"`) {
			t.Errorf("journal lacks %s", k)
		}
	}
	// The operator path needs a running monitor; without one it refuses.
	if code, out = capture(t, "monitor", "freeze", "--reason", "test"); code == 0 || !strings.Contains(out, "no running monitor") {
		t.Fatalf("operator freeze without a monitor: %d\n%s", code, out)
	}
	// Offline release of a sealed incident's (already released) hold is refused.
	if code, _ = capture(t, "monitor", "freeze", "release", inc.ID, "--reason", "x"); code == 0 {
		t.Fatal("double release accepted")
	}
}

// Without --freeze-on the monitor behaves as before: no holds file, no
// incident directory, no freeze block in status.json.
func TestMonitorFreezeOffByDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	empty := filepath.Join(home, "no-transcripts")
	_ = os.MkdirAll(empty, 0o700)
	procs := filepath.Join(home, "procs.jsonl")
	_ = os.WriteFile(procs, []byte(fmt.Sprintf(tmuxHit, 1)), 0o600)
	code, out := capture(t, "monitor", empty, "--record", "--no-mcp-config", "--tail", procs, "--tail-from-start", "--detect",
		"--retain", "7d", "--quiet", "--cycles", "2", "--interval", "10ms")
	if code != 0 || strings.Contains(out, "autofreeze") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	dir := recorder.Dir(home)
	if _, err := os.Stat(filepath.Join(dir, recorder.HoldsFile)); err == nil {
		t.Fatal("holds.json written with the feature off")
	}
	if _, err := os.Stat(filepath.Join(home, ".agentdfir", "incidents")); err == nil {
		t.Fatal("incident dir created with the feature off")
	}
	b, _ := os.ReadFile(filepath.Join(dir, recorder.StatusFile))
	if strings.Contains(string(b), `"freeze"`) {
		t.Fatalf("status.json has a freeze block:\n%s", b)
	}
}

// A monitor stopped inside the post-window says the incident stays
// PENDING, and freeze status gives the command that seals it.
func TestMonitorFreezeStoppedInPostWindow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	empty := filepath.Join(home, "no-transcripts")
	_ = os.MkdirAll(empty, 0o700)
	procs := filepath.Join(home, "procs.jsonl")
	_ = os.WriteFile(procs, []byte(fmt.Sprintf(tmuxHit, 0)), 0o600)
	code, out := capture(t, "monitor", empty, "--record", "--no-mcp-config", "--tail", procs, "--tail-from-start",
		"--freeze-on", "MEDIUM", "--freeze-pre", "1m", "--freeze-post", "1h",
		"--freeze-dir", filepath.Join(home, "incidents"), "--quiet", "--cycles", "15", "--interval", "100ms")
	if code != 0 || !strings.Contains(out, "stopped in its post-window: it stays PENDING") {
		t.Fatalf("monitor exit %d:\n%s", code, out)
	}
	code, out = capture(t, "monitor", "freeze", "status")
	if code != 0 || !strings.Contains(out, "PENDING (post_window)") || !strings.Contains(out, "next: no monitor is running") ||
		!strings.Contains(out, "coverage: the monitor stopped at") {
		t.Fatalf("freeze status exit %d:\n%s", code, out)
	}
}
