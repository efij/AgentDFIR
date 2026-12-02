package cli

// Release-gate runs for Incident AutoFreeze (spec P0.11 gates b, c, e, f).
// They are real runs on the local machine, slow, and skipped unless
// AGENTDFIR_GATE=1. Results are written as JSON to AGENTDFIR_GATE_OUT
// (default: the test's temp dir) for release-evidence.json.

import (
	crand "crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/journal"
	"github.com/efij/AgentDFIR/v5/internal/recorder"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

func stubFinding(i int) schema.Finding {
	return schema.Finding{RuleID: "GATE_RULE", Severity: "HIGH", Title: "gate", Timestamp: time.Now().UTC().Format(time.RFC3339Nano), EvidenceRefs: []string{fmt.Sprint(i)}}
}

func gateOnly(t *testing.T) {
	if os.Getenv("AGENTDFIR_GATE") != "1" {
		t.Skip("release gate: set AGENTDFIR_GATE=1")
	}
}

func gateWrite(t *testing.T, name string, v any) {
	dir := os.Getenv("AGENTDFIR_GATE_OUT")
	if dir == "" {
		dir = t.TempDir()
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	p := filepath.Join(dir, name+".json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("gate result %s:\n%s", p, b)
}

func pct(ms []int64, p float64) int64 {
	s := append([]int64(nil), ms...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	if len(s) == 0 {
		return -1
	}
	i := int(float64(len(s))*p+0.999999) - 1
	if i < 0 {
		i = 0
	}
	return s[i]
}

// bigCaptures writes total bytes of tailed JSONL captures (64 MiB each,
// the recorder's roll size), journaled.
func bigCaptures(t *testing.T, state string, total int) { bigCapturesOf(t, state, total, false) }

// bigCapturesOf with random=true writes incompressible lines (random hex),
// so the case store cannot shrink them below the volume size.
func bigCapturesOf(t *testing.T, state string, total int, random bool) {
	t.Helper()
	jn, err := journal.Open(filepath.Join(state, "journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	c := recorder.NewCapture(state, "tail-procs", ".jsonl", jn, nil)
	line := []byte(fmt.Sprintf(tmuxMiss, 1))
	buf := make([]byte, 0, 1<<20)
	for w := 0; w < total; {
		buf = buf[:0]
		for len(buf)+len(line) <= 1<<20 && w+len(buf)+len(line) <= total {
			if random {
				rb := make([]byte, 64)
				_, _ = crand.Read(rb)
				line = []byte(fmt.Sprintf(`{"time":"2026-12-01T10:00:00Z","kind":"process","Image":"/bin/sh","CommandLine":"%x"}`+"\n", rb))
			}
			buf = append(buf, line...)
		}
		if len(buf) == 0 {
			break
		}
		_, _ = c.Write(buf)
		c.Flush()
		w += len(buf)
	}
	_ = c.Close()
	_ = jn.Close()
}

// Gate e: trigger-to-hold latency while a tailed source grows at 100
// events/s through the real recorder, and case completion for 128 MiB.
func TestGateFreezeLatencyAndCompletion(t *testing.T) {
	gateOnly(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	state := filepath.Join(home, "state")
	bigCaptures(t, state, 128<<20)

	// Live load: the recorder tails a file appended at 100 lines/s.
	jn, err := journal.Open(filepath.Join(state, "journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(home, "live.jsonl")
	_ = os.WriteFile(src, nil, 0o600)
	r := recorder.New(state, jn)
	r.Interval = 100 * time.Millisecond
	r.AddTail(src, "tail", false)
	h, _ := recorder.OpenHolds(state)
	r.Holds = h
	cases := filepath.Join(home, "incidents")
	fb := &freezeBuilder{caseDir: cases, budget: 512 << 20, journal: filepath.Join(state, "journal.jsonl"), stateDir: state, home: home}
	fz := &recorder.Freezer{Dir: state, CaseDir: cases, Holds: h, Journal: jn, Pre: 15 * time.Minute, Post: time.Hour, Budget: 512 << 20,
		MaxActive: 1000, Host: "gate", Build: fb.build, Flush: r.FlushCaptures}
	r.Start()
	fz.Start()
	stop := make(chan struct{})
	go func() {
		f, _ := os.OpenFile(src, os.O_APPEND|os.O_WRONLY, 0o600)
		defer f.Close()
		tk := time.NewTicker(10 * time.Millisecond)
		defer tk.Stop()
		for i := 0; ; i++ {
			select {
			case <-tk.C:
				fmt.Fprintf(f, tmuxMiss, i%60)
			case <-stop:
				return
			}
		}
	}()
	const n = 200
	for i := 0; i < n; i++ {
		// A distinct host per trigger: each opens its own window, so every
		// trigger is a real hold placement (no coalescing).
		tr := findingTrigger(fmt.Sprintf("gate-%d", i), stubFinding(i), time.Now(), "gate", "gate")
		tr.Host = fmt.Sprintf("gate-%d", i)
		fz.Offer(tr)
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(time.Second)
	close(stop)
	fz.Stop()
	r.Stop()
	_ = jn.Close()
	var lat []int64
	for _, inc := range h.Incidents() {
		lat = append(lat, inc.HoldLatencyMS)
	}
	if len(lat) != n {
		t.Fatalf("%d holds for %d triggers", len(lat), n)
	}
	t.Logf("holds placed: p95 %d ms", pct(lat, .95))

	// Completion: one 128 MiB incident, window closed, built five times.
	var done []int64
	var last recorder.Incident
	for i := 0; i < 5; i++ {
		_ = os.RemoveAll(cases)
		inc := recorder.Incident{ID: fmt.Sprintf("inc-gate-%d", i), Host: "gate", Triggers: []recorder.Trigger{{ID: "g", ReceivedUTC: time.Now().UTC().Format(time.RFC3339Nano)}},
			WindowFromUTC: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano), WindowToUTC: time.Now().UTC().Format(time.RFC3339Nano)}
		for _, p := range recorder.CaptureFiles(state) {
			if strings.Contains(p, "tail-procs") {
				fi, _ := os.Stat(p)
				st, _ := recorder.CaptureStamp(filepath.Base(p))
				inc.Segments = append(inc.Segments, recorder.Segment{Path: p, Source: "tail-procs", CreatedUTC: st.UTC().Format(time.RFC3339), SizeAtHold: fi.Size()})
			}
		}
		start := time.Now()
		last = fb.build(inc)
		done = append(done, time.Since(start).Milliseconds())
		t.Logf("build %d: %d ms", i, done[len(done)-1])
		if last.State != recorder.FreezeSealed {
			t.Fatalf("build %d: %+v", i, last)
		}
	}
	fb.analyze(last) // over the in-process bound: records "not run" without analyzing
	ov, _ := os.ReadFile(filepath.Join(last.Case, "reports", "autofreeze.json"))
	var in int64
	for _, s := range last.Segments {
		in += s.CopiedBytes
	}
	code, vout := capture(t, "verify", last.Case)
	py := exec.Command("python3", "-I", filepath.Join(repoRoot(t), "tools", "adfir-verify", "adfir_verify.py"), last.Case)
	pyOut, pyErr := py.CombinedOutput()
	pyCode := 0
	if pyErr != nil {
		pyCode = -1
		if ee, ok := pyErr.(*exec.ExitError); ok {
			pyCode = ee.ExitCode()
		}
	}
	gateWrite(t, "kf01-latency-completion", map[string]any{
		"triggers": n, "load": "1 tailed source appended at 100 lines/s through the real recorder (100 ms poll); 128 MiB of journaled captures on disk",
		"trigger_to_hold_ms": map[string]int64{"p50": pct(lat, .50), "p95": pct(lat, .95), "p99": pct(lat, .99), "max": pct(lat, 1)},
		"case_input_bytes":   in, "case_completion_ms_runs": done, "case_completion_ms_p95_of_5": pct(done, .95),
		"go_verify_exit": code, "go_verify_tail": lastLines(vout, 3), "python_verify_exit": pyCode, "python_verify_tail": lastLines(string(pyOut), 3),
		"case_state": last.State, "missing": last.Missing, "analysis_overlay_not_run": strings.Contains(string(ov), "not run in the monitor"),
	})
	if pct(lat, .95) > 2000 || pct(done, .95) > 30000 || code != 0 || pyCode != 0 {
		t.Fatalf("gate failed: p95 hold %d ms, p95 completion %d ms, verify %d, python %d\n%s\n%s", pct(lat, .95), pct(done, .95), code, pyCode, vout, pyOut)
	}
}

func lastLines(s string, n int) []string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return ls
}

func repoRoot(t *testing.T) string {
	wd, _ := os.Getwd()
	for d := wd; d != filepath.Dir(d); d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
	}
	t.Fatal("no go.mod above " + wd)
	return ""
}

// Gate b: a real crash. A child process builds a 128 MiB incident and is
// SIGKILLed mid-copy; the parent finds it PENDING (never SEALED), resumes,
// and the resumed case seals and verifies.
func TestGateFreezeCrashMidCopy(t *testing.T) {
	if os.Getenv("AGENTDFIR_GATE_CHILD") != "" {
		gateChildBuild()
		return
	}
	gateOnly(t)
	if runtime.GOOS == "windows" {
		t.Skip("SIGKILL path is unix")
	}
	home := t.TempDir()
	state := filepath.Join(home, "state")
	bigCaptures(t, state, 128<<20)
	h, _ := recorder.OpenHolds(state)
	now := time.Now()
	inc, err := h.Place(recorder.Incident{ID: "inc-crash", Host: "gate", Triggers: []recorder.Trigger{{ID: "c", Source: "operator", ReceivedUTC: now.UTC().Format(time.RFC3339Nano)}}},
		now.Add(-time.Hour), now, now)
	if err != nil || len(inc.Segments) == 0 {
		t.Fatal(err, inc.Segments)
	}
	cases := filepath.Join(home, "incidents")
	cmd := exec.Command(os.Args[0], "-test.run=^TestGateFreezeCrashMidCopy$")
	cmd.Env = append(os.Environ(), "AGENTDFIR_GATE_CHILD=1", "GATE_STATE="+state, "GATE_CASES="+cases, "HOME="+home)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Kill once the copy has started (the case directory has blobs).
	deadline := time.Now().Add(20 * time.Second)
	killedMidCopy := false
	for time.Now().Before(deadline) {
		ents, _ := os.ReadDir(filepath.Join(cases, inc.ID, "raw"))
		if len(ents) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(cases, inc.ID, "SHA256SUMS")); os.IsNotExist(err) {
		killedMidCopy = true
	}
	_ = cmd.Process.Signal(syscall.SIGKILL)
	_ = cmd.Wait()
	after, _ := recorder.OpenHolds(state)
	mid := after.Incidents()[0]
	falseComplete := mid.State == recorder.FreezeSealed || mid.State == recorder.FreezeIncomplete
	_, sumsErr := os.Stat(filepath.Join(cases, inc.ID, "SHA256SUMS"))
	heldAll := true
	for _, s := range mid.Segments {
		if _, err := os.Stat(s.Path); err != nil {
			heldAll = false
		}
	}
	// Restart: resume.
	t.Setenv("HOME", home)
	fb := &freezeBuilder{caseDir: cases, budget: 512 << 20, journal: filepath.Join(state, "journal.jsonl"), stateDir: state, home: home}
	fz := &recorder.Freezer{Dir: state, CaseDir: cases, Holds: after, Pre: time.Hour, Post: time.Minute, MaxActive: 2, Host: "gate", Build: fb.build}
	start := time.Now()
	fz.Resume()
	resumeMS := time.Since(start).Milliseconds()
	res := after.Incidents()[0]
	code, vout := capture(t, "verify", res.Case)
	py := exec.Command("python3", "-I", filepath.Join(repoRoot(t), "tools", "adfir-verify", "adfir_verify.py"), res.Case)
	pyOut, pyErr := py.CombinedOutput()
	gateWrite(t, "kf01-crash-mid-copy", map[string]any{
		"killed_mid_copy": killedMidCopy, "state_after_kill": mid.State, "phase_after_kill": mid.Phase, "case_sealed_after_kill": sumsErr == nil,
		"false_complete_after_kill": falseComplete, "held_segments_present_after_kill": heldAll,
		"resume_ms": resumeMS, "state_after_resume": res.State, "attempts": res.Attempts, "go_verify_exit": code, "python_verify_ok": pyErr == nil,
		"python_verify_tail": lastLines(string(pyOut), 2),
	})
	if !killedMidCopy || falseComplete || !heldAll || res.State != recorder.FreezeSealed || code != 0 || pyErr != nil {
		t.Fatalf("crash gate failed: %+v\n%s\n%s", res, vout, pyOut)
	}
}

// gateChildBuild is the process the crash gate kills: it closes the
// window (persisting "collecting") and builds.
func gateChildBuild() {
	state, cases := os.Getenv("GATE_STATE"), os.Getenv("GATE_CASES")
	h, _ := recorder.OpenHolds(state)
	home := os.Getenv("HOME")
	fb := &freezeBuilder{caseDir: cases, budget: 512 << 20, journal: filepath.Join(state, "journal.jsonl"), stateDir: state, home: home}
	fz := &recorder.Freezer{Dir: state, CaseDir: cases, Holds: h, Pre: time.Hour, Post: time.Nanosecond, MaxActive: 2, Host: "gate", Build: fb.build}
	fz.Poll() // the window ended: close, persist collecting, build
	os.Exit(0)
}

// Gate b: a real full disk. The incident directory is a 16 MiB APFS
// volume (hdiutil); the held captures are 48 MiB of incompressible lines.
func TestGateFreezeDiskFull(t *testing.T) {
	gateOnly(t)
	if runtime.GOOS != "darwin" {
		t.Skip("uses hdiutil")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	state := filepath.Join(home, "state")
	bigCapturesOf(t, state, 48<<20, true)
	img := filepath.Join(home, "small.dmg")
	mnt := filepath.Join(home, "mnt")
	if out, err := exec.Command("hdiutil", "create", "-size", "16m", "-fs", "APFS", "-volname", "afgate", img).CombinedOutput(); err != nil {
		t.Fatalf("hdiutil create: %v %s", err, out)
	}
	if out, err := exec.Command("hdiutil", "attach", "-nobrowse", "-mountpoint", mnt, img).CombinedOutput(); err != nil {
		t.Fatalf("hdiutil attach: %v %s", err, out)
	}
	defer exec.Command("hdiutil", "detach", "-force", mnt).Run()
	cases := filepath.Join(mnt, "incidents")
	h, _ := recorder.OpenHolds(state)
	now := time.Now()
	inc, _ := h.Place(recorder.Incident{ID: "inc-full", Host: "gate", Triggers: []recorder.Trigger{{ID: "d", ReceivedUTC: now.UTC().Format(time.RFC3339Nano)}}},
		now.Add(-time.Hour), now, now)
	fb := &freezeBuilder{caseDir: cases, budget: 512 << 20, journal: filepath.Join(state, "journal.jsonl"), stateDir: state, home: home}

	// With the reserve check: refused before copying.
	pre := fb.build(inc)
	// Without it: the copy itself hits ENOSPC.
	old := freezeReserve
	freezeReserve = -1 << 40
	full := fb.build(inc)
	freezeReserve = old
	_, leftover := os.Stat(filepath.Join(cases, inc.ID, "SHA256SUMS"))
	held := 0
	for _, s := range inc.Segments {
		if h.IsHeld(s.Path) {
			if _, err := os.Stat(s.Path); err == nil {
				held++
			}
		}
	}
	gateWrite(t, "kf01-disk-full", map[string]any{
		"volume_bytes": 16 << 20, "held_bytes": 48 << 20,
		"with_reserve_state": pre.State, "with_reserve_error": pre.Error,
		"enospc_state": full.State, "enospc_error": full.Error, "enospc_missing": full.Missing,
		"sealed_case_left_claiming_complete": leftover == nil && full.State == recorder.FreezeSealed,
		"held_segments_still_present":        held, "held_segments": len(inc.Segments),
	})
	if pre.State != recorder.FreezeFailed || full.State == recorder.FreezeSealed || held != len(inc.Segments) {
		t.Fatalf("disk-full gate failed: %+v / %+v", pre, full)
	}
	if full.State == recorder.FreezeIncomplete {
		if r, err := casepkg.Verify(full.Case); err != nil || len(r.Problems) > 0 {
			t.Fatalf("incomplete case does not verify: %v %v", err, r)
		}
	}
}
