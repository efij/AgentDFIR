package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/realtime"
	"github.com/efij/AgentDFIR/v5/internal/recorder"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

const tmuxHit = `{"time":"2026-12-01T10:00:%02d.123Z","kind":"process","host":"lab1","Image":"/usr/bin/tmux","CommandLine":"tmux send-keys -t hacking_session echo 'CMDSTART1a2b3c4d' Enter"}` + "\n"
const tmuxMiss = `{"time":"2026-12-01T10:00:%02d.500Z","kind":"process","host":"lab1","Image":"/usr/bin/tmux","CommandLine":"tmux send-keys -t s sudo -l Enter"}` + "\n"

func readAlerts(t *testing.T, p string) []schema.Finding {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []schema.Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var a realtime.Alert
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
			t.Fatalf("alert line %q: %v", sc.Text(), err)
		}
		out = append(out, a.Finding)
	}
	return out
}

func findingKeys(fs []schema.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID+"|"+f.Timestamp)
	}
	sort.Strings(out)
	return out
}

// monitor --record --tail f --detect evaluates the field rules on the
// tailed lines, with no transcript directory at all, and agrees with the
// batch evaluation of the recorded captures (recorder.EndpointFiles +
// endpoint.Load) on the same closed input.
func TestMonitorTailDetectAgreesWithBatch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	empty := filepath.Join(home, "no-transcripts")
	_ = os.MkdirAll(empty, 0o700)
	procs := filepath.Join(home, "procs.jsonl")
	web := filepath.Join(home, "access.log")
	var pb, wb strings.Builder
	for i := 0; i < 20; i++ {
		if i%4 == 0 {
			fmt.Fprintf(&pb, tmuxHit, i)
		} else {
			fmt.Fprintf(&pb, tmuxMiss, i)
		}
		fmt.Fprintf(&wb, `203.0.113.%d - - [01/Dec/2026:10:00:%02d +0000] "GET /search?q=%s HTTP/1.1" 200 512 "-" "curl/8.5.0"`+"\n", i, i, map[bool]string{true: "cainxss7f3a", false: "cain+xss"}[i%5 == 0])
	}
	fmt.Fprintf(&pb, tmuxHit, 0) // the first event delivered a second time
	_ = os.WriteFile(procs, []byte(pb.String()), 0o600)
	_ = os.WriteFile(web, []byte(wb.String()), 0o600)
	alerts := filepath.Join(home, "alerts.jsonl")

	code, out := capture(t, "monitor", empty, "--record", "--no-mcp-config", "--tail", procs, "--tail", web, "--tail-from-start",
		"--detect", "--alert", alerts, "--quiet", "--cycles", "2", "--interval", "10ms")
	if code != 0 {
		t.Fatalf("monitor exit %d:\n%s", code, out)
	}
	stream := readAlerts(t, alerts)
	got := map[string]int{}
	for _, f := range stream {
		got[f.RuleID]++
		if f.SourceKind != "native" || f.Attribution == nil || f.Attribution.Level != "unknown" || !strings.Contains(f.EvidenceRefs[0], "@") {
			t.Fatalf("live finding %+v", f)
		}
	}
	if got["TD_PROC_CREATION_HACKINGBUDDYGPT_TMUX_SHELL_MARKERS"] != 5 || got["TD_WEB_CAIN_AGENT_XSS_MARKER"] != 4 {
		t.Fatalf("live findings %v\n%s", got, out)
	}
	if !strings.Contains(out, "1 duplicate match(es) suppressed") {
		t.Errorf("summary lacks the suppressed duplicate:\n%s", out)
	}

	// Batch reference over the same closed input: the recorded captures.
	files, _ := recorder.EndpointFiles(recorder.Dir(home))
	var recs []endpoint.Record
	for _, p := range files {
		lr, err := endpoint.Load(p, endpoint.FormatAuto)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, lr.Records...)
	}
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	packs, _ = rulepack.Dedupe(packs)
	batch := correlate.EvaluateExternal(recs, packs, correlate.ExternalOptions{})
	if a, b := findingKeys(batch.Findings), findingKeys(stream); strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("batch and stream differ:\nbatch  %v\nstream %v", a, b)
	}

	code, out = capture(t, "monitor", "status")
	if code != 0 || !strings.Contains(out, "live detection: 21 record(s) evaluated, 5 finding(s)") || !strings.Contains(out, "loss: none known") {
		t.Fatalf("status exit %d:\n%s", code, out)
	}
	// Restarted: the checkpoint says everything was read; nothing re-alerts.
	before := len(stream)
	code, out = capture(t, "monitor", empty, "--record", "--no-mcp-config", "--tail", procs, "--tail", web, "--tail-from-start",
		"--detect", "--alert", alerts, "--quiet", "--cycles", "2", "--interval", "10ms")
	if code != 0 || len(readAlerts(t, alerts)) != before {
		t.Fatalf("restart re-alerted: exit %d, %d alerts, want %d\n%s", code, len(readAlerts(t, alerts)), before, out)
	}
}

// Without --tail, monitor --detect is the transcript sensor it always was:
// no field rules, no endpoint summary.
func TestMonitorDetectTranscriptOnlyUnchanged(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, "sessions")
	_ = os.MkdirAll(dir, 0o700)
	code, out := capture(t, "monitor", dir, "--detect", "--quiet", "--cycles", "1", "--interval", "10ms")
	if code != 0 || strings.Contains(out, "field rule") || strings.Contains(out, "live endpoint detection") || !strings.Contains(out, "live detection: 0 lines") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}
