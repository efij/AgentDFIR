package correlate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
)

// The finding text of a v5 correlation rule (no rules list, no condition)
// is byte-identical to v5.
func TestV5CorrelationFindingText(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var recs []endpoint.Record
	for i := 0; i < 3; i++ {
		recs = append(recs, extProc(t0.Add(time.Duration(i)*time.Second), "h1", "whoami", fmt.Sprintf("x:%d", i)))
	}
	res := EvaluateExternal(recs, corrPacks(), ExternalOptions{})
	var got []string
	for _, f := range res.Findings {
		if f.RuleID == "T_BURST" {
			got = append(got, f.Description)
		}
	}
	want := "Correlation event_count reached 3 within 1m for group h1. Evaluated by AgentDFIR on export telemetry; no agent transcript was involved."
	if len(got) != 1 || got[0] != want {
		t.Fatalf("got %q\nwant %q", strings.Join(got, " | "), want)
	}
}

func corrOnly(id string, c *rulepack.Correlation) rulepack.Rule {
	return rulepack.Rule{ID: id, Title: id, Severity: "HIGH", Match: rulepack.Match{Type: "fields", Correlation: c}}
}

// U18 shape: a burst of failures per host (a correlation) followed by a
// success on that host fires the chained temporal_ordered correlation.
func TestCorrelationChaining(t *testing.T) {
	packs := []rulepack.Pack{{Rules: []rulepack.Rule{
		fieldsRule("FAIL", "CommandLine", "login failed", linuxProc, nil),
		fieldsRule("OK", "CommandLine", "login ok", linuxProc, nil),
		corrOnly("BURST", &rulepack.Correlation{Type: "event_count", Rules: []string{"FAIL"}, GroupBy: []string{"host"}, Timespan: "5m", GTE: 3}),
		corrOnly("BRUTE", &rulepack.Correlation{Type: "temporal_ordered", Rules: []string{"BURST", "OK"}, GroupBy: []string{"host"}, Timespan: "10m"}),
	}}}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	run := func(fails int, host2 string) map[string]int {
		var recs []endpoint.Record
		for i := 0; i < fails; i++ {
			recs = append(recs, extProc(t0.Add(time.Duration(i)*time.Second), "h1", "login failed", fmt.Sprintf("f:%d", i)))
		}
		recs = append(recs, extProc(t0.Add(time.Minute), host2, "login ok", "ok:1"))
		return ruleCount(EvaluateExternal(recs, packs, ExternalOptions{}).Findings)
	}
	// BURST feeds BRUTE and, without generate, reports nothing itself.
	if got := run(3, "h1"); got["BURST"] != 0 || got["BRUTE"] != 1 {
		t.Fatalf("3 failures then a success: %v", got)
	}
	if got := run(2, "h1"); got["BURST"] != 0 || got["BRUTE"] != 0 {
		t.Fatalf("2 failures: %v", got)
	}
	if got := run(3, "h2"); got["BRUTE"] != 0 {
		t.Fatalf("success on another host: %v", got)
	}
	res := EvaluateExternal([]endpoint.Record{extProc(t0, "h1", "login ok", "ok:1")}, packs, ExternalOptions{})
	for _, c := range res.Coverage {
		if c.Rule == "BURST" || c.Rule == "BRUTE" {
			t.Fatalf("a correlation over loaded rules reported as not evaluated: %+v", c)
		}
	}
	res = EvaluateExternal([]endpoint.Record{{Time: t0, Kind: "cloud", Source: "cloudtrail"}}, packs, ExternalOptions{})
	for _, c := range res.Coverage {
		if c.Rule == "BURST" && c.Missing != "no loaded source carries a rule it correlates: FAIL" {
			t.Fatalf("coverage note %q", c.Missing)
		}
	}
}

// Records of one sequence in two files, file2 handed over first: merged by
// time, the sequence fires. A record that arrives older than its key's
// window is counted as late, not dropped silently.
func TestTemporalOrderedAcrossFiles(t *testing.T) {
	packs := []rulepack.Pack{{Rules: []rulepack.Rule{
		fieldsRule("A", "CommandLine", "aws ssm get-parameter", linuxProc, nil),
		fieldsRule("B", "CommandLine", "aws ssm send-command", linuxProc, nil),
		corrOnly("SEQ", &rulepack.Correlation{Type: "temporal_ordered", Rules: []string{"A", "B"}, GroupBy: []string{"host"}, Timespan: "1h"}),
	}}}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	file1 := []endpoint.Record{extProc(t0, "h1", "aws ssm get-parameter --with-decryption", "file1.jsonl:1")}
	file2 := []endpoint.Record{extProc(t0.Add(30*time.Minute), "h1", "aws ssm send-command", "file2.jsonl:1")}
	res := EvaluateExternal(append(append([]endpoint.Record(nil), file2...), file1...), packs, ExternalOptions{})
	if ruleCount(res.Findings)["SEQ"] != 1 {
		t.Fatalf("sequence split across files did not fire: %v", ruleCount(res.Findings))
	}

	e := NewExternalEngine(packs, ExternalOptions{})
	e.Feed(file2[0], time.Time{})
	e.Feed(extProc(t0.Add(2*time.Hour), "h1", "aws ssm send-command", "file2.jsonl:2"), time.Time{})
	// The next record releases B at 12:00.
	e.Feed(extProc(t0.Add(3*time.Hour), "h9", "aws ssm send-command", "file2.jsonl:3"), time.Time{})
	// A, two hours behind B: outside the window.
	late := e.Feed(file1[0], time.Time{})
	late = append(late, e.Flush()...)
	if ruleCount(late)["SEQ"] != 0 || e.Result().CorrelationLate != 1 {
		t.Fatalf("late record: findings %v, correlation_late %d", ruleCount(late), e.Result().CorrelationLate)
	}
}

// Records with no event time, and YARA matches (their time is the scan's
// output time), are kept out of time correlations and counted.
func TestCorrelationSkipsTimelessRecords(t *testing.T) {
	anyProc := rulepack.Logsource{Category: "process_creation"}
	packs := []rulepack.Pack{{Rules: []rulepack.Rule{
		fieldsRule("X", "CommandLine", "whoami", anyProc, nil),
		fieldsRule("XC", "CommandLine", "whoami", anyProc, &rulepack.Correlation{Type: "event_count", GroupBy: []string{"host"}, Timespan: "1h", GTE: 2}),
		corrOnly("XR", &rulepack.Correlation{Type: "event_count", Rules: []string{"X"}, GroupBy: []string{"host"}, Timespan: "1h", GTE: 2, Generate: true}),
	}}}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var recs []endpoint.Record
	for i := 0; i < 3; i++ {
		recs = append(recs, extProc(time.Time{}, "h1", fmt.Sprintf("whoami %d", i), fmt.Sprintf("nt:%d", i)))
		y := extProc(t0.Add(time.Duration(i)*time.Second), "h1", fmt.Sprintf("whoami /%d", i), fmt.Sprintf("y:%d", i))
		y.Source = []string{"yara", "yara-native", "yara"}[i]
		recs = append(recs, y)
	}
	res := EvaluateExternal(recs, packs, ExternalOptions{})
	got := ruleCount(res.Findings)
	if got["XC"] != 0 || got["XR"] != 0 || got["X"] != 6 {
		t.Fatalf("findings %v: single-event rules still match, correlations must not", got)
	}
	if res.CorrelationTimeless != 6 {
		t.Fatalf("correlation_timeless %d, want 6", res.CorrelationTimeless)
	}
}

// New correlation types get their own text; it names the condition.
func TestCorrelationFindingTextNewTypes(t *testing.T) {
	packs := []rulepack.Pack{{Rules: []rulepack.Rule{
		fieldsRule("X", "CommandLine", "whoami", linuxProc, nil),
		corrOnly("XR", &rulepack.Correlation{Type: "event_count", Rules: []string{"X"}, GroupBy: []string{"host"}, Timespan: "1h", Condition: map[string]float64{"gte": 2, "lt": 5}}),
	}}}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	res := EvaluateExternal([]endpoint.Record{extProc(t0, "h1", "whoami", "a"), extProc(t0.Add(time.Second), "h1", "whoami", "b")}, packs, ExternalOptions{})
	for _, f := range res.Findings {
		if f.RuleID == "XR" {
			if !strings.HasPrefix(f.Description, "Correlation event_count: 2 events (condition gte 2, lt 5) within 1h for group h1.") {
				t.Fatalf("text %q", f.Description)
			}
			return
		}
	}
	t.Fatal("XR did not fire")
}

// Sigma 2.1 generate: rules a correlation references report nothing on
// their own unless a referencing correlation sets generate: true. They still
// feed the correlation and count as evaluated.
func TestCorrelationGenerate(t *testing.T) {
	pack := func(gen bool) []rulepack.Pack {
		return []rulepack.Pack{{Rules: []rulepack.Rule{
			fieldsRule("STEP", "CommandLine", "curl", linuxProc, nil),
			corrOnly("PAIR", &rulepack.Correlation{Type: "event_count", Rules: []string{"STEP"}, GroupBy: []string{"host"}, Timespan: "5m", GTE: 2, Generate: gen}),
			corrOnly("TOP", &rulepack.Correlation{Type: "event_count", Rules: []string{"PAIR"}, GroupBy: []string{"host"}, Timespan: "5m", GTE: 1}),
		}}}
	}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	one := []endpoint.Record{extProc(t0, "h1", "curl a", "c:1")}
	two := append(one, extProc(t0.Add(time.Second), "h1", "curl b", "c:2"))
	res := EvaluateExternal(one, pack(false), ExternalOptions{})
	if got := ruleCount(res.Findings); len(got) != 0 {
		t.Fatalf("a referenced rule alone reported: %v", got)
	}
	for _, c := range res.Coverage {
		if c.Rule == "STEP" {
			t.Fatalf("a non-generating rule listed as not evaluated: %+v", c)
		}
	}
	// PAIR fires and feeds TOP, but is itself referenced: only TOP reports.
	if got := ruleCount(EvaluateExternal(two, pack(false), ExternalOptions{}).Findings); got["TOP"] != 1 || got["PAIR"] != 0 || got["STEP"] != 0 {
		t.Fatalf("chain without generate: %v", got)
	}
	if got := ruleCount(EvaluateExternal(two, pack(true), ExternalOptions{}).Findings); got["STEP"] != 2 || got["TOP"] != 1 {
		t.Fatalf("generate: true keeps the step's findings: %v", got)
	}
}
