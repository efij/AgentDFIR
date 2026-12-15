package correlate

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

func statFlow(t time.Time, src, dst string, sent int, ref string) endpoint.Record {
	r := endpoint.Record{Time: t.Add(time.Second), Kind: "network", Source: "suricata", SourceIP: src, DestIP: dst, DestPort: 443, Operation: "TCP", Ref: ref}
	r.SetRaw("event_type", "flow")
	r.SetRaw("flow.start", t.Format("2006-01-02T15:04:05.000000-0700"))
	r.SetRaw("flow.bytes_toserver", fmt.Sprint(sent))
	return r
}

// A beacon in eve.json flows reaches the hunt through EvaluateExternal; a
// flow without a time is counted and left out.
func TestStatsThroughEngine(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var recs []endpoint.Record
	for k := 0; k < 24; k++ {
		recs = append(recs, statFlow(t0.Add(time.Duration(k)*5*time.Minute), "10.5.0.10", "203.0.113.50", 100, fmt.Sprintf("eve.json:%d", k+1)))
	}
	timeless := statFlow(t0, "10.5.0.10", "203.0.113.50", 100, "eve.json:99")
	timeless.Time = time.Time{}
	res := EvaluateExternal(append(recs, timeless), nil, ExternalOptions{})
	if len(res.Findings) != 1 || res.StatsTimeless != 1 {
		t.Fatalf("findings %+v timeless %d", res.Findings, res.StatsTimeless)
	}
	f := res.Findings[0]
	if f.RuleID != "TD_EVE_BEACON" || f.SourceKind != "native" || len(f.EvidenceRefs) != 5 || f.EvidenceRefs[0] != "eve.json:1" || f.MitreATTACK != "T1071" ||
		!strings.Contains(f.Description, "24 connections") {
		t.Fatalf("finding %+v", f)
	}
}

// A TD finding the engine produces is the alert TD_EVE_UPLOAD_AFTER_ALERT
// waits for (eve_hunts.py:104-131).
func TestStatsUploadAfterEngineFinding(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	packs := []rulepack.Pack{{Rules: []rulepack.Rule{fieldsRule("TD_TEST_RULE", "CommandLine", "whoami", linuxProc, nil)}}}
	alert := extProc(t0, "web1", "whoami", "proc:1")
	alert.SourceIP = "10.5.0.20"
	res := EvaluateExternal([]endpoint.Record{alert, statFlow(t0.Add(time.Minute), "10.5.0.20", "198.51.100.70", 60_000_000, "eve.json:1")}, packs, ExternalOptions{})
	got := ruleCount(res.Findings)
	if got["TD_TEST_RULE"] != 1 || got["TD_EVE_UPLOAD_AFTER_ALERT"] != 1 {
		t.Fatalf("findings %v", got)
	}
}

// Records only the hunts read are held beside the correlation records and
// never change what the correlation path reports: the same findings, Late
// and ReorderOverflow with and without them, and both holds stay capped.
func TestStatsRecordsLeaveCorrelationUnchanged(t *testing.T) {
	for _, step := range []time.Duration{5 * time.Second, 100 * time.Millisecond} { // the second overflows MaxReorder 20
		statsLeaveCorrelation(t, step)
	}
}

func statsLeaveCorrelation(t *testing.T, step time.Duration) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var mixed []endpoint.Record
	overflowed := false
	for i := 0; i < 300; i++ {
		r := extProc(t0.Add(time.Duration(i)*step), fmt.Sprintf("h%d", i%3), "whoami", fmt.Sprintf("x:%d", i))
		mixed = append(mixed, r)
		for j := 0; j < 3; j++ {
			// between correlation records i and i+1 (statFlow's record time is start + 1 s)
			at := t0.Add(time.Duration(i)*step + time.Duration(j+1)*step/4 - time.Second)
			mixed = append(mixed, statFlow(at, "10.1.1.1", fmt.Sprintf("198.51.100.%d", j), 10, fmt.Sprintf("f:%d:%d", i, j)))
		}
	}
	rng := rand.New(rand.NewSource(3))
	order := rng.Perm(len(mixed))
	run := func(recs []endpoint.Record, maxReorder int) ([]string, ExternalResult) {
		e := NewExternalEngine(corrPacks(), ExternalOptions{MaxReorder: maxReorder})
		var out []schema.Finding
		recv := time.Now()
		for _, r := range recs {
			out = append(out, e.Feed(r, recv)...)
			if e.nCorr > maxReorder || e.nStat > maxReorder {
				t.Fatalf("held %d corr, %d stat records", e.nCorr, e.nStat)
			}
		}
		out = append(out, e.Flush()...)
		var corrOnly []schema.Finding
		for _, f := range out {
			if !strings.HasPrefix(f.RuleID, "TD_") {
				corrOnly = append(corrOnly, f)
			}
		}
		return keyset(corrOnly), e.Result()
	}
	for _, maxReorder := range []int{10000, 20} {
		var shufMixed, shufCorr []endpoint.Record
		for _, i := range order {
			shufMixed = append(shufMixed, mixed[i])
			if mixed[i].Source == "export" {
				shufCorr = append(shufCorr, mixed[i])
			}
		}
		a, ra := run(shufCorr, maxReorder)
		b, rb := run(shufMixed, maxReorder)
		if strings.Join(a, "\n") != strings.Join(b, "\n") || ra.Late != rb.Late || ra.ReorderOverflow != rb.ReorderOverflow || ra.CorrelationLate != rb.CorrelationLate {
			t.Fatalf("max %d: correlation changed by stats records: late %d/%d overflow %d/%d corrLate %d/%d, findings %d/%d",
				maxReorder, ra.Late, rb.Late, ra.ReorderOverflow, rb.ReorderOverflow, ra.CorrelationLate, rb.CorrelationLate, len(a), len(b))
		}
		if maxReorder == 20 && ra.Late == 0 {
			t.Fatal("the shuffled input should have late records")
		}
		overflowed = overflowed || ra.ReorderOverflow > 0
	}
	if step < time.Second && !overflowed {
		t.Fatal("the dense input should overflow MaxReorder")
	}
}
