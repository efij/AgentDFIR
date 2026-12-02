package rulepack

import (
	"os"
	"strings"
	"testing"
	"time"
)

const tdFixtures = "../../testdata/upstream/threatdefence/fixtures"

func loadTDPack(t *testing.T) Pack {
	t.Helper()
	p, err := LoadFile("../../rules/threatdefence-sigma.json")
	if err != nil {
		t.Fatal(err)
	}
	return *p
}

// TestThreatDefenceFixtures is the differential test (DiffThreatDefence).
// Set ADFIR_TD_DIFF to a file path to dump per-event verdicts for
// comparison with the oracle's own dump.
func TestThreatDefenceFixtures(t *testing.T) {
	d, err := DiffThreatDefence(loadTDPack(t), tdFixtures)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range d.Disagreements {
		t.Error(s)
	}
	if d.Events == 0 {
		t.Fatal("no fixture event evaluated")
	}
	t.Logf("fixture files %d (not in pack %d), events %d, agreements %d", d.Files, d.NotInPack, d.Events, d.Agree)
	if out := os.Getenv("ADFIR_TD_DIFF"); out != "" {
		if err := os.WriteFile(out, []byte(strings.Join(d.Dump, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestThreatDefencePackLogsources keeps the generator's logsource list and
// LogsourceMatches in step: every imported rule routes to an adapter.
func TestThreatDefencePackLogsources(t *testing.T) {
	for _, r := range loadTDPack(t).Rules {
		if !LogsourceMatches(r.Match.Logsource, tdRecord(r.Match.Logsource)) {
			t.Errorf("%s: logsource %+v routes to no adapter", r.ID, *r.Match.Logsource)
		}
	}
}

func TestSnapshotAge(t *testing.T) {
	p := loadTDPack(t)
	if p.Attribution == nil || p.Attribution.License != "MIT" || p.Attribution.Commit == "" {
		t.Fatalf("generated pack must carry its attribution: %+v", p.Attribution)
	}
	snap, _ := time.Parse("2006-01-02", p.Attribution.SnapshotDate)
	if d, ok := p.SnapshotAge(snap.Add(31 * 24 * time.Hour)); !ok || d != 31 || d <= StaleAfterDays {
		t.Fatalf("age %d ok %v", d, ok)
	}
	if _, ok := (Pack{Pack: "hand-written"}).SnapshotAge(time.Now()); ok {
		t.Fatal("hand-written pack has no snapshot")
	}
}
