package rulepack

import (
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

const tdSuricataAlerts = "testdata/td-suricata-alerts.eve.json"

// matchingRules lists every embedded fields rule that matches rec.
func matchingRules(t *testing.T, rec endpoint.Record) []string {
	t.Helper()
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range packs {
		for _, r := range p.Rules {
			if ok, _ := r.MatchRecord(rec); ok {
				out = append(out, r.ID)
			}
		}
	}
	return out
}

// TestSuricataAlertMapsToTDRule: an EVE alert for a vendored sid, loaded
// by the real adapter, matches exactly its TD_SURI_<sid> rule. Another TD
// sid matches its own rule, a sid from another rule set and a noalert sid
// match none.
func TestSuricataAlertMapsToTDRule(t *testing.T) {
	res, err := endpoint.Load(tdSuricataAlerts, endpoint.FormatSuricata)
	if err != nil || len(res.Records) != 4 {
		t.Fatalf("load: %v, %d records, problems %v", err, len(res.Records), res.Problems)
	}
	want := map[string][]string{"3801044": {"TD_SURI_3801044"}, "3801043": {"TD_SURI_3801043"}, "2100498": nil, "3801064": nil}
	for _, rec := range res.Records {
		if !endpoint.IsExternalAlert(rec) {
			t.Fatalf("%s: kind %q", rec.Ref, rec.Kind)
		}
		if got := matchingRules(t, rec); !slices.Equal(got, want[rec.Operation]) {
			t.Errorf("sid %s: rules %v, want %v", rec.Operation, got, want[rec.Operation])
		}
	}
}

// TestSuricataTier1EveryRule: each TD_SURI rule fires on an alert record
// with its own sid and on nothing else: no other rule of any embedded pack
// takes that alert, and a non-alert Suricata record carrying the same
// field does not reach it.
func TestSuricataTier1EveryRule(t *testing.T) {
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	var all, tier1 []Rule
	for _, p := range packs {
		for _, r := range p.Rules {
			if r.Match.Type != "fields" {
				continue
			}
			all = append(all, r)
			if p.Pack == "threatdefence-network" && strings.HasPrefix(r.ID, "TD_SURI_") && !strings.HasSuffix(r.ID, "_NATIVE") {
				tier1 = append(tier1, r)
			}
		}
	}
	if len(tier1) != 952 {
		t.Fatalf("threatdefence-network has %d rules, want 952 (971 sids, 19 noalert)", len(tier1))
	}
	for _, r := range tier1 {
		sid := strings.TrimPrefix(r.ID, "TD_SURI_")
		alert := endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "suricata", Operation: sid}
		alert.SetRaw("alert.signature_id", sid)
		var got []string
		for _, o := range all {
			if ok, _ := o.MatchRecord(alert); ok {
				got = append(got, o.ID)
			}
		}
		if len(got) != 1 || got[0] != r.ID {
			t.Errorf("alert sid %s matched %v", sid, got)
		}
		http := alert
		http.Kind = "network"
		if ok, _ := r.MatchRecord(http); ok {
			t.Errorf("%s matched a non-alert record", r.ID)
		}
	}
}

// TestSuricataVendoredFilesAreLocked: every file in rules/upstream/suricata
// is the upstream blob the lockfile names, and the lockfile names no
// Suricata file that is missing.
func TestSuricataVendoredFilesAreLocked(t *testing.T) {
	root := filepath.Join("..", "..")
	data, err := os.ReadFile(filepath.Join(root, "rules", "upstream", "threatdefence.lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Files []struct{ Path, Blob string } `json:"files"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, f := range lock.Files {
		if strings.HasSuffix(f.Path, ".rules") && !strings.HasPrefix(f.Path, "feeds/") { // the dataset rules are read, not vendored
			want["rules/upstream/suricata/"+f.Path] = f.Blob
		}
	}
	got := 0
	err = filepath.WalkDir(filepath.Join(root, "rules", "upstream", "suricata"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if blob := fmt.Sprintf("%x", sha1.Sum(append([]byte(fmt.Sprintf("blob %d\x00", len(b))), b...))); blob != want[rel] {
			t.Errorf("%s: blob %s, lockfile %q", rel, blob, want[rel])
		}
		got++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != len(want) || got != 160 {
		t.Fatalf("%d vendored files, lockfile lists %d, want 160", got, len(want))
	}
}
