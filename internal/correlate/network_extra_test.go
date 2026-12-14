package correlate

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
)

// TestNetworkExtraFixtures: each Zeek port, Zeek intel, dataset, JA4 and
// exposure-header rule fires on its positive log lines and not on its
// negative ones. The lines go through the real Zeek and EVE adapters and
// the hunt engine (EvaluateExternal), so routing, derived fields,
// correlations and the notice alert path are all in the proof.
func TestNetworkExtraFixtures(t *testing.T) {
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, p := range packs {
		for _, r := range p.Rules {
			for _, pre := range []string{"TD_ZEEK_", "TD_ZINTEL_", "TD_DS_", "TD_JA4_", "TD_EXP_"} {
				if strings.HasPrefix(r.ID, pre) {
					ids[r.ID] = true
				}
			}
		}
	}
	f, err := os.Open("../../testdata/upstream/threatdefence/network/extra.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	seen := map[string]int{}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var fx struct {
			Rule, Expect string
			Lines        []struct {
				Log string
				Doc map[string]any
			}
		}
		if err := json.Unmarshal(sc.Bytes(), &fx); err != nil {
			t.Fatal(err)
		}
		seen[fx.Rule+":"+fx.Expect]++
		dir := t.TempDir()
		byFile := map[string][]string{}
		for _, l := range fx.Lines {
			b, _ := json.Marshal(l.Doc)
			name := l.Log + ".log"
			if l.Log == "eve" {
				name = "eve.json"
			}
			byFile[name] = append(byFile[name], string(b))
		}
		var recs []endpoint.Record
		for name, lines := range byFile {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			format := endpoint.FormatZeek
			if name == "eve.json" {
				format = endpoint.FormatSuricata
			}
			res, err := endpoint.Load(p, format)
			if err != nil || len(res.Problems) > 0 || len(res.Records) != len(lines) {
				t.Fatalf("%s %s: load %v, %d records of %d, problems %v", fx.Rule, fx.Expect, err, len(res.Records), len(lines), res.Problems)
			}
			recs = append(recs, res.Records...)
		}
		got := ruleCount(EvaluateExternal(recs, packs, ExternalOptions{}).Findings)
		if (got[fx.Rule] > 0) != (fx.Expect == "match") {
			t.Errorf("%s %s: findings %v", fx.Rule, fx.Expect, got)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 22 {
		t.Errorf("%d extra network rules, want 22", len(ids))
	}
	for id := range ids {
		if seen[id+":match"] != 1 || seen[id+":nomatch"] != 1 {
			t.Errorf("%s: %d positive and %d negative fixtures", id, seen[id+":match"], seen[id+":nomatch"])
		}
	}
}
