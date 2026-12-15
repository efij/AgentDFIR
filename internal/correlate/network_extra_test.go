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
		if p.Pack != "threatdefence-network" { // the SIEM pack's Zeek ports have their own fixtures
			continue
		}
		for _, r := range p.Rules {
			if r.Match.Logsource != nil && r.Match.Logsource.Product == "pcap" {
				continue // the body ports: pcap streams, rulepack.TestNetworkPackPcapFixtures
			}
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
	if len(ids) != 21 {
		t.Errorf("%d extra network rules, want 21", len(ids))
	}
	for id := range ids {
		if seen[id+":match"] != 1 || seen[id+":nomatch"] != 1 {
			t.Errorf("%s: %d positive and %d negative fixtures", id, seen[id+":match"], seen[id+":nomatch"])
		}
	}
}

// TestStockBrowserUserAgentIsNoIntelHit (#122 review SF1): upstream rates
// stock browser user agents low ("context only"), so a Zeek http.log line
// with Chrome 143's user agent, listed in pentestcode.intel, gives no finding.
func TestStockBrowserUserAgentIsNoIntelHit(t *testing.T) {
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	line := `{"ts":"2026-12-13T10:00:00.000000Z","uid":"c","id.orig_h":"10.0.0.7","id.orig_p":50000,"id.resp_h":"203.0.113.20","id.resp_p":80,` +
		`"method":"GET","host":"example.test","uri":"/","status_code":200,` +
		`"user_agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"}`
	p := filepath.Join(t.TempDir(), "http.log")
	if err := os.WriteFile(p, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := endpoint.Load(p, endpoint.FormatZeek)
	if err != nil || len(res.Records) != 1 {
		t.Fatalf("load: %v %v", err, res.Problems)
	}
	if got := EvaluateExternal(res.Records, packs, ExternalOptions{}).Findings; len(got) != 0 {
		t.Fatalf("findings %v", ruleCount(got))
	}
}
