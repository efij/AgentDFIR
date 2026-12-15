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
	// The body ports (product pcap) have their own pcap streams: rulepack.TestNetworkPackPcapFixtures.
	checkFixtureFile(t, "../../testdata/upstream/threatdefence/network/extra.jsonl", 21, true, "TD_ZEEK_", "TD_ZINTEL_", "TD_DS_", "TD_JA4_", "TD_EXP_")
}

// TestHostPackFixtures: each osquery and WAF rule of threatdefence-host
// fires on its positive lines and not on its negative ones (osquery result
// logs and EVE through the real adapters; the pcap request body, which
// only the pcap reader produces, as a record).
func TestHostPackFixtures(t *testing.T) {
	checkFixtureFile(t, "../../testdata/upstream/threatdefence/host/fixtures.jsonl", 11, false, "TD_OSQ_", "TD_WAF_")
}

// checkFixtureFile runs every fixture of a generated file through
// EvaluateExternal and requires each rule with one of the prefixes to have
// exactly one positive and one negative fixture, want rules in all.
func checkFixtureFile(t *testing.T, path string, want int, skipPcap bool, prefixes ...string) {
	t.Helper()
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, p := range packs {
		for _, r := range p.Rules {
			if skipPcap && r.Match.Logsource != nil && r.Match.Logsource.Product == "pcap" {
				continue
			}
			for _, pre := range prefixes {
				if strings.HasPrefix(r.ID, pre) {
					ids[r.ID] = true
				}
			}
		}
	}
	f, err := os.Open(path)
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
		var recs []endpoint.Record
		for _, l := range fx.Lines {
			if l.Log == "raw" { // a record only an adapter outside these formats produces
				r := endpoint.Record{Source: l.Doc["source"].(string), Kind: l.Doc["kind"].(string)}
				for k, v := range l.Doc["raw"].(map[string]any) {
					r.SetRaw(k, v.(string))
				}
				recs = append(recs, r)
				continue
			}
			b, _ := json.Marshal(l.Doc)
			name := l.Log + ".log"
			switch l.Log {
			case "eve":
				name = "eve.json"
			case "osquery":
				name = "osqueryd.results.log"
			}
			byFile[name] = append(byFile[name], string(b))
		}
		for name, lines := range byFile {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			format := endpoint.FormatZeek
			switch name {
			case "eve.json":
				format = endpoint.FormatSuricata
			case "osqueryd.results.log":
				format = endpoint.FormatJSONL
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
	if len(ids) != want {
		t.Errorf("%d rules with prefixes %v, want %d", len(ids), prefixes, want)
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
