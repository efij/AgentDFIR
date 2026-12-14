package ioc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

var kat = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

// huntOne parses one indicator and hunts it over the records.
func huntOne(t *testing.T, ind string, recs ...endpoint.Record) Verdict {
	t.Helper()
	incs, _, err := Parse([]byte(`{"incidents":[{"id":"k","title":"k","indicators":[`+ind+`]}]}`), "t")
	if err != nil {
		t.Fatal(err)
	}
	if len(incs[0].Indicators) != 1 {
		t.Fatalf("indicator %s not kept", ind)
	}
	return Hunt(incs, Inputs{Records: recs})[0]
}

func rec(raw map[string][]string, mod func(*endpoint.Record)) endpoint.Record {
	r := endpoint.Record{Time: kat, Kind: "process", Source: "sysmon", Ref: "r:1", Raw: raw}
	if mod != nil {
		mod(&r)
	}
	return r
}

func wantHits(t *testing.T, name string, v Verdict, n int) {
	t.Helper()
	if len(v.Hits) != n {
		t.Errorf("%s: %d hits, want %d (%s %+v)", name, len(v.Hits), n, v.Status, v.Hits)
	}
}

func TestIOCMD5MatchesSysmonHashes(t *testing.T) {
	ind := `{"kind":"md5","value":"D726A8B4886C636F76CA6D30EF6A6FF4"}`
	sysmon := rec(map[string][]string{"Hashes": {"SHA1=AA,MD5=D726A8B4886C636F76CA6D30EF6A6FF4,SHA256=BB,IMPHASH=CC"}}, nil)
	wantHits(t, "sysmon Hashes", huntOne(t, ind, sysmon), 1)
	zeek := rec(map[string][]string{"md5": {"d726a8b4886c636f76ca6d30ef6a6ff4"}}, func(r *endpoint.Record) { r.Kind, r.Source = "file", "zeek-files" })
	wantHits(t, "zeek files md5", huntOne(t, ind, zeek), 1)
	// The same hex in free text, or as another hash, is not a hit.
	text := rec(map[string][]string{"Hashes": {"SHA1=D726A8B4886C636F76CA6D30EF6A6FF4"}}, func(r *endpoint.Record) {
		r.Cmdline = "certutil -hashfile x MD5 d726a8b4886c636f76ca6d30ef6a6ff4"
	})
	wantHits(t, "free text", huntOne(t, ind, text), 0)
}

func TestIOCSHA256MatchesRecords(t *testing.T) {
	sum := "c1938a2903529c6fe7d86fc768bd953f9864ea14d7b0fe95a714669f64c896fc"
	ind := `{"kind":"sha256","value":"` + sum + `"}`
	sysmon := rec(map[string][]string{"Hashes": {"MD5=00,SHA256=" + sum}}, nil)
	wantHits(t, "sysmon Hashes", huntOne(t, ind, sysmon), 1)
	zeek := rec(map[string][]string{"sha256": {sum}}, func(r *endpoint.Record) { r.Source = "zeek-files" })
	wantHits(t, "zeek files sha256", huntOne(t, ind, zeek), 1)
	text := rec(nil, func(r *endpoint.Record) { r.Cmdline, r.Message = "sha256sum x # "+sum, sum })
	wantHits(t, "no free-text sha256 scan", huntOne(t, ind, text), 0)
}

func TestIOCPortIsContextOnly(t *testing.T) {
	// A pack may say high: a port is still only context.
	v := huntOne(t, `{"kind":"port","value":"8787","confidence":"high"}`, rec(nil, func(r *endpoint.Record) { r.Kind, r.DestPort = "network", 8787 }))
	if v.Status == "HIT" || len(v.Hits) != 0 || len(v.Context) != 1 || v.Context[0].Indicator.Confidence != "low" {
		t.Fatalf("port alone: %s hits %+v context %+v", v.Status, v.Hits, v.Context)
	}
	if f := Findings([]Verdict{v}); len(f) != 0 {
		t.Errorf("port alone made findings: %+v", f)
	}
	rng := `{"kind":"port","value":"28000-29999"}`
	if v := huntOne(t, rng, rec(nil, func(r *endpoint.Record) { r.DestPort = 28500 })); len(v.Context) != 1 {
		t.Errorf("range: %+v", v.Context)
	}
	for _, p := range []int{0, 27999, 30000} {
		if v := huntOne(t, rng, rec(nil, func(r *endpoint.Record) { r.DestPort = p })); len(v.Context) != 0 {
			t.Errorf("port %d in range context: %+v", p, v.Context)
		}
	}
}

func TestIOCFieldShortValueScoped(t *testing.T) {
	ua := `{"kind":"field","value":"go","fields":["c-useragent"]}`
	wantHits(t, "whole UA", huntOne(t, ua, rec(map[string][]string{"c-useragent": {"Go"}}, nil)), 1)
	wantHits(t, "command line", huntOne(t, ua, rec(nil, func(r *endpoint.Record) { r.Cmdline = "go build ./..." })), 0)
	wantHits(t, "other field", huntOne(t, ua, rec(map[string][]string{"cs-user-agent": {"go"}}, nil)), 0)
	wantHits(t, "longer UA", huntOne(t, ua, rec(map[string][]string{"c-useragent": {"Go-http-client/1.1"}}, nil)), 0)
	// A trailing / - or _ makes a prefix.
	pre := `{"kind":"field","value":"mergen/","fields":["c-useragent"]}`
	wantHits(t, "UA prefix", huntOne(t, pre, rec(map[string][]string{"c-useragent": {"mergen/beta/1.4.2/cli"}}, nil)), 1)
	// Command lines and URLs match whole tokens.
	cmd := `{"kind":"field","value":"art18-","fields":["cmdline"]}`
	wantHits(t, "token", huntOne(t, cmd, rec(nil, func(r *endpoint.Record) { r.Cmdline = "net user /domain # art18-3f2a" })), 1)
	wantHits(t, "glued", huntOne(t, cmd, rec(nil, func(r *endpoint.Record) { r.Cmdline = "echo part18-x" })), 0)
	ssti := `{"kind":"field","value":"191*193","fields":["url"]}`
	wantHits(t, "escaped URL", huntOne(t, ssti, rec(nil, func(r *endpoint.Record) { r.URL = "http://t.test/?q=%7B%7B191*193%7D%7D" })), 1)
	wantHits(t, "digits around", huntOne(t, ssti, rec(nil, func(r *endpoint.Record) { r.URL = "http://t.test/?q=9191*1930" })), 0)
	if _, _, err := Parse([]byte(`{"incidents":[{"id":"k","indicators":[{"kind":"field","value":"x"}]}]}`), "t"); err == nil {
		t.Error("field indicator without fields accepted")
	}
}

func TestIOCCIDR(t *testing.T) {
	ind := `{"kind":"cidr","value":"92.255.57.0/24"}`
	for _, c := range []struct {
		src, dst string
		n        int
	}{{"92.255.57.10", "", 1}, {"", "::ffff:92.255.57.3", 1}, {"92.255.57.9:51734", "", 1}, {"92.255.58.1", "10.0.0.1", 0}} {
		wantHits(t, c.src+c.dst, huntOne(t, ind, rec(nil, func(r *endpoint.Record) { r.SourceIP, r.DestIP = c.src, c.dst })), c.n)
	}
	if _, _, err := Parse([]byte(`{"incidents":[{"id":"k","indicators":[{"kind":"cidr","value":"92.255.57/24"}]}]}`), "t"); err == nil {
		t.Error("bad CIDR accepted")
	}
}

func TestIOCGlob(t *testing.T) {
	fsm := `{"kind":"glob","value":"*_FSM.jsonl"}`
	wantHits(t, "file name", huntOne(t, fsm, rec(nil, func(r *endpoint.Record) { r.FilePath = "/opt/AutoPT/src/result/gpt/x_CVE-1_gpt_FSM.jsonl" })), 1)
	cfg := `{"kind":"glob","value":"cfg*.txt"}`
	wantHits(t, "windows path", huntOne(t, cfg, rec(nil, func(r *endpoint.Record) { r.FilePath = `C:\inetpub\Uploads\CFG01.txt` })), 1)
	wantHits(t, "other name", huntOne(t, cfg, rec(nil, func(r *endpoint.Record) { r.FilePath = "/tmp/mycfg1.txt" })), 0)
	wantHits(t, "not a path field", huntOne(t, cfg, rec(nil, func(r *endpoint.Record) { r.Cmdline = "type cfg1.txt" })), 0)
	// hunt --path walks for it too.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a_FSM.jsonl"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	incs, _, _ := Parse([]byte(`{"incidents":[{"id":"k","indicators":[`+fsm+`]}]}`), "t")
	if v := Hunt(incs, Inputs{Path: dir})[0]; len(v.Hits) != 1 || v.Hits[0].Surface != "filesystem" {
		t.Errorf("walk: %+v", v.Hits)
	}
}

func TestIOCFavicon(t *testing.T) {
	ind := `{"kind":"favicon_mmh3","value":"-576220750"}`
	wantHits(t, "pcap favicon", huntOne(t, ind, rec(map[string][]string{"http.favicon_mmh3": {"-576220750"}}, func(r *endpoint.Record) { r.Source = "pcap" })), 1)
	wantHits(t, "number in text", huntOne(t, ind, rec(nil, func(r *endpoint.Record) { r.Cmdline = "echo -576220750" })), 0)
	for _, bad := range []string{"abc", "4294967296"} {
		incs, _, _ := Parse([]byte(`{"incidents":[{"id":"k","indicators":[{"kind":"favicon_mmh3","value":"`+bad+`"}]}]}`), "t")
		if len(incs[0].Indicators) != 0 {
			t.Errorf("favicon %q kept", bad)
		}
	}
}

// TestOptInPackKindsAllParse: every indicator the generator converts is kept
// by Parse.
func TestOptInPackKindsAllParse(t *testing.T) {
	b, err := os.ReadFile("../../rules/upstream/threatdefence-iocs.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw Pack
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	defer func(f func() time.Time) { now = f }(now)
	now = func() time.Time { return time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC) } // nothing stale
	incs, skipped, err := Parse(b, "optin")
	if err != nil || skipped != 0 {
		t.Fatalf("parse: skipped %d, err %v", skipped, err)
	}
	n, m := 0, 0
	for i := range incs {
		n += len(incs[i].Indicators)
		m += len(raw.Incidents[i].Indicators)
	}
	if n != m {
		t.Errorf("Parse kept %d of %d indicators", n, m)
	}
}
