package rulepack

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

const nativeFixtures = "../../testdata/upstream/threatdefence/network/native-eve.jsonl"

func networkPack(t *testing.T) (tier1, native map[string]Rule) {
	t.Helper()
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	tier1, native = map[string]Rule{}, map[string]Rule{}
	for _, p := range packs {
		if p.Pack != "threatdefence-network" {
			continue
		}
		for _, r := range p.Rules {
			switch {
			case strings.HasSuffix(r.ID, "_NATIVE"):
				native[r.ID] = r
			case strings.HasPrefix(r.ID, "TD_SURI_"):
				tier1[r.ID] = r
			}
		}
	}
	return tier1, native
}

// TestNetworkPackFixtures: every TD_SURI_<sid>_NATIVE rule fires on its
// positive EVE event and not on its negative (one character of one matched
// value changed). The events, generated from each rule's own literals,
// go through the real EVE adapter. The same record from a pcap source
// matches the same way; as an imported alert it reaches no native rule.
func TestNetworkPackFixtures(t *testing.T) {
	tier1, native := networkPack(t)
	if len(tier1) != 952 || len(native) != 947 {
		t.Fatalf("network pack: %d Tier 1 and %d native rules, want 952 and 947", len(tier1), len(native))
	}
	data, err := os.ReadFile(nativeFixtures)
	if err != nil {
		t.Fatal(err)
	}
	eve := filepath.Join(t.TempDir(), "eve.json")
	if err := os.WriteFile(eve, data, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := endpoint.Load(eve, endpoint.FormatSuricata)
	if err != nil || len(res.Problems) > 0 {
		t.Fatalf("load: %v %v", err, res.Problems)
	}
	seen := map[string]int{}
	for _, rec := range res.Records {
		tag := rec.Raw["fixture"]
		if len(tag) != 1 {
			t.Fatalf("%s: no fixture tag", rec.Ref)
		}
		id, kind, _ := strings.Cut(tag[0], ":")
		r, ok := native[id]
		if !ok {
			t.Fatalf("%s: unknown rule %s", rec.Ref, id)
		}
		seen[tag[0]]++
		want := kind == "match"
		if got, _ := r.MatchRecord(rec); got != want {
			t.Errorf("%s %s: matched %v, want %v (Raw %v)", id, kind, got, want, rec.Raw)
		}
		pc := rec
		pc.Source = "pcap"
		if got, _ := r.MatchRecord(pc); got != want {
			t.Errorf("%s %s on a pcap record: matched %v, want %v", id, kind, got, want)
		}
		alert := rec
		alert.Kind = endpoint.KindExternalAlert
		if got, _ := r.MatchRecord(alert); got {
			t.Errorf("%s matched an imported alert record", id)
		}
	}
	for id, r := range native {
		if r.Match.Logsource.Product == "suricata" && (seen[id+":match"] != 1 || seen[id+":nomatch"] != 1) {
			t.Errorf("%s: %d positive and %d negative fixtures, want 1 and 1", id, seen[id+":match"], seen[id+":nomatch"])
		}
	}
}

// TestNetworkPackRejectsByLogsource (Review Focus 1): a Sysmon record and
// an imported Suricata alert run no condition of any native, Zeek port,
// intel, dataset or JA4 rule; the logsource rejects them before any value
// regex.
func TestNetworkPackRejectsByLogsource(t *testing.T) {
	_, native := networkPack(t)
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]Rule{}
	for _, p := range packs {
		if p.Pack == "threatdefence-network" {
			for _, r := range p.Rules {
				if !strings.HasPrefix(r.ID, "TD_SURI_") || strings.HasSuffix(r.ID, "_NATIVE") {
					all[r.ID] = r // every rule but the Tier 1 alert rules
				}
			}
		}
	}
	evals := 0
	evalHook = func() { evals++ }
	defer func() { evalHook = nil }()
	sysmon := endpoint.Record{Kind: "process", Source: "sysmon"}
	sysmon.SetRaw("Image", `C:\Windows\System32\curl.exe`)
	sysmon.SetRaw("CommandLine", "curl -A LuaN1aoAgent/1.0 http://10.0.0.5/")
	alert := endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "suricata", Operation: "3811801"}
	alert.SetRaw("alert.signature_id", "3811801")
	alert.SetRaw("http.http_user_agent", "LuaN1aoAgent/1.0")
	for _, rec := range []endpoint.Record{sysmon, alert} {
		for _, r := range all {
			// The ports on category webserver route by Source like every
			// TD_WEB rule; the engine never runs them on an alert
			// (correlate alertRules), so only the Sysmon record counts.
			if rec.Source == "suricata" && r.Match.Logsource.Category == "webserver" {
				continue
			}
			if ok, _ := r.MatchRecord(rec); ok {
				t.Errorf("%s matched a %s record", r.ID, rec.Source)
			}
		}
	}
	if evals != 0 {
		t.Fatalf("%d condProg.eval calls, want 0", evals)
	}
	// The hook counts: the same rule on an EVE http record evaluates.
	http := alert
	http.Kind = "network"
	if ok, _ := native["TD_SURI_3811801_NATIVE"].MatchRecord(http); !ok || evals == 0 {
		t.Fatalf("EVE http record: matched %v after %d evals", ok, evals)
	}
}

// TestSuricataBufferFields: the derived buffers an EVE record with
// dump-all-headers gives the native rules, in Suricata's formats.
func TestSuricataBufferFields(t *testing.T) {
	rec := endpoint.Record{Kind: "network", Source: "suricata"}
	rec.SetRaw("http.url", "//a//b?x=1")
	rec.SetRaw("cs-headers", "Host: h.test\nCookie: s=1\nAccept:  text/html \nX-A: 1\nx-a: 2")
	rec.SetRaw("http.response_headers.name", "Server", "Set-Cookie", "Location")
	rec.SetRaw("http.response_headers.value", "uvicorn", "luanniao_csrf=x", "/login")
	rec.SetRaw("dns.queries.rrname", "Example.test")
	want := map[string]string{
		"http.uri":                   "/a/b?x=1",
		"http.header":                "Host: h.test\r\nAccept: text/html\r\nX-A: 1, 2\r\n",
		"http.header_names":          "\r\nHost\r\nCookie\r\nAccept\r\nX-A\r\n\r\n",
		"http.cookie":                "s=1",
		"http.accept":                "text/html",
		"http.response_header":       "Server: uvicorn\r\nLocation: /login\r\n",
		"http.response_cookie":       "luanniao_csrf=x",
		"http.server":                "uvicorn",
		"http.location":              "/login",
		"dns.query":                  "Example.test",
		"http.response_header_names": "\r\nServer\r\nSet-Cookie\r\nLocation\r\n\r\n",
	}
	for f, w := range want {
		if got := derivedFields[f](rec); !slices.Equal(got, []string{w}) {
			t.Errorf("%s = %q, want %q", f, got, w)
		}
	}
	z := endpoint.Record{Source: "zeek-http"}
	z.SetRaw("resp_mime_types", "text/plain", "text/html")
	if got := derivedFields["resp_mime_types[0]"](z); !slices.Equal(got, []string{"text/plain"}) {
		t.Errorf("resp_mime_types[0] = %q", got)
	}
	for _, f := range []string{"http.content_type", "http.accept_lang", "http.response_content_type"} {
		if got := derivedFields[f](rec); got != nil {
			t.Errorf("%s = %q, want none", f, got)
		}
	}
	// A value lost to the Raw cap must not pair names with other values.
	short := endpoint.Record{}
	short.SetRaw("http.response_headers.name", "Server", "Location")
	short.SetRaw("http.response_headers.value", "uvicorn")
	short.SetRaw("http.redirect", "/r")
	if got := derivedFields["http.server"](short); got != nil {
		t.Errorf("misaligned headers gave %q", got)
	}
	if got := derivedFields["http.location"](short); !slices.Equal(got, []string{"/r"}) {
		t.Errorf("http.location fallback = %q", got)
	}
}

// TestLazyRuleHomeNet: --home-net resolves $HOME_NET in a lazy embedded
// rule; a rule without placeholders stays lazy.
func TestLazyRuleHomeNet(t *testing.T) {
	_, native := networkPack(t)
	ph := map[string][]string{"home_net": {"172.17.0.3/32"}}
	r, err := native["TD_SURI_3801101_NATIVE"].WithPlaceholders(ph) // dns $HOME_NET -> any
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"172.17.0.3": true, "10.0.0.5": false} {
		rec := endpoint.Record{Kind: "dns", Source: "suricata"}
		rec.SetRaw("src_ip", ip)
		rec.SetRaw("dns.rrname", "x.b8t.shop")
		if got, _ := r.MatchRecord(rec); got != want {
			t.Errorf("src %s: matched %v, want %v", ip, got, want)
		}
	}
	plain, err := native["TD_SURI_3811801_NATIVE"].WithPlaceholders(ph)
	if err != nil || plain.fprog != nil || plain.lazy == nil {
		t.Fatalf("rule without placeholders compiled: %v, %v", err, plain.fprog)
	}
}

// TestDerivedHeadersHostileSize: a record with thousands of distinct
// headers costs one linear pass per derived field per record. Before, the
// header block was quadratic and rebuilt per condition (5 such records
// took 24 s in a hunt). The pack is compiled here with a counting
// http.header, so the test proves one computation per record.
func TestDerivedHeadersHostileSize(t *testing.T) {
	calls, orig := 0, derivedFields["http.header"]
	derivedFields["http.header"] = func(r endpoint.Record) []string { calls++; return orig(r) }
	defer func() { derivedFields["http.header"] = orig }()
	data, err := EmbeddedBytes("threatdefence-network.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := parsePack(data, false)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 0; i < 5000; i++ { // about 50 KiB, inside the 64 KiB Raw cap
		fmt.Fprintf(&b, "X-H%d: v\n", i)
	}
	rec := endpoint.Record{Kind: "network", Source: "suricata"}
	rec.SetRaw("cs-headers", b.String())
	rec.SetRaw("http.url", "/")
	if rec.RawTruncated > 0 {
		t.Fatal("cs-headers did not fit in Raw")
	}
	start := time.Now()
	for n := 0; n < 5; n++ {
		var memo Memo
		for _, r := range p.Rules {
			r.MatchRecordMemo(rec, &memo)
		}
	}
	if calls != 5 {
		t.Fatalf("http.header computed %d times for 5 records, want 5", calls)
	}
	if d := time.Since(start); d > 3*time.Second && !raceEnabled {
		t.Fatalf("5 records with 5,000 headers took %v", d)
	}
	if got := orig(rec)[0]; !strings.HasPrefix(got, "X-H0: v\r\nX-H1: v\r\n") {
		t.Fatalf("header block starts %q", got[:20])
	}
}

// TestHostPackRejectsByLogsource: a Sysmon record runs no condition of the
// osquery or WAF rules (threatdefence-host); the logsource rejects it.
func TestHostPackRejectsByLogsource(t *testing.T) {
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	evals := 0
	evalHook = func() { evals++ }
	defer func() { evalHook = nil }()
	sysmon := endpoint.Record{Kind: "process", Source: "sysmon"}
	sysmon.SetRaw("Image", `C:\Windows\System32\curl.exe`)
	sysmon.SetRaw("filename", "artex-probe-1.txt")
	n := 0
	for _, p := range packs {
		if p.Pack != "threatdefence-host" {
			continue
		}
		for _, r := range p.Rules {
			n++
			if ok, _ := r.MatchRecord(sysmon); ok {
				t.Errorf("%s matched a Sysmon record", r.ID)
			}
		}
	}
	if n == 0 || evals != 0 {
		t.Fatalf("%d host rules, %d condProg.eval calls, want rules and 0 calls", n, evals)
	}
}
