package rulepack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// v5Logsources are the logsources the v5.8.0 packs and code knew, plus
// product-only and unknown forms that exercise the fallbacks.
var v5Logsources = []Logsource{
	{Category: "process_creation"}, {Product: "windows", Category: "process_creation"},
	{Product: "linux", Category: "process_creation"}, {Product: "macos", Category: "process_creation"},
	{Category: "file_event"}, {Product: "windows", Category: "file_event"},
	{Product: "linux", Category: "file_event"}, {Product: "macos", Category: "file_event"},
	{Category: "dns_query"}, {Product: "windows", Category: "registry_set"},
	{Category: "webserver"}, {Category: "proxy"}, {Product: "linux", Category: "webserver"},
	{Product: "aws", Service: "cloudtrail"}, {Product: "aws"}, {Product: "aws", Service: "s3"},
	{Product: "azure", Service: "signinlogs"}, {Product: "azure", Service: "auditlogs"},
	{Product: "azure", Service: "activitylogs"}, {Product: "azure"}, {Product: "azure", Category: "process_creation"},
	{Product: "okta", Service: "okta"}, {Product: "okta"},
	{Product: "windows"},
	{Category: "unknown_thing"},
}

// v5Sources are the adapter source names of v5.8.0 (grep Source: in
// internal/endpoint), each with the record kinds a rule can route on.
var v5Sources = []string{
	"auditd", "authlog", "azure-activity", "azure-storage", "bind", "bpftrace", "cloudtrail", "docker-events",
	"eslogger", "eventlog", "export", "falco", "gcp-audit", "gcs-usage", "github-audit", "gitlab-audit", "journald",
	"k8s-audit", "okta", "otlp", "pihole", "plaso", "podman-events", "powershell", "proxy-json", "s3-access",
	"security", "squid", "suricata", "sysmon", "system", "tetragon", "unbound", "unifiedlog", "wazuh-alert",
	"webaccess", "windows-dns", "yara", "zeek-dns", "zeek-http", "zeek-ssl",
}

func v5RoutingRecords() []endpoint.Record {
	var out []endpoint.Record
	for _, s := range v5Sources {
		for _, k := range []string{"process", "file", "dns", "registry", "network", "cloud", "auth"} {
			out = append(out, endpoint.Record{Source: s, Kind: k})
		}
	}
	linux := endpoint.Record{Source: "sysmon", Kind: "process", Raw: map[string][]string{"Channel": {"Linux-Sysmon/Operational"}}}
	return append(out, linux)
}

func routeKey(ls Logsource, rec endpoint.Record) string {
	os := ""
	if len(rec.Raw["Channel"]) > 0 {
		os = "/linux"
	}
	return ls.Product + "|" + ls.Category + "|" + ls.Service + " " + rec.Source + os + "/" + rec.Kind
}

// TestV5LogsourceRoutingUnchanged pins the v5.8.0 routing: every pair of
// a v5 logsource and a v5 adapter record that matched on main at 25eb82e
// (256 pairs; sorted routeKeys joined by "\n", hashed) matches the same
// way now. New sources and services may add pairs, never change these.
func TestV5LogsourceRoutingUnchanged(t *testing.T) {
	var got []string
	for _, ls := range v5Logsources {
		for _, rec := range v5RoutingRecords() {
			l := ls
			if LogsourceMatches(&l, rec) {
				got = append(got, routeKey(ls, rec))
			}
		}
	}
	sort.Strings(got)
	sum := sha256.Sum256([]byte(strings.Join(got, "\n")))
	if len(got) != 256 || hex.EncodeToString(sum[:]) != "3c623545350cad1a95ead4836d85430e35bee6bad32914e553b64e0241116cba" {
		t.Fatalf("v5 routing changed: %d pairs\n%s", len(got), strings.Join(got, "\n"))
	}
}

// TestLogsourceAzureServices: each new Azure service routes only the
// records of its own category, which the cloud adapter names as the
// record's source. The v5 services keep every Azure record (below).
func TestLogsourceAzureServices(t *testing.T) {
	cases := []struct {
		svc, src string
		want     bool
	}{
		{"keyvault", "azure-keyvault", true},
		{"keyvault", "azure-activity", false},
		{"keyvault", "azure-storage-log", false},
		{"storage", "azure-storage-log", true},
		{"storage", "azure-activity", false},
		{"storage", "azure-storage", false}, // classic $logs carries no Sigma field names
		{"storage", "azure-keyvault", false},
		{"applicationgateway", "azure-appgw", true},
		{"applicationgateway", "azure-frontdoor", false},
		{"frontdoor", "azure-frontdoor", true},
		{"frontdoor", "azure-activity", false},
	}
	for _, c := range cases {
		ls := Logsource{Product: "azure", Service: c.svc}
		if got := LogsourceMatches(&ls, endpoint.Record{Kind: "cloud", Source: c.src}); got != c.want {
			t.Errorf("azure/%s on %s = %v, want %v", c.svc, c.src, got, c.want)
		}
	}
	for _, src := range []string{"azure-appgw", "azure-frontdoor"} {
		web := Logsource{Category: "webserver"}
		if !LogsourceMatches(&web, endpoint.Record{Kind: "cloud", Source: src}) {
			t.Errorf("webserver rules must run on %s", src)
		}
	}
}

// TestV5AzureLogsourcesSeeEveryAzureRecord: on v5.8.0 every Azure
// diagnostic record was azure-activity, so {product: azure} and the
// signinlogs, auditlogs and activitylogs services matched all of them.
// Records of the categories that now have their own source, loaded
// through the real adapter, must still match every v5 Azure logsource.
func TestV5AzureLogsourcesSeeEveryAzureRecord(t *testing.T) {
	var b strings.Builder
	for _, c := range [][2]string{
		{"AuditEvent", "SecretGet"}, {"StorageRead", "GetBlob"}, {"StorageWrite", "PutBlob"}, {"StorageDelete", "DeleteBlob"},
		{"ApplicationGatewayAccessLog", "ApplicationGatewayAccess"}, {"FrontDoorAccessLog", "Microsoft.Cdn/Profiles/AccessLog/Write"},
		{"SignInLogs", "Sign-in activity"}, {"Administrative", "MICROSOFT.KEYVAULT/VAULTS/DELETE"},
	} {
		b.WriteString(`{"time":"2026-12-11T10:00:00Z","resourceId":"/SUBSCRIPTIONS/S/X","category":"` + c[0] + `","operationName":"` + c[1] + `"}` + "\n")
	}
	p := filepath.Join(t.TempDir(), "diag.json")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := endpoint.Load(p, endpoint.FormatCloud)
	if err != nil || len(res.Records) != 8 {
		t.Fatalf("load: %v, %d records, problems %v", err, len(res.Records), res.Problems)
	}
	for _, rec := range res.Records {
		for _, svc := range []string{"", "signinlogs", "auditlogs", "activitylogs"} {
			ls := Logsource{Product: "azure", Service: svc}
			if !LogsourceMatches(&ls, rec) {
				t.Errorf("v5 azure/%q no longer matches a %s record (%s)", svc, rec.Source, rec.Raw["category"])
			}
		}
	}
}

// TestEveryEmittedLogsourceRoutes: every logsource a fields rule of an
// embedded pack uses is reached by at least one upstream positive fixture
// event that a rule with that logsource matches. A logsource with no such
// event names a rule that can never be shown to fire.
func TestEveryEmittedLogsourceRoutes(t *testing.T) {
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	fires := map[Logsource]bool{}
	for _, p := range packs {
		for _, r := range p.Rules {
			if r.Match.Type != "fields" || r.Match.Logsource == nil {
				continue // a correlation over rules has no logsource of its own
			}
			f := filepath.Join(tdFixtures, strings.ToLower(strings.TrimPrefix(r.ID, "TD_"))+".jsonl")
			evs := positiveEvents(t, f)
			if r.Match.Logsource.Product == "yara" {
				// Upstream ships no YARA samples; the positive is the scanner's
				// match record (correlate/yara_pack_test.go builds the files).
				evs = []map[string][]string{{"rule": r.Match.Selections["selection"][0][0].Values}}
			}
			for _, ev := range evs {
				rec := tdRecord(r.Match.Logsource)
				if !LogsourceMatches(r.Match.Logsource, rec) {
					continue
				}
				for k, v := range ev {
					rec.SetRaw(k, v...)
				}
				if ok, _ := r.matchBase(rec, nil); ok {
					fires[*r.Match.Logsource] = true
				}
			}
		}
	}
	// Upstream ships no EVE events; alert rules are shown on AgentDFIR's
	// EVE alert fixture, loaded by the real adapter.
	// Native rules are shown on their generated EVE fixtures.
	var recs []endpoint.Record
	for _, f := range []string{tdSuricataAlerts, nativeFixtures} {
		eve, err := endpoint.Load(f, endpoint.FormatSuricata)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, eve.Records...)
	}
	recs = append(recs, extraFixtureRecords(t)...)
	// Native pcap rules are shown on their first generated stream.
	data, err := os.ReadFile(nativePcapFixtures)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(data), "\n")
	var s pcapStream
	if err := json.Unmarshal([]byte(first), &s); err != nil {
		t.Fatal(err)
	}
	pc, err := endpoint.Load(writeStreamPcap(t, t.TempDir(), 0, s), endpoint.FormatPcap)
	if err != nil {
		t.Fatal(err)
	}
	recs = append(recs, pc.Records...)
	recs = append(recs, siemFixtureRecords(t)...)
	for _, rec := range recs {
		for _, p := range packs {
			for _, r := range p.Rules {
				if r.Match.Logsource == nil {
					continue
				}
				ok, _ := r.MatchRecord(rec)
				if !ok && r.Match.Correlation != nil {
					ok, _ = r.matchBase(rec, nil) // an own-selection correlation counts these
				}
				if ok {
					fires[*r.Match.Logsource] = true
				}
			}
		}
	}
	for _, p := range packs {
		for _, r := range p.Rules {
			if r.Match.Type == "fields" && r.Match.Logsource != nil && !fires[*r.Match.Logsource] {
				t.Errorf("%s/%s: logsource %+v has no positive fixture that fires", p.Pack, r.ID, *r.Match.Logsource)
			}
		}
	}
}

// positiveEvents reads the expected-true events of an upstream fixture
// file as string fields; a missing file has none.
func positiveEvents(t *testing.T, path string) []map[string][]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string][]string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var c struct {
			Expected bool           `json:"expected"`
			Event    map[string]any `json:"event"`
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&c); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if !c.Expected {
			continue
		}
		ev := map[string][]string{}
		for k, v := range c.Event {
			vals := []any{v}
			if l, ok := v.([]any); ok {
				vals = l
			}
			for _, x := range vals {
				if s, err := pyStr(x); err == nil {
					ev[k] = append(ev[k], s)
				}
			}
		}
		out = append(out, ev)
	}
	return out
}

// TestZeekV6SourcesRouteNowhere: the Zeek logs read from v6 (conn, notice,
// kerberos, x509, files, ssh) reach no v5 logsource. zeek-files is kind
// file but a network sensor's view of a transfer, not a host file_event.
// Rules for them name their own routing (PR 4d-2).
func TestZeekV6SourcesRouteNowhere(t *testing.T) {
	kinds := map[string]string{"zeek-conn": "network", "zeek-notice": endpoint.KindExternalAlert, "zeek-kerberos": "auth",
		"zeek-x509": "network", "zeek-files": "file", "zeek-ssh": "network"}
	for src, k := range kinds {
		for _, ls := range v5Logsources {
			l, rec := ls, endpoint.Record{Source: src, Kind: k}
			if LogsourceMatches(&l, rec) {
				t.Errorf("routes: %s", routeKey(ls, rec))
			}
		}
	}
}

// TestLogsourceHostAndSaaSSources: the v6 host and SaaS adapters route
// through serviceSources and categorySources only. A Windows service is
// consulted only when the rule names one, so {product: windows} and its
// categories route exactly as in v5 (TestV5LogsourceRoutingUnchanged).
func TestLogsourceHostAndSaaSSources(t *testing.T) {
	cases := []struct {
		ls   Logsource
		rec  endpoint.Record
		want bool
	}{
		{Logsource{Product: "windows", Service: "security"}, endpoint.Record{Kind: "auth", Source: "security"}, true},
		{Logsource{Product: "windows", Service: "security"}, endpoint.Record{Kind: "file", Source: "security", FileOp: "read"}, true},
		{Logsource{Product: "windows", Service: "security"}, endpoint.Record{Kind: "process", Source: "sysmon"}, false},
		{Logsource{Product: "windows", Service: "sysmon"}, endpoint.Record{Kind: "process", Source: "sysmon"}, false},
		{Logsource{Product: "windows"}, endpoint.Record{Kind: "auth", Source: "security"}, false},
		{Logsource{Product: "windows", Category: "process_creation"}, endpoint.Record{Kind: "process", Source: "security"}, true},
		// A read is not a file_event (Sigma: file creation); v5 "open" records keep their routing.
		{Logsource{Category: "file_event"}, endpoint.Record{Kind: "file", Source: "security", FileOp: "read"}, false},
		{Logsource{Product: "linux", Category: "file_event"}, endpoint.Record{Kind: "file", Source: "auditd", FileOp: "read"}, false},
		{Logsource{Product: "linux", Category: "file_event"}, endpoint.Record{Kind: "file", Source: "bpftrace", FileOp: "open"}, true},
		{Logsource{Product: "m365", Service: "audit"}, endpoint.Record{Kind: "cloud", Source: "m365"}, true},
		{Logsource{Product: "m365"}, endpoint.Record{Kind: "cloud", Source: "m365"}, true},
		{Logsource{Product: "azure"}, endpoint.Record{Kind: "cloud", Source: "m365"}, false},
		{Logsource{Product: "osquery"}, endpoint.Record{Kind: "osquery", Source: "osquery"}, true},
		{Logsource{Product: "osquery"}, endpoint.Record{Kind: "process", Source: "export"}, false},
		{Logsource{Category: "webserver"}, endpoint.Record{Kind: "network", Source: "iis-w3c"}, true},
		{Logsource{Category: "proxy"}, endpoint.Record{Kind: "network", Source: "iis-w3c"}, false},
	}
	for _, c := range cases {
		l := c.ls
		if got := LogsourceMatches(&l, c.rec); got != c.want {
			t.Errorf("%+v on %s/%s/%s = %v, want %v", c.ls, c.rec.Source, c.rec.Kind, c.rec.FileOp, got, c.want)
		}
	}
}

func TestEngineSources(t *testing.T) {
	for _, c := range []struct {
		product string
		want    []string
	}{{"yara", []string{"yara", "yara-native"}}, {"suricata", []string{"suricata"}}, {"wazuh-alert", []string{"wazuh-alert"}}} {
		got := EngineSources(c.product)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.product, got, c.want)
		}
		for _, s := range got {
			if !IsEngineSource(c.product, s) {
				t.Errorf("IsEngineSource(%s, %s) false", c.product, s)
			}
		}
	}
	if IsEngineSource("suricata", "webaccess") || IsEngineSource("yara", "sysmon") {
		t.Error("a category or foreign source counted as the engine's")
	}
}

// extraFixtureRecords loads the Zeek and EVE lines of the extra network
// fixtures (Zeek ports, intel, datasets, JA4) through the real adapters.
func extraFixtureRecords(t *testing.T) []endpoint.Record {
	t.Helper()
	data, err := os.ReadFile("../../testdata/upstream/threatdefence/network/extra.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var recs []endpoint.Record
	for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var fx struct {
			Lines []struct {
				Log string
				Doc map[string]any
			}
		}
		if err := json.Unmarshal([]byte(line), &fx); err != nil {
			t.Fatal(err)
		}
		for j, l := range fx.Lines {
			b, _ := json.Marshal(l.Doc)
			name, format := l.Log+".log", endpoint.FormatZeek
			if l.Log == "eve" {
				name, format = "eve.json", endpoint.FormatSuricata
			}
			p := filepath.Join(t.TempDir(), fmt.Sprintf("%d-%d-%s", i, j, name))
			if err := os.WriteFile(p, append(b, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := endpoint.Load(p, format)
			if err != nil {
				t.Fatal(err)
			}
			recs = append(recs, res.Records...)
		}
	}
	return recs
}

// siemFixtureRecords loads every line of the SIEM port fixtures through its
// adapter, one file per fixture and format.
func siemFixtureRecords(t *testing.T) []endpoint.Record {
	t.Helper()
	data, err := os.ReadFile("../../testdata/upstream/threatdefence/siem/siem.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var recs []endpoint.Record
	for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var fx struct {
			Lines []struct {
				Fmt, File string
				Line      json.RawMessage
			}
		}
		if err := json.Unmarshal([]byte(line), &fx); err != nil {
			t.Fatal(err)
		}
		byFile, formats := map[string][]string{}, map[string]string{}
		for _, l := range fx.Lines {
			s := string(l.Line)
			var text string
			if json.Unmarshal(l.Line, &text) == nil {
				s = text
			}
			byFile[l.File] = append(byFile[l.File], s)
			formats[l.File] = l.Fmt
		}
		for name, lines := range byFile {
			p := filepath.Join(t.TempDir(), fmt.Sprintf("%d-%s", i, name))
			if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := endpoint.Load(p, endpoint.Format(formats[name]))
			if err != nil {
				t.Fatal(err)
			}
			recs = append(recs, res.Records...)
		}
	}
	return recs
}
