package endpoint

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const extDir = "testdata/external/"

func TestExternalSniff(t *testing.T) {
	for file, want := range map[string]Format{
		"webaccess.log": FormatWebAccess, "proxy.jsonl": FormatProxyJSON, "eve.json": FormatSuricata, "okta.json": FormatOkta,
		"wazuh-alerts.json": FormatWazuh, "yara.txt": FormatYARA, "yara-x.json": FormatYARA, "yara-x.ndjson": FormatYARA, "otlp.json": FormatOTLP,
	} {
		if got, err := Sniff(extDir + file); err != nil || got != want {
			t.Errorf("%s: sniffed %q (%v), want %q", file, got, err, want)
		}
	}
	// Existing formats keep their adapter.
	for name, c := range map[string]struct {
		body string
		want Format
	}{
		"squid native":       {"1698228000.123    180 10.0.0.5 TCP_MISS/200 411 GET http://example.com/x - HIER_DIRECT/93.184.216.34 text/html\n", FormatSquid},
		"squid common":       {`10.0.0.5 - dev [25/Oct/2026:10:00:00 +0000] "CONNECT example.com:443 HTTP/1.1" 200 5120 TCP_TUNNEL:HIER_DIRECT` + "\n", FormatSquid},
		"web with one probe": {strings.Repeat(`10.0.0.5 - - [25/Oct/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"`+"\n", 3) + `10.0.0.9 - - [25/Oct/2026:10:00:00 +0000] "GET http://other.test/ HTTP/1.1" 404 5 "-" "x"` + "\n", FormatWebAccess},
		"cloudtrail":         {`{"Records":[{"eventSource":"s3.amazonaws.com","eventName":"GetObject","eventTime":"2026-01-01T00:00:00Z"}]}`, FormatCloud},
		"falco":              {`{"time":"2026-01-01T00:00:00Z","rule":"r","priority":"Warning","output":"o","output_fields":{}}` + "\n", FormatFalco},
		"generic proxy url":  {`{"ts":"2026-01-01T00:00:00Z","url":"https://x.test/"}` + "\n", FormatJSONL},
		"csv":                {"time,exe,cmdline\n2026-01-01T00:00:00Z,/bin/sh,sh\n", FormatCSV},
		"auditd":             {"type=SYSCALL msg=audit(1788084007.123:101): pid=1\n", FormatAuditd},
	} {
		if got, err := Sniff(write(t, "f", c.body)); err != nil || got != c.want {
			t.Errorf("%s: sniffed %q (%v), want %q", name, got, err, c.want)
		}
	}
}

// A JSON line with url and a user-agent key and no process keys is a proxy
// export. The check runs last, so every format claimed today keeps its
// adapter.
func TestSniffProxyJSONNeedsURLAndUserAgent(t *testing.T) {
	audit := `{"timestamp":"2026-12-06T10:01:00Z","url":"https://shop.example.test/","method":"GET","user_agent":"norma/0.4","client_ip":"10.0.0.50","status":200}` + "\n"
	p := write(t, "proxy.jsonl", audit)
	if got, err := Sniff(p); err != nil || got != FormatProxyJSON {
		t.Fatalf("audit proxy.jsonl sniffed %q (%v), want proxy-json", got, err)
	}
	res, err := Load(p, FormatAuto)
	if err != nil || len(res.Records) != 1 {
		t.Fatalf("load: %v, problems %v", err, res)
	}
	if r := res.Records[0]; r.Raw["c-useragent"][0] != "norma/0.4" || r.Raw["cs-host"][0] != "shop.example.test" {
		t.Errorf("raw %v", r.Raw)
	}
	for name, c := range map[string]struct {
		body string
		want Format
	}{
		"url only":       {`{"ts":"2026-01-01T00:00:00Z","url":"https://x.test/"}`, FormatJSONL},
		"sysmon network": {`{"UtcTime":"2026-01-01 00:00:00.000","EventID":3,"Image":"/usr/bin/curl","url":"https://x/","user_agent":"curl/8"}`, FormatJSONL},
		"zeek http":      {`{"ts":1796551200.0,"uid":"C1","id.orig_h":"10.0.0.50","host":"shop.example.test","uri":"/","user_agent":"norma/0.4"}`, FormatZeek},
		"suricata http":  {`{"timestamp":"2026-12-06T10:00:00.000000+0000","event_type":"http","src_ip":"10.0.0.50","http":{"hostname":"shop.example.test","url":"/","http_user_agent":"norma/0.4"}}`, FormatSuricata},
		"github audit":   {`{"@timestamp":1792922400000,"action":"repo.create","actor":"dev","url":"https://github.com/acme/x","user_agent":"curl/8"}`, FormatGitAud},
	} {
		if got, err := Sniff(write(t, "f", c.body+"\n")); err != nil || got != c.want {
			t.Errorf("%s: sniffed %q (%v), want %q", name, got, err, c.want)
		}
	}
}

// Records, skips and problems per fixture: positive records plus the
// missing-field and malformed lines each fixture carries.
func TestExternalCounts(t *testing.T) {
	for file, c := range map[string]struct{ records, skipped int }{
		"webaccess.log":     {4, 1}, // line 5 is not an access-log line
		"proxy.jsonl":       {2, 2}, // no host/URL; truncated JSON
		"eve.json":          {6, 5}, // dns answer and tls without SNI counted; fileinfo unsupported; alert without sid; not JSON
		"okta.json":         {2, 1}, // no published time
		"wazuh-alerts.json": {2, 1}, // no rule.id
		"yara.txt":          {2, 0},
		"yara-x.json":       {1, 1}, // match without a rule name
		"yara-x.ndjson":     {1, 1}, // count-only output
		"otlp.json":         {2, 1}, // span without startTimeUnixNano
	} {
		res, err := Load(extDir+file, FormatAuto)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if len(res.Records) != c.records || res.Skipped != c.skipped {
			t.Errorf("%s: records=%d skipped=%d, want %d/%d; problems %q", file, len(res.Records), res.Skipped, c.records, c.skipped, res.Problems)
		}
		for _, r := range res.Records {
			if r.Source == "" || r.Ref == "" || r.Time.IsZero() || r.Time.Location() != time.UTC {
				t.Errorf("%s: record without source/ref/UTC time: %+v", file, r)
			}
			if !IsSighting(r) {
				t.Errorf("%s: %s record must be a sighting (never coverage)", file, r.Source)
			}
		}
	}
}

func TestWebAccessFieldTable(t *testing.T) {
	p := extDir + "webaccess.log"
	r := recordAt(t, p, FormatWebAccess, "webaccess.log:1")
	exactRaw(t, r, rawWant{
		"timestamp": {"25/Oct/2026:10:00:00 +0000"}, "c-ip": {"10.0.0.5"}, "cs-username": {"dev"}, "cs-method": {"GET"}, "cs-uri": {"/account?id=2"},
		"cs-uri-stem": {"/account"}, "cs-uri-query": {"id=2"}, "cs-version": {"HTTP/1.1"}, "sc-status": {"200"}, "sc-bytes": {"512"},
		"cs-referer": {"https://ref.example.test/"}, "cs-user-agent": {"agentic-bug-hunter/verifier"},
	})
	if r.Kind != "network" || r.SourceIP != "10.0.0.5" || r.Operation != "GET" || r.URL != "/account?id=2" || r.User != "dev" || r.DestHost != "" {
		t.Fatalf("normalized: %+v", r)
	}
	r = recordAt(t, p, FormatWebAccess, "webaccess.log:2") // common format, +0200 offset
	if !r.Time.Equal(time.Date(2026, 10, 25, 8, 0, 1, 0, time.UTC)) || r.Failed != "HTTP 401" || r.Raw["cs-user-agent"] != nil || r.Raw["cs-uri-query"] != nil {
		t.Fatalf("common format: %+v", r)
	}
	r = recordAt(t, p, FormatWebAccess, "webaccess.log:3") // vhost_combined, escaped quote, no referer
	exactRaw(t, r, rawWant{
		"timestamp": {"25/Oct/2026:10:00:02 +0000"}, "c-ip": {"10.0.0.7"}, "cs-host": {"www.example.test"}, "s-port": {"443"}, "cs-method": {"GET"},
		"cs-uri": {"/?_waftest=%24(id)"}, "cs-uri-stem": {"/"}, "cs-uri-query": {"_waftest=%24(id)"}, "cs-version": {"HTTP/1.1"},
		"sc-status": {"403"}, "sc-bytes": {"12"}, "cs-user-agent": {`curl/8.7.1 "quoted"`},
	})
	if r.DestHost != "www.example.test" || r.DestPort != 443 {
		t.Fatalf("vhost: %+v", r)
	}
	r = recordAt(t, p, FormatWebAccess, "webaccess.log:4") // TLS bytes on a plain port
	if r.Raw["request"][0] != "\x16\x03\x01" || r.Raw["cs-method"] != nil {
		t.Fatalf("raw request: %q", r.Raw)
	}
}

func TestProxyJSONFieldTable(t *testing.T) {
	p := extDir + "proxy.jsonl"
	exactRaw(t, recordAt(t, p, FormatProxyJSON, "proxy.jsonl:1"), rawWant{
		"timestamp": {"2026-10-25T10:00:00Z"}, "c-ip": {"10.0.0.5"}, "cs-method": {"GET"}, "c-uri": {"https://api.pwnedpasswords.test/range/ABCDE"},
		"cs-host": {"api.pwnedpasswords.test"}, "c-useragent": {"agentic-bug-hunter/breach_checker"}, "sc-status": {"200"},
	})
	r := recordAt(t, p, FormatProxyJSON, "proxy.jsonl:2") // ECS-style keys mapped through proxyAliases; WAF block
	exactRaw(t, r, rawWant{
		"c-uri": {"https://login.example.test/oauth/token"}, "cs-method": {"POST"}, "c-useragent": {"Mozilla/5.0 Bug-Bounty-Research"},
		"sc-status": {"403"}, "c-ip": {"10.0.0.6"}, "cs-host": {"login.example.test"},
		"@timestamp": {"2026-10-25T10:00:01Z"}, "source.ip": {"10.0.0.6"}, "http.request.method": {"POST"}, "http.response.status_code": {"403"},
		"url.full": {"https://login.example.test/oauth/token"}, "user_agent.original": {"Mozilla/5.0 Bug-Bounty-Research"}, "action": {"block"}, "rule_id": {"942100"},
	})
	if r.DestHost != "login.example.test" || r.Failed != "action block" || r.Source != "proxy-json" {
		t.Fatalf("normalized: %+v", r)
	}
}

func TestSuricataFieldTable(t *testing.T) {
	p := extDir + "eve.json"
	r := recordAt(t, p, FormatSuricata, "eve.json:1")
	exactRaw(t, r, rawWant{
		"timestamp": {"2026-10-25T10:00:00.123456+0000"}, "flow_id": {"1"}, "in_iface": {"eth0"}, "event_type": {"alert"}, "src_ip": {"10.0.0.5"},
		"src_port": {"51000"}, "dest_ip": {"203.0.113.10"}, "dest_port": {"80"}, "proto": {"TCP"}, "host": {"sensor-1"},
		"alert.action": {"allowed"}, "alert.gid": {"1"}, "alert.signature_id": {"2100498"}, "alert.rev": {"7"},
		"alert.signature": {"GPL ATTACK_RESPONSE id check returned root"}, "alert.category": {"Potentially Bad Traffic"}, "alert.severity": {"2"},
	})
	if !IsExternalAlert(r) || r.Operation != "2100498" || !strings.Contains(r.Detection, "third-party detection") || !r.Time.Equal(time.Date(2026, 10, 25, 10, 0, 0, 123456000, time.UTC)) {
		t.Fatalf("alert: %+v", r)
	}
	r = recordAt(t, p, FormatSuricata, "eve.json:2")
	if r.Kind != "dns" || r.DestHost != "collector.oast.example" || r.Raw["QueryName"][0] != "collector.oast.example" || r.Raw["dns.rrname"][0] != "Collector.OAST.example." {
		t.Fatalf("dns v2: %+v", r)
	}
	r = recordAt(t, p, FormatSuricata, "eve.json:4")
	if r.Raw["QueryName"][0] != "telemetry.strix.example" || r.Raw["dns.queries.rrname"][0] != "telemetry.strix.example" {
		t.Fatalf("dns v3: %q", r.Raw)
	}
	r = recordAt(t, p, FormatSuricata, "eve.json:5")
	if r.Kind != "network" || r.DestHost != "app.example.test" || r.URL != "/admin?x=1" || r.Failed != "HTTP 404" ||
		r.Raw["http.http_user_agent"][0] != "sqlmap/1.8" || r.Raw["http.hostname"][0] != "App.Example.test" {
		t.Fatalf("http: %+v", r)
	}
	if r := recordAt(t, p, FormatSuricata, "eve.json:6"); r.DestHost != "api.example.test" || r.Raw["tls.sni"][0] != "api.example.test" {
		t.Fatalf("tls: %+v", r)
	}
	if r := recordAt(t, p, FormatSuricata, "eve.json:8"); r.DestIP != "198.51.100.7" || r.DestPort != 4444 || r.Operation != "TCP" {
		t.Fatalf("flow: %+v", r)
	}
}

func TestOktaFieldTable(t *testing.T) {
	r := recordAt(t, extDir+"okta.json", FormatOkta, "okta.json record 2")
	exactRaw(t, r, rawWant{
		"uuid": {"5f6e1c2a-0000-4000-8000-000000000002"}, "published": {"2026-10-25T10:00:05.000Z"}, "eventType": {"application.user_membership.add"},
		"actor.id": {"00u1"}, "actor.type": {"User"}, "actor.alternateId": {"dev@example.test"},
		"client.userAgent.rawUserAgent": {"curl/8.7.1"}, "client.ipAddress": {"198.51.100.20"},
		"outcome.result": {"FAILURE"}, "outcome.reason": {"INSUFFICIENT_PERMISSIONS"},
		"target":    {"{'alternateId': 'Admin Console', 'id': '0oa1', 'type': 'AppInstance'}", "{'alternateId': 'ops@example.test', 'id': '00u2', 'type': 'User'}"},
		"target.id": {"0oa1", "00u2"}, "target.type": {"AppInstance", "User"}, "target.alternateId": {"Admin Console", "ops@example.test"},
	})
	if r.Kind != KindIdentity || r.Provider != "okta" || r.User != "dev@example.test" || r.SourceIP != "198.51.100.20" ||
		r.Failed != "FAILURE INSUFFICIENT_PERMISSIONS" || r.Resource != "Admin Console ops@example.test" || r.Operation != "application.user_membership.add" {
		t.Fatalf("normalized: %+v", r)
	}
	if r := recordAt(t, extDir+"okta.json", FormatOkta, "okta.json record 1"); r.Failed != "" || r.Raw["client.userAgent.rawUserAgent"][0] != "python-requests/2.32 artex" {
		t.Fatalf("success: %+v", r)
	}
}

func TestWazuhFieldTable(t *testing.T) {
	r := recordAt(t, extDir+"wazuh-alerts.json", FormatWazuh, "wazuh-alerts.json:1")
	exactRaw(t, r, rawWant{
		"timestamp": {"2026-10-25T10:00:00.123+0000"}, "id": {"1761386400.12345"}, "location": {"EventChannel"},
		"rule.level": {"12"}, "rule.description": {"Agentic recon tool executed"}, "rule.id": {"100200"}, "rule.mitre.id": {"T1595"},
		"rule.firedtimes": {"1"}, "rule.mail": {"false"}, "rule.groups": {"sysmon", "agentic", "recon"},
		"agent.id": {"001"}, "agent.name": {"win-01"}, "agent.ip": {"10.0.0.5"}, "manager.name": {"wazuh-manager"},
		"full_log": {"synthetic sysmon event 1 nmap -sV 10.0.0.0/24"}, "decoder.name": {"windows_eventchannel"},
		"data.win.system.eventID": {"1"}, "data.win.system.channel": {"Microsoft-Windows-Sysmon/Operational"},
		"data.win.eventdata.image": {`C:\Tools\nmap.exe`}, "data.win.eventdata.commandLine": {"nmap -sV 10.0.0.0/24"},
	})
	if !IsExternalAlert(r) || r.Source != "wazuh-alert" || r.Host != "win-01" || r.Operation != "100200" ||
		r.Detection != `wazuh rule 100200 level 12 "Agentic recon tool executed" (third-party detection)` ||
		!r.Time.Equal(time.Date(2026, 10, 25, 10, 0, 0, 123000000, time.UTC)) || r.Exe != "" || r.Cmdline != "" {
		t.Fatalf("normalized (an alert carries no host telemetry fields): %+v", r)
	}
}

func TestYARAFieldTable(t *testing.T) {
	r := recordAt(t, extDir+"yara.txt", FormatYARA, "yara.txt:1")
	exactRaw(t, r, rawWant{"rule": {"mcp_tool_poisoning"}, "file": {"/srv/agents/tools/server.py"}, "tags": {"agentic", "mcp"}, "strings": {"0x1a:$s1: <IMPORTANT>"}})
	if !IsExternalAlert(r) || r.FilePath != "/srv/agents/tools/server.py" || !strings.Contains(r.Detection, "scanner claim") {
		t.Fatalf("text: %+v", r)
	}
	exactRaw(t, recordAt(t, extDir+"yara.txt", FormatYARA, "yara.txt:3"), rawWant{
		"rule": {"artex_payload"}, "namespace": {"default"}, "file": {"./payloads/stage2.bin"}, "meta.author": {"ThreatDefence"}, "meta.score": {"80"},
		"strings": {`0x0:6:$mz: MZ\x90\x00`},
	})
	exactRaw(t, recordAt(t, extDir+"yara-x.json", FormatYARA, "yara-x.json record 1 match 1"), rawWant{
		"rule": {"artex_payload"}, "file": {"/srv/payloads/stage2.bin"}, "version": {"1.0.0"}, "meta.author": {"ThreatDefence"}, "meta.score": {"80"},
		"tags": {"agentic"}, "strings": {"{'identifier': '$mz', 'match': 'MZ', 'offset': 0}"}, "strings.identifier": {"$mz"}, "strings.offset": {"0"}, "strings.match": {"MZ"},
	})
	exactRaw(t, recordAt(t, extDir+"yara-x.ndjson", FormatYARA, "yara-x.ndjson:1 rule 1"), rawWant{
		"rule": {"mcp_tool_poisoning"}, "namespace": {"default"}, "file": {"/srv/agents/tools/server.py"}, "tags": {"mcp"},
	})
	// No timestamps in YARA output: the file's modification time, said so.
	when := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	p := write(t, "scan.txt", "r1 /x/y\n")
	if err := os.Chtimes(p, when, when); err != nil {
		t.Fatal(err)
	}
	res, err := Load(p, FormatYARA)
	if err != nil || len(res.Records) != 1 || !res.Records[0].Time.Equal(when) || !strings.Contains(strings.Join(res.Problems, " "), "no timestamps") {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestOTLPFieldTable(t *testing.T) {
	r := recordAt(t, extDir+"otlp.json", FormatOTLP, "otlp.json record 1 span 1")
	exactRaw(t, r, rawWant{
		"issuer": {"mcp-gateway"}, "tenant": {"tenant-a"},
		"traceId": {"5b8efff798038103d269b633813fc60c"}, "spanId": {"eee19b7ec3c1b174"}, "name": {"tools/call"}, "kind": {"2"},
		"startTimeUnixNano": {"1761386400123456789"}, "endTimeUnixNano": {"1761386400223456789"}, "status.code": {"1"},
		"scope.name": {"gateway.audit"}, "scope.version": {"1.2.0"},
		"gen_ai.tool.name": {"shell_exec"}, "enduser.id": {"dev@example.test"}, "rpc.args": {"curl", "https://oast.example/x"}, "retry": {"2"},
		"http.status_code":      {"200"},
		"resource.service.name": {"mcp-gateway"}, "resource.tenant.id": {"tenant-a"}, "resource.host.name": {"gw-01"},
	})
	if r.Kind != KindSpan || r.Operation != "tools/call" || r.Host != "gw-01" || r.User != "dev@example.test" ||
		!r.Time.Equal(time.Unix(0, 1761386400123456789).UTC()) {
		t.Fatalf("normalized: %+v", r)
	}
	if r := recordAt(t, extDir+"otlp.json", FormatOTLP, "otlp.json record 1 span 2"); r.Raw["parentSpanId"][0] != "eee19b7ec3c1b174" {
		t.Fatalf("child: %q", r.Raw)
	}
}

// Hostile input (review focus 1): a 10 MB line, invalid UTF-8, nesting
// past the Raw depth and past the JSON decoder's, and a huge array. Each
// costs its own line at most; the valid line after them still loads and
// Raw stays inside its caps.
func TestExternalHostileInput(t *testing.T) {
	deep := func(n int) string { return strings.Repeat(`{"a":`, n) + `"v"` + strings.Repeat("}", n) }
	huge := "[" + strings.TrimSuffix(strings.Repeat(`"vvvvvvvv",`, 300000), ",") + "]"
	tenMB := `"` + strings.Repeat("A", 10<<20) + `"`
	type jcase struct {
		format Format
		rec    func(extra string) string // one valid record carrying extra somewhere Raw reads
		keeps  int                       // records expected from: invalid UTF-8, depth 100, huge array, plain
	}
	cases := map[string]jcase{
		"wazuh": {FormatWazuh, func(x string) string {
			return `{"timestamp":"2026-10-25T10:00:00.000+0000","rule":{"id":"1","level":3},"agent":{"name":"a"},"manager":{"name":"m"},"decoder":{"name":"d"},"data":{"x":` + x + `}}`
		}, 4},
		"okta": {FormatOkta, func(x string) string {
			return `{"uuid":"u","published":"2026-10-25T10:00:00Z","eventType":"user.session.start","actor":{"x":` + x + `},"outcome":{"result":"SUCCESS"}}`
		}, 4},
		"suricata": {FormatSuricata, func(x string) string {
			return `{"timestamp":"2026-10-25T10:00:00+0000","event_type":"flow","src_ip":"10.0.0.5","dest_ip":"10.0.0.6","dest_port":1,"proto":"TCP","flow":{"x":` + x + `}}`
		}, 4},
		"proxy-json": {FormatProxyJSON, func(x string) string {
			return `{"timestamp":"2026-10-25T10:00:00Z","c-uri":"http://x.test/","x":` + x + `}`
		}, 4},
		"otlp": {FormatOTLP, func(x string) string {
			return `{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"t","spanId":"s","name":"n","startTimeUnixNano":"1761386400000000000","attributes":[{"key":"k","value":{"stringValue":"v"}}]}]}],"x":` + x + `}]}`
		}, 4},
		"generic jsonl": {FormatJSONL, func(x string) string {
			return `{"ts":"2026-10-25T10:00:00Z","exe":"/bin/sh","cmdline":"sh","x":` + x + `}`
		}, 4},
		"falco": {FormatFalco, func(x string) string {
			return `{"time":"2026-10-25T10:00:00Z","rule":"r","priority":"Warning","output":"o","output_fields":{"proc.cmdline":"sh","proc.exepath":"/bin/sh","evt.type":"execve"},"x":` + x + `}`
		}, 4},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			body := strings.Join([]string{
				c.rec(tenMB),                   // over maxLineBytes: skipped, never decoded
				c.rec("\"bad \xff\xfe utf8\""), // decoded with U+FFFD, kept
				c.rec(deep(100)),               // past maxRawDepth: kept, subtree counted in RawTruncated
				c.rec(deep(20000)),             // past encoding/json's nesting limit: skipped
				c.rec(huge),                    // 300k values: kept, Raw capped
				c.rec(`"plain"`),
			}, "\n") + "\n"
			res, err := Load(write(t, "hostile", body), c.format)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Records) != c.keeps || res.Skipped != 2 {
				t.Fatalf("records=%d skipped=%d, want %d/2; problems %q", len(res.Records), res.Skipped, c.keeps, res.Problems)
			}
			truncated := 0
			for _, r := range res.Records {
				if len(r.Raw) > MaxRawKeys || r.rawBytes > MaxRawBytes {
					t.Fatalf("Raw past its caps: %d keys %d bytes", len(r.Raw), r.rawBytes)
				}
				truncated += r.RawTruncated
			}
			if truncated == 0 && name != "otlp" { // OTLP reads only span fields, so the extra key never reaches Raw
				t.Fatalf("no truncation recorded for the deep and huge values")
			}
		})
	}
	// Deep OTLP attribute values are bounded the same way.
	kv := `{"stringValue":"v"}`
	for i := 0; i < 100; i++ {
		kv = `{"kvlistValue":{"values":[{"key":"a","value":` + kv + `}]}}`
	}
	otlp := `{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"t","spanId":"s","startTimeUnixNano":"1761386400000000000","attributes":[{"key":"k","value":` + kv + `}]}]}]}]}`
	res, err := Load(write(t, "deep-otlp", otlp+"\n"), FormatOTLP)
	if err != nil || len(res.Records) != 1 || res.Records[0].RawTruncated == 0 {
		t.Fatalf("deep otlp: %v %+v", err, res)
	}

	// Text formats: a 10 MB line and invalid UTF-8.
	for name, c := range map[string]struct {
		format Format
		line   func(extra string) string
	}{
		"webaccess": {FormatWebAccess, func(x string) string {
			return `10.0.0.5 - - [25/Oct/2026:10:00:00 +0000] "GET /` + x + ` HTTP/1.1" 200 5 "-" "ua` + x + `"`
		}},
		"yara text": {FormatYARA, func(x string) string { return "rule_" + fmt.Sprint(len(x)%7) + " /srv/" + x }},
		"squid": {FormatSquid, func(x string) string {
			return "1698228000.123    180 10.0.0.5 TCP_MISS/200 411 GET http://example.com/" + x + " - HIER_DIRECT/93.184.216.34 text/html"
		}},
	} {
		t.Run(name, func(t *testing.T) {
			body := c.line(strings.Repeat("A", 10<<20)) + "\n" + c.line("bad\xff\xfe") + "\n" + c.line("ok") + "\n"
			res, err := Load(write(t, "hostile.log", body), c.format)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Records) != 2 || res.Skipped != 1 {
				t.Fatalf("records=%d skipped=%d problems=%q", len(res.Records), res.Skipped, res.Problems)
			}
		})
	}
}

// A JSON Lines file whose first line is broken is still read line by
// line; a pretty-printed document with a one-line inner object is not.
func TestJSONLinesProbe(t *testing.T) {
	p := write(t, "w.json", `{"timestamp":`+"\n"+`{"timestamp":"2026-10-25T10:00:00.000+0000","rule":{"id":"1"},"agent":{},"manager":{},"decoder":{}}`+"\n")
	res, err := Load(p, FormatWazuh)
	if err != nil || len(res.Records) != 1 || res.Skipped != 1 {
		t.Fatalf("broken first line: %v %+v", err, res)
	}
	if jsonLinesProbe(extDir+"yara-x.json", nil) {
		t.Fatal("pretty-printed document read as JSON Lines")
	}
}

// A 64 MB line is read through and dropped, never buffered whole: what
// the load allocates is bounded by maxLineBytes (the partial line kept
// before the cap trips), not by the line, for line and JSON adapters.
func TestOversizedLineMemoryBound(t *testing.T) {
	line := strings.Repeat("A", 64<<20)
	for f, body := range map[Format]string{
		FormatWebAccess: line + "\n" + `10.0.0.5 - - [25/Oct/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"` + "\n",
		FormatWazuh:     `{"x":"` + line + `"}` + "\n" + `{"timestamp":"2026-10-25T10:00:00.000+0000","rule":{"id":"1"}}` + "\n",
	} {
		p := write(t, "big", body)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		res, err := Load(p, f)
		runtime.ReadMemStats(&after)
		if err != nil || len(res.Records) != 1 || res.Skipped != 1 {
			t.Fatalf("%s: %v %+v", f, err, res)
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 8*maxLineBytes {
			t.Fatalf("%s: loading a 64 MB line allocated %d bytes", f, alloc)
		}
	}
}

// FuzzExternalAdapters feeds arbitrary input to every external adapter
// (and auto-detection): none may panic, and AlertMeta must accept any
// record they produce. Run with a short -fuzzminimizetime (for example
// 2s): minimizing a multi-line seed otherwise takes the whole budget.
func FuzzExternalAdapters(f *testing.F) {
	seeds, _ := filepath.Glob(extDir + "*")
	for _, p := range seeds {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(string(b))
		}
	}
	f.Fuzz(func(t *testing.T, in string) {
		p := write(t, "x.log", in)
		for _, fm := range []Format{FormatAuto, FormatSuricata, FormatOkta, FormatWazuh, FormatYARA, FormatOTLP,
			FormatProxyJSON, FormatWebAccess, FormatExternalAlertV1} {
			lr, err := Load(p, fm)
			if err != nil {
				continue
			}
			for _, r := range lr.Records {
				_ = AlertMeta(r)
			}
		}
	})
}

// A proxy line timed by a key only the generic loader knew (unixTime) still
// loads: v5.5.0 read it as generic JSONL, so proxy-json must not drop it.
func TestProxyJSONFallsBackToGenericTimeKeys(t *testing.T) {
	p := write(t, "proxy.jsonl", `{"unixTime":1796551200,"url":"https://shop.example.test/a","user_agent":"norma/0.4"}`+"\n")
	if got, _ := Sniff(p); got != FormatProxyJSON {
		t.Fatalf("sniffed %q, want proxy-json", got)
	}
	res, err := Load(p, FormatAuto)
	if err != nil || len(res.Records) != 1 {
		t.Fatalf("load: %v, %+v", err, res)
	}
	if r := res.Records[0]; r.Time.Unix() != 1796551200 || r.DestHost != "shop.example.test" {
		t.Fatalf("record: %+v", r)
	}
}

// Lowercase process keys mark an EDR network event, which stays generic.
func TestSniffProxyJSONSkipsLowercaseProcessKeys(t *testing.T) {
	for _, k := range []string{"exe", "pid", "cmdline"} {
		p := write(t, k+".jsonl", `{"ts":"2026-12-06T10:00:00Z","url":"https://x.example.test/","user_agent":"curl/8","`+k+`":"1"}`+"\n")
		if got, _ := Sniff(p); got == FormatProxyJSON {
			t.Errorf("%s: process event sniffed as proxy-json", k)
		}
	}
}
