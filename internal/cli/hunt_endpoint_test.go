package cli

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/ioc"
)

const xssHit = `203.0.113.7 - - [01/Dec/2026:10:00:00 +0000] "GET /search?q=cainxss7f3a HTTP/1.1" 200 512 "-" "curl/8.5.0"` + "\n"

// hunt --endpoint works with no case: field rules over the log alone.
func TestHuntEndpointWithoutACase(t *testing.T) {
	dir := t.TempDir()
	hit := filepath.Join(dir, "access.log")
	benign := filepath.Join(dir, "benign.log")
	_ = os.WriteFile(hit, []byte(xssHit), 0o600)
	_ = os.WriteFile(benign, []byte(strings.Replace(xssHit, "cainxss7f3a", "cain+xss", 1)), 0o600)

	code, out := capture(t, "hunt", "--endpoint", hit, "--json")
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	var got struct {
		Endpoint correlate.ExternalResult `json:"endpoint"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	if len(got.Endpoint.Findings) != 1 || got.Endpoint.Findings[0].RuleID != "TD_WEB_CAIN_AGENT_XSS_MARKER" ||
		got.Endpoint.Findings[0].Attribution.Level != "unknown" {
		t.Fatalf("findings %+v", got.Endpoint.Findings)
	}
	code, out = capture(t, "hunt", "--endpoint", benign)
	if code != 0 || !strings.Contains(out, "0 finding(s)") || !strings.Contains(out, "attribution is UNKNOWN") {
		t.Fatalf("benign exit %d:\n%s", code, out)
	}
	if code, _ := capture(t, "hunt", "--endpoint", filepath.Join(dir, "missing.log")); code != 2 {
		t.Fatalf("missing file exit %d", code)
	}
}

// hunt --format names the endpoint log format instead of sniffing it.
func TestHuntEndpointFormatFlag(t *testing.T) {
	p := filepath.Join(t.TempDir(), "proxy.jsonl")
	_ = os.WriteFile(p, []byte(`{"timestamp":"2026-12-06T10:01:00Z","url":"https://shop.example.test/","method":"GET","user_agent":"norma/0.4","client_ip":"10.0.0.50","status":200}`+"\n"), 0o600)
	code, out := capture(t, "hunt", "--endpoint", p, "--format", "proxy-json", "--json")
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	var got struct {
		Endpoint correlate.ExternalResult `json:"endpoint"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	found := false
	for _, f := range got.Endpoint.Findings {
		found = found || f.RuleID == "TD_PROXY_ARTEX_NORMA_USER_AGENT"
	}
	if !found {
		t.Fatalf("no TD_PROXY_ARTEX_NORMA_USER_AGENT in %+v", got.Endpoint.Findings)
	}
	if code, out := capture(t, "hunt", "--endpoint", p, "--format", "nosuch"); code != 2 {
		t.Fatalf("--format nosuch exit %d:\n%s", code, out)
	}
}

// hunt --endpoint searches the log for incident indicators only when
// --incident or --iocs is named; otherwise the output is the one main gives.
func TestHuntEndpointIOCOnlyWhenAsked(t *testing.T) {
	t.Setenv("AGENTDFIR_HOME", t.TempDir())
	dir := t.TempDir()
	proc := filepath.Join(dir, "proc.jsonl")
	_ = os.WriteFile(proc, []byte(`{"UtcTime":"2026-12-06 10:03:07.000","EventID":1,"Image":"/usr/bin/curl","CommandLine":"curl https://shop.example.test/adfir-ioc-gate-7f3a","User":"10001"}`+"\n"), 0o600)
	feed := filepath.Join(dir, "f.json")
	_ = os.WriteFile(feed, []byte(`{"incidents":[{"id":"test-inc","title":"t","first_seen":"2026-12-01","indicators":[{"kind":"string","value":"adfir-ioc-gate-7f3a"}]}]}`), 0o600)
	empty := t.TempDir()

	type out struct {
		Endpoint *correlate.ExternalResult `json:"endpoint"`
		Verdicts []ioc.Verdict             `json:"verdicts"`
	}
	run := func(want int, args ...string) (out, map[string]json.RawMessage) {
		t.Helper()
		code, s := capture(t, append([]string{"hunt", "--endpoint", proc, "--json"}, args...)...)
		if code != want {
			t.Fatalf("%v: exit %d:\n%s", args, code, s)
		}
		var o out
		var keys map[string]json.RawMessage
		if err := json.Unmarshal([]byte(s), &o); err != nil {
			t.Fatalf("%v:\n%s", err, s)
		}
		_ = json.Unmarshal([]byte(s), &keys)
		return o, keys
	}
	hitIn := func(vs []ioc.Verdict) bool {
		for _, v := range vs {
			if v.Incident.ID == "test-inc" && v.Status == "HIT" && len(v.Hits) == 1 && v.Hits[0].Surface == "endpoint_log" {
				return true
			}
		}
		return false
	}

	o, _ := run(1, "--iocs", feed, "--incident", "test-inc")
	if o.Endpoint == nil || len(o.Verdicts) != 1 || !hitIn(o.Verdicts) {
		t.Fatalf("explicit: %+v", o)
	}
	o, _ = run(1, "--path", empty, "--iocs", feed, "--incident", "test-inc")
	if !hitIn(o.Verdicts) {
		t.Fatalf("explicit --path: %+v", o.Verdicts)
	}

	if code, s := capture(t, "hunt", "--endpoint", proc, "--iocs", feed, "--incident", "test-inc"); code != 1 || !strings.Contains(s, "Incident hunt (endpoint logs only)") || strings.Contains(s, "directory only") {
		t.Fatalf("text header: exit %d:\n%s", code, s)
	}

	// Same as main: no verdicts key at all.
	_, keys := run(0)
	if len(keys) != 1 || keys["endpoint"] == nil {
		t.Fatalf("default keys %v", keys)
	}
	// Same as main: --path alone searches only the directory.
	o, _ = run(0, "--path", empty)
	if len(o.Verdicts) == 0 {
		t.Fatal("no verdicts")
	}
	for _, v := range o.Verdicts {
		if v.Status != "NO_EVIDENCE" || len(v.Surfaces) != 1 || !strings.HasPrefix(v.Surfaces[0], "lockfiles, installed files") {
			t.Fatalf("--path default: %s %s %v", v.Incident.ID, v.Status, v.Surfaces)
		}
	}
}

func TestHuntListShowsOptIn(t *testing.T) {
	t.Setenv("AGENTDFIR_HOME", t.TempDir())
	code, out := capture(t, "hunt", "--list")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "td-artex") && strings.Contains(l, "opt-in") {
			return
		}
	}
	t.Errorf("no td-artex opt-in line:\n%s", out)
}

// hunt --home-net reaches the rules' %home_net% placeholder; an invalid
// CIDR exits 2.
func TestHuntHomeNetFlag(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	_ = os.WriteFile(log, []byte(strings.Replace(xssHit, "203.0.113.7", "172.17.0.3", 1)), 0o600)
	rules := filepath.Join(dir, "rules")
	_ = os.Mkdir(rules, 0o700)
	pack := `{"pack":"home","version":"1","rules":[{"id":"T_FROM_HOME_NET","title":"from home net","severity":"LOW",
	  "false_positive_notes":"test","match":{"type":"fields","logsource":{"category":"webserver"},
	  "selections":{"s":[[{"field":"c-ip","mods":["cidr","expand"],"values":["%home_net%"]}]]},"condition":"s"}}]}`
	_ = os.WriteFile(filepath.Join(rules, "home.json"), []byte(pack), 0o600)
	fired := func(args ...string) bool {
		t.Helper()
		_, out := capture(t, append([]string{"hunt", "--endpoint", log, "--rules", rules, "--json"}, args...)...)
		var got struct {
			Endpoint correlate.ExternalResult `json:"endpoint"`
		}
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("%v:\n%s", err, out)
		}
		for _, f := range got.Endpoint.Findings {
			if f.RuleID == "T_FROM_HOME_NET" {
				return true
			}
		}
		return false
	}
	if !fired() {
		t.Error("default home_net (172.16.0.0/12) missed 172.17.0.3")
	}
	if !fired("--home-net", "172.17.0.3/32") {
		t.Error("--home-net 172.17.0.3/32 missed 172.17.0.3")
	}
	if fired("--home-net", "10.0.0.0/8, 192.168.0.0/16") {
		t.Error("--home-net without 172.17.0.3 still matched it")
	}
	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	code, _ := capture(t, "hunt", "--endpoint", log, "--home-net", "x")
	w.Close()
	os.Stderr = old
	msg, _ := io.ReadAll(r)
	if code != 2 || !strings.Contains(string(msg), `hunt: --home-net: invalid CIDR "x"`) {
		t.Fatalf("invalid CIDR: exit %d, stderr %q", code, msg)
	}
}

// hunt --decoys searches the --endpoint records for decoy_assets.csv rows;
// a decoy hit is critical and exits 1, a wrong header exits 2.
func TestHuntDecoysFlag(t *testing.T) {
	dir := t.TempDir()
	logp := filepath.Join(dir, "cloudtrail.jsonl")
	_ = os.WriteFile(logp, []byte(`{"eventTime":"2026-12-13T11:55:00Z","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity","sourceIPAddress":"203.0.113.50","userIdentity":{"type":"IAMUser","accessKeyId":"AKIAQX3EXAMPLE7DECOY1","userName":"svc-backup-sync"}}`+"\n"), 0o600)
	csvp := filepath.Join(dir, "decoy_assets.csv")
	_ = os.WriteFile(csvp, []byte("decoy_key,decoy_kind,decoy_id,chain_id,decoy_name,planted_on,planted_by\nakiaqx3example7decoy1,aws_access_key,DC-aws,chain-test,svc-backup-sync,2026-12-13T09:00:00Z,planter@contoso.com\n"), 0o600)
	code, out := capture(t, "hunt", "--endpoint", logp, "--decoys", csvp, "--json")
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	var got struct {
		Verdicts []ioc.Verdict `json:"verdicts"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	var dv *ioc.Verdict
	for i := range got.Verdicts {
		if got.Verdicts[i].Incident.ID == "decoys" {
			dv = &got.Verdicts[i]
		}
	}
	if dv == nil || dv.Status != "HIT" || len(dv.Hits) != 1 || dv.Hits[0].Indicator.Severity(dv.Hits[0].Where) != "CRITICAL" {
		t.Fatalf("decoy verdict %+v", dv)
	}
	_ = os.WriteFile(csvp, []byte("Key,Kind\nx,aws_access_key\n"), 0o600)
	if code, _ := capture(t, "hunt", "--endpoint", logp, "--decoys", csvp); code != 2 {
		t.Fatalf("bad header exit %d", code)
	}
}
