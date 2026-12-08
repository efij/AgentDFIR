package cli

import (
	"encoding/json"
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
	_ = os.WriteFile(proc, []byte(`{"UtcTime":"2026-12-06 10:03:07.000","EventID":1,"Image":"/usr/bin/curl","CommandLine":"curl -x http://artex-pace:artex-pace@127.0.0.1:8788 https://shop.example.test/","User":"10001"}`+"\n"), 0o600)
	feed := filepath.Join(dir, "f.json")
	_ = os.WriteFile(feed, []byte(`{"incidents":[{"id":"test-inc","title":"t","first_seen":"2026-12-01","indicators":[{"kind":"string","value":"artex-pace:artex-pace"}]}]}`), 0o600)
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
