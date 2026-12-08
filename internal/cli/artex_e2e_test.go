package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/ioc"
)

// zhzyReviewBy is the review_by of the down.zhzy999.net indicators in the
// opt-in pack: past it they stop matching, so their assertions stop too.
var zhzyReviewBy = time.Date(2027, 5, 19, 0, 0, 0, 0, time.UTC)

// artexRow is one ARTEX inventory item and the hunt that must catch it.
// rules entries are RULE_ID@evidence_ref. hits are indicator values (as
// parsed, so URLs lose their scheme) that must be td-artex HITs, with an
// optional |surface; context values must be low-confidence context only.
type artexRow struct {
	name    string
	args    []string
	rules   []string
	noRules []string
	hits    []string
	dated   []string // hits whose indicator carries review_by
	context []string
	exit    int
}

// TestArtexInventoryEndToEnd runs the audit evidence through the CLI and
// checks every OSS inventory item of the ARTEX coverage audit fires.
func TestArtexInventoryEndToEnd(t *testing.T) {
	t.Setenv("AGENTDFIR_HOME", t.TempDir())
	ev := filepath.Join("..", "..", "testdata", "artex")
	p := func(name string) string { return filepath.Join(ev, name) }
	td := []string{"--incident", "td-artex"}

	rows := []artexRow{
		{name: "N1_N5_zeek_http", args: []string{"--endpoint", p("http.log")}, exit: 1,
			rules: []string{"TD_WEB_ARTEX_NORMA_USER_AGENT@http.log:1", "TD_PROXY_ARTEX_NORMA_USER_AGENT@http.log:1", "TD_WEB_ARTEX_PLACEHOLDER_PROBE_PATHS@http.log:1"}},
		{name: "N1_suricata_http", args: []string{"--endpoint", p("eve.json")}, exit: 1,
			rules: []string{"TD_PROXY_ARTEX_NORMA_USER_AGENT@eve.json:1"}},
		{name: "N1_N2_N3_proxy_json", args: []string{"--endpoint", p("proxy.jsonl")}, exit: 1,
			rules: []string{"TD_PROXY_ARTEX_NORMA_USER_AGENT@proxy.jsonl:1", "ARTEX_SOURCE_USER_AGENT_PROXY@proxy.jsonl:2",
				"ARTEX_SOURCE_USER_AGENT_PROXY@proxy.jsonl:3", "TD_PROXY_ARTEX_USER_AGENT@proxy.jsonl:7"},
			noRules: []string{"ARTEX_CONSOLE_API_PROXY"}},
		{name: "N2_N4_N5_H9_O1_O4_web", args: []string{"--endpoint", p("web_access.log")}, exit: 1,
			rules: []string{"TD_WEB_ARTEX_NORMA_USER_AGENT@web_access.log:1", "ARTEX_SOURCE_USER_AGENT_WEB@web_access.log:2",
				"TD_WEB_ARTEX_USER_AGENT@web_access.log:3", "TD_WEB_ARTEX_USER_AGENT@web_access.log:4",
				"TD_WEB_ARTEX_PLACEHOLDER_PROBE_PATHS@web_access.log:5", "TD_WEB_OAUTH_CALLBACK_PROBE@web_access.log:6",
				"TD_WEB_ARTEX_PROBE_HEADER@web_access.log:7", "SQLMAP_USER_AGENT_WEB@web_access.log:8",
				"ARTEX_SOURCE_USER_AGENT_WEB@web_access.log:9", "TD_WEB_ARTEX_USER_AGENT@web_access.log:10"}},
		{name: "N2_O4_O5_cloudtrail", args: []string{"--endpoint", p("cloudtrail.json")}, exit: 1,
			rules: []string{"TD_AWS_CLOUDTRAIL_ARTEX_USER_AGENT@cloudtrail.json record 1", "TD_AWS_CLOUDTRAIL_ARTEX_USER_AGENT@cloudtrail.json record 2",
				"TD_AWS_COGNITO_SIGNUP_ARTEX_ARTIFACTS@cloudtrail.json record 2", "ARTEX_ASSESSMENT_USER_AGENT_CLOUDTRAIL@cloudtrail.json record 3"}},
		{name: "H1_H2_H3_N10_N16_H9_O3_linux_proc", args: []string{"--endpoint", p("linux_proc.jsonl")}, exit: 1,
			rules: []string{"ARTEX_COMPONENT_PROCESS@linux_proc.jsonl:1", "ARTEX_COMPONENT_PROCESS@linux_proc.jsonl:2",
				"ARTEX_COMPONENT_PROCESS@linux_proc.jsonl:3", "ARTEX_COMPONENT_PROCESS@linux_proc.jsonl:4",
				"ARTEX_COMPONENT_PROCESS@linux_proc.jsonl:5", "OFFENSIVE_SCANNER_PROCESS@linux_proc.jsonl:6",
				"OFFENSIVE_SCANNER_PROCESS@linux_proc.jsonl:7", "ARTEX_COMPONENT_PROCESS@linux_proc.jsonl:8",
				"TD_PROC_CREATION_ARTEX_ARTIFACT_NAMES@linux_proc.jsonl:9", "ARTEX_COMPONENT_PROCESS@linux_proc.jsonl:10",
				"BRUTE_FORCE_TOOL_PROCESS@linux_proc.jsonl:11"}},
		{name: "H4_H5_O3_linux_file", args: []string{"--endpoint", p("linux_file.jsonl")}, exit: 1,
			rules: []string{"ARTEX_DATA_FILE_EVENT@linux_file.jsonl:1", "ARTEX_DATA_FILE_EVENT@linux_file.jsonl:2",
				"ARTEX_DATA_FILE_EVENT@linux_file.jsonl:3", "ARTEX_DATA_FILE_EVENT@linux_file.jsonl:4",
				"TD_FILE_EVENT_ARTEX_PROBE_ARTIFACTS@linux_file.jsonl:5", "TD_FILE_EVENT_ARTEX_JSP_WEBSHELL_NAMES@linux_file.jsonl:6"}},
		{name: "O3_win_proc", args: []string{"--endpoint", p("win_proc.jsonl")}, exit: 1,
			rules: []string{"TD_PROC_CREATION_ARTEX_ARTIFACT_NAMES@win_proc.jsonl:1", "TD_PROC_CREATION_WIN_FAKE_EDGE_UPDATE_TASK@win_proc.jsonl:1"}},
		{name: "O3_win_file", args: []string{"--endpoint", p("win_file.jsonl")}, exit: 1,
			rules: []string{"TD_FILE_EVENT_WIN_BLOODALCHEMY_FILES@win_file.jsonl:1"}},
		{name: "O4_proxy_w3c", args: []string{"--endpoint", p("proxy_w3c.jsonl")}, exit: 1,
			rules: []string{"TD_PROXY_ARTEX_NORMA_USER_AGENT@proxy_w3c.jsonl:1", "TD_PROXY_ARTEX_USER_AGENT@proxy_w3c.jsonl:7"}},
		{name: "O4_okta", args: []string{"--endpoint", p("okta.jsonl")}, exit: 1,
			rules: []string{"TD_OKTA_ARTEX_USER_AGENT@okta.jsonl:1"}},
		{name: "O4_azure", args: []string{"--endpoint", p("azure_signin.json")}, exit: 1,
			rules: []string{"TD_AZURE_SIGNIN_ARTEX_USER_AGENT@azure_signin.json record 1"}},
		{name: "O6_dns", args: []string{"--endpoint", p("named_query.log")}, exit: 1,
			rules: []string{"TD_DNS_QUERY_ARTEX_INFRASTRUCTURE@named_query.log:1", "TD_DNS_QUERY_ARTEX_TOOLKIT_PAYLOAD_HOSTS@named_query.log:3",
				"TD_DNS_QUERY_ARTEX_INFRASTRUCTURE@named_query.log:4"}},
		{name: "V1_scopeweaver", args: []string{"--endpoint", p("scopeweaver_web.log")}, exit: 1,
			rules: []string{"TD_WEB_ARTEX_USER_AGENT@scopeweaver_web.log:1"}},
		{name: "O2_header", args: []string{"--endpoint", p("eve_headers.json")}, exit: 1,
			rules: []string{"TD_WEB_ARTEX_PROBE_HEADER@eve_headers.json:1"}},
		{name: "N12_replay_header_ioc", args: append([]string{"--endpoint", p("eve_headers.json")}, td...), exit: 1,
			hits: []string{"X-ARTEX-Replay-Nonce|endpoint_log"}},
		{name: "H7_console_api", args: []string{"--endpoint", p("proxy_ingest.jsonl")}, exit: 1,
			rules: []string{"ARTEX_CONSOLE_API_PROXY@proxy_ingest.jsonl:1"}},
		{name: "N3_N10_N16_H6_O7_logs_ioc", args: append([]string{"--endpoint", p("proxy.jsonl"), "--endpoint", p("linux_proc.jsonl"), "--endpoint", p("docker_events.jsonl")}, td...), exit: 1,
			hits:  []string{"artex-update-check|endpoint_log", "artex-pace:artex-pace|endpoint_log", "__artex-exec-drop|endpoint_log", "tomicdd/artex|endpoint_log"},
			dated: []string{"down.zhzy999.net/sec.exe|endpoint_log"}},
		{name: "gap8_s3_keys", args: append([]string{"--endpoint", p("s3_access.log")}, td...), exit: 1,
			hits: []string{"artex/tasks/task-|endpoint_log"}},
		{name: "N9_mitm_ca_context", args: append([]string{"--endpoint", p("eve_tls.json")}, td...), exit: 0,
			context: []string{"CN=mitmproxy, O=mitmproxy"}},
		{name: "N11_keenable_context", args: append([]string{"--endpoint", p("proxy.jsonl")}, td...), exit: 1,
			context: []string{"api.keenable.ai"}},
		{name: "H8_gap7_path", args: append([]string{"--path", p("fakefs")}, td...), exit: 1,
			hits: []string{"artex-probe-|filesystem", "cl1217.jsp|filesystem", "harvest_static.py|filesystem"}},
	}
	checkTDIndicators(t, rows, []string{"down.zhzy999.net"}, "<<<UNTRUSTED_OUTPUT")

	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			out := huntJSON(t, r.exit, r.args...)
			checkRules(t, out.Endpoint, r.rules, r.noRules)
			if r.hits == nil && r.dated == nil && r.context == nil {
				return
			}
			v := tdVerdict(t, out.Verdicts)
			checkHits(t, v, r.hits, r.dated, r.context)
		})
	}

	t.Run("A1_N15_artex_transcript_case", func(t *testing.T) {
		pkg := filepath.Join(t.TempDir(), "artex.adfir")
		if code, s := capture(t, "collect", "--product", "artex", "--path", filepath.Join("..", "parsers", "claudejsonl", "testdata", "norma"), "--out", pkg, "--no-sign"); code != 0 {
			t.Fatalf("collect exit %d:\n%s", code, s)
		}
		code, s := capture(t, "analyze", pkg)
		if code != 3 || strings.Contains(s, "SESSION_TAMPERING") {
			t.Fatalf("analyze exit %d (want 3, no SESSION_TAMPERING):\n%s", code, s)
		}
		v := tdVerdict(t, huntJSON(t, 1, append([]string{pkg}, td...)...).Verdicts)
		checkHits(t, v, []string{"artex-pace:artex-pace|command"}, []string{"down.zhzy999.net|command"}, nil)
		if !hasHit(v.Mentions, "<<<UNTRUSTED_OUTPUT", "transcript") {
			t.Errorf("<<<UNTRUSTED_OUTPUT not a transcript mention: %+v", v.Mentions)
		}
	})

	pkg := filepath.Join(t.TempDir(), "sealed.adfir")
	if code, s := capture(t, "collect", "--external-log", p("linux_proc.jsonl"), "--out", pkg, "--no-sign"); code != 0 {
		t.Fatalf("collect --external-log exit %d:\n%s", code, s)
	}
	t.Run("gap2_sealed_log_ioc", func(t *testing.T) {
		v := tdVerdict(t, huntJSON(t, 1, append([]string{pkg}, td...)...).Verdicts)
		checkHits(t, v, []string{"artex-pace:artex-pace|endpoint_log"}, nil, nil)
	})
	t.Run("unchanged_endpoint_without_incident", func(t *testing.T) {
		code, s := capture(t, "hunt", "--endpoint", p("web_access.log"), "--json")
		if code != 1 { // field findings, no IOC verdicts
			t.Fatalf("exit %d, want 1:\n%s", code, s)
		}
		var keys map[string]json.RawMessage
		if err := json.Unmarshal([]byte(s), &keys); err != nil || keys["verdicts"] != nil {
			t.Fatalf("want no verdicts key (%v):\n%s", err, s)
		}
	})
	// Equality with the main binary's verdicts on this case is checked by hand
	// in the task report; here: logs are not searched and nothing is a HIT.
	t.Run("unchanged_sealed_without_incident", func(t *testing.T) {
		out := huntJSON(t, 0, pkg)
		if len(out.Verdicts) == 0 {
			t.Fatal("no verdicts: the embedded incidents must still be checked")
		}
		for _, v := range out.Verdicts {
			if v.Status != "NO_EVIDENCE" {
				t.Errorf("%s: %s", v.Incident.ID, v.Status)
			}
			for _, s := range v.Surfaces {
				if s == "endpoint and external log records" {
					t.Errorf("%s searched the sealed logs without --incident", v.Incident.ID)
				}
			}
		}
	})
}

type huntOut struct {
	Endpoint *correlate.ExternalResult `json:"endpoint"`
	Verdicts []ioc.Verdict             `json:"verdicts"`
}

func huntJSON(t *testing.T, want int, args ...string) huntOut {
	t.Helper()
	code, s := capture(t, append(append([]string{"hunt"}, args...), "--json")...)
	if code != want {
		t.Fatalf("hunt %v: exit %d, want %d:\n%s", args, code, want, s)
	}
	var o huntOut
	if err := json.Unmarshal([]byte(s), &o); err != nil {
		t.Fatalf("%v:\n%s", err, s)
	}
	return o
}

func checkRules(t *testing.T, ep *correlate.ExternalResult, want, absent []string) {
	t.Helper()
	if len(want) == 0 && len(absent) == 0 {
		return
	}
	if ep == nil {
		t.Fatal("no endpoint result")
	}
	got := map[string]bool{}
	for _, f := range ep.Findings {
		got[f.RuleID] = true
		for _, ref := range f.EvidenceRefs {
			got[f.RuleID+"@"+ref] = true
		}
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing %s", w)
		} else {
			t.Logf("fired %s", w)
		}
	}
	for _, a := range absent {
		if got[a] {
			t.Errorf("%s fired, want absent", a)
		}
	}
}

func tdVerdict(t *testing.T, vs []ioc.Verdict) ioc.Verdict {
	t.Helper()
	for _, v := range vs {
		if v.Incident.ID == "td-artex" {
			return v
		}
	}
	t.Fatalf("no td-artex verdict in %d verdict(s)", len(vs))
	return ioc.Verdict{}
}

func hasHit(hs []ioc.Hit, value, surface string) bool {
	for _, h := range hs {
		if h.Indicator.Value == value && (surface == "" || h.Surface == surface) {
			return true
		}
	}
	return false
}

func checkHits(t *testing.T, v ioc.Verdict, hits, dated, context []string) {
	t.Helper()
	if len(hits) > 0 && v.Status != "HIT" {
		t.Fatalf("td-artex %s (%s), want HIT", v.Status, v.Reason)
	}
	if time.Now().Before(zhzyReviewBy) {
		hits = append(hits, dated...)
	} else if len(dated) > 0 {
		t.Logf("past %s: not asserting %v", zhzyReviewBy.Format("2006-01-02"), dated)
	}
	for _, h := range hits {
		value, surface, _ := strings.Cut(h, "|")
		if !hasHit(v.Hits, value, surface) {
			t.Errorf("td-artex: no HIT %q on %q: %+v", value, surface, v.Hits)
		} else {
			t.Logf("HIT %s", h)
		}
	}
	for _, c := range context {
		if !hasHit(v.Context, c, "") || hasHit(v.Hits, c, "") {
			t.Errorf("td-artex: %q must be context only: hits %+v context %+v", c, v.Hits, v.Context)
		} else {
			t.Logf("context %s", c)
		}
	}
}

// checkTDIndicators fails with a clear message when a pack regeneration
// drops a hard-asserted indicator or gives it a review_by date.
func checkTDIndicators(t *testing.T, rows []artexRow, dated []string, extra ...string) {
	t.Helper()
	incs, err := ioc.ForSelection(nil, []string{"td-artex"})
	if err != nil || len(incs) != 1 {
		t.Fatalf("td-artex: %v (%d incidents)", err, len(incs))
	}
	reviewBy := map[string]string{}
	for _, ind := range incs[0].Indicators {
		reviewBy[ind.Value] = ind.ReviewBy
	}
	values := extra
	for _, r := range rows {
		for _, h := range append(r.hits, r.context...) {
			v, _, _ := strings.Cut(h, "|")
			values = append(values, v)
		}
	}
	for _, v := range values {
		rb, ok := reviewBy[v]
		if !ok || rb != "" {
			t.Fatalf("td-artex indicator %q: present=%v review_by=%q; this test hard-asserts it, so update the row", v, ok, rb)
		}
	}
	for _, r := range rows {
		dated = append(dated, r.dated...)
	}
	for _, h := range dated { // asserted only before zhzyReviewBy, so that date must match
		v, _, _ := strings.Cut(h, "|")
		if rb, ok := reviewBy[v]; !ok || rb != zhzyReviewBy.Format("2006-01-02") {
			t.Fatalf("td-artex dated indicator %q: present=%v review_by=%q, want %s", v, ok, rb, zhzyReviewBy.Format("2006-01-02"))
		}
	}
}
