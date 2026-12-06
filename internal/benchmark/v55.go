package benchmark

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/proof"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// The v5.5 suites: upstream pack conformance (the vendored ThreatDefence
// Sigma pack against its inventory, lockfile and upstream test events),
// transcript-free detection over adapter output, and the incident
// features (AutoFreeze holds, proof capsules, the impact ledger; kf.go).

// V55 holds the checks of the v5.5 suites, by suite.
type V55 struct {
	Upstream *UpstreamConformance `json:"upstream,omitempty"`
	External []Check              `json:"external"`
	KF       []Check              `json:"kf"`
	// ImpactEval is the impact ledger scored on generated synthetic cases.
	ImpactEval *proof.ImpactEval `json:"impact_eval,omitempty"`
}

// UpstreamConformance is the measured part of the upstream suite.
type UpstreamConformance struct {
	Pack string `json:"pack"`
	// Items is the inventory denominator: every upstream file at the
	// pinned commit; ByDisposition counts them, Sigma the Sigma rules and
	// correlations.
	Items         int            `json:"inventory_items"`
	ByDisposition map[string]int `json:"by_disposition"`
	Sigma         map[string]int `json:"sigma_by_disposition"`
	// Differential: vendored upstream test events through the pack.
	FixtureFiles    int     `json:"fixture_files"`
	FixtureEvents   int     `json:"fixture_events"`
	Agreements      int     `json:"agreements"`
	SupportedRules  int     `json:"supported_rules_with_events"`
	SupportedEvents int     `json:"supported_rule_events"`
	SupportedAgree  int     `json:"supported_rule_agreements"`
	Checks          []Check `json:"checks"`
}

func runV55Suites(r *Report, o Options, work string) {
	r.V55 = &V55{External: []Check{}, KF: []Check{}}
	logf(o, "upstream: ThreatDefence pack inventory, lockfile and differential")
	upstreamSuite(r, o)
	logf(o, "external: transcript-free detection over adapter output")
	externalSuite(r, filepath.Join(work, "suites", "external"))
	logf(o, "kf: AutoFreeze holds, proof capsules, impact ledger")
	kfSuite(r, o, filepath.Join(work, "suites", "kf"))
}

// ---------------------------------------------------------------- upstream

const tdPackName = "threatdefence-sigma"

type tdInventory struct {
	Counts struct {
		ByDisposition map[string]int `json:"by_disposition"`
		Sigma         struct {
			ByDisposition map[string]int `json:"by_disposition"`
		} `json:"sigma"`
	} `json:"counts"`
	Dispositions string `json:"dispositions"`
	Items        []struct {
		Path          string `json:"path"`
		Kind          string `json:"kind"`
		Disposition   string `json:"disposition"`
		RuleID        string `json:"rule_id"`
		FixtureEvents int    `json:"fixture_events"`
	} `json:"items"`
}

type tdLock struct {
	Commit  string            `json:"commit"`
	Outputs map[string]string `json:"outputs"`
	Files   []struct {
		Blob string `json:"blob"`
		Path string `json:"path"`
	} `json:"files"`
}

// upstreamSuite checks the vendored ThreatDefence pack: every upstream
// file has a disposition, the lockfile's digests match the generated
// files and the pack compiled into this binary, the vendored test events
// are the locked upstream blobs, and every test event of a rule in the
// pack gets upstream's expected verdict.
func upstreamSuite(r *Report, o Options) {
	const name = "upstream conformance"
	root := repoFinder(o.RepoRoot)
	if root == "" {
		r.Suites = append(r.Suites, Suite{Name: name, Label: SuiteLabel, Status: SuiteSkip, Reason: noCheckout})
		return
	}
	u := &UpstreamConformance{Pack: tdPackName, ByDisposition: map[string]int{}, Sigma: map[string]int{}, Checks: []Check{}}
	r.V55.Upstream = u
	add := func(c Check, ok bool) {
		r.record(name, &c, ok)
		u.Checks = append(u.Checks, c)
	}
	var inv tdInventory
	var lock tdLock
	for p, v := range map[string]any{"rules/upstream/inventory.json": &inv, "rules/upstream/threatdefence.lock.json": &lock} {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err == nil {
			err = json.Unmarshal(b, v)
		}
		if err != nil {
			add(Check{Name: "read " + p, Want: "readable JSON", Got: err.Error()}, false)
			r.Suites = append(r.Suites, verdict(name, "inventory or lockfile unreadable", u.Checks, true))
			return
		}
	}

	// Inventory: 100% disposition, and the header counts are the items'.
	valid := map[string]bool{}
	for _, d := range strings.Split(inv.Dispositions, "|") {
		valid[strings.TrimSpace(d)] = true
	}
	u.Items = len(inv.Items)
	var bad []string
	for _, it := range inv.Items {
		if !valid[it.Disposition] {
			bad = append(bad, it.Path)
			continue
		}
		u.ByDisposition[it.Disposition]++
		if strings.HasPrefix(it.Kind, "sigma") && it.Kind != "sigma-fixture" { // rules and correlations, as generate.py counts them
			u.Sigma[it.Disposition]++
		}
	}
	c := Check{Name: "inventory disposition", Want: "every upstream file has one of: " + inv.Dispositions,
		Got: fmt.Sprintf("%d/%d items", u.Items-len(bad), u.Items)}
	if len(bad) > 0 {
		c.Got += "; without: " + truncate(strings.Join(bad, ", "), 200)
	}
	add(c, u.Items > 0 && len(bad) == 0)
	c = Check{Name: "inventory counts", Want: "header counts equal the items' dispositions",
		Got: fmt.Sprintf("header %v, items %v", inv.Counts.ByDisposition, u.ByDisposition)}
	add(c, sameCounts(inv.Counts.ByDisposition, u.ByDisposition) && sameCounts(inv.Counts.Sigma.ByDisposition, u.Sigma))

	// Lockfile: generated files and the embedded pack bytes.
	var outs, mism []string
	for p := range lock.Outputs {
		outs = append(outs, p)
	}
	sort.Strings(outs)
	for _, p := range outs {
		if got, err := fileSHA256(filepath.Join(root, filepath.FromSlash(p))); err != nil || got != lock.Outputs[p] {
			mism = append(mism, p)
		}
	}
	add(Check{Name: "lockfile output digests", Want: "SHA-256 of each generated file equals the lockfile's",
		Got: fmt.Sprintf("%d/%d match%s", len(outs)-len(mism), len(outs), listSuffix(mism))}, len(outs) > 0 && len(mism) == 0)
	packs, srcs, err := rulepack.Embedded()
	var td *rulepack.Pack
	embSHA := "not embedded"
	for i := range srcs {
		if srcs[i].Pack == tdPackName {
			td, embSHA = &packs[i], srcs[i].SHA256
		}
	}
	if err != nil {
		embSHA = err.Error()
	}
	add(Check{Name: "embedded pack is the locked pack", Want: "sha256 " + lock.Outputs["rules/threatdefence-sigma.json"], Got: "sha256 " + embSHA},
		td != nil && embSHA == lock.Outputs["rules/threatdefence-sigma.json"])

	// Vendored test events are the upstream blobs the lockfile names.
	fixDir := filepath.Join(root, "testdata", "upstream", "threatdefence", "fixtures")
	blobs := map[string]string{}
	for _, f := range lock.Files {
		if strings.HasPrefix(f.Path, "tests/sigma/fixtures/") {
			blobs[strings.TrimPrefix(f.Path, "tests/sigma/fixtures/")] = f.Blob
		}
	}
	files, _ := filepath.Glob(filepath.Join(fixDir, "*.jsonl"))
	var off []string
	for _, f := range files {
		if b, err := os.ReadFile(f); err != nil || gitBlob(b) != blobs[filepath.Base(f)] {
			off = append(off, filepath.Base(f))
		}
	}
	add(Check{Name: "vendored test events", Want: fmt.Sprintf("%d files, each the locked upstream blob at %.7s", len(blobs), lock.Commit),
		Got: fmt.Sprintf("%d/%d files match%s", len(files)-len(off), len(files), listSuffix(off))}, len(files) > 0 && len(files) == len(blobs) && len(off) == 0)

	// Differential on the vendored test events.
	if td == nil {
		r.Suites = append(r.Suites, verdict(name, "threatdefence-sigma is not embedded in this binary", u.Checks, true))
		return
	}
	d, err := rulepack.DiffThreatDefence(*td, fixDir)
	if err != nil {
		add(Check{Name: "differential", Want: "fixtures readable", Got: err.Error()}, false)
		r.Suites = append(r.Suites, verdict(name, "differential could not run", u.Checks, true))
		return
	}
	u.FixtureFiles, u.FixtureEvents, u.Agreements = d.Files, d.Events, d.Agree
	var short []string
	for _, it := range inv.Items {
		if it.Kind != "sigma" || it.Disposition != "supported" || it.FixtureEvents == 0 {
			continue
		}
		got := d.Rules[it.RuleID]
		u.SupportedRules++
		u.SupportedEvents += got[0]
		u.SupportedAgree += got[1]
		if got[0] != it.FixtureEvents {
			short = append(short, fmt.Sprintf("%s: %d of %d events evaluated", it.RuleID, got[0], it.FixtureEvents))
		}
	}
	add(Check{Name: "differential, supported rules", Want: "every test event of a supported rule evaluated and agreeing with upstream",
		Got: fmt.Sprintf("%d/%d events agree on %d supported rules%s", u.SupportedAgree, u.SupportedEvents, u.SupportedRules, listSuffix(short))},
		u.SupportedRules > 0 && u.SupportedAgree == u.SupportedEvents && len(short) == 0)
	c = Check{Name: "differential, all rules in the pack", Want: "every test event agrees with upstream",
		Got: fmt.Sprintf("%d/%d events agree (%d fixture files, %d of them for rules not in the pack)", d.Agree, d.Events, d.Files, d.NotInPack)}
	if len(d.Disagreements) > 0 {
		c.Got += "; " + truncate(strings.Join(d.Disagreements, "; "), 200)
	}
	add(c, d.Events > 0 && d.Agree == d.Events)

	sum := fmt.Sprintf("%d upstream files, all dispositioned (supported %d, partial %d, partial:untested %d, unsupported %d, excluded %d); Sigma rules: supported %d, partial %d, untested %d, excluded %d; differential %d/%d events agree, %d/%d on %d supported rules",
		u.Items, u.ByDisposition["supported"], u.ByDisposition["partial"], u.ByDisposition["partial:untested"], u.ByDisposition["unsupported"], u.ByDisposition["excluded"],
		u.Sigma["supported"], u.Sigma["partial"], u.Sigma["partial:untested"], u.Sigma["excluded"],
		d.Agree, d.Events, u.SupportedAgree, u.SupportedEvents, u.SupportedRules)
	r.Suites = append(r.Suites, verdict(name, sum, u.Checks, false))
}

func sameCounts(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func listSuffix(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return "; off: " + truncate(strings.Join(l, ", "), 200)
}

// gitBlob is git's object ID of a blob: SHA-1 over "blob <len>\0" + data.
func gitBlob(b []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// ---------------------------------------------------------------- external

// adapterCase is a synthetic log for one adapter: an attack input whose
// trigger values come from the vendored upstream test events, and a
// benign twin that differs only in that value.
type adapterCase struct {
	name   string
	format endpoint.Format
	attack string
	benign string
	rule   string
}

const (
	extAccess = `203.0.113.7 - - [01/Dec/2026:10:00:%02d +0000] "GET /search?q=%s HTTP/1.1" 200 512 "-" "curl/8.5.0"` + "\n"
	extSysmon = `<Event><System><Provider Name="%s"/><EventID>1</EventID><TimeCreated SystemTime="2026-12-01T10:00:%02d.000Z"/><EventRecordID>%d</EventRecordID><Channel>%s</Channel><Computer>%s</Computer></System>` +
		`<EventData><Data Name="UtcTime">2026-12-01 10:00:%02d.000</Data><Data Name="ProcessId">%d</Data><Data Name="Image">%s</Data><Data Name="CommandLine">%s</Data></EventData></Event>` + "\n"
	extProxy = `{"timestamp":"2026-12-01T10:00:%02dZ","c-ip":"10.0.0.5","cs-method":"GET","c-uri":"https://%s/range/ABCDE","cs-host":"%s","c-useragent":"%s","sc-status":200}` + "\n"
	extZeek  = `{"ts":%d.5,"uid":"C%d","id.orig_h":"10.0.0.5","query":"%s","qtype_name":"A"}` + "\n"
	extZeekH = `{"ts":%d.5,"uid":"C%d","id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.10","id.resp_p":80,"method":"GET","host":"shop.example.test","uri":"/","user_agent":"%s","status_code":200}` + "\n"
	extEve   = `{"timestamp":"2026-12-01T10:00:%02d.000000+0000","flow_id":%d,"event_type":"%s","src_ip":"10.0.0.5","src_port":51000,"dest_ip":"203.0.113.10","dest_port":80,"proto":"TCP",%s,"host":"sensor-1"}` + "\n"
)

const extT0 = 1796119200 // 2026-12-01T10:00:00Z

const firefoxUA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"

func sysmonLines(win bool, sec0, n int, image, cmd string) string {
	prov, ch, host := "Linux-Sysmon", "Linux-Sysmon/Operational", "lin-1"
	if win {
		prov, ch, host = "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", "WS-1"
	}
	var b strings.Builder
	for i := 0; i < n; i++ {
		s := sec0 + i
		fmt.Fprintf(&b, extSysmon, prov, s, 100+s, ch, host, s, 4000+s, image, fmt.Sprintf(cmd, i))
	}
	return b.String()
}

// adapterCases are one attack input and its benign twin per adapter; all
// event times fall within one minute, so the closed input built from them
// arrives out of order inside the reorder window.
func adapterCases() []adapterCase {
	return []adapterCase{
		{"webaccess", endpoint.FormatWebAccess, fmt.Sprintf(extAccess, 1, "cainxss7f3a"), fmt.Sprintf(extAccess, 2, "cain+xss"), "TD_WEB_CAIN_AGENT_XSS_MARKER"},
		{"proxy-json", endpoint.FormatProxyJSON,
			fmt.Sprintf(extProxy, 3, "api.pwnedpasswords.com", "api.pwnedpasswords.com", "agentic-bug-hunter/breach_checker"),
			fmt.Sprintf(extProxy, 4, "api.pwnedpasswords.com", "api.pwnedpasswords.com", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"),
			"TD_PROXY_AGENTIC_BUG_HUNTER_USER_AGENTS"},
		{"zeek dns", endpoint.FormatZeek, fmt.Sprintf(extZeek, extT0+5, 1, "c2.lazyown.org"), fmt.Sprintf(extZeek, extT0+6, 2, "c2.lazyown.org.example.net"), "TD_DNS_QUERY_LAZYOWN_DNS_C2"},
		{"sysmon (Linux)", endpoint.FormatSysmon,
			sysmonLines(false, 7, 1, "/usr/bin/tmux", "tmux send-keys -t hacking_session echo 'CMDSTART1a2b3c4d' Enter%.0d"),
			sysmonLines(false, 8, 1, "/usr/bin/tmux", "tmux send-keys -t hacking_session sudo -l Enter%.0d"),
			"TD_PROC_CREATION_HACKINGBUDDYGPT_TMUX_SHELL_MARKERS"},
		// A correlation rule: ten remote tasklist runs on one host within ten minutes.
		{"sysmon (Windows), correlation", endpoint.FormatSysmon,
			sysmonLines(true, 10, 12, `C:\Windows\System32\tasklist.exe`, `tasklist.exe /s 10.0.0.%d`),
			sysmonLines(true, 30, 12, `C:\Windows\System32\tasklist.exe`, `tasklist.exe /fi "PID eq %d"`),
			"TD_REMOTE_TASKLIST_FANOUT"},
		{"suricata eve (external alert)", endpoint.FormatSuricata,
			fmt.Sprintf(extEve, 50, 1, "alert", `"alert":{"action":"allowed","gid":1,"signature_id":2100498,"rev":7,"signature":"GPL ATTACK_RESPONSE id check returned root","category":"Potentially Bad Traffic","severity":2}`),
			fmt.Sprintf(extEve, 51, 2, "dns", `"dns":{"type":"query","id":1,"rrname":"www.example.org","rrtype":"A","tx_id":0}`),
			"EXTERNAL_ALERT"},
		// A network sensor's http record reaches the proxy (and web) rules.
		{"zeek http", endpoint.FormatZeek,
			fmt.Sprintf(extZeekH, extT0+52, 3, "norma/0.4"), fmt.Sprintf(extZeekH, extT0+53, 4, firefoxUA),
			"TD_PROXY_ARTEX_NORMA_USER_AGENT"},
		{"suricata eve http", endpoint.FormatSuricata,
			fmt.Sprintf(extEve, 54, 5, "http", `"http":{"hostname":"shop.example.test","url":"/","http_user_agent":"norma/0.4","http_method":"GET","status":200}`),
			fmt.Sprintf(extEve, 55, 6, "http", `"http":{"hostname":"shop.example.test","url":"/","http_user_agent":"`+firefoxUA+`","http_method":"GET","status":200}`),
			"TD_PROXY_ARTEX_NORMA_USER_AGENT"},
	}
}

// externalSuite runs the packs' fields rules over adapter output with no
// transcript (correlate.EvaluateExternal, the path of analyze --endpoint
// and hunt --endpoint): each attack input raises its rule and its benign
// twin raises nothing. Then the offline batch and the live stream
// (monitor --record --tail --detect) must agree on the closed input made
// of all of them, fed out of order to the stream.
func externalSuite(r *Report, work string) {
	const name = "external"
	add := func(c Check, ok bool) {
		r.record(name, &c, ok)
		r.V55.External = append(r.V55.External, c)
	}
	packs, _, err := rulepack.Embedded()
	if err != nil || os.MkdirAll(work, 0o700) != nil {
		add(Check{Name: "embedded packs", Want: "loaded", Got: fmt.Sprint(err)}, false)
		r.Suites = append(r.Suites, verdict(name, "embedded packs did not load", r.V55.External, true))
		return
	}
	var closed []endpoint.Record
	pass := 0
	cases := adapterCases()
	for i, ac := range cases {
		var got [2]map[string]int
		var errs []string
		for j, body := range []string{ac.attack, ac.benign} {
			p := filepath.Join(work, fmt.Sprintf("a%d-%d.log", i, j))
			recs, err := loadAdapter(p, body, ac.format)
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			closed = append(closed, recs...)
			got[j] = ruleCounts(correlate.EvaluateExternal(recs, packs, correlate.ExternalOptions{}).Findings)
		}
		c := Check{Name: ac.name, Want: ac.rule + " on the attack input; nothing on the benign twin",
			Got: fmt.Sprintf("attack: %s; benign: %s", countText(got[0]), countText(got[1]))}
		if len(errs) > 0 {
			c.Got = strings.Join(errs, "; ")
		}
		ok := len(errs) == 0 && got[0][ac.rule] > 0 && len(got[1]) == 0
		if ok {
			pass++
		}
		add(c, ok)
	}

	// Batch and stream on the closed input. The stream sees the records in
	// file order, which is out of event-time order across files.
	batch := correlate.EvaluateExternal(closed, packs, correlate.ExternalOptions{})
	e := correlate.NewExternalEngine(packs, correlate.ExternalOptions{})
	recv := time.Date(2026, 12, 1, 10, 5, 0, 0, time.UTC)
	var stream []schema.Finding
	for _, rec := range closed {
		stream = append(stream, e.Feed(rec, recv)...)
	}
	stream = append(stream, e.Tick(recv.Add(2*time.Minute))...)
	stream = append(stream, e.Flush()...)
	a, b := findingKeys(batch.Findings), findingKeys(stream)
	c := Check{Name: "batch and stream agree", Want: "the same findings from the offline batch and the live stream, nothing late",
		Got: fmt.Sprintf("%d records: batch %d findings, stream %d findings, %d late", len(closed), len(a), len(b), e.Result().Late)}
	same := strings.Join(a, "\n") == strings.Join(b, "\n")
	if !same {
		c.Got += "; differ: batch " + truncate(strings.Join(a, " "), 150) + " / stream " + truncate(strings.Join(b, " "), 150)
	}
	add(c, same && len(a) > 0 && e.Result().Late == 0)
	sum := fmt.Sprintf("%d/%d adapters: attack input raises its rule, benign twin silent; batch and stream %s on %d records (%d findings)",
		pass, len(cases), map[bool]string{true: "agree", false: "differ"}[same], len(closed), len(a))
	r.Suites = append(r.Suites, verdict(name, sum, r.V55.External, false))
}

func loadAdapter(p, body string, f endpoint.Format) ([]endpoint.Record, error) {
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		return nil, err
	}
	res, err := endpoint.Load(p, f)
	if err != nil {
		return nil, err
	}
	if len(res.Records) == 0 {
		return nil, fmt.Errorf("%s: no records (%v)", f, res.Problems)
	}
	return res.Records, nil
}

func ruleCounts(fs []schema.Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.RuleID]++
	}
	return m
}

func countText(m map[string]int) string {
	if len(m) == 0 {
		return "no finding"
	}
	var out []string
	for k, v := range m {
		out = append(out, fmt.Sprintf("%s ×%d", k, v))
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// findingKeys identifies findings by rule, time and evidence, ignoring
// the related-findings links a batch adds after the fact.
func findingKeys(fs []schema.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.RuleID+"|"+f.Timestamp+"|"+strings.Join(f.EvidenceRefs, ","))
	}
	sort.Strings(out)
	return out
}
