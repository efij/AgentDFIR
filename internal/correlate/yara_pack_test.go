package correlate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
	"github.com/efij/AgentDFIR/v5/internal/schema"
	"github.com/efij/AgentDFIR/v5/internal/yarasub"
)

// yaraOutputs writes the scanner output for matches of the named rules in
// every shape the yara adapter reads (yara.go): yr scan -o json, yr scan
// -o ndjson and the yara/yr text form. Each shape names its own file, so
// the three records of one rule are three distinct alerts.
func yaraOutputs(t *testing.T, rules []string) []string {
	t.Helper()
	dir := t.TempDir()
	type m = map[string]any
	var matches []m
	var ndjson, text []string
	for _, r := range rules {
		matches = append(matches, m{"rule": r, "file": "/case/json/" + r, "meta": m{"author": "ThreatDefence"},
			"strings": []m{{"identifier": "$a", "offset": 0, "match": "x"}}})
		b, _ := json.Marshal(m{"path": "/case/ndjson/" + r, "rules": []m{{"identifier": r, "namespace": "default"}}})
		ndjson = append(ndjson, string(b))
		text = append(text, r+" /case/text/"+r, "0x0:1:$a: x")
	}
	doc, _ := json.Marshal(m{"version": "1.0.0", "matches": matches})
	files := map[string]string{"yr.json": string(doc), "yr.ndjson": strings.Join(ndjson, "\n"), "yara.txt": strings.Join(text, "\n")}
	var paths []string
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

func loadYaraRecords(t *testing.T, paths []string) []endpoint.Record {
	t.Helper()
	var recs []endpoint.Record
	for _, p := range paths {
		res, err := endpoint.Load(p, endpoint.FormatYARA)
		// The one expected problem line is the no-timestamps note.
		if err != nil || res.Skipped > 0 || len(res.Problems) != 1 {
			t.Fatalf("%s: %v skipped %d %v", p, err, res.Skipped, res.Problems)
		}
		recs = append(recs, res.Records...)
	}
	return recs
}

func yaraPack(t *testing.T) ([]rulepack.Pack, rulepack.Pack) {
	t.Helper()
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range packs {
		if p.Pack == "threatdefence-yara" {
			return packs, p
		}
	}
	t.Fatal("threatdefence-yara not embedded")
	return nil, rulepack.Pack{}
}

func TestImportedYaraOutputNamesTDRule(t *testing.T) {
	packs, _ := yaraPack(t)
	res := EvaluateExternal(loadYaraRecords(t, yaraOutputs(t, []string{"Mitsu_Session_File"})), packs, ExternalOptions{})
	got := ruleCount(res.Findings)
	if got["TD_YARA_MITSU_SESSION_FILE"] != 3 || got["EXTERNAL_ALERT"] != 3 || len(res.Findings) != 6 {
		t.Fatalf("findings %v", got)
	}
	for _, f := range res.Findings {
		if f.RuleID != "TD_YARA_MITSU_SESSION_FILE" {
			continue
		}
		// Still the scanner's claim: a lead, never a native witness.
		if f.SourceKind != "external_alert" || f.ProofGrade != schema.ProofExternalUnverified || f.Status != schema.StateUnknown ||
			f.MitreATTACK != "T1552.001" || !strings.Contains(f.Description, "scanner claim") || len(f.EvidenceRefs) != 1 {
			t.Fatalf("TD_YARA finding %+v", f)
		}
	}
}

// One positive per rule in each output shape, and negatives that differ
// only in the rule name (case, a prefix) or in the source.
func TestYaraPackFixturePerRule(t *testing.T) {
	packs, yp := yaraPack(t)
	var names []string
	want := map[string]string{}
	for _, r := range yp.Rules {
		sel := r.Match.Selections["selection"]
		if r.Match.Logsource == nil || r.Match.Logsource.Product != "yara" || len(sel) != 1 || len(sel[0]) != 1 || len(sel[0][0].Values) != 1 {
			t.Fatalf("%s: not a single rule-name selection: %+v", r.ID, r.Match)
		}
		n := sel[0][0].Values[0]
		names = append(names, n)
		want[n] = r.ID
	}
	if len(names) != 211 {
		t.Fatalf("%d rules, want the 211 upstream YARA rules", len(names))
	}
	res := EvaluateExternal(loadYaraRecords(t, yaraOutputs(t, names)), packs, ExternalOptions{})
	got := ruleCount(res.Findings)
	for n, id := range want {
		if got[id] != 3 {
			t.Errorf("%s (%s): %d findings, want one per output shape", id, n, got[id])
		}
	}
	if got["EXTERNAL_ALERT"] != 3*211 || len(res.Findings) != 6*211 {
		t.Fatalf("%d findings, %d EXTERNAL_ALERT", len(res.Findings), got["EXTERNAL_ALERT"])
	}

	var neg []string
	for _, n := range names {
		neg = append(neg, strings.ToLower(n), "X"+n)
	}
	recs := loadYaraRecords(t, yaraOutputs(t, neg))
	for _, n := range names[:3] {
		// A native record that carries the field is not a scanner match.
		r := endpoint.Record{Kind: "process", Source: "sysmon", Ref: "sysmon:" + n}
		r.SetRaw("rule", n)
		recs = append(recs, r)
	}
	res = EvaluateExternal(recs, packs, ExternalOptions{})
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "TD_YARA_") {
			t.Fatalf("negative fired: %s on %v", f.RuleID, f.EvidenceRefs)
		}
	}
}

// Rules run over an imported alert only when their logsource product
// names the alert's engine: a Suricata alert keeps skipping the webserver
// rules its Source is routed to, as in v5.
func TestAlertRulesOnlyForTheirEngine(t *testing.T) {
	packs := []rulepack.Pack{{Rules: []rulepack.Rule{
		fieldsRule("T_WEB", "url", "/etc/passwd", rulepack.Logsource{Category: "webserver"}, nil),
		fieldsRule("T_YARA", "rule", "Evil", rulepack.Logsource{Product: "yara"}, nil),
	}}}
	sur := endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "suricata", Operation: "1", Ref: "eve.json:1"}
	sur.SetRaw("url", "/etc/passwd")
	yr := endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "yara", Operation: "Evil", Ref: "yara.txt:1"}
	yr.SetRaw("rule", "Evil")
	got := ruleCount(EvaluateExternal([]endpoint.Record{sur, yr}, packs, ExternalOptions{}).Findings)
	if got["T_WEB"] != 0 || got["T_YARA"] != 1 || got["EXTERNAL_ALERT"] != 2 {
		t.Fatalf("findings %v", got)
	}
}

// A rule counts as evaluated on an alert only when it really ran: a
// Suricata-alert-only input still lists the webserver rule its Source is
// routed to as not evaluated, as before alert rules existed.
func TestAlertRulesKeepCoverageHonest(t *testing.T) {
	packs := []rulepack.Pack{{Rules: []rulepack.Rule{
		fieldsRule("T_WEB", "url", "/etc/passwd", rulepack.Logsource{Category: "webserver"}, nil),
		fieldsRule("T_YARA", "rule", "Evil", rulepack.Logsource{Product: "yara"}, nil),
	}}}
	sur := endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "suricata", Operation: "1", Ref: "eve.json:1"}
	sur.SetRaw("url", "/etc/passwd")
	yr := endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "yara", Operation: "Evil", Ref: "yara.txt:1"}
	yr.SetRaw("rule", "Evil")
	for _, tc := range []struct {
		recs []endpoint.Record
		want string
	}{{[]endpoint.Record{sur}, "T_WEB,T_YARA"}, {[]endpoint.Record{sur, yr}, "T_WEB"}} {
		var missing []string
		for _, c := range EvaluateExternal(tc.recs, packs, ExternalOptions{}).Coverage {
			missing = append(missing, c.Rule)
		}
		if strings.Join(missing, ",") != tc.want {
			t.Fatalf("not evaluated %v, want %s", missing, tc.want)
		}
	}
}

// An alert rule uses EXTERNAL_ALERT's event identity: the same alert text
// delivered twice (two files) is one TD finding, as it is one EXTERNAL_ALERT.
func TestAlertRulesDedupLikeTheAlert(t *testing.T) {
	packs := []rulepack.Pack{{Rules: []rulepack.Rule{fieldsRule("T_YARA", "rule", "Evil", rulepack.Logsource{Product: "yara"}, nil)}}}
	a := endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "yara", Operation: "Evil", Ref: "a.txt:1", AlertSHA256: "abc"}
	a.SetRaw("rule", "Evil")
	b := endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "yara", Operation: "Evil", Ref: "b.txt:9", AlertSHA256: "abc"}
	b.SetRaw("rule", "Evil")
	b.SetRaw("file", "/elsewhere")
	got := ruleCount(EvaluateExternal([]endpoint.Record{a, b}, packs, ExternalOptions{}).Findings)
	if got["T_YARA"] != 1 || got["EXTERNAL_ALERT"] != 1 {
		t.Fatalf("findings %v", got)
	}
}

// An alert rule finding says what EXTERNAL_ALERT says about sealing: an
// alert read from outside the case is unsealed, and where its line is sealed.
func TestAlertRulesCarrySealNotes(t *testing.T) {
	packs := []rulepack.Pack{{Rules: []rulepack.Rule{fieldsRule("T_YARA", "rule", "Evil", rulepack.Logsource{Product: "yara"}, nil)}}}
	a := endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "yara", Operation: "Evil", Ref: "a.txt:1", Lineage: "l1"}
	a.SetRaw("rule", "Evil")
	td := func(opts ExternalOptions) schema.Finding {
		for _, f := range EvaluateExternal([]endpoint.Record{a}, packs, opts).Findings {
			if f.RuleID == "T_YARA" {
				return f
			}
		}
		t.Fatal("no T_YARA finding")
		return schema.Finding{}
	}
	f := td(ExternalOptions{Sealed: func(string) bool { return false }})
	if !strings.Contains(f.Description, "not sealed in the case (external, unsealed)") || !strings.Contains(f.Description, "The log line it fired on is not sealed in the case.") {
		t.Fatalf("unsealed notes missing: %q", f.Description)
	}
	f = td(ExternalOptions{Sealed: func(string) bool { return true }, Sources: map[string]string{"l1": "case/yara.txt"}})
	if strings.Contains(f.Description, "not sealed") || strings.Join(f.Related, "|") != "the line the alert fired on is sealed at case/yara.txt" {
		t.Fatalf("sealed notes: %q %v", f.Description, f.Related)
	}
}

// A match by AgentDFIR's own scanner (Source yara-native, endpoint.ScanTree)
// names the same TD_YARA rule as the imported match of that rule, says it
// came from bytes AgentDFIR read, and counts the yara rules as evaluated.
func TestNativeYaraMatchNamesSameTDRule(t *testing.T) {
	packs, yp := yaraPack(t)
	rs, err := yarasub.Parse("t.yar", []byte(`rule Mitsu_Session_File { strings: $a = "native-hit" condition: $a }`))
	if err != nil {
		t.Fatal(err)
	}
	lr, err := endpoint.ScanTree(fstest.MapFS{"s.json": {Data: []byte("native-hit")}}, ".", rs, endpoint.YaraLimits{})
	if err != nil || len(lr.Records) != 1 {
		t.Fatalf("scan: %v %+v", err, lr)
	}
	res := EvaluateExternal(lr.Records, packs, ExternalOptions{})
	got := ruleCount(res.Findings)
	if got["TD_YARA_MITSU_SESSION_FILE"] != 1 || got["EXTERNAL_ALERT"] != 1 {
		t.Fatalf("findings %v", got)
	}
	imported := ruleCount(EvaluateExternal(loadYaraRecords(t, yaraOutputs(t, []string{"Mitsu_Session_File"})), packs, ExternalOptions{}).Findings)
	if imported["TD_YARA_MITSU_SESSION_FILE"] == 0 {
		t.Fatalf("imported findings %v", imported)
	}
	for _, f := range res.Findings {
		if f.RuleID == "TD_YARA_MITSU_SESSION_FILE" && (!strings.Contains(f.Description, "AgentDFIR's YARA subset scanner") ||
			strings.Contains(f.Description, "imported alert") || f.SourceKind != "external_alert") {
			t.Fatalf("native TD_YARA finding %+v", f)
		}
	}
	for _, c := range res.Coverage {
		for _, r := range yp.Rules {
			if c.Rule == r.ID {
				t.Fatalf("%s listed as not evaluated on a yara-native input", c.Rule)
			}
		}
	}
}

// A scan that ran and matched nothing still evaluated its engine's rules:
// with Scanned naming yara-native, no TD_YARA rule is listed as not
// evaluated, while other rules keep their coverage entries.
func TestScannedSourceCountsAsEvaluated(t *testing.T) {
	packs := []rulepack.Pack{{Rules: []rulepack.Rule{
		fieldsRule("T_WEB", "url", "/etc/passwd", rulepack.Logsource{Category: "webserver"}, nil),
		fieldsRule("T_YARA", "rule", "Evil", rulepack.Logsource{Product: "yara"}, nil),
	}}}
	for _, tc := range []struct {
		scanned []string
		want    string
	}{{nil, "T_WEB,T_YARA"}, {[]string{"yara-native"}, "T_WEB"}} {
		var missing []string
		for _, c := range EvaluateExternal(nil, packs, ExternalOptions{Scanned: tc.scanned}).Coverage {
			missing = append(missing, c.Rule)
		}
		if strings.Join(missing, ",") != tc.want {
			t.Fatalf("scanned %v: not evaluated %v, want %s", tc.scanned, missing, tc.want)
		}
	}
}
