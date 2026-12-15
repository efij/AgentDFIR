package rulepack

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// sel is one selection made of AND'ed conditions.
func sel(conds ...FieldCond) [][]FieldCond { return [][]FieldCond{conds} }

func fc(field string, mods []string, vals ...string) FieldCond {
	return FieldCond{Field: field, Mods: mods, Values: vals}
}

// procRule builds a validated process_creation rule.
func procRule(t *testing.T, sels map[string][][]FieldCond, cond string) Rule {
	t.Helper()
	p := Pack{Pack: "t", Version: "1", Rules: []Rule{{ID: "TD_T", Title: "t", Severity: "HIGH", FalsePositive: "n",
		Match: Match{Type: "fields", Logsource: &Logsource{Category: "process_creation"}, Selections: sels, Condition: cond}}}}
	if err := validatePack(&p); err != nil {
		t.Fatalf("validate: %v", err)
	}
	return p.Rules[0]
}

func proc(kv ...string) endpoint.Record {
	r := endpoint.Record{Kind: "process", Source: "sysmon"}
	for i := 0; i+1 < len(kv); i += 2 {
		r.SetRaw(kv[i], kv[i+1])
	}
	return r
}

func TestFieldsValueSemantics(t *testing.T) {
	cases := []struct {
		name string
		cond FieldCond
		val  string
		want bool
	}{
		{"plain is a whole-field match", fc("Image", nil, "/usr/bin/nmap"), "/usr/bin/nmap", true},
		{"plain is not a substring match", fc("Image", nil, "nmap"), "/usr/bin/nmap", false},
		{"plain ignores case", fc("Image", nil, "/USR/bin/NMAP"), "/usr/bin/nmap", true},
		{"star wildcard", fc("Image", nil, "*/nmap"), "/usr/bin/nmap", true},
		{"question wildcard", fc("Image", nil, "/usr/bin/nma?"), "/usr/bin/nmap", true},
		{"escaped star is literal", fc("Image", nil, `a\*b`), "a*b", true},
		{"escaped star does not glob", fc("Image", nil, `a\*b`), "axxb", false},
		{"escaped backslash", fc("Image", nil, `C:\\x`), `C:\x`, true},
		{"backslash before plain char stays literal", fc("Image", nil, `C:\Windows\cmd.exe`), `c:\windows\CMD.exe`, true},
		{"contains", fc("CommandLine", []string{"contains"}, "--target"), "nmap --target x", true},
		{"contains ignores case", fc("CommandLine", []string{"contains"}, "--TARGET"), "nmap --target x", true},
		{"startswith", fc("CommandLine", []string{"startswith"}, "nmap "), "nmap -sV", true},
		{"startswith anchors", fc("CommandLine", []string{"startswith"}, "map"), "nmap -sV", false},
		{"endswith", fc("Image", []string{"endswith"}, `\curl.exe`), `C:\bin\CURL.EXE`, true},
		{"contains keeps inner wildcards", fc("CommandLine", []string{"contains"}, "a*c"), "xx abbbc yy", true},
		{"re is a search", fc("CommandLine", []string{"re"}, `nx-[0-9a-f]{4}`), "/api/nx-beef/x", true},
		{"re is case-sensitive", fc("CommandLine", []string{"re"}, `nx-[0-9a-f]{4}`), "/api/NX-beef/x", false},
		{"windash slash form", fc("CommandLine", []string{"contains", "windash"}, " /s "), "tasklist /s host", true},
		{"windash dash form", fc("CommandLine", []string{"contains", "windash"}, " /s "), "tasklist -s host", true},
		{"windash en dash form", fc("CommandLine", []string{"contains", "windash"}, " /s "), "tasklist \u2013s host", true},
		{"windash leaves inner dashes", fc("CommandLine", []string{"windash"}, "a-b"), "a/b", false},
		{"num equal", fc("ResultType", []string{"num"}, "50126"), "50126", true},
		{"num compares as numbers", fc("ResultType", []string{"num"}, "50126"), "50126.0", true},
		{"num rejects non-numbers", fc("ResultType", []string{"num"}, "50126"), "x50126", false},
	}
	for _, c := range cases {
		r := procRule(t, map[string][][]FieldCond{"selection": sel(c.cond)}, "selection")
		got, _ := r.MatchRecord(proc(c.cond.Field, c.val))
		if got != c.want {
			t.Errorf("%s: %v on %q = %v, want %v", c.name, c.cond, c.val, got, c.want)
		}
	}
}

func TestFieldsListsAllMissingAndNull(t *testing.T) {
	anyOf := procRule(t, map[string][][]FieldCond{"s": sel(fc("CommandLine", []string{"contains"}, "aaa", "bbb"))}, "s")
	if ok, _ := anyOf.MatchRecord(proc("CommandLine", "x bbb")); !ok {
		t.Error("a value list is OR")
	}
	all := procRule(t, map[string][][]FieldCond{"s": sel(fc("CommandLine", []string{"contains", "all"}, "aaa", "bbb"))}, "s")
	if ok, _ := all.MatchRecord(proc("CommandLine", "x bbb")); ok {
		t.Error("|all needs every value")
	}
	if ok, _ := all.MatchRecord(proc("CommandLine", "bbb aaa")); !ok {
		t.Error("|all matches when every value is present")
	}
	// A multi-valued raw field matches when any element matches.
	multi := proc()
	multi.SetRaw("CommandLine", "nothing", "x aaa")
	if ok, _ := anyOf.MatchRecord(multi); !ok {
		t.Error("any element of a multi-valued field may match")
	}
	if ok, _ := anyOf.MatchRecord(proc("Image", "aaa")); ok {
		t.Error("a missing field never matches")
	}
	null := procRule(t, map[string][][]FieldCond{"s": sel(FieldCond{Field: "ParentImage", Null: true})}, "s")
	if ok, _ := null.MatchRecord(proc("Image", "x")); !ok {
		t.Error("null matches an absent field")
	}
	if ok, _ := null.MatchRecord(proc("ParentImage", "")); ok {
		t.Error("null does not match a present empty field")
	}
	notNull := procRule(t, map[string][][]FieldCond{"s": sel(FieldCond{Field: "ParentImage", Null: true})}, "not s")
	if ok, _ := notNull.MatchRecord(proc("ParentImage", "")); !ok {
		t.Error("not null matches a present field")
	}
}

func TestFieldsSelectionsAndConditions(t *testing.T) {
	// One selection holding two maps: OR across maps, AND inside a map.
	orOfMaps := [][]FieldCond{
		{fc("Image", []string{"endswith"}, "/nmap"), fc("CommandLine", []string{"contains"}, "-sV")},
		{fc("Image", []string{"endswith"}, "/masscan")},
	}
	r := procRule(t, map[string][][]FieldCond{"selection": orOfMaps}, "selection")
	for _, c := range []struct {
		img, cmd string
		want     bool
	}{{"/usr/bin/nmap", "nmap -sV", true}, {"/usr/bin/nmap", "nmap", false}, {"/bin/masscan", "", true}} {
		if got, _ := r.MatchRecord(proc("Image", c.img, "CommandLine", c.cmd)); got != c.want {
			t.Errorf("list of maps %q %q = %v", c.img, c.cmd, got)
		}
	}

	sels := map[string][][]FieldCond{
		"selection_a": sel(fc("A", nil, "1")),
		"selection_b": sel(fc("B", nil, "1")),
		"filter_x":    sel(fc("X", nil, "1")),
		"_hidden":     sel(fc("H", nil, "1")),
	}
	rec := func(kv ...string) endpoint.Record { return proc(kv...) }
	conds := []struct {
		cond string
		rec  endpoint.Record
		want bool
	}{
		{"selection_a and not filter_x", rec("A", "1"), true},
		{"selection_a and not filter_x", rec("A", "1", "X", "1"), false},
		{"1 of selection_*", rec("B", "1"), true},
		{"all of selection_*", rec("B", "1"), false},
		{"all of selection_*", rec("A", "1", "B", "1"), true},
		{"1 of them", rec("X", "1"), true},
		{"1 of them", rec("H", "1"), false}, // them skips names starting with _
		{"all of them", rec("A", "1", "B", "1", "X", "1"), true},
		{"(selection_a or selection_b) and filter_x", rec("B", "1", "X", "1"), true},
		{"selection_a or selection_b and filter_x", rec("A", "1"), true}, // and binds tighter
		{"not (selection_a or selection_b)", rec("X", "1"), true},
		{"1 of selection_* and not 1 of filter_*", rec("A", "1", "X", "1"), false},
	}
	for _, c := range conds {
		r := procRule(t, sels, c.cond)
		if got, _ := r.MatchRecord(c.rec); got != c.want {
			t.Errorf("%q on %v = %v, want %v", c.cond, c.rec.Raw, got, c.want)
		}
	}
	r = procRule(t, sels, "selection_a or selection_b")
	if ok, names := r.MatchRecord(rec("A", "1", "B", "1")); !ok || strings.Join(names, ",") != "selection_a,selection_b" {
		t.Errorf("matched selections = %v", names)
	}
}

func TestFieldsLogsourceGating(t *testing.T) {
	r := procRule(t, map[string][][]FieldCond{"s": sel(fc("Image", nil, "x"))}, "s")
	ok, _ := r.MatchRecord(endpoint.Record{Kind: "file", Source: "sysmon", Raw: map[string][]string{"Image": {"x"}}})
	if ok {
		t.Error("process_creation rule ran on a file record")
	}
	cases := []struct {
		ls   Logsource
		rec  endpoint.Record
		want bool
	}{
		{Logsource{Category: "process_creation"}, endpoint.Record{Kind: "process", Source: "auditd"}, true},
		{Logsource{Product: "linux", Category: "process_creation"}, endpoint.Record{Kind: "process", Source: "auditd"}, true},
		{Logsource{Product: "windows", Category: "process_creation"}, endpoint.Record{Kind: "process", Source: "auditd"}, false},
		{Logsource{Product: "macos", Category: "file_event"}, endpoint.Record{Kind: "file", Source: "eslogger"}, true},
		{Logsource{Category: "dns_query"}, endpoint.Record{Kind: "dns", Source: "zeek-dns"}, true},
		{Logsource{Category: "webserver"}, endpoint.Record{Kind: "network", Source: "webaccess"}, true},
		{Logsource{Category: "webserver"}, endpoint.Record{Kind: "network", Source: "squid"}, false},
		{Logsource{Category: "proxy"}, endpoint.Record{Kind: "network", Source: "proxy-json"}, true},
		{Logsource{Product: "aws", Service: "cloudtrail"}, endpoint.Record{Kind: "cloud", Source: "cloudtrail"}, true},
		{Logsource{Product: "aws", Service: "cloudtrail"}, endpoint.Record{Kind: "cloud", Source: "azure-activity"}, false},
		{Logsource{Product: "okta", Service: "okta"}, endpoint.Record{Source: "okta"}, true},
		{Logsource{Product: "windows", Category: "registry_set"}, endpoint.Record{Kind: "registry", Source: "sysmon"}, true},
		{Logsource{Category: "unknown_thing"}, endpoint.Record{Kind: "process", Source: "sysmon"}, false},
		// Sysmon routes by OS: Linux Sysmon names itself in Channel and Provider.
		{Logsource{Product: "windows", Category: "process_creation"}, endpoint.Record{Kind: "process", Source: "sysmon"}, true},
		{Logsource{Product: "linux", Category: "process_creation"}, endpoint.Record{Kind: "process", Source: "sysmon"}, false},
		{Logsource{Product: "linux", Category: "process_creation"}, endpoint.Record{Kind: "process", Source: "sysmon", Raw: map[string][]string{"Channel": {"Linux-Sysmon/Operational"}}}, true},
		{Logsource{Product: "linux", Category: "process_creation"}, endpoint.Record{Kind: "process", Source: "sysmon", Raw: map[string][]string{"Provider_Name": {"Linux-Sysmon"}}}, true},
		{Logsource{Product: "windows", Category: "process_creation"}, endpoint.Record{Kind: "process", Source: "sysmon", Raw: map[string][]string{"Channel": {"Linux-Sysmon/Operational"}}}, false},
		{Logsource{Category: "process_creation"}, endpoint.Record{Kind: "process", Source: "sysmon", Raw: map[string][]string{"Channel": {"Linux-Sysmon/Operational"}}}, true},
	}
	for _, c := range cases {
		ls := c.ls
		if got := LogsourceMatches(&ls, c.rec); got != c.want {
			t.Errorf("%+v on %s/%s = %v", c.ls, c.rec.Source, c.rec.Kind, got)
		}
	}
	if LogsourceMatches(nil, endpoint.Record{Kind: "process", Source: "sysmon"}) {
		t.Error("nil logsource must not match")
	}
}

func TestFieldsValidation(t *testing.T) {
	long := strings.Repeat("a", maxRegexLen+1)
	bad := map[string]Match{
		"unknown modifier":     {Selections: map[string][][]FieldCond{"s": sel(fc("A", []string{"base64"}, "x"))}, Condition: "s"},
		"regex too long":       {Selections: map[string][][]FieldCond{"s": sel(fc("A", []string{"re"}, long))}, Condition: "s"},
		"bad regex":            {Selections: map[string][][]FieldCond{"s": sel(fc("A", []string{"re"}, "("))}, Condition: "s"},
		"re with contains":     {Selections: map[string][][]FieldCond{"s": sel(fc("A", []string{"re", "contains"}, "x"))}, Condition: "s"},
		"keyword selection":    {Selections: map[string][][]FieldCond{"s": sel(fc("", nil, "x"))}, Condition: "s"},
		"no values":            {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil))}, Condition: "s"},
		"empty selection":      {Selections: map[string][][]FieldCond{"s": {}}, Condition: "s"},
		"unknown selection":    {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil, "x"))}, Condition: "t"},
		"pattern hits none":    {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil, "x"))}, Condition: "1 of t*"},
		"dangling operator":    {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil, "x"))}, Condition: "s and"},
		"unbalanced paren":     {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil, "x"))}, Condition: "(s"},
		"pipe aggregation":     {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil, "x"))}, Condition: "s | count() > 5"},
		"too deep":             {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil, "x"))}, Condition: strings.Repeat("(", 100) + "s" + strings.Repeat(")", 100)},
		"too many windashes":   {Selections: map[string][][]FieldCond{"s": sel(fc("A", []string{"windash"}, " -a -b -c -d"))}, Condition: "s"},
		"num not a number":     {Selections: map[string][][]FieldCond{"s": sel(fc("A", []string{"num"}, "x"))}, Condition: "s"},
		"no logsource":         {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil, "x"))}, Condition: "s", Logsource: nil},
		"bad correlation":      {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil, "x"))}, Condition: "s", Correlation: &Correlation{Type: "temporal", GroupBy: []string{"A"}, Timespan: "5m", GTE: 2}},
		"bad timespan":         {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil, "x"))}, Condition: "s", Correlation: &Correlation{Type: "event_count", GroupBy: []string{"A"}, Timespan: "5x", GTE: 2}},
		"value_count no field": {Selections: map[string][][]FieldCond{"s": sel(fc("A", nil, "x"))}, Condition: "s", Correlation: &Correlation{Type: "value_count", GroupBy: []string{"A"}, Timespan: "5m", GTE: 2}},
	}
	for name, m := range bad {
		m.Type = "fields"
		if name != "no logsource" {
			m.Logsource = &Logsource{Category: "process_creation"}
		}
		p := Pack{Pack: "t", Version: "1", Rules: []Rule{{ID: "X", Title: "x", Severity: "LOW", FalsePositive: "n", Match: m}}}
		if err := validatePack(&p); err == nil {
			t.Errorf("%s: want a validation error", name)
		}
	}
}

func TestValidateRejectsDuplicateIDsAndTraversal(t *testing.T) {
	r := Rule{ID: "X", Title: "x", Severity: "LOW", FalsePositive: "n", Match: Match{Type: "command", Contains: []string{"x"}}}
	p := Pack{Pack: "t", Version: "1", Rules: []Rule{r, r}}
	if err := validatePack(&p); err == nil {
		t.Error("duplicate rule ID inside one pack must fail")
	}
	for _, ref := range []string{"../../etc/passwd", "/etc/passwd", `..\x`, "a/../../b", "~/x"} {
		r.References = []string{ref}
		p := Pack{Pack: "t", Version: "1", Rules: []Rule{r}}
		if err := validatePack(&p); err == nil {
			t.Errorf("reference %q must be rejected", ref)
		}
	}
	r.References = []string{"https://github.com/x/y/blob/abc/a/b.yml", "git-blob:abc", "sigma-id:1234"}
	p = Pack{Pack: "t", Version: "1", Rules: []Rule{r}}
	if err := validatePack(&p); err != nil {
		t.Errorf("normal references rejected: %v", err)
	}
}

func TestCheckIDCollisions(t *testing.T) {
	cmd := Rule{ID: "SAME", Match: Match{Type: "command"}}
	fld := Rule{ID: "SAME", Match: Match{Type: "fields"}}
	// Starter and community share a command rule on purpose; Dedupe keeps the first.
	if err := CheckIDCollisions([]Pack{{Pack: "a", Rules: []Rule{cmd}}, {Pack: "b", Rules: []Rule{cmd}}}, nil); err != nil {
		t.Errorf("shared command rule across packs is allowed: %v", err)
	}
	if err := CheckIDCollisions([]Pack{{Pack: "a", Rules: []Rule{cmd}}, {Pack: "b", Rules: []Rule{fld}}}, nil); err == nil {
		t.Error("a fields rule must not share an ID with another pack's rule")
	}
	if err := CheckIDCollisions([]Pack{{Pack: "a", Rules: []Rule{{ID: "BUILTIN_X"}}}}, []string{"BUILTIN_X"}); err == nil {
		t.Error("a pack rule must not reuse a built-in rule ID")
	}
}

func TestMatchRecordWithoutValidation(t *testing.T) {
	// A rule built in code and never validated still evaluates correctly.
	r := Rule{ID: "X", Match: Match{Type: "fields", Logsource: &Logsource{Category: "process_creation"},
		Selections: map[string][][]FieldCond{"s": sel(fc("Image", []string{"endswith"}, "/nmap"))}, Condition: "s"}}
	if ok, _ := r.MatchRecord(proc("Image", "/usr/bin/nmap")); !ok {
		t.Error("unvalidated rule did not match")
	}
	r.Match.Type = "command"
	if ok, _ := r.MatchRecord(proc("Image", "/usr/bin/nmap")); ok {
		t.Error("non-fields rule matched a record")
	}
}

func corrRule(t *testing.T, c *Correlation) Rule {
	t.Helper()
	p := Pack{Pack: "t", Version: "1", Rules: []Rule{{ID: "TD_C", Title: "c", Severity: "HIGH", FalsePositive: "n",
		Match: Match{Type: "fields", Logsource: &Logsource{Product: "aws", Service: "cloudtrail"},
			Selections: map[string][][]FieldCond{"s": sel(fc("errorCode", nil, "AccessDenied"))}, Condition: "s", Correlation: c}}}}
	if err := validatePack(&p); err != nil {
		t.Fatal(err)
	}
	return p.Rules[0]
}

func ct(sec int, kv ...string) endpoint.Record {
	r := endpoint.Record{Kind: "cloud", Source: "cloudtrail", Time: time.Unix(1_800_000_000+int64(sec), 0).UTC()}
	for i := 0; i+1 < len(kv); i += 2 {
		r.SetRaw(kv[i], kv[i+1])
	}
	return r
}

func TestCorrelationEventCount(t *testing.T) {
	r := corrRule(t, &Correlation{Type: "event_count", GroupBy: []string{"userIdentity.arn"}, Timespan: "1m", GTE: 3})
	if ok, _ := r.MatchRecord(ct(0, "errorCode", "AccessDenied", "userIdentity.arn", "a")); ok {
		t.Fatal("MatchRecord must not fire a correlation rule on one event")
	}
	c := NewCorrelator(10)
	fire := func(rec endpoint.Record) bool { ok, _ := c.Observe(r, rec); return ok }
	// Near miss: three events for one key, but spread over more than a minute.
	if fire(ct(0, "errorCode", "AccessDenied", "userIdentity.arn", "a")) ||
		fire(ct(40, "errorCode", "AccessDenied", "userIdentity.arn", "a")) ||
		fire(ct(70, "errorCode", "AccessDenied", "userIdentity.arn", "a")) {
		t.Fatal("events outside the window must not add up")
	}
	// Other keys and non-matching events do not count toward key a.
	if fire(ct(71, "errorCode", "AccessDenied", "userIdentity.arn", "b")) || fire(ct(72, "errorCode", "Other", "userIdentity.arn", "a")) ||
		fire(ct(73, "errorCode", "AccessDenied")) {
		t.Fatal("other keys, misses and keyless events must not count")
	}
	if !fire(ct(80, "errorCode", "AccessDenied", "userIdentity.arn", "a")) {
		t.Fatal("third event for key a inside one minute must fire")
	}
	if fire(ct(81, "errorCode", "AccessDenied", "userIdentity.arn", "a")) {
		t.Fatal("the window restarts after firing")
	}
}

func TestCorrelationValueCount(t *testing.T) {
	r := corrRule(t, &Correlation{Type: "value_count", GroupBy: []string{"userIdentity.arn"}, Field: "eventName", Timespan: "10m", GTE: 3})
	c := NewCorrelator(10)
	fire := func(sec int, name string) bool {
		ok, _ := c.Observe(r, ct(sec, "errorCode", "AccessDenied", "userIdentity.arn", "a", "eventName", name))
		return ok
	}
	if fire(0, "List") || fire(1, "List") || fire(2, "Get") || fire(3, "Get") {
		t.Fatal("two distinct values must not fire at gte 3")
	}
	if !fire(4, "Put") {
		t.Fatal("third distinct value must fire")
	}
}

func TestCorrelatorBoundsKeys(t *testing.T) {
	r := corrRule(t, &Correlation{Type: "event_count", GroupBy: []string{"k"}, Timespan: "1h", GTE: 2})
	c := NewCorrelator(2)
	for i, k := range []string{"a", "b", "c"} {
		c.Observe(r, ct(i, "errorCode", "AccessDenied", "k", k))
	}
	if c.Keys() != 2 || c.Evicted != 1 {
		t.Fatalf("keys %d evicted %d, want 2 and 1", c.Keys(), c.Evicted)
	}
	// a was the oldest and was evicted, so one more a does not fire.
	if ok, _ := c.Observe(r, ct(5, "errorCode", "AccessDenied", "k", "a")); ok {
		t.Fatal("evicted key kept its count")
	}
	if ok, _ := c.Observe(r, ct(6, "errorCode", "AccessDenied", "k", "c")); !ok {
		t.Fatal("surviving key lost its count")
	}
}

// At the cap a key whose window has passed is dropped before a live one,
// and a spray of unique keys costs O(1) per key, not a scan of all keys.
func TestCorrelatorDropsExpiredFirstAndScales(t *testing.T) {
	r := corrRule(t, &Correlation{Type: "event_count", GroupBy: []string{"k"}, Timespan: "1m", GTE: 2})
	c := NewCorrelator(2)
	c.Observe(r, ct(0, "errorCode", "AccessDenied", "k", "old"))
	c.Observe(r, ct(100, "errorCode", "AccessDenied", "k", "live"))
	c.Observe(r, ct(101, "errorCode", "AccessDenied", "k", "new"))
	if c.Keys() != 2 || c.Evicted != 0 {
		t.Fatalf("keys %d evicted %d: an expired key is not an eviction", c.Keys(), c.Evicted)
	}
	if ok, _ := c.Observe(r, ct(102, "errorCode", "AccessDenied", "k", "live")); !ok {
		t.Fatal("the live key was dropped instead of the expired one")
	}

	// Timed against the same keys with no evictions, so a slow or loaded
	// machine (-race) does not matter: a scan of every key per eviction
	// is thousands of times slower, constant-time eviction is not.
	const n = 100_000
	recs := make([]endpoint.Record, n)
	for i := range recs {
		recs[i] = ct(i/1000, "errorCode", "AccessDenied", "k", strconv.Itoa(i))
	}
	run := func(cap int) (time.Duration, *Correlator) {
		c := NewCorrelator(cap)
		start := time.Now()
		for _, rec := range recs {
			c.Observe(r, rec)
		}
		return time.Since(start), c
	}
	free, _ := run(n)
	capped, big := run(10_000)
	t.Logf("%d unique keys: %s without evictions, %s at cap 10000", n, free, capped)
	if capped > 5*free+time.Second {
		t.Fatalf("eviction cost: %s at the cap against %s without", capped, free)
	}
	if big.Keys() > 10_000 {
		t.Fatalf("keys %d over the cap", big.Keys())
	}
}

func TestFieldsRuleJSONRoundTrip(t *testing.T) {
	r := procRule(t, map[string][][]FieldCond{"s": sel(fc("Image", nil, "x"))}, "s")
	b, err := json.Marshal(r)
	if err != nil || strings.Contains(string(b), "fprog") {
		t.Fatalf("compiled state leaked into JSON: %s %v", b, err)
	}
}

// matchOne reports whether a one-condition process_creation rule matches a
// record holding kv.
func matchOne(t *testing.T, c FieldCond, kv ...string) bool {
	t.Helper()
	r := procRule(t, map[string][][]FieldCond{"selection": sel(c)}, "selection")
	got, _ := r.MatchRecord(proc(kv...))
	return got
}

func TestModifierReSubFlags(t *testing.T) {
	cases := []struct {
		mods []string
		re   string
		val  string
		want bool
	}{
		{[]string{"re", "i"}, "pentest", "PENTEST run", true},
		{[]string{"re"}, "pentest", "PENTEST run", false},
		{[]string{"re", "m"}, "^b$", "a\nb", true},
		{[]string{"re"}, "^b$", "a\nb", false},
		{[]string{"re", "s"}, "a.b", "a\nb", true},
		{[]string{"re"}, "a.b", "a\nb", false},
		{[]string{"re", "i", "m", "s"}, "^X.Y$", "q\nx\ny", true},
	}
	for _, c := range cases {
		if got := matchOne(t, fc("CommandLine", c.mods, c.re), "CommandLine", c.val); got != c.want {
			t.Errorf("%v %q on %q = %v, want %v", c.mods, c.re, c.val, got, c.want)
		}
	}
}

func TestModifierCased(t *testing.T) {
	if matchOne(t, fc("CommandLine", []string{"contains", "cased"}, "LuaN1ao"), "CommandLine", "run luan1ao now") {
		t.Error("contains|cased matched different case")
	}
	if !matchOne(t, fc("CommandLine", []string{"contains", "cased"}, "LuaN1ao"), "CommandLine", "run LuaN1ao now") {
		t.Error("contains|cased missed the exact case")
	}
	if !matchOne(t, fc("CommandLine", []string{"contains"}, "LuaN1ao"), "CommandLine", "run luan1ao now") {
		t.Error("plain contains is no longer case-insensitive")
	}
	if matchOne(t, fc("Image", []string{"cased"}, "/usr/bin/NMAP"), "Image", "/usr/bin/nmap") {
		t.Error("cased equality matched different case")
	}
	if !matchOne(t, fc("Image", []string{"endswith", "cased"}, "/nmap"), "Image", "/usr/bin/nmap") {
		t.Error("endswith|cased missed")
	}
}

func TestModifierCIDR(t *testing.T) {
	c := fc("callerIpAddress", []string{"cidr"}, "92.255.57.0/24", "2001:db8::/32")
	for val, want := range map[string]bool{
		"92.255.57.9":        true,
		" 92.255.57.9 ":      true,
		"92.255.58.1":        false,
		"host.example":       false,
		"":                   false,
		"::ffff:92.255.57.9": true,
		"2001:db8::1":        true,
		"2001:db9::1":        false,
	} {
		if got := matchOne(t, c, "callerIpAddress", val); got != want {
			t.Errorf("cidr on %q = %v, want %v", val, got, want)
		}
	}
	// A prefix written in IPv4-mapped form covers the plain IPv4 address too.
	if !matchOne(t, fc("callerIpAddress", []string{"cidr"}, "::ffff:92.255.57.0/120"), "callerIpAddress", "92.255.57.9") {
		t.Error("IPv4-mapped prefix missed the IPv4 address")
	}
	r := procRule(t, map[string][][]FieldCond{"selection": sel(c)}, "selection")
	rec := proc("callerIpAddress", "2001:db9::1") // a miss: a hit allocates the matched-selection list
	if allocs := testing.AllocsPerRun(50, func() { r.MatchRecord(rec) }); allocs != 0 && !raceEnabled {
		t.Errorf("cidr match: %v allocs per run, want 0", allocs)
	}
}

func TestModifierFieldref(t *testing.T) {
	c := fc("InitiatedBy.app.servicePrincipalId", []string{"fieldref"}, "TargetResources.id")
	if !matchOne(t, c, "InitiatedBy.app.servicePrincipalId", "AB-12", "TargetResources.id", "ab-12") {
		t.Error("equal ids (case-insensitive) missed")
	}
	if matchOne(t, c, "InitiatedBy.app.servicePrincipalId", "ab-12", "TargetResources.id", "ab-13") {
		t.Error("different ids matched")
	}
	if matchOne(t, c, "InitiatedBy.app.servicePrincipalId", "ab-12") {
		t.Error("missing reference field matched")
	}
	cased := fc("InitiatedBy.app.servicePrincipalId", []string{"fieldref", "cased"}, "TargetResources.id")
	if matchOne(t, cased, "InitiatedBy.app.servicePrincipalId", "AB-12", "TargetResources.id", "ab-12") {
		t.Error("fieldref|cased matched different case")
	}
	r := procRule(t, map[string][][]FieldCond{"selection": sel(c)}, "selection")
	rec := proc("InitiatedBy.app.servicePrincipalId", "ab-12", "TargetResources.id", "ab-13") // a miss, as above
	if allocs := testing.AllocsPerRun(50, func() { r.MatchRecord(rec) }); allocs != 0 && !raceEnabled {
		t.Errorf("fieldref match: %v allocs per run, want 0", allocs)
	}
}

func TestModifierExpandHomeNet(t *testing.T) {
	c := fc("SourceIp", []string{"cidr", "expand"}, "%home_net%")
	r := procRule(t, map[string][][]FieldCond{"selection": sel(c)}, "selection")
	for ip, want := range map[string]bool{"10.1.2.3": true, "172.17.0.9": true, "192.168.1.1": true, "8.8.8.8": false} {
		if got, _ := r.MatchRecord(proc("SourceIp", ip)); got != want {
			t.Errorf("default home_net on %s = %v, want %v", ip, got, want)
		}
	}
	o, err := r.WithPlaceholders(map[string][]string{"home_net": {"172.17.0.3/32"}})
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"172.17.0.3": true, "172.17.0.9": false, "10.1.2.3": false} {
		if got, _ := o.MatchRecord(proc("SourceIp", ip)); got != want {
			t.Errorf("home_net override on %s = %v, want %v", ip, got, want)
		}
	}
	if got, _ := r.MatchRecord(proc("SourceIp", "10.1.2.3")); !got {
		t.Error("WithPlaceholders changed the original rule")
	}
	// A string value expands in place; each placeholder value is one value.
	s := procRule(t, map[string][][]FieldCond{"selection": sel(fc("Url", []string{"startswith", "expand"}, "http://%home_net%"))}, "selection")
	if got, _ := s.MatchRecord(proc("Url", "http://10.0.0.0/8/x")); !got {
		t.Error("expanded string value missed")
	}
	if _, err := r.WithPlaceholders(map[string][]string{"home_net": {"not-a-cidr"}}); err == nil {
		t.Error("a non-CIDR home_net for a cidr rule must fail")
	}
	// Only the expanding condition is recompiled; its neighbours still hold.
	m := procRule(t, map[string][][]FieldCond{"selection": {{c, fc("User", nil, "root")}}}, "selection")
	mo, err := m.WithPlaceholders(map[string][]string{"home_net": {"172.17.0.3/32"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		r    Rule
		ip   string
		user string
		want bool
	}{{mo, "172.17.0.3", "root", true}, {mo, "172.17.0.3", "bob", false}, {mo, "10.1.2.3", "root", false}, {m, "10.1.2.3", "root", true}} {
		if got, _ := tc.r.MatchRecord(proc("SourceIp", tc.ip, "User", tc.user)); got != tc.want {
			t.Errorf("%s/%s = %v, want %v", tc.ip, tc.user, got, tc.want)
		}
	}
}

func TestBooleanValues(t *testing.T) {
	c := fc("requestParameters.withDecryption", nil, "true")
	for val, want := range map[string]bool{"true": true, "True": true, "false": false} {
		if got := matchOne(t, c, "requestParameters.withDecryption", val); got != want {
			t.Errorf("bool true on %q = %v, want %v", val, got, want)
		}
	}
}

func TestNewModifierCombinationsRejected(t *testing.T) {
	bad := map[string]FieldCond{
		"i without re":               fc("A", []string{"i"}, "x"),
		"m with contains":            fc("A", []string{"contains", "m"}, "x"),
		"re with cased":              fc("A", []string{"re", "cased"}, "x"),
		"num with cased":             fc("A", []string{"num", "cased"}, "1"),
		"cidr with contains":         fc("A", []string{"cidr", "contains"}, "10.0.0.0/8"),
		"cidr with re":               fc("A", []string{"cidr", "re"}, "10.0.0.0/8"),
		"cidr with cased":            fc("A", []string{"cidr", "cased"}, "10.0.0.0/8"),
		"bad cidr":                   fc("A", []string{"cidr"}, "10.0.0.0/33"),
		"cidr not a prefix":          fc("A", []string{"cidr"}, "host.example"),
		"fieldref with endswith":     fc("A", []string{"fieldref", "endswith"}, "B"),
		"fieldref with cidr":         fc("A", []string{"fieldref", "cidr"}, "B"),
		"expand with re":             fc("A", []string{"re", "expand"}, "%home_net%"),
		"expand with fieldref":       fc("A", []string{"fieldref", "expand"}, "%home_net%"),
		"unknown placeholder":        fc("A", []string{"expand"}, "%nosuch%"),
		"placeholder no expand cidr": fc("A", []string{"cidr"}, "%home_net%"),
	}
	for name, c := range bad {
		p := Pack{Pack: "t", Version: "1", Rules: []Rule{{ID: "X", Title: "x", Severity: "LOW", FalsePositive: "n",
			Match: Match{Type: "fields", Logsource: &Logsource{Category: "process_creation"}, Selections: map[string][][]FieldCond{"s": sel(c)}, Condition: "s"}}}}
		if err := validatePack(&p); err == nil {
			t.Errorf("%s: want a validation error", name)
		}
	}
}

// TestRequiredLiteral: the literal the regex prefilter demands is one
// every match holds; case-folded, optional and alternative parts give none.
func TestRequiredLiteral(t *testing.T) {
	for pat, want := range map[string]string{
		`(?s)^.*_next/static.*$`: "_next/static", `(?is)^.*abc.*$`: "", `foo|barbaz`: "", `a(?:bcd)+e`: "bcd",
		`x?yz`: "yz", `(?:abc)?d`: "d", `\x22serverInfo\x22`: `"serverInfo"`, `\A[\s\S]{2,9}lit\z`: "lit",
		`(?i:Autonomous)</title>`: "</title>", `ab{0,3}c`: "a", "�xy": "", `(`: "",
	} {
		if got := requiredLiteral(pat); got != want {
			t.Errorf("requiredLiteral(%q) = %q, want %q", pat, got, want)
		}
	}
	// The prefilter changes no answer: a value without the literal never matched.
	c, err := compileCond(FieldCond{Field: "b", Mods: []string{"re"}, Values: []string{`(?:abc)?d\d`}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]bool{"d1": true, "abcd2": true, "abc": false, "": false} {
		if got := c.one(0, v, nil); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}
