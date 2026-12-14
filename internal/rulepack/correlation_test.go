package rulepack

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// fixtureEvents reads every upstream fixture event, routed to the source
// of logsource ls, in file and line order.
func fixtureEvents(t *testing.T, ls *Logsource) []endpoint.Record {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "upstream", "threatdefence", "fixtures", "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	sort.Strings(files)
	var out []endpoint.Record
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var c struct {
				Event map[string]any `json:"event"`
			}
			dec := json.NewDecoder(strings.NewReader(sc.Text()))
			dec.UseNumber()
			if dec.Decode(&c) != nil {
				continue
			}
			rec := tdRecord(ls)
			keys := make([]string, 0, len(c.Event))
			for k := range c.Event {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				vals := []any{c.Event[k]}
				if l, ok := c.Event[k].([]any); ok {
					vals = l
				}
				for _, x := range vals {
					if s, err := pyStr(x); err == nil && x != nil {
						rec.SetRaw(k, s)
					}
				}
			}
			out = append(out, rec)
		}
		fh.Close()
	}
	return out
}

// v5CorrelationDigest pins what every correlation rule in the embedded
// packs fired on at b189381 (before the Sigma 2.1.0 engine), over a
// stream built from the upstream fixtures: base matches and misses, three
// group keys, missing fields, a late record every 17th, and a key cap of 2.
const v5CorrelationDigest = "baaa50337ed44c8f28fa49905b45d0260f6f8198918309c5b575d2056add9c52"

var v5CorrelationRules = map[string]bool{"TD_AWS_ACCESS_DENIED_SWEEP": true, "TD_AWS_ASSUME_ROLE_SPRAY": true, "TD_AWS_DRYRUN_BURST": true,
	"TD_AWS_EC2_USER_DATA_HARVEST": true, "TD_AWS_SECRETSMANAGER_HARVEST": true, "TD_AWS_SSM_PARAMETER_HARVEST": true,
	"TD_AZURE_ARM_VALIDATE_SWEEP": true, "TD_AZURE_KEYVAULT_DENIED_ACROSS_VAULTS": true, "TD_AZURE_KEYVAULT_SECRET_HARVEST": true,
	"TD_AZURE_PASSWORD_SPRAY_ONE_SOURCE": true, "TD_REMOTE_TASKLIST_FANOUT": true}

func TestV5CorrelationPacksUnchanged(t *testing.T) {
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	rules := 0
	for _, p := range packs {
		for _, r := range p.Rules {
			cr := r.Match.Correlation
			if !v5CorrelationRules[r.ID] {
				continue
			}
			rules++
			var pos, neg []endpoint.Record
			for _, rec := range fixtureEvents(t, r.Match.Logsource) {
				if ok, _ := r.matchBase(rec, nil); ok {
					pos = append(pos, rec)
				} else {
					neg = append(neg, rec)
				}
			}
			if len(pos) == 0 || len(neg) == 0 {
				t.Fatalf("%s: %d base matches, %d misses in the fixtures", r.ID, len(pos), len(neg))
			}
			span, _ := parseTimespan(cr.Timespan)
			c := NewCorrelator(2)
			at := time.Unix(1_800_000_000, 0).UTC()
			fires := 0
			for i := 0; i < 40*cr.GTE; i++ {
				src := pos[i%len(pos)]
				if i%5 == 4 {
					src = neg[i%len(neg)]
				}
				rec := endpoint.Record{Kind: src.Kind, Source: src.Source}
				for k, v := range src.Raw {
					if !contains(cr.GroupBy, k) && k != cr.Field {
						rec.SetRaw(k, v...)
					}
				}
				for _, g := range cr.GroupBy {
					if i%13 != 0 {
						rec.SetRaw(g, fmt.Sprintf("g%d", (i/(2*cr.GTE)+i%2)%3))
					}
				}
				if cr.Field != "" && i%11 != 0 {
					rec.SetRaw(cr.Field, fmt.Sprintf("v%d", (i/2)%(2*cr.GTE+3)))
				}
				at = at.Add(span * time.Duration(i%5+1) / time.Duration(16*cr.GTE))
				rec.Time = at
				if i%17 == 16 {
					rec.Time = at.Add(-2 * span)
				}
				ok, key := c.Observe(r, rec)
				if ok {
					fires++
				}
				fmt.Fprintf(h, "%s %d %v %q\n", r.ID, i, ok, key)
			}
			fmt.Fprintf(h, "%s late %d evicted %d keys %d\n", r.ID, c.Late, c.Evicted, c.Keys())
			t.Logf("%s: %d fires, late %d, evicted %d", r.ID, fires, c.Late, c.Evicted)
			if fires == 0 {
				t.Errorf("%s never fired: the stream does not exercise it", r.ID)
			}
		}
	}
	if rules != len(v5CorrelationRules) {
		t.Fatalf("%d of the %d v5 correlation rules found", rules, len(v5CorrelationRules))
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != v5CorrelationDigest {
		t.Fatalf("v5 correlation behaviour changed: digest %s", got)
	}
}

// ctRule is a CloudTrail fields rule matching eventName name.
func ctRule(id, name string) Rule {
	return Rule{ID: id, Title: id, Severity: "LOW", FalsePositive: "n", Match: Match{Type: "fields",
		Logsource: &Logsource{Product: "aws", Service: "cloudtrail"}, Selections: map[string][][]FieldCond{"s": sel(fc("eventName", nil, name))}, Condition: "s"}}
}

// refPack validates base rules plus one correlation over them and returns
// the correlation.
func refPack(t *testing.T, c *Correlation, base ...Rule) Rule {
	t.Helper()
	p := Pack{Pack: "t", Version: "1", Rules: append(base, Rule{ID: "C", Title: "c", Severity: "HIGH", FalsePositive: "n",
		Match: Match{Type: "fields", Correlation: c}})}
	if err := validatePack(&p); err != nil {
		t.Fatal(err)
	}
	return p.Rules[len(p.Rules)-1]
}

func TestCorrelationTemporal(t *testing.T) {
	r := refPack(t, &Correlation{Type: "temporal", Rules: []string{"A", "B"}, GroupBy: []string{"host"}, Timespan: "1h"},
		ctRule("A", "a"), ctRule("B", "b"))
	run := func(evs ...[3]any) (fires int) {
		c := NewCorrelator(10)
		for _, e := range evs {
			if _, ok := c.ObserveRef(r, e[0].(string), ct(e[1].(int), "host", e[2].(string))); ok {
				fires++
			}
		}
		return fires
	}
	if n := run([3]any{"B", 0, "h"}, [3]any{"A", 3599, "h"}); n != 1 {
		t.Fatalf("A and B within 1h, either order: %d fires, want 1", n)
	}
	if n := run([3]any{"A", 0, "h"}, [3]any{"A", 10, "h"}); n != 0 {
		t.Fatal("A only fired")
	}
	if n := run([3]any{"A", 0, "h"}, [3]any{"B", 3601, "h"}, [3]any{"B", 3602, "g"}); n != 0 {
		t.Fatal("B outside the window, or on another host, fired")
	}
	if n := run([3]any{"A", 0, "h"}, [3]any{"B", 1, "h"}, [3]any{"B", 2, "h"}); n != 1 {
		t.Fatalf("fires %d: after firing the key needs both rules again", n)
	}
}

// U11: GetParameter with decryption, then SendCommand by the same caller
// within 1m.
func TestCorrelationTemporalOrdered(t *testing.T) {
	get := ctRule("GET", "GetParameter")
	get.Match.Selections["d"] = sel(fc("requestParameters.withDecryption", nil, "true"))
	get.Match.Condition = "s and d"
	r := refPack(t, &Correlation{Type: "temporal_ordered", Rules: []string{"GET", "SEND"}, GroupBy: []string{"userIdentity.arn"}, Timespan: "1m"},
		get, ctRule("SEND", "SendCommand"))
	run := func(evs ...[2]any) bool {
		c, fired := NewCorrelator(10), false
		for _, e := range evs {
			rec := ct(e[1].(int), "userIdentity.arn", "arn:x")
			if _, ok := c.ObserveRef(r, e[0].(string), rec); ok {
				fired = true
			}
		}
		return fired
	}
	if run([2]any{"SEND", 0}, [2]any{"GET", 10}) {
		t.Fatal("SEND then GET fired")
	}
	if !run([2]any{"GET", 0}, [2]any{"SEND", 59}) {
		t.Fatal("GET then SEND within 1m did not fire")
	}
	if run([2]any{"GET", 0}, [2]any{"SEND", 61}) {
		t.Fatal("SEND 61s after GET fired")
	}
	if run([2]any{"GET", 5}, [2]any{"SEND", 5}) {
		t.Fatal("events with the same timestamp have no order, yet fired")
	}
	if !run([2]any{"GET", 0}, [2]any{"SEND", 1}, [2]any{"GET", 30}, [2]any{"SEND", 70}) {
		t.Fatal("a later GET restarts the chain inside the window")
	}
}

func TestCorrelationOperators(t *testing.T) {
	// n events in a row for one key; which counts fire.
	fires := func(cond map[string]float64, n int) []int {
		r := corrRule(t, &Correlation{Type: "event_count", GroupBy: []string{"k"}, Timespan: "1h", Condition: cond})
		c := NewCorrelator(10)
		var out []int
		count := 0
		for i := 0; i < n; i++ {
			count++
			if ok, _ := c.Observe(r, ct(i, "errorCode", "AccessDenied", "k", "a")); ok {
				out = append(out, count)
				count = 0
			}
		}
		return out
	}
	for _, c := range []struct {
		cond map[string]float64
		want string
	}{
		{map[string]float64{"gt": 2}, "[3 3]"},
		{map[string]float64{"gte": 2}, "[2 2 2]"},
		{map[string]float64{"lt": 2}, "[1 1 1 1 1 1]"},
		{map[string]float64{"lte": 1}, "[1 1 1 1 1 1]"},
		{map[string]float64{"eq": 3}, "[3 3]"},
		{map[string]float64{"neq": 1}, "[2 2 2]"},
		{map[string]float64{"gte": 3, "lt": 10}, "[3 3]"},
		{map[string]float64{"gt": 3, "lt": 4}, "[]"},
	} {
		if got := fmt.Sprint(fires(c.cond, 6)); got != c.want {
			t.Errorf("%v: fired at counts %s, want %s", c.cond, got, c.want)
		}
	}
}

// Values 1..100 for one key. The percentile is pySigma's (see aggregate):
// sorted[int(n*p/100)], so p50 is 51 and p90 is 91 for n = 100.
func TestCorrelationValueSumAvgPercentile(t *testing.T) {
	for _, c := range []struct {
		typ  string
		p    float64
		want float64
	}{{"value_sum", 0, 5050}, {"value_avg", 0, 50.5}, {"value_percentile", 50, 51}, {"value_percentile", 90, 91}, {"value_percentile", 100, 100}} {
		eq := map[string]float64{"eq": c.want}
		r := refPack(t, &Correlation{Type: c.typ, Rules: []string{"A"}, GroupBy: []string{"k"}, Field: "bytes", Timespan: "1h", Condition: eq, Percentile: c.p}, ctRule("A", "a"))
		cor := NewCorrelator(10)
		var hit Hit
		fired := 0
		for i := 1; i <= 100; i++ {
			if h, ok := cor.ObserveRef(r, "A", ct(i, "k", "x", "bytes", fmt.Sprint(i))); ok {
				hit, fired = h, fired+1
			}
		}
		// value_sum reaches 5050 only on the 100th value; the others may
		// meet eq earlier, so check the value of the hit, not the count.
		if fired == 0 || hit.Value != c.want {
			t.Errorf("%s p%g: fired %d, value %g, want %g", c.typ, c.p, fired, hit.Value, c.want)
		}
	}
	// A value that is not a number is not counted.
	r := refPack(t, &Correlation{Type: "value_sum", Rules: []string{"A"}, GroupBy: []string{"k"}, Field: "bytes", Timespan: "1h", Condition: map[string]float64{"gte": 1}}, ctRule("A", "a"))
	if _, ok := NewCorrelator(10).ObserveRef(r, "A", ct(0, "k", "x", "bytes", "lots")); ok {
		t.Fatal("a non-numeric value was summed")
	}
}

func TestCorrelationValuesBounded(t *testing.T) {
	r := refPack(t, &Correlation{Type: "value_percentile", Rules: []string{"A"}, GroupBy: []string{"k"}, Field: "v", Timespan: "1d",
		Condition: map[string]float64{"gte": 1e9}, Percentile: 50}, ctRule("A", "a"))
	c := NewCorrelator(10)
	for i := 0; i < maxValuesPerKey+10; i++ {
		c.ObserveRef(r, "A", ct(i, "k", "x", "v", fmt.Sprint(i)))
	}
	k := c.keys["C\x00x"].Value.(*corrKey)
	if len(k.evs) != maxValuesPerKey || len(k.sorted) != maxValuesPerKey || c.Truncated != 10 || !k.trunc {
		t.Fatalf("evs %d sorted %d truncated %d", len(k.evs), len(k.sorted), c.Truncated)
	}
	if k.sorted[0] != 10 {
		t.Fatalf("oldest kept %g, want 10: the oldest values go first", k.sorted[0])
	}
}

// U17: the prober's src_ip is the flow's dest_ip.
func TestCorrelationAliases(t *testing.T) {
	probe := Rule{ID: "PROBE", Title: "p", Severity: "LOW", FalsePositive: "n", Match: Match{Type: "fields",
		Logsource: &Logsource{Category: "webserver"}, Selections: map[string][][]FieldCond{"s": sel(fc("cs-uri-stem", []string{"contains"}, "/.env"))}, Condition: "s"}}
	flow := ctRule("FLOW", "flow")
	r := refPack(t, &Correlation{Type: "temporal_ordered", Rules: []string{"PROBE", "FLOW"}, GroupBy: []string{"peer"}, Timespan: "25h",
		Aliases: map[string]map[string]string{"peer": {"PROBE": "src_ip", "FLOW": "dest_ip"}}}, probe, flow)
	run := func(dest string) bool {
		c := NewCorrelator(10)
		c.ObserveRef(r, "PROBE", ct(0, "src_ip", "198.51.100.7", "dest_ip", "10.0.0.5"))
		_, ok := c.ObserveRef(r, "FLOW", ct(3600, "src_ip", "10.0.0.5", "dest_ip", dest))
		return ok
	}
	if !run("198.51.100.7") {
		t.Fatal("flow back to the prober did not fire")
	}
	if run("198.51.100.8") {
		t.Fatal("flow to another address fired")
	}
}

// U04/U30/U41: three distinct referenced rules for one host.
func TestCorrelationRuleField(t *testing.T) {
	r := refPack(t, &Correlation{Type: "value_count", Rules: []string{"A", "B", "D"}, GroupBy: []string{"host"}, Field: "_rule", Timespan: "15m", GTE: 3},
		ctRule("A", "a"), ctRule("B", "b"), ctRule("D", "d"))
	c := NewCorrelator(10)
	fired := 0
	for i, id := range []string{"A", "A", "B", "B", "A", "D"} {
		if _, ok := c.ObserveRef(r, id, ct(i, "host", "h")); ok {
			fired++
			if i != 5 {
				t.Fatalf("fired at %d before three distinct rules", i)
			}
		}
	}
	if fired != 1 {
		t.Fatalf("fired %d", fired)
	}
}

func TestCorrelationPackValidation(t *testing.T) {
	corr := func(id string, c *Correlation) Rule {
		return Rule{ID: id, Title: id, Severity: "HIGH", FalsePositive: "n", Match: Match{Type: "fields", Correlation: c}}
	}
	ec := func(rules ...string) *Correlation {
		return &Correlation{Type: "event_count", Rules: rules, GroupBy: []string{"k"}, Timespan: "1h", GTE: 2}
	}
	for name, c := range map[string]struct {
		rules []Rule
		want  string
	}{
		"cycle":          {[]Rule{ctRule("A", "a"), corr("X", ec("A", "Y")), corr("Y", ec("X"))}, "cycle"},
		"self":           {[]Rule{corr("X", ec("X"))}, "cycle"},
		"unknown ref":    {[]Rule{corr("X", ec("NOPE"))}, `references "NOPE"`},
		"gte+condition":  {[]Rule{ctRule("A", "a"), corr("X", &Correlation{Type: "event_count", Rules: []string{"A"}, GroupBy: []string{"k"}, Timespan: "1h", GTE: 2, Condition: map[string]float64{"gt": 1}})}, "not both"},
		"bad op":         {[]Rule{ctRule("A", "a"), corr("X", &Correlation{Type: "event_count", Rules: []string{"A"}, GroupBy: []string{"k"}, Timespan: "1h", Condition: map[string]float64{"ge": 1}})}, `operator "ge"`},
		"bad type":       {[]Rule{ctRule("A", "a"), corr("X", &Correlation{Type: "value_median", Rules: []string{"A"}, GroupBy: []string{"k"}, Timespan: "1h", GTE: 1})}, "unsupported"},
		"temporal 1":     {[]Rule{ctRule("A", "a"), corr("X", &Correlation{Type: "temporal", Rules: []string{"A"}, GroupBy: []string{"k"}, Timespan: "1h"})}, "at least 2 rules"},
		"no percentile":  {[]Rule{ctRule("A", "a"), corr("X", &Correlation{Type: "value_percentile", Rules: []string{"A"}, GroupBy: []string{"k"}, Field: "v", Timespan: "1h", GTE: 1})}, "percentile"},
		"neg percentile": {[]Rule{ctRule("A", "a"), corr("X", &Correlation{Type: "value_sum", Rules: []string{"A"}, GroupBy: []string{"k"}, Field: "v", Timespan: "1h", GTE: 1, Percentile: -5})}, "percentile"},
		"rule field":     {[]Rule{ctRule("A", "a"), corr("X", &Correlation{Type: "value_sum", Rules: []string{"A"}, GroupBy: []string{"k"}, Field: "_rule", Timespan: "1h", GTE: 1})}, "_rule"},
		"alias rule":     {[]Rule{ctRule("A", "a"), ctRule("B", "b"), corr("X", &Correlation{Type: "temporal", Rules: []string{"A", "B"}, GroupBy: []string{"p"}, Timespan: "1h", Aliases: map[string]map[string]string{"p": {"Z": "f"}}})}, "not in rules"},
		"own and rules":  {[]Rule{ctRule("A", "a"), func() Rule { r := ctRule("X", "x"); r.Match.Correlation = ec("A"); return r }()}, "no logsource"},
	} {
		p := Pack{Pack: "t", Version: "1", Rules: c.rules}
		err := validatePack(&p)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", name, err, c.want)
		}
	}
	// A valid chain loads.
	p := Pack{Pack: "t", Version: "1", Rules: []Rule{ctRule("A", "a"), corr("X", ec("A")), corr("Y", &Correlation{Type: "temporal_ordered", Rules: []string{"X", "A"}, GroupBy: []string{"k"}, Timespan: "1h"})}}
	if err := validatePack(&p); err != nil {
		t.Fatal(err)
	}
}

// A condition that is never met keeps no more than maxValuesPerKey events
// per key, and stays fast: 20,000 events on one key.
func TestCorrelationConditionKeysBounded(t *testing.T) {
	for _, typ := range []string{"event_count", "value_count"} {
		cr := &Correlation{Type: typ, Rules: []string{"A"}, GroupBy: []string{"k"}, Timespan: "1d", Condition: map[string]float64{"gt": 3, "lt": 2}}
		if typ == "value_count" {
			cr.Field = "v"
		}
		r := refPack(t, cr, ctRule("A", "a"))
		c := NewCorrelator(10)
		start := time.Now()
		for i := 0; i < 20_000; i++ {
			if _, ok := c.ObserveRef(r, "A", ct(i, "k", "x", "v", fmt.Sprint(i))); ok {
				t.Fatal("an unmeetable condition fired")
			}
		}
		k := c.keys["C\x00x"].Value.(*corrKey)
		if len(k.evs) != maxValuesPerKey || len(k.cnt) > maxValuesPerKey || c.Truncated != 20_000-maxValuesPerKey || c.stored != maxValuesPerKey {
			t.Fatalf("%s: evs %d cnt %d truncated %d stored %d", typ, len(k.evs), len(k.cnt), c.Truncated, c.stored)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("%s: 20,000 events took %s", typ, d)
		}
	}
}

// Past the total budget the least recently updated key goes, and counts.
func TestCorrelationStoredBudget(t *testing.T) {
	r := refPack(t, &Correlation{Type: "value_sum", Rules: []string{"A"}, GroupBy: []string{"k"}, Field: "v", Timespan: "1d",
		Condition: map[string]float64{"lt": 0}}, ctRule("A", "a"))
	c := NewCorrelator(100)
	c.maxStored = 1000
	for i := 0; i < 5000; i++ {
		c.ObserveRef(r, "A", ct(i, "k", fmt.Sprint(i/400), "v", "1"))
		if c.stored > c.maxStored {
			t.Fatalf("stored %d over the budget at %d", c.stored, i)
		}
	}
	held := 0
	for _, el := range c.keys {
		held += len(el.Value.(*corrKey).evs)
	}
	if held != c.stored || c.Evicted == 0 || c.Keys() > 3 {
		t.Fatalf("held %d stored %d evicted %d keys %d", held, c.stored, c.Evicted, c.Keys())
	}
}
