package rulepack

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// The eve.json cases are tests/eve/run_tests.py:62-122 at 093444b,
// transcribed as data (the packets become the EVE records Suricata writes
// for them). T0 is that file's T0 (:34).
var statT0 = time.Unix(1795000000, 0).UTC()

var statRef int

func rec(r endpoint.Record, raw ...string) endpoint.Record {
	statRef++
	r.Ref = "case.log:" + strconv.Itoa(statRef)
	for i := 0; i+1 < len(raw); i += 2 {
		r.SetRaw(raw[i], raw[i+1])
	}
	return r
}

func eveFlow(t float64, src, dst string, port int, sent float64) endpoint.Record {
	at := statT0.Add(time.Duration(t * float64(time.Second)))
	return rec(endpoint.Record{Time: at.Add(30 * time.Second), Kind: "network", Source: "suricata", SourceIP: src, DestIP: dst, DestPort: port, Operation: "TCP"},
		"event_type", "flow", "flow.start", at.Format("2006-01-02T15:04:05.000000-0700"), "flow.bytes_toserver", strconv.FormatFloat(sent, 'f', 0, 64))
}

func eveHTTP(t float64, src, dst, host, url string, status int) endpoint.Record {
	return rec(endpoint.Record{Time: statT0.Add(time.Duration(t * float64(time.Second))), Kind: "network", Source: "suricata", SourceIP: src, DestIP: dst, URL: url},
		"event_type", "http", "http.url", url, "http.hostname", host, "http.status", strconv.Itoa(status), "sc-status", strconv.Itoa(status), "cs-host", host, "cs-uri", url, "c-ip", src)
}

// runStats feeds recs in event-time order (as the engine releases them)
// and returns the hits by hunt ID with the notes.
func runStats(recs []endpoint.Record, findings ...[2]any) (map[string][]StatHit, []string, *Stats) {
	slices.SortStableFunc(recs, func(a, b endpoint.Record) int { return a.Time.Compare(b.Time) })
	s := NewStats(0, nil)
	for _, r := range recs {
		s.Observe(r)
	}
	for _, f := range findings {
		s.Finding(f[0].(schema.Finding), f[1].(endpoint.Record))
	}
	hits, notes := s.Finish()
	out := map[string][]StatHit{}
	for _, h := range hits {
		out[h.Hunt.ID] = append(out[h.Hunt.ID], h)
	}
	return out, notes, s
}

// observe feeds recs and keeps the state for inspection (no Finish).
func observe(recs []endpoint.Record) *Stats {
	s := NewStats(0, nil)
	for _, r := range recs {
		s.Observe(r)
	}
	return s
}

func hitFor(hits []StatHit, sub string) bool {
	return slices.ContainsFunc(hits, func(h StatHit) bool { return strings.Contains(h.Detail, sub) })
}

func TestStatBeaconPositive(t *testing.T) {
	var recs []endpoint.Record
	for k := 0; k < 24; k++ { // run_tests.py:64-66
		recs = append(recs, eveFlow(float64(k*300+(k*7%10)), "10.5.0.10", "203.0.113.50", 443, 5))
	}
	hits, _, _ := runStats(recs)
	if !hitFor(hits["TD_EVE_BEACON"], "10.5.0.10 to 203.0.113.50") {
		t.Fatalf("beacon not found: %+v", hits)
	}
	if h := hits["TD_EVE_BEACON"][0]; len(h.Refs) != statMaxRefs || h.Time.IsZero() {
		t.Fatalf("refs %v time %v", h.Refs, h.Time)
	}
}

func TestStatBeaconJitterNegative(t *testing.T) {
	var recs []endpoint.Record
	for _, m := range []int{1, 2, 3, 10, 24, 25, 26, 40, 41, 59, 60, 61, 62, 80, 81, 90, 98, 99, 100, 108, 112, 115, 116, 118} { // :67-69 bursts
		recs = append(recs, eveFlow(float64(m*60), "10.5.0.11", "203.0.113.51", 443, 5))
	}
	for k := 0; k < 10; k++ { // :70-72 only 10
		recs = append(recs, eveFlow(float64(k*300), "10.5.0.12", "203.0.113.52", 443, 5))
	}
	for k := 0; k < 24; k++ { // :73-75 every 5 s
		recs = append(recs, eveFlow(float64(k*5), "10.5.0.13", "203.0.113.53", 443, 5))
		recs = append(recs, eveFlow(float64(k*300), "10.5.0.14", "10.5.9.9", 443, 5)) // :76-78 inside
		recs = append(recs, rec(endpoint.Record{Time: statT0.Add(time.Duration(k) * 5 * time.Minute), Kind: "network", Source: "sysmon", Host: "h", Exe: "agent", DestIP: "127.0.0.1", DestPort: 9000}))
	}
	// Spread 0.3: 23 gaps alternating 300 and 390 s (12 x 300, 11 x 390):
	// median 300, (p90 - p10) / median = 90 / 300.
	for k, at := 0, 0.0; k < 24; k++ {
		recs = append(recs, eveFlow(at, "10.5.0.15", "203.0.113.55", 443, 5))
		at += []float64{300, 390}[k%2]
	}
	hits, _, _ := runStats(recs)
	if len(hits["TD_EVE_BEACON"]) != 0 {
		t.Fatalf("unexpected beacons: %+v", hits["TD_EVE_BEACON"])
	}
}

// NTP polls on a timer by design (time sync is upstream's own named false
// positive, eve_hunts.py:82): destination port 123 is left out.
func TestStatBeaconSkipsNTP(t *testing.T) {
	var recs []endpoint.Record
	for k := 0; k < 24; k++ {
		recs = append(recs, eveFlow(float64(k*300), "10.5.0.17", "203.0.113.57", 123, 48))
	}
	if hits, _, _ := runStats(recs); len(hits["TD_EVE_BEACON"]) != 0 {
		t.Fatalf("NTP reported as a beacon: %+v", hits["TD_EVE_BEACON"])
	}
}

func TestStatBeaconBounded(t *testing.T) {
	var recs []endpoint.Record
	for k := 0; k < 2000; k++ {
		recs = append(recs, eveFlow(float64(k*60), "10.5.0.16", "203.0.113.56", 443, 5))
	}
	hits, notes, s := runStats(recs)
	if len(hits["TD_EVE_BEACON"]) != 1 || !strings.Contains(hits["TD_EVE_BEACON"][0].Detail, "2000 connections") {
		t.Fatalf("hits %+v", hits)
	}
	if s.trunc[hBeacon] != 2000-beaconMaxTimes || !slices.ContainsFunc(notes, func(n string) bool { return strings.HasPrefix(n, "TD_EVE_BEACON: 1743 value(s)") }) {
		t.Fatalf("trunc %d notes %q", s.trunc[hBeacon], notes)
	}
}

// The cases of tests/kql/fixtures/general/hunting/17-one-host-calling-one-outside-server-at-a-steady-interval.jsonl
// (blob 1adb8b25), transcribed as data: every row of a case has the same
// device, RemoteIP, port 443, ActionType and process svchost.exe; the
// rows differ only in _ago, listed in file order. A row is a host
// connection record (Exe, Host, DestIP). The query keeps only
// ConnectionSuccess (:17); AgentDFIR host network records are made
// connections, so a ConnectionFailed row has no record.
func TestStatBeaconKQLFixture(t *testing.T) {
	now := statT0.Add(24 * time.Hour)
	for _, c := range []struct {
		name         string
		want         bool
		remote, kind string
		agos         string
	}{
		{"24 connections to one outside address, five minutes apart", true, "203.0.113.50", "ConnectionSuccess", "120m 115m 110m 105m 100m 95m 90m 85m 80m 75m 70m 65m 60m 55m 50m 45m 40m 35m 30m 25m 20m 15m 10m 5m"},
		{"the same rhythm with a few seconds of jitter", true, "203.0.113.51", "ConnectionSuccess", "7200s 6893s 6586s 6299s 5992s 5685s 5398s 5091s 4784s 4497s 4190s 3883s 3596s 3289s 2982s 2695s 2388s 2081s 1794s 1487s 1200s 893s 586s 299s"},
		{"near miss: 24 connections in bursts, as browsing looks", false, "203.0.113.50", "ConnectionSuccess", "119m 118m 117m 110m 96m 95m 94m 80m 79m 61m 60m 59m 58m 40m 39m 30m 22m 21m 20m 12m 8m 5m 4m 2m"},
		{"near miss: a steady rhythm, but only 10 connections", false, "203.0.113.50", "ConnectionSuccess", "120m 115m 110m 105m 100m 95m 90m 85m 80m 75m"},
		{"near miss: 24 connections five seconds apart, a busy client and not a timer", false, "203.0.113.50", "ConnectionSuccess", "125s 120s 115s 110s 105s 100s 95s 90s 85s 80s 75s 70s 65s 60s 55s 50s 45s 40s 35s 30s 25s 20s 15s 10s"},
		{"near miss: a steady rhythm to an inside address", false, "10.20.30.40", "ConnectionSuccess", "120m 115m 110m 105m 100m 95m 90m 85m 80m 75m 70m 65m 60m 55m 50m 45m 40m 35m 30m 25m 20m 15m 10m 5m"},
		{"near miss: a steady rhythm of failed attempts", false, "203.0.113.50", "ConnectionFailed", "120m 115m 110m 105m 100m 95m 90m 85m 80m 75m 70m 65m 60m 55m 50m 45m 40m 35m 30m 25m 20m 15m 10m 5m"},
	} {
		var recs []endpoint.Record
		for _, a := range strings.Fields(c.agos) {
			if c.kind != "ConnectionSuccess" {
				continue
			}
			d, _ := time.ParseDuration(a)
			recs = append(recs, rec(endpoint.Record{Time: now.Add(-d), Kind: "network", Source: "sysmon", Host: "case-host", Exe: "svchost.exe", DestIP: c.remote, DestPort: 443}))
		}
		hits, _, _ := runStats(recs)
		if got := len(hits["TD_EVE_BEACON"]) > 0; got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestStatProbing(t *testing.T) {
	var recs []endpoint.Record
	for k := 0; k < 80; k++ { // run_tests.py:116-122
		recs = append(recs, eveHTTP(3000, "198.51.100.90", "10.5.0.40", "shop.example.test", fmt.Sprintf("/guess%d?x=1", k), 404))
		recs = append(recs, eveHTTP(3000, "198.51.100.91", "10.5.0.40", "shop.example.test", fmt.Sprintf("/missing%d.png", k%5), 404))
		recs = append(recs, eveHTTP(3000, "198.51.100.92", "10.5.0.40", "shop.example.test", fmt.Sprintf("/page%d", k), 200))
	}
	// 50 paths, 79% refused: just under the share.
	for k := 0; k < 100; k++ {
		st := 404
		if k%100 >= 79 {
			st = 200
		}
		recs = append(recs, eveHTTP(3000, "198.51.100.93", "10.5.0.40", "shop.example.test", fmt.Sprintf("/p%d", k%50), st))
	}
	hits, _, s := runStats(recs)
	if got := hits["TD_EVE_PROBING"]; len(got) != 1 || !hitFor(got, "client 198.51.100.90") {
		t.Fatalf("probing hits %+v", got)
	}
	// Bound: a client's path set stops at smallSetMax.
	if s.trunc[hProbing] == 0 {
		t.Fatal("path set not bounded")
	}
}

func TestStatProbingBounded(t *testing.T) {
	var recs []endpoint.Record
	for k := 0; k < 10000; k++ {
		recs = append(recs, eveHTTP(float64(k), "198.51.100.94", "10.5.0.40", "shop.example.test", fmt.Sprintf("/g%d", k), 404))
	}
	hits, _, s := runStats(recs)
	if len(hits["TD_EVE_PROBING"]) != 1 || s.values > smallSetMax {
		t.Fatalf("hits %d values %d", len(hits["TD_EVE_PROBING"]), s.values)
	}
}

func webReq(t time.Time, src, host, uri string, status int) endpoint.Record {
	return rec(endpoint.Record{Time: t, Kind: "network", Source: "webaccess", SourceIP: src, URL: uri},
		"c-ip", src, "cs-host", host, "cs-uri", uri, "sc-status", strconv.Itoa(status))
}

// behaviors/zeek/tests/make_pcap.py:139-153 at 093444b, as request records.
func TestStatRotatingProxy(t *testing.T) {
	at := statT0
	var recs []endpoint.Record
	next := func() time.Time { at = at.Add(time.Second); return at }
	for i := 0; i < 60; i++ {
		for j := 0; j < 2; j++ {
			recs = append(recs, webReq(next(), fmt.Sprintf("198.18.0.%d", i+1), "shop.example.test", "/wp-login.php", 404))
		}
	}
	for j := 0; j < 520; j++ {
		recs = append(recs, webReq(next(), "198.19.0.1", "late.example.test", "/admin", 404))
	}
	for i := 0; i < 60; i++ {
		recs = append(recs, webReq(next(), fmt.Sprintf("198.19.1.%d", i+1), "late.example.test", "/admin", 404))
	}
	for i := 0; i < 60; i++ { // near miss: a login page in normal use
		recs = append(recs, webReq(next(), fmt.Sprintf("198.18.2.%d", i+1), "portal.example.test", "/login", 200))
		if i < 6 {
			recs = append(recs, webReq(next(), fmt.Sprintf("198.18.2.%d", i+1), "portal.example.test", "/login", 401))
		}
	}
	for i := 0; i < 60; i++ { // near miss: 60 sources, 20 probes each (median above 10)
		for j := 0; j < 20; j++ {
			recs = append(recs, webReq(next(), fmt.Sprintf("198.20.0.%d", i+1), "busy.example.test", "/?q=union+select", 200))
		}
	}
	for i := 0; i < 60; i++ { // near miss: inside sources
		recs = append(recs, webReq(next(), fmt.Sprintf("10.9.0.%d", i+1), "intra.example.test", "/admin", 403))
	}
	hits, _, _ := runStats(recs)
	got := hits["TD_ROTATING_PROXY_PROBING"]
	if len(got) != 2 || !hitFor(got, "shop.example.test: 60") || !hitFor(got, "late.example.test: 61") {
		t.Fatalf("rotating proxy hits %+v", got)
	}
}

func TestStatRotatingProxyBounded(t *testing.T) {
	var recs []endpoint.Record
	for i := 0; i < 5000; i++ {
		recs = append(recs, webReq(statT0.Add(time.Duration(i)*time.Millisecond), fmt.Sprintf("198.18.%d.%d", i/250, i%250+1), "big.example.test", "/.env", 404))
	}
	hits, _, s := runStats(recs)
	if s.trunc[hProxy] != 5000-proxyMaxSources || len(hits["TD_ROTATING_PROXY_PROBING"]) != 1 {
		t.Fatalf("trunc %d hits %+v", s.trunc[hProxy], hits)
	}
}

// The cases of tests/kql/fixtures/general/hunting/18-outbound-volume-far-above-a-hosts-own-baseline.jsonl
// (blob 45d7898e), transcribed as data: SourceIP>DestinationIP:SentBytes@_ago
// per row, in file order. A row is a flow record with SentBytes as
// orig_bytes. now is a UTC midnight, so the query's DaysAgo windows are
// calendar days. Each case gets an anchor record 15 days back (another
// host, 1 byte): the hunt needs 14 days of evidence before the day it judges.
func TestStatEgressKQLFixture(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		want bool
		rows string
	}{
		{"2 GB sent today by a host that sends 20 MB a day", true, "10.50.0.11>198.51.100.20:20000000@30h 10.50.0.11>198.51.100.20:20000000@54h 10.50.0.11>198.51.100.20:20000000@78h 10.50.0.11>198.51.100.20:20000000@102h 10.50.0.11>198.51.100.20:20000000@126h 10.50.0.11>198.51.100.20:20000000@150h 10.50.0.11>198.51.100.20:20000000@174h 10.50.0.11>198.51.100.20:20000000@198h 10.50.0.11>198.51.100.20:20000000@222h 10.50.0.11>198.51.100.20:20000000@246h 10.50.0.11>198.51.100.20:20000000@270h 10.50.0.11>198.51.100.20:20000000@294h 10.50.0.11>198.51.100.20:20000000@318h 10.50.0.11>198.51.100.20:20000000@342h 10.50.0.11>198.51.100.20:1200000000@3h 10.50.0.11>198.51.100.20:800000000@2h"},
		{"1 GB sent today from an address with no traffic in the baseline", true, "10.50.0.12>198.51.100.20:1000000000@5h"},
		{"near miss: 1 GB today from a host that sends 900 MB every day", false, "10.50.0.13>198.51.100.20:900000000@30h 10.50.0.13>198.51.100.20:900000000@54h 10.50.0.13>198.51.100.20:900000000@78h 10.50.0.13>198.51.100.20:900000000@102h 10.50.0.13>198.51.100.20:900000000@126h 10.50.0.13>198.51.100.20:900000000@150h 10.50.0.13>198.51.100.20:900000000@174h 10.50.0.13>198.51.100.20:900000000@198h 10.50.0.13>198.51.100.20:900000000@222h 10.50.0.13>198.51.100.20:900000000@246h 10.50.0.13>198.51.100.20:900000000@270h 10.50.0.13>198.51.100.20:900000000@294h 10.50.0.13>198.51.100.20:900000000@318h 10.50.0.13>198.51.100.20:900000000@342h 10.50.0.13>198.51.100.20:1000000000@4h"},
		{"near miss: ten times its baseline, but only 200 MB", false, "10.50.0.14>198.51.100.20:20000000@30h 10.50.0.14>198.51.100.20:20000000@54h 10.50.0.14>198.51.100.20:20000000@78h 10.50.0.14>198.51.100.20:20000000@102h 10.50.0.14>198.51.100.20:20000000@126h 10.50.0.14>198.51.100.20:20000000@150h 10.50.0.14>198.51.100.20:20000000@174h 10.50.0.14>198.51.100.20:20000000@198h 10.50.0.14>198.51.100.20:20000000@222h 10.50.0.14>198.51.100.20:20000000@246h 10.50.0.14>198.51.100.20:20000000@270h 10.50.0.14>198.51.100.20:20000000@294h 10.50.0.14>198.51.100.20:20000000@318h 10.50.0.14>198.51.100.20:20000000@342h 10.50.0.14>198.51.100.20:200000000@4h"},
		{"near miss: 2 GB today to an inside address", false, "10.50.0.15>10.60.0.9:20000000@30h 10.50.0.15>10.60.0.9:20000000@54h 10.50.0.15>10.60.0.9:20000000@78h 10.50.0.15>10.60.0.9:20000000@102h 10.50.0.15>10.60.0.9:20000000@126h 10.50.0.15>10.60.0.9:20000000@150h 10.50.0.15>10.60.0.9:20000000@174h 10.50.0.15>10.60.0.9:20000000@198h 10.50.0.15>10.60.0.9:20000000@222h 10.50.0.15>10.60.0.9:20000000@246h 10.50.0.15>10.60.0.9:20000000@270h 10.50.0.15>10.60.0.9:20000000@294h 10.50.0.15>10.60.0.9:20000000@318h 10.50.0.15>10.60.0.9:20000000@342h 10.50.0.15>10.60.0.9:2000000000@4h"},
		{"near miss: the 2 GB day was last week, and today is ordinary", false, "10.50.0.16>198.51.100.20:20000000@30h 10.50.0.16>198.51.100.20:20000000@54h 10.50.0.16>198.51.100.20:20000000@78h 10.50.0.16>198.51.100.20:20000000@102h 10.50.0.16>198.51.100.20:20000000@126h 10.50.0.16>198.51.100.20:20000000@150h 10.50.0.16>198.51.100.20:20000000@174h 10.50.0.16>198.51.100.20:20000000@198h 10.50.0.16>198.51.100.20:20000000@222h 10.50.0.16>198.51.100.20:20000000@246h 10.50.0.16>198.51.100.20:20000000@270h 10.50.0.16>198.51.100.20:20000000@294h 10.50.0.16>198.51.100.20:20000000@318h 10.50.0.16>198.51.100.20:20000000@342h 10.50.0.16>198.51.100.20:2000000000@150h 10.50.0.16>198.51.100.20:20000000@4h"},
	} {
		recs := []endpoint.Record{rec(endpoint.Record{Time: now.Add(-15 * 24 * time.Hour), Kind: "network", Source: "zeek-conn", SourceIP: "10.99.0.1", DestIP: "198.51.100.1"}, "orig_bytes", "1")}
		for _, row := range strings.Fields(c.rows) {
			src, rest, _ := strings.Cut(row, ">")
			dst, rest, _ := strings.Cut(rest, ":")
			sent, a, _ := strings.Cut(rest, "@")
			d, _ := time.ParseDuration(a)
			recs = append(recs, rec(endpoint.Record{Time: now.Add(-d), Kind: "network", Source: "zeek-conn", SourceIP: src, DestIP: dst}, "orig_bytes", sent))
		}
		hits, _, _ := runStats(recs)
		if got := len(hits["TD_EGRESS_VOLUME_SPIKE"]) > 0; got != c.want {
			t.Errorf("%s: got %v, want %v (%+v)", c.name, got, c.want, hits["TD_EGRESS_VOLUME_SPIKE"])
		}
	}
}

func TestStatEgressBounded(t *testing.T) {
	var recs []endpoint.Record
	for d := 0; d < 60; d++ {
		recs = append(recs, rec(endpoint.Record{Time: statT0.Add(time.Duration(d) * 24 * time.Hour), Kind: "network", Source: "zeek-conn", SourceIP: "10.1.1.1", DestIP: "198.51.100.1"}, "orig_bytes", "10"))
	}
	s := observe(recs)
	if e := s.keys["TD_EGRESS_VOLUME_SPIKE\x0010.1.1.1"].Value.(*statEntry); e.cost != egressDays || len(e.state.(*egressState).days) != egressDays {
		t.Fatalf("egress state %+v", e)
	}
}

// TestStatFirstSeenNeedsLookback: a hunt with a lookback emits nothing,
// and says so, when the evidence before the event is shorter.
func TestStatFirstSeenNeedsLookback(t *testing.T) {
	day := 24 * time.Hour
	flow := func(at time.Time, b string) endpoint.Record {
		return rec(endpoint.Record{Time: at, Kind: "network", Source: "zeek-conn", SourceIP: "10.1.1.1", DestIP: "198.51.100.1"}, "orig_bytes", b)
	}
	for _, c := range []struct {
		name, id string
		recs     []endpoint.Record
		fire     bool
		note     string
	}{
		{"egress, 10 days of evidence", "TD_EGRESS_VOLUME_SPIKE", []endpoint.Record{flow(statT0, "1"), flow(statT0.Add(10*day), "900000000")}, false,
			"TD_EGRESS_VOLUME_SPIKE: 1 event(s) in the first 14 days of evidence were not judged (the hunt needs 14 days before an event)"},
		{"egress, 15 days", "TD_EGRESS_VOLUME_SPIKE", []endpoint.Record{flow(statT0, "1"), flow(statT0.Add(15*day), "900000000")}, true, ""},
		{"egress, 15 days, busy baseline", "TD_EGRESS_VOLUME_SPIKE", []endpoint.Record{flow(statT0, "1"), flow(statT0.Add(10*day), "300000000"), flow(statT0.Add(15*day), "900000000")}, false, ""},
	} {
		hits, notes, _ := runStats(c.recs)
		if got := len(hits[c.id]) > 0; got != c.fire {
			t.Errorf("%s: fired %v, want %v", c.name, got, c.fire)
		}
		if c.note != "" && !slices.Contains(notes, c.note) {
			t.Errorf("%s: notes %q, want %q", c.name, notes, c.note)
		}
		if c.note == "" && len(notes) > 0 {
			t.Errorf("%s: unexpected notes %q", c.name, notes)
		}
	}
}

func tdFinding(rule, tech string) schema.Finding {
	return schema.Finding{RuleID: rule, MitreATTACK: tech}
}

// tests/eve/run_tests.py:80-99: the alert is a TD finding on the host.
// 50 MB is the hunt's default (eve_hunts.py:196); the cases send 60 MB
// where upstream's test lowers the threshold to 200 KB (:149).
// A first-seen hunt never claims "new" after it dropped a key: host A's
// 900 MB days are evicted (two keys at most), and its 1 GB last day would
// otherwise be judged against an empty baseline.
func TestStatEgressNotNewAfterEviction(t *testing.T) {
	day := func(d int) time.Time { return statT0.Add(time.Duration(d) * 24 * time.Hour) }
	flow := func(at time.Time, src, b string) endpoint.Record {
		return rec(endpoint.Record{Time: at, Kind: "network", Source: "zeek-conn", SourceIP: src, DestIP: "198.51.100.1"}, "orig_bytes", b)
	}
	recs := []endpoint.Record{flow(day(0), "10.0.0.9", "1")}
	for d := 1; d < 15; d++ {
		recs = append(recs, flow(day(d), "10.0.0.1", "900000000"))
	}
	recs = append(recs, flow(day(15), "10.0.0.2", "1"), flow(day(15).Add(time.Minute), "10.0.0.3", "1"), flow(day(15).Add(2*time.Minute), "10.0.0.1", "1000000000"))
	s := NewStats(2, nil)
	for _, r := range recs {
		s.Observe(r)
	}
	hits, _ := s.Finish()
	if s.evicted[hEgress] == 0 || len(hits) != 0 {
		t.Fatalf("evicted %d hits %+v", s.evicted[hEgress], hits)
	}
}

func TestStatUploadAfterAlert(t *testing.T) {
	big, small := 60e6, 10e3
	alert := func(at float64, host string) [2]any {
		return [2]any{tdFinding("TD_SURI_3801050", "T1071"), rec(endpoint.Record{Time: statT0.Add(time.Duration(at) * time.Second), Kind: "dns", Source: "suricata", SourceIP: host, DestIP: "10.5.0.53"})}
	}
	recs := []endpoint.Record{
		eveFlow(1060, "10.5.0.20", "198.51.100.70", 443, big),
		eveFlow(900, "10.5.0.21", "198.51.100.71", 443, 5), eveFlow(1060, "10.5.0.21", "198.51.100.71", 443, big),
		eveFlow(1060, "10.5.0.22", "198.51.100.72", 443, big),
		eveFlow(8200, "10.5.0.23", "198.51.100.73", 443, big),
		eveFlow(1060, "10.5.0.24", "198.51.100.74", 443, small),
		eveFlow(940, "10.5.0.25", "198.51.100.75", 443, big),
	}
	hits, _, _ := runStats(recs, alert(1000, "10.5.0.20"), alert(1000, "10.5.0.21"), alert(1000, "10.5.0.23"), alert(1000, "10.5.0.24"), alert(1000, "10.5.0.25"),
		[2]any{tdFinding("SOME_OTHER_RULE", ""), recs[3]})
	got := hits["TD_EVE_UPLOAD_AFTER_ALERT"]
	if len(got) != 1 || !hitFor(got, "10.5.0.20 sent 60.0 MB to 198.51.100.70") || len(got[0].Refs) != 2 {
		t.Fatalf("upload hits %+v", got)
	}
}

func TestStatUploadBounded(t *testing.T) {
	var recs []endpoint.Record
	for i := 0; i < addrSetMax+100; i++ {
		recs = append(recs, eveFlow(float64(i), "10.5.0.30", fmt.Sprintf("198.%d.%d.1", 51+i/250, i%250), 443, 60e6))
	}
	s := observe(recs)
	e := s.keys["TD_EVE_UPLOAD_AFTER_ALERT\x0010.5.0.30"].Value.(*statEntry)
	if p := e.state.(*uploadState); len(p.firstUse) != addrSetMax || len(p.big) != uploadMaxFlows || e.cost != addrSetMax+uploadMaxFlows {
		t.Fatalf("upload state: %d addresses, %d flows, cost %d", len(p.firstUse), len(p.big), e.cost)
	}
}

func TestStatsSkipTimelessRecords(t *testing.T) {
	var recs []endpoint.Record
	for k := 0; k < 24; k++ {
		r := eveFlow(float64(k*300), "10.5.0.10", "203.0.113.50", 443, 5)
		r.Time = time.Time{}
		r.SetRaw("flow.start", "")
		recs = append(recs, r)
	}
	y := webReq(statT0, "198.18.0.1", "h", "/.env", 404)
	y.Source = "yara"
	recs = append(recs, y)
	hits, _, s := runStats(recs)
	if len(hits) != 0 || s.values != 0 || len(s.keys) != 0 {
		t.Fatalf("timeless records were used: %+v", hits)
	}
}

// TestStatsMemoryBound: 100,000 keys, each also holding values up to the
// global budget, stay well under the 256 MiB W3 gate.
func TestStatsMemoryBound(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates the worst case")
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	s := NewStats(0, nil)
	for i := 0; i < 1000; i++ { // beacon times: 257 values in each of 1,000 keys
		for k := 0; k < 300; k++ {
			s.Observe(eveFlow(float64(k), "10.0.0.1", fmt.Sprintf("198.51.%d.%d", i/250, i%250), 443, 1))
		}
	}
	host := strings.Repeat("h", 300) // probing keys with a 128-byte part, 5 paths each
	for i := 0; i < 120_000; i++ {
		ip := fmt.Sprintf("203.%d.%d.%d", i/62500, i/250%250, i%250)
		for k := 0; k < 5; k++ {
			s.Observe(eveHTTP(float64(i), ip, "10.0.0.2", host+strconv.Itoa(i), "/p"+strconv.Itoa(k), 404))
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if len(s.keys) > 100_000 || s.values > maxStatValues || s.values < maxStatValues*9/10 {
		t.Fatalf("keys %d values %d", len(s.keys), s.values)
	}
	grown := int64(after.HeapInuse) - int64(before.HeapInuse)
	t.Logf("keys %d values %d heap +%d MiB evicted %v", len(s.keys), s.values, grown>>20, s.evicted)
	if grown > 160<<20 {
		t.Fatalf("heap grew %d MiB", grown>>20)
	}
}
