package rulepack

import (
	"cmp"
	"container/list"
	"fmt"
	"hash/fnv"
	"maps"
	"math"
	"math/bits"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/mitre"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// Built-in statistics hunts: logic Sigma 2.1 cannot express (inter-arrival
// percentiles, medians per source, first-seen against a lookback), ported
// from ThreatDefence upstream at 093444b (read as data; file:line cited per
// hunt). The engine feeds released records in event-time order (Observe)
// and its own findings (Finding); hits come from Finish.
//
// Bounds. Every key of every hunt lives in one LRU of at most maxKeys keys,
// and every stored value (a time, a gap, a set member, a finding) counts
// against maxStatValues over all keys. Past either, the least recently
// updated key is dropped and counted; a first-seen hunt that lost a key
// stops judging "new" (a dropped history would make an old value look new).
// Worst case at 100,000 keys: a key string is at most 3 parts of 128 bytes
// plus the hunt ID (<= 420 B), its entry and state structs about 400 B, and
// statMaxRefs ref headers 80 B, so about 0.9 KiB a key, 90 MiB in all; a
// stored value is at most 64 B including map overhead (uint64 hashes, int64
// times, 16 B string headers sharing the record's bytes), 500,000 x 64 B =
// 31 MiB. About 121 MiB, under the 256 MiB W3 gate; TestStatsMemoryBound
// measures 90 MiB of heap for 100,000 keys (a 128-byte part each)
// holding 500,000 values.
// Hits: at most one per key, or per key and closed 40-minute bin
// (TD_ROTATING_PROXY_PROBING, which needs 50 sources each), or per kept
// large flow (TD_EVE_UPLOAD_AFTER_ALERT, 64 a host), or per address a site
// stores (TD_APPSERVICE_PUBLISH_NEW_ADDRESS: each stored address is a value,
// so its hits stay under maxStatValues; none after an eviction).

// StatHunt describes one built-in statistics hunt.
type StatHunt struct {
	ID, Title, Severity, MITRE string
	Units                      []string // ThreatDefence units it covers
	Description, FalsePositive string
	Lookback                   time.Duration // first-seen hunts: history the event needs
}

// StatHit is one hunt result. Refs are the contributing records (at most
// statMaxRefs), Time the newest of them.
type StatHit struct {
	Hunt   *StatHunt
	Time   time.Time
	Detail string
	Refs   []string
	idx    int
}

const (
	statMaxRefs     = 5
	maxStatValues   = 500_000
	statPartLen     = 128
	beaconMaxTimes  = 257 // the last 256 gaps
	sprayMaxGaps    = 256
	proxyMaxSources = 4096
	addrSetMax      = 4096
	smallSetMax     = 64  // sets compared with a small threshold (paths 50, users 20, resources 3)
	uploadMaxFlows  = 64  // large flows kept per host
	alertsMax       = 256 // TD findings kept per host / entity
)

// StatHunts lists the hunts in output order.
var StatHunts = []StatHunt{
	{ID: "TD_EVE_BEACON", Title: "One inside host calling one outside address at a steady interval", Severity: "MEDIUM", MITRE: "T1071", Units: []string{"EVE-BEACON", "U28"},
		Description:   "At least 20 connections from one inside host to one outside address and port (not 123, NTP), median gap at least 30 s, (p90 gap - p10 gap) / median at most 0.2.",
		FalsePositive: "Software that polls on a timer: update checks, monitoring agents, mail clients, time sync."},
	{ID: "TD_EVE_PROBING", Title: "One client requesting many paths and getting mostly 401, 403 or 404", Severity: "LOW", MITRE: "T1595.003", Units: []string{"EVE-PROBING"},
		Description:   "One client requested at least 50 different paths (query string cut) from one web server and at least 80% of the answers were 401, 403 or 404.",
		FalsePositive: "A search engine crawling a site with many dead links; a site migration that broke its own links."},
	{ID: "TD_ROTATING_PROXY_PROBING", Title: "One site probed through many rotating outside addresses", Severity: "MEDIUM", MITRE: "T1090.002", Units: []string{"ZEEK-B-ROTPROXY", "U14"},
		Description:   "In one 40-minute window at least 50 outside addresses sent payload requests, or refused login and admin requests, to one host, with a median of at most 10 probes per address and probes at least half of those requests.",
		FalsePositive: "CDNs, uptime monitoring and partner integrations."},
	{ID: "TD_EGRESS_VOLUME_SPIKE", Title: "Outbound volume far above a host's own baseline", Severity: "MEDIUM", MITRE: "T1041", Units: []string{"U29"}, Lookback: 14 * 24 * time.Hour,
		Description:   "An inside address sent at least 500 MB to outside addresses on the last UTC day of the evidence, at least 5 times its busiest day of the 14 days before.",
		FalsePositive: "Backups, software distribution, a new upload job, the first day of a new host."},
	{ID: "TD_EVE_UPLOAD_AFTER_ALERT", Title: "Large upload to a new address soon after an alert on the host", Severity: "MEDIUM", MITRE: "T1041", Units: []string{"EVE-UPLOAD"},
		Description:   "A flow of at least 50 MB from an inside host to an outside address the host first used after a ThreatDefence finding on it, starting within 1 hour of that finding.",
		FalsePositive: "A backup or a software upload that happens to follow an alert."},
	{ID: "TD_AZURE_SPRAY_FAST", Title: "Password spray at a fixed rhythm", Severity: "HIGH", MITRE: "T1110.003", Units: []string{"U05"},
		Description:   "One IP address and user agent failed at least 200 Entra sign-ins for at least 20 users in one hour, with a median gap of 2 seconds or less.",
		FalsePositive: "A misconfigured service retrying stale credentials for many accounts."},
	{ID: "TD_AZURE_SP_NEW_RESOURCES", Title: "One application requesting tokens for many resources in minutes", Severity: "MEDIUM", MITRE: "T1526", Units: []string{"U06"}, Lookback: 30 * 24 * time.Hour,
		Description:   "A service principal got tokens for at least 3 resources in 15 minutes and did not do so in the 30 days before.",
		FalsePositive: "A new integration or a deployment pipeline that touches several Azure services."},
	{ID: "TD_APPSERVICE_PUBLISH_NEW_ADDRESS", Title: "App Service publishing sign-in from an address not used before", Severity: "MEDIUM", MITRE: "T1078.004", Units: []string{"U08"}, Lookback: 90 * 24 * time.Hour,
		Description:   "A Kudu or FTP publishing sign-in to an App Service from an address that site has not seen in the 90 days before.",
		FalsePositive: "A developer on a new network or a new deployment agent."},
	{ID: "TD_MULTI_TACTIC_ENTITY", Title: "Three ATT&CK tactics on one host, account or address in 15 minutes", Severity: "MEDIUM", Units: []string{"U01"},
		Description:   "Findings of at least 3 different rules covering at least 3 ATT&CK tactics name the same host, account or IP address inside one 15-minute window.",
		FalsePositive: "A busy test system that runs attack simulations."},
}

// Hunt indexes, in StatHunts order.
const (
	hBeacon = iota
	hProbing
	hProxy
	hEgress
	hUpload
	hSpray
	hSPNew
	hAppSvc
	hMulti
	nHunts
)

// Stats holds the per-hunt bounded state. Not safe for concurrent use.
type Stats struct {
	home     []netip.Prefix
	maxKeys  int
	keys     map[string]*list.Element
	lru      *list.List
	values   int
	first    [nHunts]time.Time // each hunt's first and last record time (its evidence span)
	last     [nHunts]time.Time
	evicted  [nHunts]int
	short    [nHunts]int // events inside the first Lookback of evidence, not judged
	trunc    [nHunts]int
	disorder [nHunts]int
	hits     []StatHit
	done     bool
}

type statEntry struct {
	key   string
	hunt  int
	cost  int
	refs  []string
	state any
}

// NewStats returns the hunts' state. maxKeys <= 0 means 100,000; homeNet
// nil means the rules' default %home_net%.
func NewStats(maxKeys int, homeNet []string) *Stats {
	if maxKeys <= 0 {
		maxKeys = 100_000
	}
	if homeNet == nil {
		homeNet = defaultPlaceholders["home_net"]
	}
	s := &Stats{maxKeys: maxKeys, keys: map[string]*list.Element{}, lru: list.New()}
	for _, n := range homeNet {
		if p, err := parseCIDR(strings.TrimSpace(n)); err == nil {
			s.home = append(s.home, p)
		}
	}
	return s
}

// Timeless reports whether a record must stay out of time statistics.
func Timeless(rec endpoint.Record) bool {
	return rec.Time.IsZero() || rec.Source == "yara" || rec.Source == "yara-native"
}

func raw(rec endpoint.Record, keys ...string) string {
	for _, k := range keys {
		if v := rec.Raw[k]; len(v) > 0 && v[0] != "" {
			return v[0]
		}
	}
	return ""
}

func (s *Stats) addr(v string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(v))
	return a.Unmap(), err == nil && a.Zone() == ""
}

func (s *Stats) inside(v string) bool {
	a, ok := s.addr(v)
	if !ok {
		return false
	}
	for _, p := range s.home {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// outside: not in the home net (eve_hunts.py:85), and not an address that
// never leaves the host or link (KQL 17 keeps only RemoteIPType Public).
func (s *Stats) outside(v string) bool {
	a, ok := s.addr(v)
	return ok && !s.inside(v) && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && !a.IsUnspecified()
}

func isFlow(rec endpoint.Record) bool {
	return (rec.Source == "suricata" && raw(rec, "event_type") == "flow") || rec.Source == "zeek-conn"
}

func isEVEHTTP(rec endpoint.Record) bool {
	return rec.Source == "suricata" && raw(rec, "event_type") == "http"
}

func azureCategory(rec endpoint.Record) string {
	if rec.Provider != "azure" {
		return ""
	}
	return strings.ToLower(raw(rec, "category"))
}

// Wants reports whether some hunt reads rec (cheap: no address parsing).
func (s *Stats) Wants(rec endpoint.Record) bool {
	if rec.Kind == "network" && (isFlow(rec) || rec.Exe != "" || len(rec.Raw["sc-status"]) > 0 || isEVEHTTP(rec)) {
		return true
	}
	switch azureCategory(rec) {
	case "signinlogs", "noninteractiveusersigninlogs", "serviceprincipalsigninlogs", "appserviceauditlogs":
		return true
	}
	return false
}

// entry returns the state of (hunt, parts), creating it with mk, and
// marks it most recently used.
func (s *Stats) entry(h int, mk func() any, parts ...string) *statEntry {
	for i, p := range parts {
		parts[i] = trimPart(p)
	}
	k := StatHunts[h].ID + "\x00" + strings.Join(parts, "\x00")
	if el, ok := s.keys[k]; ok {
		s.lru.MoveToFront(el)
		return el.Value.(*statEntry)
	}
	e := &statEntry{key: k, hunt: h, state: mk()}
	s.keys[k] = s.lru.PushFront(e)
	s.evict(e)
	return e
}

func trimPart(p string) string {
	if len(p) > statPartLen {
		return p[:statPartLen]
	}
	return p
}

// grow charges n values (negative frees) to e and evicts past the budget.
func (s *Stats) grow(e *statEntry, n int) {
	e.cost += n
	s.values += n
	s.evict(e)
}

func (s *Stats) evict(keep *statEntry) {
	for len(s.keys) > s.maxKeys || s.values > maxStatValues {
		el := s.lru.Back()
		v := el.Value.(*statEntry)
		if v == keep {
			if el = el.Prev(); el == nil {
				return
			}
			v = el.Value.(*statEntry)
		}
		s.drop(el)
		s.evicted[v.hunt]++
	}
}

func (s *Stats) drop(el *list.Element) {
	v := el.Value.(*statEntry)
	s.lru.Remove(el)
	delete(s.keys, v.key)
	s.values -= v.cost
}

func (e *statEntry) ref(r string) {
	if r != "" && len(e.refs) < statMaxRefs && !slices.Contains(e.refs, r) {
		e.refs = append(e.refs, r)
	}
}

func h64(v string) uint64 {
	f := fnv.New64a()
	f.Write([]byte(v))
	return f.Sum64()
}

// percentile is upstream's nearest-rank percentile of a sorted list
// (general/suricata-eve/eve_hunts.py:70-72); every hunt here uses it.
func percentile(sorted []float64, p float64) float64 {
	i := int(math.RoundToEven(p / 100 * float64(len(sorted)-1))) // Python round() is half to even
	return sorted[min(len(sorted)-1, max(0, i))]
}

func (s *Stats) span(h int, t time.Time) {
	if s.first[h].IsZero() || t.Before(s.first[h]) {
		s.first[h] = t
	}
	if t.After(s.last[h]) {
		s.last[h] = t
	}
}

// covered applies the lookback rule: an event at t is judged only when
// the hunt's evidence starts at least Lookback before it.
func (s *Stats) covered(h int, t time.Time) bool {
	if t.Sub(s.first[h]) >= StatHunts[h].Lookback {
		return true
	}
	s.short[h]++
	return false
}

func (s *Stats) hit(h int, e *statEntry, t time.Time, detail string) {
	s.hits = append(s.hits, StatHit{Hunt: &StatHunts[h], idx: h, Time: t, Detail: detail, Refs: slices.Clone(e.refs)})
}

// Observe feeds one released record (event-time order; a record older
// than its key's state is counted and skipped where order matters).
func (s *Stats) Observe(rec endpoint.Record) {
	if s.done || Timeless(rec) || !s.Wants(rec) {
		return
	}
	if rec.Kind == "network" {
		if isFlow(rec) {
			s.flow(rec)
		} else if rec.Exe != "" && rec.DestIP != "" {
			s.beacon(rec, cmp.Or(rec.SourceIP, rec.Host), rec.SourceIP == "", rec.Time)
		}
		if len(rec.Raw["sc-status"]) > 0 {
			s.proxy(rec)
		}
		if isEVEHTTP(rec) {
			s.probing(rec)
		}
		return
	}
	switch azureCategory(rec) {
	case "signinlogs", "noninteractiveusersigninlogs":
		s.spray(rec)
	case "serviceprincipalsigninlogs":
		s.spNew(rec)
	case "appserviceauditlogs":
		s.appSvc(rec)
	}
}

// flowStart is the EVE flow start, else the record time
// (eve_hunts.py:87 `when(e, "start") or when(e)`).
func flowStart(rec endpoint.Record) time.Time {
	if v := raw(rec, "flow.start"); v != "" {
		if t, err := time.Parse("2006-01-02T15:04:05.999999999-0700", v); err == nil {
			return t
		}
	}
	return rec.Time
}

func flowBytes(rec endpoint.Record) float64 {
	f, _ := strconv.ParseFloat(raw(rec, "flow.bytes_toserver", "orig_bytes"), 64)
	return f
}

func (s *Stats) flow(rec endpoint.Record) {
	if !s.inside(rec.SourceIP) || !s.outside(rec.DestIP) {
		return
	}
	t := flowStart(rec)
	s.beacon(rec, rec.SourceIP, false, t)
	s.upload(rec, t)
	s.egress(rec)
}

// --- TD_EVE_BEACON: eve_hunts.py:80-101 (defaults :193-195); KQL
// general/sentinel/hunting/17-one-host-calling-one-outside-server-at-a-steady-interval.kql:11-27.

type beaconState struct {
	n     int
	times []int64 // the newest beaconMaxTimes start times (unix ns), ring
	next  int
}

func (s *Stats) beacon(rec endpoint.Record, src string, hostOnly bool, t time.Time) {
	// Port 123: NTP polls on a timer by design; time sync is upstream's own
	// named false positive (eve_hunts.py:82).
	if src == "" || rec.DestPort == 123 || !s.outside(rec.DestIP) || (!hostOnly && !s.inside(src)) {
		return
	}
	s.span(hBeacon, t)
	e := s.entry(hBeacon, func() any { return &beaconState{} }, src, rec.DestIP, strconv.Itoa(rec.DestPort), rec.Operation)
	b := e.state.(*beaconState)
	b.n++
	if len(b.times) < beaconMaxTimes {
		b.times = append(b.times, t.UnixNano())
		s.grow(e, 1)
	} else {
		b.times[b.next] = t.UnixNano()
		b.next = (b.next + 1) % beaconMaxTimes
		s.trunc[hBeacon]++
	}
	e.ref(rec.Ref)
}

func (s *Stats) finishBeacon(e *statEntry) {
	b := e.state.(*beaconState)
	if b.n < 20 {
		return
	}
	ts := slices.Clone(b.times)
	slices.Sort(ts)
	gaps := make([]float64, 0, len(ts)-1)
	for i := 1; i < len(ts); i++ {
		gaps = append(gaps, float64(ts[i]-ts[i-1])/1e9)
	}
	slices.Sort(gaps)
	med := percentile(gaps, 50)
	if med < 30 {
		return
	}
	spread := (percentile(gaps, 90) - percentile(gaps, 10)) / med
	if spread <= 0.2 {
		p := strings.Split(e.key, "\x00")
		s.hit(hBeacon, e, time.Unix(0, ts[len(ts)-1]).UTC(), fmt.Sprintf("%s to %s port %s: %d connections, median gap %.0f s, spread %.2f.", p[1], p[2], p[3], b.n, med, spread))
	}
}

// --- TD_EVE_PROBING: eve_hunts.py:163-180 (defaults :200-201).

type probingState struct {
	paths          map[uint64]struct{}
	total, refused int
}

func (s *Stats) probing(rec endpoint.Record) {
	e := s.entry(hProbing, func() any { return &probingState{paths: map[uint64]struct{}{}} }, rec.SourceIP, rec.DestIP, raw(rec, "http.hostname"))
	p := e.state.(*probingState)
	path, _, _ := strings.Cut(raw(rec, "http.url"), "?")
	if _, ok := p.paths[h64(path)]; !ok {
		if len(p.paths) < smallSetMax { // the threshold is 50 different paths
			p.paths[h64(path)] = struct{}{}
			s.grow(e, 1)
		} else {
			s.trunc[hProbing]++
		}
	}
	p.total++
	switch raw(rec, "http.status") {
	case "401", "403", "404":
		p.refused++
		e.ref(rec.Ref)
	}
	s.span(hProbing, rec.Time)
}

func (s *Stats) finishProbing(e *statEntry) {
	p := e.state.(*probingState)
	share := float64(p.refused) / float64(p.total)
	if len(p.paths) >= 50 && share >= 0.8 {
		k := strings.Split(e.key, "\x00")
		s.hit(hProbing, e, s.last[hProbing], fmt.Sprintf("client %s to %s (%s): %d requests, %d or more different paths, %.0f%% answered 401, 403 or 404.", k[1], k[2], k[3], p.total, len(p.paths), share*100))
	}
}

// --- TD_ROTATING_PROXY_PROBING: behaviors/zeek/agentic-behaviors/rotating-proxy-probing.zeek:26-83
// (probe = payload, or a sensitive path answered >= 400; the share of
// probes), with the median per source of
// general/sentinel/hunting/01-one-site-probed-through-rotating-proxies.kql:24-32.
// Patterns: behaviors/zeek/agentic-behaviors/main.zeek:34-41 (= the KQL's :13-14).

var (
	payloadURI   = regexp.MustCompile(`(?i)(union(\s|\+|%20)+select|sleep\(|extractvalue|\.\./|%2e%2e|/etc/passwd|<script|%3cscript|\$\{|\{\{|/\.git/|/\.env|wp-config|phpinfo)`)
	sensitiveURI = regexp.MustCompile(`(?i)/(login|signin|admin|wp-admin|wp-login|api/auth|user/login|account|checkout|upload)`)
)

const proxyWindow = 40 * time.Minute

type proxyState struct {
	bin        int64
	perSource  map[uint64]int
	probes, ok int
}

func (s *Stats) proxy(rec endpoint.Record) {
	code, err := strconv.Atoi(raw(rec, "sc-status"))
	src := cmp.Or(raw(rec, "c-ip"), rec.SourceIP)
	if err != nil || code < 200 || !s.outside(src) { // zeek :70 (1xx is not final), KQL :20
		return
	}
	uri := cmp.Or(raw(rec, "cs-uri"), rec.URL)
	payload := payloadURI.MatchString(uri)
	if !payload && !sensitiveURI.MatchString(uri) {
		return
	}
	host := strings.ToLower(cmp.Or(raw(rec, "cs-host"), rec.DestIP))
	bin := rec.Time.UnixNano() / int64(proxyWindow)
	s.span(hProxy, rec.Time)
	e := s.entry(hProxy, func() any { return &proxyState{bin: bin, perSource: map[uint64]int{}} }, host)
	p := e.state.(*proxyState)
	switch {
	case bin < p.bin:
		s.disorder[hProxy]++
		return
	case bin > p.bin:
		s.finishProxy(e)
		s.grow(e, -len(p.perSource))
		*p = proxyState{bin: bin, perSource: map[uint64]int{}}
		e.refs = nil
	}
	if payload || code >= 400 {
		p.probes++
		k := h64(src)
		if _, seen := p.perSource[k]; seen || len(p.perSource) < proxyMaxSources {
			if !seen {
				s.grow(e, 1)
			}
			p.perSource[k]++
		} else {
			s.trunc[hProxy]++
		}
		e.ref(rec.Ref)
	} else {
		p.ok++
	}
}

func (s *Stats) finishProxy(e *statEntry) {
	p := e.state.(*proxyState)
	if len(p.perSource) < 50 || float64(p.probes)/float64(p.probes+p.ok) < 0.5 {
		return
	}
	counts := make([]float64, 0, len(p.perSource))
	for _, n := range p.perSource {
		counts = append(counts, float64(n))
	}
	slices.Sort(counts)
	if med := percentile(counts, 50); med <= 10 {
		start := time.Unix(0, p.bin*int64(proxyWindow)).UTC()
		s.hit(hProxy, e, start.Add(proxyWindow), fmt.Sprintf("%s: %d outside addresses, %d probes, median %.0f per address, in the 40 minutes from %s.",
			strings.SplitN(e.key, "\x00", 2)[1], len(p.perSource), p.probes, med, start.Format(time.RFC3339)))
	}
}

// --- TD_EGRESS_VOLUME_SPIKE: general/sentinel/hunting/18-outbound-volume-far-above-a-hosts-own-baseline.kql:11-28.
// Days are UTC calendar days. As upstream judges only "today" (:23), only
// the last day of the hunt's evidence is judged, against the 14 before it.

type daySum struct {
	day int64
	sum float64
}

type egressState struct{ days []daySum } // the newest 15 days, oldest first

const egressDays = 15

func (s *Stats) egress(rec endpoint.Record) {
	s.span(hEgress, rec.Time)
	day := rec.Time.Unix() / 86400
	e := s.entry(hEgress, func() any { return &egressState{} }, rec.SourceIP)
	p := e.state.(*egressState)
	n := len(p.days)
	switch {
	case n > 0 && day < p.days[n-1].day:
		s.disorder[hEgress]++
		return
	case n == 0 || day > p.days[n-1].day:
		p.days = append(p.days, daySum{day: day})
		if len(p.days) > egressDays {
			p.days = p.days[1:]
		} else {
			s.grow(e, 1)
		}
		e.refs = nil
	}
	p.days[len(p.days)-1].sum += flowBytes(rec)
	e.ref(rec.Ref)
}

func (s *Stats) finishEgress(e *statEntry) {
	p := e.state.(*egressState)
	today := p.days[len(p.days)-1]
	if today.day != s.last[hEgress].Unix()/86400 || today.sum < 500_000_000 {
		return
	}
	busiest := 0.0
	for _, d := range p.days[:len(p.days)-1] {
		if today.day-d.day <= 14 {
			busiest = max(busiest, d.sum)
		}
	}
	start := time.Unix(today.day*86400, 0).UTC()
	if today.sum < 5*busiest || !s.covered(hEgress, start) || s.evicted[hEgress] > 0 {
		return
	}
	s.hit(hEgress, e, start.Add(24*time.Hour-time.Nanosecond), fmt.Sprintf("%s sent %.0f MB on %s; its busiest day of the 14 before was %.0f MB.",
		strings.SplitN(e.key, "\x00", 2)[1], today.sum/1e6, start.Format("2006-01-02"), busiest/1e6))
}

// --- TD_EVE_UPLOAD_AFTER_ALERT: eve_hunts.py:104-131 (defaults :196-198).
// An alert is a ThreatDefence finding (rule ID TD_...) naming the host as
// source or destination, as upstream counts alerts whose name starts "TD ".

type bigFlow struct {
	t     int64
	dst   uint64
	bytes float64
	ref   string
	disp  string
}

type uploadState struct {
	firstUse map[uint64]int64
	big      []bigFlow
	alerts   []int64
}

func newUpload() any { return &uploadState{firstUse: map[uint64]int64{}} }

func (s *Stats) upload(rec endpoint.Record, t time.Time) {
	e := s.entry(hUpload, newUpload, rec.SourceIP)
	p := e.state.(*uploadState)
	d := h64(rec.DestIP)
	if at, ok := p.firstUse[d]; ok {
		p.firstUse[d] = min(at, t.UnixNano())
	} else if len(p.firstUse) < addrSetMax {
		p.firstUse[d] = t.UnixNano()
		s.grow(e, 1)
	} else {
		s.trunc[hUpload]++
	}
	if b := flowBytes(rec); b >= 50_000_000 && len(p.big) < uploadMaxFlows {
		p.big = append(p.big, bigFlow{t: t.UnixNano(), dst: d, bytes: b, ref: rec.Ref, disp: trimPart(rec.DestIP) + " port " + strconv.Itoa(rec.DestPort)})
		s.grow(e, 1)
	} else if b >= 50_000_000 {
		s.trunc[hUpload]++
	}
}

func (s *Stats) finishUpload(e *statEntry) {
	p := e.state.(*uploadState)
	slices.Sort(p.alerts)
	for _, f := range p.big {
		var before []int64
		for _, at := range p.alerts {
			if f.t-at >= 0 && f.t-at <= int64(time.Hour) {
				before = append(before, at)
			}
		}
		fu, known := p.firstUse[f.dst]
		if len(before) == 0 || !known || fu < before[0] || s.evicted[hUpload] > 0 {
			continue
		}
		h := StatHit{Hunt: &StatHunts[hUpload], idx: hUpload, Time: time.Unix(0, f.t).UTC(), Refs: append([]string{f.ref}, e.refs...),
			Detail: fmt.Sprintf("%s sent %.1f MB to %s, %.0f s after a ThreatDefence finding on the host; it had not used that address before the finding.",
				strings.SplitN(e.key, "\x00", 2)[1], f.bytes/1e6, f.disp, float64(f.t-before[len(before)-1])/1e9)}
		if len(h.Refs) > statMaxRefs {
			h.Refs = h.Refs[:statMaxRefs]
		}
		s.hits = append(s.hits, h)
	}
}

// Finding feeds one of the engine's own findings, with the record it is
// on: ThreatDefence findings are alerts for TD_EVE_UPLOAD_AFTER_ALERT.
func (s *Stats) Finding(f schema.Finding, rec endpoint.Record) {
	if s.done || Timeless(rec) || slices.ContainsFunc(StatHunts, func(h StatHunt) bool { return h.ID == f.RuleID }) {
		return // a hunt's own finding never counts (three-attack-tactics...yaml:20)
	}
	if strings.HasPrefix(f.RuleID, "TD_") {
		for _, ip := range []string{rec.SourceIP, rec.DestIP} {
			if s.inside(ip) {
				e := s.entry(hUpload, newUpload, ip)
				p := e.state.(*uploadState)
				if len(p.alerts) >= alertsMax {
					p.alerts = slices.Delete(p.alerts, 0, 1)
					s.trunc[hUpload]++
				} else {
					s.grow(e, 1)
				}
				p.alerts = append(p.alerts, rec.Time.UnixNano())
				e.ref(rec.Ref)
			}
		}
	}
	s.multi(f, rec)
}

// --- TD_AZURE_SPRAY_FAST: behaviors/sentinel/hunting/05-password-spray-at-a-fixed-rhythm.kql:10-20
// (also analytics/fixed-rhythm-password-spray.yaml:19-25), per hour.

type sprayState struct {
	bin      int64
	last     time.Time // kept across hours, as prev() is
	attempts int
	users    map[uint64]struct{}
	gaps     []float64
}

func (s *Stats) spray(rec endpoint.Record) {
	rt := raw(rec, "ResultType")
	if rt == "" || rt == "0" {
		return
	}
	s.span(hSpray, rec.Time)
	bin := rec.Time.UnixNano() / int64(time.Hour)
	e := s.entry(hSpray, func() any { return &sprayState{bin: bin, users: map[uint64]struct{}{}} }, raw(rec, "IPAddress"), raw(rec, "userAgent", "UserAgent"))
	p := e.state.(*sprayState)
	if rec.Time.Before(p.last) {
		s.disorder[hSpray]++
		return
	}
	if bin > p.bin {
		s.finishSpray(e)
		s.grow(e, -len(p.users)-len(p.gaps))
		p.bin, p.attempts, p.users, p.gaps, e.refs = bin, 0, map[uint64]struct{}{}, nil, nil
	}
	if !p.last.IsZero() {
		g := float64(rec.Time.Unix() - p.last.Unix()) // datetime_diff('second', ...): second boundaries crossed
		if len(p.gaps) < sprayMaxGaps {
			p.gaps = append(p.gaps, g)
			s.grow(e, 1)
		} else {
			copy(p.gaps, p.gaps[1:])
			p.gaps[len(p.gaps)-1] = g
			s.trunc[hSpray]++
		}
	}
	p.last = rec.Time
	p.attempts++
	if u := h64(strings.ToLower(raw(rec, "UserPrincipalName"))); len(p.users) < smallSetMax {
		if _, ok := p.users[u]; !ok {
			p.users[u] = struct{}{}
			s.grow(e, 1)
		}
	}
	e.ref(rec.Ref)
}

func (s *Stats) finishSpray(e *statEntry) {
	p := e.state.(*sprayState)
	if p.attempts < 200 || len(p.users) < 20 || len(p.gaps) == 0 {
		return
	}
	g := slices.Clone(p.gaps)
	slices.Sort(g)
	if med := percentile(g, 50); med <= 2 {
		k := strings.Split(e.key, "\x00")
		s.hit(hSpray, e, p.last, fmt.Sprintf("IP %s, user agent %q: %d failed sign-ins for %d or more users in the hour from %s, median gap %.0f s.",
			k[1], k[2], p.attempts, len(p.users), time.Unix(0, p.bin*int64(time.Hour)).UTC().Format(time.RFC3339), med))
	}
}

// --- TD_AZURE_SP_NEW_RESOURCES: behaviors/sentinel/hunting/06-one-application-hitting-many-resources.kql:10-22.
// History: a 15-minute bin with >= 3 resources in the 30 days before.

type spState struct {
	bin       int64
	resources map[uint64]struct{}
	lastHit   int64 // start of the newest bin with >= 3 resources (unix ns), 0 none
	name      string
}

func (s *Stats) spNew(rec endpoint.Record) {
	if raw(rec, "ResultType") != "0" {
		return
	}
	id := raw(rec, "properties.servicePrincipalId", "ServicePrincipalId")
	if id == "" {
		return
	}
	s.span(hSPNew, rec.Time)
	bin := rec.Time.UnixNano() / int64(15*time.Minute)
	e := s.entry(hSPNew, func() any { return &spState{bin: bin, resources: map[uint64]struct{}{}} }, id)
	p := e.state.(*spState)
	switch {
	case bin < p.bin:
		s.disorder[hSPNew]++
		return
	case bin > p.bin:
		s.finishSP(e)
		s.grow(e, -len(p.resources))
		p.bin, p.resources, e.refs = bin, map[uint64]struct{}{}, nil
	}
	p.name = trimPart(raw(rec, "properties.servicePrincipalName", "ServicePrincipalName"))
	r := h64(raw(rec, "properties.resourceDisplayName", "ResourceDisplayName"))
	if _, ok := p.resources[r]; !ok && len(p.resources) < smallSetMax {
		p.resources[r] = struct{}{}
		s.grow(e, 1)
		e.ref(rec.Ref)
	}
}

func (s *Stats) finishSP(e *statEntry) {
	p := e.state.(*spState)
	if len(p.resources) < 3 {
		return
	}
	start := p.bin * int64(15*time.Minute)
	prior := p.lastHit
	p.lastHit = start
	t := time.Unix(0, start).UTC()
	if (prior != 0 && start-prior <= int64(30*24*time.Hour)) || !s.covered(hSPNew, t) || s.evicted[hSPNew] > 0 {
		return
	}
	s.hit(hSPNew, e, t.Add(15*time.Minute), fmt.Sprintf("service principal %s (%s): tokens for %d resources in the 15 minutes from %s, none such in the 30 days before.",
		p.name, strings.SplitN(e.key, "\x00", 2)[1], len(p.resources), t.Format(time.RFC3339)))
}

// --- TD_APPSERVICE_PUBLISH_NEW_ADDRESS: behaviors/sentinel/hunting/07-azure-capability-checks-validate-sweeps-and-kudu-sign-ins.kql:33-41.

type appSvcState struct{ seen map[uint64]int64 }

func (s *Stats) appSvc(rec endpoint.Record) {
	site := strings.ToLower(cmp.Or(rec.Resource, raw(rec, "_ResourceId")))
	a := raw(rec, "properties.UserAddress", "UserAddress")
	if site == "" || a == "" {
		return
	}
	s.span(hAppSvc, rec.Time)
	e := s.entry(hAppSvc, func() any { return &appSvcState{seen: map[uint64]int64{}} }, site)
	p := e.state.(*appSvcState)
	k, t := h64(a), rec.Time.UnixNano()
	prev, ok := p.seen[k]
	switch {
	case ok && t < prev:
		s.disorder[hAppSvc]++
		return
	case !ok && len(p.seen) >= addrSetMax:
		s.trunc[hAppSvc]++ // the site's address set is full: newness unknown
		return
	case !ok:
		s.grow(e, 1)
	}
	p.seen[k] = t
	if (ok && t-prev <= int64(90*24*time.Hour)) || !s.covered(hAppSvc, rec.Time) || s.evicted[hAppSvc] > 0 {
		return
	}
	e.refs = nil
	e.ref(rec.Ref)
	s.hit(hAppSvc, e, rec.Time, fmt.Sprintf("publishing sign-in to %s from %s (protocol %s, user %s), an address the site had not used in the 90 days before.",
		trimPart(site), trimPart(a), trimPart(raw(rec, "properties.Protocol", "Protocol")), trimPart(raw(rec, "properties.User", "User"))))
}

// --- TD_MULTI_TACTIC_ENTITY: behaviors/sentinel/analytics/three-attack-tactics-on-one-entity-in-15-minutes.yaml:15-46.
// Windows of 15 minutes start every 5 minutes; a finding counts in each
// window that holds it. Tactics come from the rule's ATT&CK technique
// (the ATT&CK v20 tactic short names; v20 has no defense-evasion).

var tacticBits = map[string]uint32{}

func init() {
	for i, t := range []string{"reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
		"stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection",
		"command-and-control", "exfiltration", "impact"} {
		tacticBits[t] = 1 << i
	}
}

type tacticHit struct {
	t       int64
	rule    string
	tactics uint32
	ref     string
}

type multiState struct{ hits []tacticHit }

// multi counts a finding with an ATT&CK technique for its entities.
func (s *Stats) multi(f schema.Finding, rec endpoint.Record) {
	var mask uint32
	for _, t := range mitre.ATTACKTactics(f.MitreATTACK) {
		mask |= tacticBits[t]
	}
	if mask == 0 {
		return
	}
	s.span(hMulti, rec.Time)
	// The acting side only: a destination (a resolver, a proxy) would join
	// the findings of every host that talks to it. A built-in local account
	// exists on every host, so it is one entity per host.
	acct := strings.ToLower(rec.User)
	if localAccount(acct) {
		acct = strings.ToLower(rec.Host) + `\` + acct
		if rec.Host == "" {
			acct = "" // no host to tell it apart
		}
	}
	for _, ent := range [][2]string{{"host", strings.ToLower(rec.Host)}, {"account", acct}, {"ip", rec.SourceIP}} {
		if ent[1] == "" {
			continue
		}
		e := s.entry(hMulti, func() any { return &multiState{} }, ent[0], ent[1])
		p := e.state.(*multiState)
		if len(p.hits) >= alertsMax {
			p.hits = slices.Delete(p.hits, 0, 1)
			s.trunc[hMulti]++
		} else {
			s.grow(e, 1)
		}
		p.hits = append(p.hits, tacticHit{t: rec.Time.UnixNano(), rule: f.RuleID, tactics: mask, ref: rec.Ref})
	}
}

// localAccount: built-in accounts every host has (Linux root and uid 0;
// the Windows service and admin accounts), with or without a domain part.
func localAccount(u string) bool {
	if i := strings.LastIndexAny(u, `\\/`); i >= 0 {
		u = u[i+1:]
	}
	switch u {
	case "root", "0", "system", "localsystem", "local system", "administrator", "networkservice", "network service",
		"localservice", "local service", "defaultaccount", "guest", "nobody", "daemon":
		return true
	}
	return false
}

// tacticMatching is the most rules that can each be given a tactic of its
// own (bipartite matching, augmenting paths): masks has one tactic set per
// rule. At most alertsMax rules and 16 tactics.
func tacticMatching(masks []uint32) int {
	var owner [32]int // tactic bit -> rule index + 1
	var try func(r int, seen *uint32) bool
	try = func(r int, seen *uint32) bool {
		for m := masks[r] &^ *seen; m != 0; m &= m - 1 {
			b := bits.TrailingZeros32(m)
			*seen |= 1 << b
			if owner[b] == 0 || try(owner[b]-1, seen) {
				owner[b] = r + 1
				return true
			}
		}
		return false
	}
	n := 0
	for r := range masks {
		var seen uint32
		if try(r, &seen) {
			n++
		}
	}
	return n
}

func (s *Stats) finishMulti(e *statEntry) {
	p := e.state.(*multiState)
	const step, window = int64(5 * time.Minute), int64(15 * time.Minute)
	best, bestTactics, bestRules, bestStart := 0, 0, 0, int64(0)
	var bestRefs []string
	starts := map[int64]bool{}
	for _, h := range p.hits {
		b := h.t - ((h.t%step)+step)%step
		for _, w := range []int64{b - 2*step, b - step, b} {
			starts[w] = true
		}
	}
	keys := make([]int64, 0, len(starts))
	for w := range starts {
		keys = append(keys, w)
	}
	slices.Sort(keys)
	for _, w := range keys {
		var mask uint32
		rules := map[string]uint32{}
		var refs []string
		for _, h := range p.hits {
			if h.t >= w && h.t < w+window {
				mask |= h.tactics
				rules[h.rule] |= h.tactics
				if len(refs) < statMaxRefs && !slices.Contains(refs, h.ref) {
					refs = append(refs, h.ref)
				}
			}
		}
		ids := slices.Sorted(maps.Keys(rules))
		masks := make([]uint32, len(ids))
		for i, id := range ids {
			masks[i] = rules[id]
		}
		// Three rules that each bring a tactic of their own; one rule whose
		// technique spans several tactics supplies only one of them.
		if n := tacticMatching(masks); n >= 3 && n > best {
			best, bestTactics, bestRules, bestStart, bestRefs = n, bits.OnesCount32(mask), len(rules), w, refs
		}
	}
	if best == 0 {
		return
	}
	k := strings.Split(e.key, "\x00")
	e.refs = bestRefs
	s.hit(hMulti, e, time.Unix(0, bestStart+window).UTC(), fmt.Sprintf("%s %s: %d rules covering %d ATT&CK tactics, %d of the rules each with a tactic of its own, in the 15 minutes from %s.",
		k[1], k[2], bestRules, bestTactics, best, time.Unix(0, bestStart).UTC().Format(time.RFC3339)))
}

// Finish judges every open key and returns the hits in hunt order (key
// order within a hunt), and the coverage notes. Later calls return nothing.
func (s *Stats) Finish() ([]StatHit, []string) {
	if s.done {
		return nil, nil
	}
	s.done = true
	fin := [...]func(*statEntry){hBeacon: s.finishBeacon, hProbing: s.finishProbing, hProxy: s.finishProxy, hSpray: s.finishSpray,
		hEgress: s.finishEgress, hUpload: s.finishUpload, hSPNew: s.finishSP, hAppSvc: func(*statEntry) {}, hMulti: s.finishMulti}
	keys := make([]string, 0, len(s.keys))
	for k := range s.keys {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		e := s.keys[k].Value.(*statEntry)
		fin[e.hunt](e)
	}
	hits := s.hits
	slices.SortStableFunc(hits, func(a, b StatHit) int { return a.idx - b.idx })
	var notes []string
	for h := range StatHunts {
		id := StatHunts[h].ID
		if n := s.short[h]; n > 0 {
			m := int(StatHunts[h].Lookback / (24 * time.Hour))
			notes = append(notes, fmt.Sprintf("%s: %d event(s) in the first %d days of evidence were not judged (the hunt needs %d days before an event)", id, n, m, m))
		}
		if s.evicted[h] > 0 {
			notes = append(notes, fmt.Sprintf("%s: %d key(s) dropped at the state cap (%d keys, %d values); results may be missing", id, s.evicted[h], s.maxKeys, maxStatValues))
		}
		if s.trunc[h] > 0 {
			notes = append(notes, fmt.Sprintf("%s: %d value(s) past a per-key cap were not kept", id, s.trunc[h]))
		}
		if s.disorder[h] > 0 {
			notes = append(notes, fmt.Sprintf("%s: %d record(s) older than their key's state were skipped", id, s.disorder[h]))
		}
	}
	s.keys, s.lru = nil, list.New()
	return hits, notes
}
