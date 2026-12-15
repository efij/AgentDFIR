package correlate

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// Transcript-free evaluation: the "fields" rules of the loaded packs run
// over endpoint records with no agent transcript involved. The same
// ExternalEngine serves the offline path (EvaluateExternal: analyze
// --endpoint, hunt --endpoint) and the live one (monitor --record --tail
// --detect), so a closed input gives the same findings either way.
//
// A record that is another engine's alert (endpoint.IsExternalAlert) never
// counts as a witness: it becomes one EXTERNAL_ALERT finding carrying the
// engine's claim, linked to a native finding on the same underlying event
// when there is one. Only rules whose logsource product equals the alert's
// Source (product: yara on a YARA match, product: suricata for
// TD_SURI_<sid>) run on it, each match a lead finding next to the
// unchanged EXTERNAL_ALERT; no other rule sees it.

// ExternalOptions bound the evaluation. Zero values take the defaults.
type ExternalOptions struct {
	// DedupWindow: a second match of the same rule on the same event
	// identity within this much event time is suppressed (default 5m).
	DedupWindow time.Duration
	// MaxDedup caps the dedup set (least recently used out, default 100000).
	MaxDedup int
	// Reorder is how far behind the newest event time a record may arrive
	// and still be put back in order for correlation rules (default 1m).
	Reorder time.Duration
	// MaxReorder caps the records held for reordering (default 10000).
	MaxReorder int
	// MaxCorrelationKeys caps the correlation group keys (default 10000).
	MaxCorrelationKeys int
	// MaxSuppressed caps the suppressed matches listed (all are counted).
	MaxSuppressed int
	// Sealed reports whether a record reference cites bytes sealed in the
	// case (<artifact_id>:<line>). Nil means sealing is not known (hunt,
	// monitor) and alerts carry no sealed/unsealed label.
	Sealed func(ref string) bool
	// Sources maps a lineage key (endpoint.LineageOf) to the sealed
	// reference of the record it is the key of: a log line or a receipt.
	Sources map[string]string
	// Corroborated maps an endpoint record reference to the transcript
	// tool call that record corroborated (CorroborationIndex). A native
	// finding on such a record also cites the tool call, so chains can use
	// it as a step, and takes the match's attribution.
	Corroborated map[string]Corroboration
	// Placeholders overrides the values of the rules' expand placeholders
	// (names without the % signs, e.g. "home_net"). Nil keeps the defaults.
	Placeholders map[string][]string
	// Scanned names alert Sources whose scanner ran over the evidence even
	// if it matched nothing (hunt --yara: yara-native). The rules that run
	// on such an alert count as evaluated, so a clean scan is not reported
	// as "not evaluated".
	Scanned []string
}

// Corroboration is the transcript tool call one endpoint record matched.
type Corroboration struct {
	EventRef    string
	Attribution *schema.Attribution
}

// CorroborationIndex indexes the endpoint matches by record reference.
func CorroborationIndex(matches []Match, events []schema.Event) map[string]Corroboration {
	byID := make(map[string]*schema.Event, len(events))
	for i := range events {
		byID[events[i].EventID] = &events[i]
	}
	out := map[string]Corroboration{}
	for _, m := range matches {
		ev := byID[m.EventID]
		if ev == nil || m.Record.Ref == "" {
			continue
		}
		out[m.Record.Ref] = Corroboration{EventRef: fmt.Sprintf("%s:%d (artifact %s, offset %d)", ev.SourcePath, ev.SourceLine, shortID(ev.SourceArtifact), ev.SourceOffset), Attribution: m.Attribution}
	}
	return out
}

func (o *ExternalOptions) defaults() {
	if o.DedupWindow <= 0 {
		o.DedupWindow = 5 * time.Minute
	}
	if o.MaxDedup <= 0 {
		o.MaxDedup = 100000
	}
	if o.Reorder <= 0 {
		o.Reorder = time.Minute
	}
	if o.MaxReorder <= 0 {
		o.MaxReorder = 10000
	}
	if o.MaxCorrelationKeys <= 0 {
		o.MaxCorrelationKeys = 10000
	}
	if o.MaxSuppressed <= 0 {
		o.MaxSuppressed = 1000
	}
}

// SuppressedMatch is a rule match that produced no finding, and why.
type SuppressedMatch struct {
	Rule   string `json:"rule"`
	Ref    string `json:"ref"`
	Event  string `json:"event"` // event identity
	Reason string `json:"reason"`
}

// ExternalResult is what an evaluation produced.
type ExternalResult struct {
	Findings        []schema.Finding   `json:"findings"`
	Suppressed      []SuppressedMatch  `json:"suppressed,omitempty"`
	SuppressedTotal int                `json:"suppressed_total"`
	Coverage        []HostRuleCoverage `json:"coverage,omitempty"` // fields rules not evaluated
	Rules           int                `json:"rules"`              // fields rules loaded
	Records         int                `json:"records"`
	ExternalAlerts  int                `json:"external_alerts"`
	SameEvent       int                `json:"same_event"` // external alerts on an event a native finding already covers
	NoEventTime     int                `json:"no_event_time"`
	Late            int                `json:"late"`             // arrived after their reorder window closed
	ReorderOverflow int                `json:"reorder_overflow"` // released early at MaxReorder
	CorrelationLate int                `json:"correlation_late"` // older than their group's window
	CorrelationKeys int                `json:"correlation_evicted"`
	DedupEvicted    int                `json:"dedup_evicted"`
	// CorrelationTimeless counts records a correlation would have read but
	// that carry no event time, or whose time is a scan's output time
	// (YARA): they are kept out of time windows.
	CorrelationTimeless int `json:"correlation_timeless,omitempty"`
	// CorrelationTruncated counts values a value_sum/avg/percentile group
	// dropped at its cap; its aggregate is then over the newest values.
	CorrelationTruncated int `json:"correlation_truncated,omitempty"`
	// StatsTimeless counts records a statistics hunt would have read that
	// carry no event time, or a scan's output time (YARA): kept out.
	StatsTimeless int `json:"stats_timeless,omitempty"`
	// StatNotes: statistics hunts that could not judge an event (evidence
	// shorter than their lookback) or that dropped state at a cap.
	StatNotes []string `json:"stat_notes,omitempty"`
}

// ExternalEngine evaluates records one at a time. Not safe for concurrent
// use; the caller serializes Feed.
type ExternalEngine struct {
	opts   ExternalOptions
	rules  []rulepack.Rule
	seen   []bool // rule index -> a record carrying its logsource was loaded
	byCls  map[string][]int
	corr   *rulepack.Correlator
	refBy  [][]int // rule index -> the correlations that list it in rules
	quiet  []bool  // rule index -> referenced only by correlations without generate: no finding of its own
	dedup  *lru
	native map[string]string   // underlying event (or "lin:"+lineage) -> native finding ref
	leads  map[string][]string // native finding ref -> alerts that are leads for it
	held   []heldRec
	mark   time.Time // newest event time released to the correlator
	maxT   time.Time // newest event time seen
	// Statistics hunts read the same released stream. Records only they
	// read (corr false) are held beside the correlation records under
	// their own cap and watermark (maxS), so the correlation release,
	// Late and ReorderOverflow stay as they were without them.
	stats        *rulepack.Stats
	maxS         time.Time
	nCorr, nStat int
	res          ExternalResult
	// alert rules that are one num equality (TD_SURI_<sid> on
	// alert.signature_id), by product, field and value: with ~950 of them
	// trying each rule cost about 2.5 ms per alert (2,000 alerts in 4.9 s).
	byNum  map[string]map[string]map[float64][]int
	numIdx []bool
}

type heldRec struct {
	rec  endpoint.Record
	recv time.Time
	cls  []int
	refs []int // rules that matched and that correlations reference
	corr bool  // a correlation reads it (else only the statistics hunts)
}

const maxClassCache = 1024

// NewExternalEngine prepares the fields rules of packs.
func NewExternalEngine(packs []rulepack.Pack, opts ExternalOptions) *ExternalEngine {
	opts.defaults()
	e := &ExternalEngine{opts: opts, byCls: map[string][]int{}, corr: rulepack.NewCorrelator(opts.MaxCorrelationKeys),
		dedup: newLRU(opts.MaxDedup), native: map[string]string{}, leads: map[string][]string{},
		stats: rulepack.NewStats(0, opts.Placeholders["home_net"])}
	for _, p := range packs {
		for _, r := range p.Rules {
			if r.Match.Type != "fields" {
				continue
			}
			r, err := r.WithPlaceholders(opts.Placeholders)
			if err != nil {
				e.res.Coverage = append(e.res.Coverage, HostRuleCoverage{Rule: r.ID, Missing: err.Error()})
				continue
			}
			e.rules = append(e.rules, r)
		}
	}
	e.seen = make([]bool, len(e.rules))
	e.refBy = make([][]int, len(e.rules))
	idx := map[string]int{}
	for i, r := range e.rules {
		if _, ok := idx[r.ID]; !ok { // the first, as rulepack.Dedupe keeps
			idx[r.ID] = i
		}
	}
	for i, r := range e.rules {
		if c := r.Match.Correlation; c != nil {
			for _, ref := range c.Rules {
				if j, ok := idx[ref]; ok {
					e.refBy[j] = append(e.refBy[j], i)
				}
			}
		}
	}
	e.quiet = make([]bool, len(e.rules))
	for j, by := range e.refBy {
		e.quiet[j] = len(by) > 0
		for _, i := range by {
			e.quiet[j] = e.quiet[j] && !e.rules[i].Match.Correlation.Generate
		}
	}
	e.byNum, e.numIdx = map[string]map[string]map[float64][]int{}, make([]bool, len(e.rules))
	for i, r := range e.rules {
		ls := r.Match.Logsource
		field, vals, ok := r.NumEquality()
		if !ok || ls == nil || ls.Product == "" || r.Match.Correlation != nil {
			continue
		}
		for _, src := range rulepack.EngineSources(ls.Product) { // keyed by the alert Source
			if e.byNum[src] == nil {
				e.byNum[src] = map[string]map[float64][]int{}
			}
			byVal := e.byNum[src][field]
			if byVal == nil {
				byVal = map[float64][]int{}
				e.byNum[src][field] = byVal
			}
			for _, v := range vals {
				byVal[v] = append(byVal[v], i)
			}
		}
		e.numIdx[i] = true
	}
	for _, src := range opts.Scanned {
		for _, i := range e.engineRules(endpoint.Record{Kind: endpoint.KindExternalAlert, Source: src}) {
			e.seen[i] = true
		}
	}
	e.res.Rules = len(e.rules)
	return e
}

// EvaluateExternal runs the fields rules of packs over recs, in event-time
// order, and returns every finding, the suppressed matches and the rules
// that could not be evaluated.
func EvaluateExternal(recs []endpoint.Record, packs []rulepack.Pack, opts ExternalOptions) ExternalResult {
	sorted := append([]endpoint.Record(nil), recs...)
	// External alerts go last so each can find the native finding on its
	// event whichever was logged first; they never feed correlations.
	sort.SliceStable(sorted, func(i, j int) bool {
		ai, aj := endpoint.IsExternalAlert(sorted[i]), endpoint.IsExternalAlert(sorted[j])
		if ai != aj {
			return aj
		}
		return sorted[i].Time.Before(sorted[j].Time)
	})
	e := NewExternalEngine(packs, opts)
	var out []schema.Finding
	for _, r := range sorted {
		out = append(out, e.Feed(r, time.Time{})...)
	}
	out = append(out, e.Flush()...)
	// The native finding a sealed alert is a lead for says so: it carries
	// the proof, the alert adds no second witness (the grade native1 gave
	// it stands either way).
	for i := range out {
		if len(out[i].EvidenceRefs) > 0 && out[i].SourceKind != "external_alert" {
			for _, l := range e.leads[out[i].RuleID+" "+out[i].EvidenceRefs[0]] {
				out[i].Related = append(out[i].Related, l)
			}
			if c, ok := opts.Corroborated[out[i].EvidenceRefs[0]]; ok {
				// Behavior and attribution stay separate: the rule matched
				// the record; the match ties the record to a tool call.
				out[i].EvidenceRefs = append(out[i].EvidenceRefs, c.EventRef)
				out[i].Related = append(out[i].Related, "the record corroborated the transcript tool call at "+c.EventRef)
				if c.Attribution != nil {
					out[i].Attribution = c.Attribution
				}
			}
		}
	}
	res := e.Result()
	res.Findings = out
	return res
}

// Feed evaluates one record. recv is when it was received (zero offline).
// Single-event rules answer at once; correlation rules see the record once
// its reorder window has passed (Tick, Flush, or a newer record).
func (e *ExternalEngine) Feed(rec endpoint.Record, recv time.Time) []schema.Finding {
	e.res.Records++
	if endpoint.IsExternalAlert(rec) {
		out := append(e.externalAlert(rec), e.alertRules(rec)...)
		e.statFindings(out, rec)
		return out
	}
	if rec.Time.IsZero() {
		e.res.NoEventTime++
	}
	cls := e.classRules(rec)
	var out []schema.Finding
	id := eventIdentity(rec)
	hasCorr := false
	var refs []int
	var memo rulepack.Memo // derived fields computed once for this record
	for _, i := range cls {
		e.seen[i] = true
		r := e.rules[i]
		if r.Match.Correlation != nil {
			hasCorr = true
			continue
		}
		ok, sels := r.MatchRecordMemo(rec, &memo)
		if !ok {
			continue
		}
		if len(e.refBy[i]) > 0 {
			refs = append(refs, i)
		}
		if e.quiet[i] {
			continue
		}
		f := e.native1(r, rec, recv, "Matched selection(s): "+strings.Join(sels, ", ")+".")
		if e.keep(r.ID, id, rec) {
			out = append(out, f)
		}
	}
	e.statFindings(out, rec)
	hasCorr = hasCorr || refs != nil
	st := e.stats.Wants(rec)
	timeless := rulepack.Timeless(rec)
	if hasCorr && timeless {
		e.res.CorrelationTimeless++
	}
	if st && timeless {
		e.res.StatsTimeless++
	}
	if (hasCorr || st) && !timeless {
		if hasCorr && !e.mark.IsZero() && rec.Time.Before(e.mark) {
			e.res.Late++
		}
		// Kept sorted by event time: insert after every record not newer.
		at := sort.Search(len(e.held), func(i int) bool { return e.held[i].rec.Time.After(rec.Time) })
		e.held = append(e.held, heldRec{})
		copy(e.held[at+1:], e.held[at:])
		e.held[at] = heldRec{rec: rec, recv: recv, cls: cls, refs: refs, corr: hasCorr}
		if hasCorr {
			e.nCorr++
			if rec.Time.After(e.maxT) {
				e.maxT = rec.Time
			}
		} else {
			e.nStat++
		}
		if rec.Time.After(e.maxS) {
			e.maxS = rec.Time
		}
		out = append(out, e.release(e.maxT.Add(-e.opts.Reorder), e.maxS.Add(-e.opts.Reorder))...)
		for e.nCorr > e.opts.MaxReorder {
			out = append(out, e.releaseUntilCorr()...)
		}
		for e.nStat > e.opts.MaxReorder {
			e.releaseOldestStat()
		}
	}
	return out
}

// releaseOldestStat hands the oldest statistics-only record to the hunts
// past its cap, leaving correlation records where they are.
func (e *ExternalEngine) releaseOldestStat() {
	i := slices.IndexFunc(e.held, func(h heldRec) bool { return !h.corr })
	e.stats.Observe(e.held[i].rec)
	e.held = slices.Delete(e.held, i, i+1)
	e.nStat--
}

// releaseUntilCorr releases held records up to and including the oldest
// correlation record: one early release past MaxReorder.
func (e *ExternalEngine) releaseUntilCorr() []schema.Finding {
	e.res.ReorderOverflow++
	var out []schema.Finding
	for len(e.held) > 0 {
		corr := e.held[0].corr
		out = append(out, e.releaseFirst()...)
		if corr {
			break
		}
	}
	return out
}

// Tick releases held records received more than the reorder window before
// now (and every record older than them), so a quiet source still gets
// its correlations evaluated.
func (e *ExternalEngine) Tick(now time.Time) []schema.Finding {
	cut := now.Add(-e.opts.Reorder)
	var wm, wmAll time.Time
	for _, h := range e.held {
		if !h.recv.IsZero() && h.recv.Before(cut) && h.rec.Time.After(wmAll) {
			wmAll = h.rec.Time
			if h.corr && h.rec.Time.After(wm) {
				wm = h.rec.Time
			}
		}
	}
	if wmAll.IsZero() {
		return nil
	}
	return e.release(wm, wmAll)
}

// Flush releases every held record (end of input) and reports the
// statistics hunts, which judge the whole input.
func (e *ExternalEngine) Flush() []schema.Finding {
	var out []schema.Finding
	for len(e.held) > 0 {
		out = append(out, e.releaseFirst()...)
	}
	hits, notes := e.stats.Finish()
	for _, h := range hits {
		out = append(out, e.statFinding(h))
	}
	e.res.StatNotes = append(e.res.StatNotes, notes...)
	return out
}

// statFindings gives the engine's findings on rec to the statistics hunts
// (TD findings as alerts, ATT&CK tactics per entity).
func (e *ExternalEngine) statFindings(fs []schema.Finding, rec endpoint.Record) {
	for _, f := range fs {
		e.stats.Finding(f, rec)
	}
}

// statFinding reports a statistics hunt, citing its contributing records
// the way a native finding cites its one record.
func (e *ExternalEngine) statFinding(h rulepack.StatHit) schema.Finding {
	src := "on network telemetry"
	if strings.HasPrefix(h.Hunt.ID, "TD_AZURE") || strings.HasPrefix(h.Hunt.ID, "TD_APPSERVICE") {
		src = "on Azure telemetry"
	} else if h.Hunt.ID == "TD_MULTI_TACTIC_ENTITY" {
		src = "over its own findings"
	}
	f := schema.Finding{
		RuleID: h.Hunt.ID, Severity: h.Hunt.Severity, Title: h.Hunt.Title,
		Description:  h.Hunt.Description + " " + h.Detail + " Built-in statistics hunt evaluated by AgentDFIR " + src + "; no agent transcript was involved.",
		EvidenceRefs: h.Refs, Status: schema.StateObserved, Endpoint: schema.StateObserved,
		MitreATTACK: h.Hunt.MITRE, FalsePositive: h.Hunt.FalsePositive,
		SourceKind: "native", Attribution: unknownAttribution(),
		Timestamp: h.Time.UTC().Format(time.RFC3339Nano),
	}
	if e.opts.Sealed != nil {
		f.ProofGrade = schema.ProofVerified
		for _, r := range h.Refs {
			if !e.opts.Sealed(r) {
				f.ProofGrade = schema.ProofExternalUnverified
			}
		}
	}
	return f
}

// Result returns the counters and coverage so far (Findings left empty:
// they were returned by Feed, Tick and Flush).
func (e *ExternalEngine) Result() ExternalResult {
	r := e.res
	r.Suppressed = append([]SuppressedMatch(nil), r.Suppressed...)
	r.Coverage = append([]HostRuleCoverage(nil), r.Coverage...)
	r.CorrelationLate, r.CorrelationKeys, r.DedupEvicted = e.corr.Late, e.corr.Evicted, e.dedup.evicted
	r.CorrelationTruncated = e.corr.Truncated
	// A correlation over rules is evaluated when a rule it lists is.
	seen := append([]bool(nil), e.seen...)
	for changed := true; changed; {
		changed = false
		for i, c := range e.refBy {
			for _, j := range c {
				if seen[i] && !seen[j] {
					seen[j], changed = true, true
				}
			}
		}
	}
	for i, rl := range e.rules {
		if !seen[i] {
			why := "no loaded source carries logsource " + logsourceText(rl.Match.Logsource)
			if c := rl.Match.Correlation; c != nil && len(c.Rules) > 0 {
				why = "no loaded source carries a rule it correlates: " + strings.Join(c.Rules, ", ")
			}
			r.Coverage = append(r.Coverage, HostRuleCoverage{Rule: rl.ID, Missing: why})
		}
	}
	return r
}

// release hands held records to the correlator and the statistics hunts
// in event-time order (e.held is kept sorted): a correlation record at or
// before wmCorr, a statistics-only record at or before wmStat. wmStat is
// never before wmCorr (both callers take it over all held records), so a
// statistics-only record never holds back a correlation record behind it.
func (e *ExternalEngine) release(wmCorr, wmStat time.Time) []schema.Finding {
	var out []schema.Finding
	for len(e.held) > 0 {
		wm := wmStat
		if e.held[0].corr {
			wm = wmCorr
		}
		if e.held[0].rec.Time.After(wm) {
			break
		}
		out = append(out, e.releaseFirst()...)
	}
	return out
}

func (e *ExternalEngine) releaseFirst() []schema.Finding {
	h := e.held[0]
	e.held = e.held[1:]
	e.stats.Observe(h.rec)
	if !h.corr {
		e.nStat--
		return nil
	}
	e.nCorr--
	if h.rec.Time.After(e.mark) {
		e.mark = h.rec.Time
	}
	var out []schema.Finding
	for _, i := range h.cls {
		if e.rules[i].Match.Correlation == nil {
			continue
		}
		if hit, ok := e.corr.ObserveRef(e.rules[i], "", h.rec); ok {
			out = append(out, e.fired(i, hit, h)...)
		}
	}
	for _, i := range h.refs {
		out = append(out, e.feedRefs(i, h.rec, h)...)
	}
	return out
}

// feedRefs gives a match of rule src (a record, or a fired correlation's
// record) to the correlations that list src. Packs are acyclic
// (validatePack), so the recursion ends.
func (e *ExternalEngine) feedRefs(src int, rec endpoint.Record, h heldRec) []schema.Finding {
	var out []schema.Finding
	for _, i := range e.refBy[src] {
		if hit, ok := e.corr.ObserveRef(e.rules[i], e.rules[src].ID, rec); ok {
			out = append(out, e.fired(i, hit, h)...)
		}
	}
	return out
}

// fired reports correlation i, cited by the record that completed it, and
// feeds it to the correlations that reference it.
func (e *ExternalEngine) fired(i int, hit rulepack.Hit, h heldRec) []schema.Finding {
	r := e.rules[i]
	var out []schema.Finding
	if e.quiet[i] {
		return e.feedRefs(i, hit.Rec, h)
	}
	f := e.native1(r, h.rec, h.recv, corrDetail(r.Match.Correlation, hit))
	if e.keep(r.ID, eventIdentity(h.rec), h.rec) {
		out = append(out, f)
		e.stats.Finding(f, h.rec)
	}
	return append(out, e.feedRefs(i, hit.Rec, h)...)
}

// corrDetail says what a correlation reached. v5 rules (no rules list, no
// condition) keep their v5 text byte for byte.
func corrDetail(c *rulepack.Correlation, hit rulepack.Hit) string {
	key := trim(hit.Key, 200)
	if len(c.Rules) == 0 && c.Condition == nil && (c.Type == "event_count" || c.Type == "value_count") {
		return fmt.Sprintf("Correlation %s reached %d within %s for group %s.", c.Type, c.GTE, c.Timespan, key)
	}
	cond := []string{}
	if c.GTE > 0 {
		cond = append(cond, fmt.Sprintf("gte %d", c.GTE))
	}
	for _, op := range []string{"gt", "gte", "lt", "lte", "eq", "neq"} {
		if t, ok := c.Condition[op]; ok {
			cond = append(cond, fmt.Sprintf("%s %g", op, t))
		}
	}
	var what string
	switch c.Type {
	case "temporal":
		what = fmt.Sprintf("%g of rules %s matched", hit.Value, strings.Join(c.Rules, ", "))
	case "temporal_ordered":
		what = "rules " + strings.Join(c.Rules, ", ") + " matched in that order"
	case "value_percentile":
		what = fmt.Sprintf("percentile %g of %s was %g", c.Percentile, c.Field, hit.Value)
	case "value_sum", "value_avg":
		what = fmt.Sprintf("%s of %s was %g", strings.TrimPrefix(c.Type, "value_"), c.Field, hit.Value)
	case "value_count":
		what = fmt.Sprintf("%g distinct values of %s", hit.Value, c.Field)
	default:
		what = fmt.Sprintf("%g events", hit.Value)
	}
	if len(cond) > 0 {
		what += " (condition " + strings.Join(cond, ", ") + ")"
	}
	s := fmt.Sprintf("Correlation %s: %s within %s for group %s.", c.Type, what, c.Timespan, key)
	if hit.Truncated {
		s += " Computed on the newest 4096 values; older values in the window were dropped at the cap."
	}
	return s
}

// classRules returns the rules whose logsource the record's source
// carries, cached per source class. The caller marks the ones it runs.
// The class holds every record field LogsourceMatches reads, FileOp "read"
// included (a read is no file_event).
func (e *ExternalEngine) classRules(rec endpoint.Record) []int {
	key := rec.Source + "\x00" + rec.Kind + "\x00" + strings.Join(rec.Raw["Channel"], ",") + "\x00" + strings.Join(rec.Raw["Provider_Name"], ",")
	if rec.FileOp == "read" {
		key += "\x00read"
	}
	if cls, ok := e.byCls[key]; ok {
		return cls
	}
	var cls []int
	for i, r := range e.rules {
		if rulepack.LogsourceMatches(r.Match.Logsource, rec) {
			cls = append(cls, i)
		}
	}
	if len(e.byCls) < maxClassCache {
		e.byCls[key] = cls
	}
	return cls
}

// keep applies the dedup: one finding per (rule, event identity) within the
// dedup window; the rest are recorded as suppressed.
func (e *ExternalEngine) keep(rule, id string, rec endpoint.Record) bool {
	k := rule + "\x00" + id
	if prev, ok := e.dedup.get(k); ok {
		d := rec.Time.Sub(prev)
		if d < 0 {
			d = -d
		}
		if d <= e.opts.DedupWindow {
			e.suppress(SuppressedMatch{Rule: rule, Ref: rec.Ref, Event: id, Reason: "same rule on the same event identity within " + e.opts.DedupWindow.String() + " (duplicate delivery)"})
			return false
		}
	}
	e.dedup.put(k, rec.Time)
	return true
}

func (e *ExternalEngine) suppress(s SuppressedMatch) {
	e.res.SuppressedTotal++
	if len(e.res.Suppressed) < e.opts.MaxSuppressed {
		e.res.Suppressed = append(e.res.Suppressed, s)
	}
}

// native1 builds the finding for a native match and remembers its
// underlying event so an external alert on the same event links to it.
func (e *ExternalEngine) native1(r rulepack.Rule, rec endpoint.Record, recv time.Time, detail string) schema.Finding {
	f := schema.Finding{
		RuleID: r.ID, Severity: r.Severity, Title: r.Title,
		Description:  strings.TrimSpace(r.Description + " " + detail + " Evaluated by AgentDFIR on " + rec.Source + " telemetry; no agent transcript was involved."),
		EvidenceRefs: []string{rec.Ref}, Status: schema.StateObserved, Endpoint: schema.StateObserved,
		MitreATLAS: r.MitreATLAS, MitreATTACK: r.MitreATTACK, FalsePositive: r.FalsePositive,
		SourceKind: "native", Attribution: unknownAttribution(),
	}
	// verified is scoped: the sealed line matches the rule, reproducibly
	// from the case. A line read from outside the case is not sealed.
	if e.opts.Sealed != nil {
		f.ProofGrade = schema.ProofExternalUnverified
		if e.opts.Sealed(rec.Ref) {
			f.ProofGrade = schema.ProofVerified
		}
	}
	if !rec.Time.IsZero() {
		f.Timestamp = rec.Time.UTC().Format(time.RFC3339Nano)
	}
	if !recv.IsZero() {
		f.Related = append(f.Related, "received "+recv.UTC().Format(time.RFC3339Nano))
	}
	for _, u := range []string{underlyingEvent(rec), lineageKey(rec)} {
		if _, ok := e.native[u]; u != "" && !ok && len(e.native) < e.opts.MaxDedup {
			e.native[u] = r.ID + " " + rec.Ref
		}
	}
	return f
}

func (e *ExternalEngine) externalAlert(rec endpoint.Record) []schema.Finding {
	e.res.ExternalAlerts++
	id := alertIdentity(rec)
	x := &schema.ExternalAlert{Engine: rec.Source, RuleID: rec.Operation, AlertSHA256: rawDigest(rec)}
	sev := "LOW"
	if rec.Source == "wazuh-alert" || rec.Source == "suricata" || rec.Source == string(endpoint.FormatExternalAlertV1) {
		m := endpoint.AlertMeta(rec)
		x.Engine, x.EngineVersion, x.RuleID, x.RuleName, x.RuleRev = m.Engine, m.EngineVersion, m.RuleID, m.RuleName, m.RuleRev
		if m.Severity != "" {
			sev = alertSeverity(rec.Source, m.Severity)
		}
		if m.Confidence != "" {
			x.RuleConfidence = m.Confidence
			// The higher of priority and the author's confidence, still capped at HIGH.
			if c := alertSeverity("", m.Confidence); strings.Index(sevOrder, c) > strings.Index(sevOrder, sev) {
				sev = c
			}
		}
	}
	if rec.AlertSHA256 != "" {
		// The digest of the alert's own text: the same alert delivered
		// twice (two rounds, two files) is one finding.
		x.AlertSHA256 = rec.AlertSHA256
	}
	f := schema.Finding{
		RuleID: "EXTERNAL_ALERT", Severity: sev,
		Title:        "External engine alert: " + x.Engine + " " + trim(x.RuleID, 80),
		Description:  "Another engine's verdict, imported as a lead and not matched by AgentDFIR: " + trim(rec.Detection, 300),
		EvidenceRefs: []string{rec.Ref}, Status: schema.StateUnknown, Endpoint: schema.StateUnknown,
		SourceKind: "external_alert", ProofGrade: schema.ProofExternalUnverified, Attribution: unknownAttribution(),
		External: x,
	}
	if !rec.Time.IsZero() {
		f.Timestamp = rec.Time.UTC().Format(time.RFC3339Nano)
	}
	if !e.keep("EXTERNAL_ALERT", id, rec) {
		return nil
	}
	if e.opts.Sealed != nil && !e.opts.Sealed(rec.Ref) {
		f.Description += " The alert was read from an --endpoint path and is not sealed in the case (external, unsealed)."
	}
	if ref, ok := e.native[lineageKey(rec)]; ok && lineageKey(rec) != "" {
		e.res.SameEvent++
		f.Related = append(f.Related, "lead for native finding "+ref+" on the same source line; one record, not an independent witness")
		e.leads[ref] = append(e.leads[ref], "lead: "+x.Engine+" alert "+x.RuleID+" ("+rec.Ref+") fired on the same source line; one record, not a second witness")
	} else if u := underlyingEvent(rec); u != "" && e.native[u] != "" {
		e.res.SameEvent++
		f.Related = append(f.Related, "same underlying event as native finding "+e.native[u]+"; another representation of that event, not an independent witness")
	} else if src, ok := e.opts.Sources[rec.Lineage]; ok && rec.Lineage != "" {
		f.Related = append(f.Related, "the line the alert fired on is sealed at "+src+"; no AgentDFIR finding cites it")
	} else if e.opts.Sealed != nil {
		f.Description += " The log line it fired on is not sealed in the case."
	}
	return []schema.Finding{f}
}

// alertRules runs the single-event rules written for one engine's alerts
// (the alert's Source is one of rulepack.EngineSources(product), e.g.
// product: yara on Source yara or yara-native) over an alert. Other rules routed to that Source (webserver rules on a
// Suricata alert) still never see it. The finding names the TD rule but
// keeps the alert's standing: a lead, never a native witness.
func (e *ExternalEngine) alertRules(rec endpoint.Record) []schema.Finding {
	var cand []int
	for field, byVal := range e.byNum[rec.Source] {
		for _, v := range rec.Raw[field] {
			// the same reading as a num condition (rulepack condProg.one)
			if n, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
				cand = append(cand, byVal[n]...)
			}
		}
	}
	for _, i := range e.engineRules(rec) {
		e.seen[i] = true // an indexed rule is evaluated by its value lookup
		if !e.numIdx[i] {
			cand = append(cand, i)
		}
	}
	slices.Sort(cand) // pack order, whichever path found the rule
	cand = slices.Compact(cand)
	var out []schema.Finding
	for _, i := range cand {
		r := e.rules[i]
		ok, sels := r.MatchRecord(rec)
		if !ok || !e.keep(r.ID, alertIdentity(rec), rec) {
			continue
		}
		on := " on an imported alert, not on bytes AgentDFIR read: "
		if rec.Source == "yara-native" {
			on = " on a match by AgentDFIR's YARA subset scanner over bytes it read (a lead, not checked by YARA itself): "
		}
		f := schema.Finding{
			RuleID: r.ID, Severity: r.Severity, Title: r.Title,
			Description: strings.TrimSpace(r.Description + " Matched selection(s): " + strings.Join(sels, ", ") +
				on + trim(rec.Detection, 300)),
			EvidenceRefs: []string{rec.Ref}, Status: schema.StateUnknown, Endpoint: schema.StateUnknown,
			MitreATLAS: r.MitreATLAS, MitreATTACK: r.MitreATTACK, FalsePositive: r.FalsePositive,
			SourceKind: "external_alert", ProofGrade: schema.ProofExternalUnverified, Attribution: unknownAttribution(),
		}
		if !rec.Time.IsZero() {
			f.Timestamp = rec.Time.UTC().Format(time.RFC3339Nano)
		}
		// The sealing notes EXTERNAL_ALERT gives the same alert.
		if e.opts.Sealed != nil && !e.opts.Sealed(rec.Ref) {
			f.Description += " The alert was read from an --endpoint path and is not sealed in the case (external, unsealed)."
		}
		if src, ok := e.opts.Sources[rec.Lineage]; ok && rec.Lineage != "" {
			f.Related = append(f.Related, "the line the alert fired on is sealed at "+src)
		} else if e.opts.Sealed != nil {
			f.Description += " The log line it fired on is not sealed in the case."
		}
		out = append(out, f)
	}
	return out
}

// engineRules are the single-event rules routed to rec's Source whose
// logsource product names that Source as its own engine.
func (e *ExternalEngine) engineRules(rec endpoint.Record) []int {
	var out []int
	for _, i := range e.classRules(rec) {
		if r := e.rules[i]; r.Match.Correlation == nil && rulepack.IsEngineSource(r.Match.Logsource.Product, rec.Source) {
			out = append(out, i)
		}
	}
	return out
}

// alertIdentity is an alert's event identity: the digest of its own text
// when the adapter recorded one, so the same alert delivered twice (two
// rounds, two files) is one finding.
func alertIdentity(rec endpoint.Record) string {
	if rec.AlertSHA256 != "" {
		return "alert:" + rec.AlertSHA256
	}
	return eventIdentity(rec)
}

func lineageKey(rec endpoint.Record) string {
	if rec.Lineage == "" {
		return ""
	}
	return "lin:" + rec.Lineage
}

func unknownAttribution() *schema.Attribution {
	return newAttribution(AttrUnknown, "no transcript tool call matched this record; nothing ties the activity to an agent session")
}

// eventIDKeys are source fields that name one event uniquely within
// their source, tried in order.
var eventIDKeys = [][]string{
	{"Computer", "Channel", "EventRecordID"}, // Windows event logs, any export of them
	{"eventID"},                              // CloudTrail
	{"insertId"},                             // GCP audit
	{"uuid"},                                 // Okta System Log
}

// eventIdentity names one event: a source event id when the source has
// one, else the host, event time and a digest of every source field. The
// same event delivered twice (the file imported twice, a restarted tail)
// has the same identity.
func eventIdentity(rec endpoint.Record) string {
	for _, keys := range eventIDKeys {
		var parts []string
		for _, k := range keys {
			v := rec.Raw[k]
			if len(v) == 0 {
				parts = nil
				break
			}
			parts = append(parts, strings.Join(v, ","))
		}
		if parts != nil {
			return "id:" + strings.Join(parts, "/")
		}
	}
	return "sha256:" + rawDigest(rec)
}

// underlyingEvent is what an alert and the log line it was raised on have
// in common: the host and the event second. Empty without a host, so two
// unrelated hosts' events in the same second are never joined.
func underlyingEvent(rec endpoint.Record) string {
	if rec.Host == "" || rec.Time.IsZero() {
		return ""
	}
	return strings.ToLower(rec.Host) + "|" + rec.Time.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// rawDigest hashes the host, event time and every source field in a fixed
// order. Records without a Raw view fall back to the reference.
func rawDigest(rec endpoint.Record) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00", rec.Host, rec.Time.UTC().Format(time.RFC3339Nano))
	if len(rec.Raw) == 0 {
		fmt.Fprintf(h, "%s\x00%s\x00%s", rec.Source, rec.Ref, rec.Cmdline)
	}
	keys := make([]string, 0, len(rec.Raw))
	for k := range rec.Raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(h, "%s\x00%q\x00", k, rec.Raw[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func logsourceText(ls *rulepack.Logsource) string {
	if ls == nil {
		return "(none)"
	}
	var p []string
	for _, kv := range [][2]string{{"product", ls.Product}, {"category", ls.Category}, {"service", ls.Service}} {
		if kv[1] != "" {
			p = append(p, kv[0]+"="+kv[1])
		}
	}
	return strings.Join(p, " ")
}

// lru is a bounded map from key to event time, least recently used out.
type lru struct {
	max     int
	ll      *list.List
	m       map[string]*list.Element
	evicted int
}

type lruEnt struct {
	k string
	t time.Time
}

func newLRU(max int) *lru { return &lru{max: max, ll: list.New(), m: map[string]*list.Element{}} }

func (l *lru) get(k string) (time.Time, bool) {
	el, ok := l.m[k]
	if !ok {
		return time.Time{}, false
	}
	l.ll.MoveToFront(el)
	return el.Value.(*lruEnt).t, true
}

func (l *lru) put(k string, t time.Time) {
	if el, ok := l.m[k]; ok {
		el.Value.(*lruEnt).t = t
		l.ll.MoveToFront(el)
		return
	}
	l.m[k] = l.ll.PushFront(&lruEnt{k: k, t: t})
	for l.ll.Len() > l.max {
		old := l.ll.Back()
		l.ll.Remove(old)
		delete(l.m, old.Value.(*lruEnt).k)
		l.evicted++
	}
}
