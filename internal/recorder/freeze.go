package recorder

// Incident AutoFreeze (monitor --freeze-on): a detection or an operator
// request places a hold on the recorder captures that cover a window around
// it, recording continues through a post-window, and the held bytes are
// then sealed into an ordinary case package. Holds live in holds.json in
// the state directory; retention never deletes a held capture.
//
// This file owns the hold registry, the trigger queue and the incident
// state machine. Building the case is the caller's Build func (the CLI,
// which owns the collection and sealing path).

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// File and directory names in the state directory.
const (
	HoldsFile    = "holds.json"
	RequestDir   = "freeze-requests"
	FreezeSchema = "agentdfir.autofreeze/1"
)

// Incident states. PENDING covers both phases before the case exists.
const (
	FreezePending    = "PENDING"
	FreezeSealed     = "SEALED"
	FreezeIncomplete = "INCOMPLETE"
	FreezeFailed     = "FAILED"
	FreezeReleased   = "RELEASED"

	PhasePostWindow = "post_window" // hold placed, still recording the post-window
	PhaseCollecting = "collecting"  // window closed, case being built
)

// Bounds.
const (
	FreezeQueueCap     = 64      // triggers waiting for the hold worker
	maxRequestsPerPoll = 8       // operator request files read per poll
	maxRequestBytes    = 4 << 10 // one request file
	maxHoldsBytes      = 16 << 20
	maxBuildAttempts   = 3
	maxReleasedKept    = 500 // released incidents kept in holds.json; older ones live on in the journal
)

// Trigger is one reason to preserve: a matched finding or an operator
// request. The ID is stable for an equivalent trigger, so a repeat is
// recognized as a duplicate.
type Trigger struct {
	ID          string   `json:"trigger_id"`
	Source      string   `json:"source"` // detection | operator
	RuleID      string   `json:"rule_id,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	Summary     string   `json:"summary"` // redacted, bounded
	Reason      string   `json:"reason"`  // why it matched the freeze criteria
	Refs        []string `json:"evidence_refs,omitempty"`
	EventUTC    string   `json:"event_utc,omitempty"` // when the evidence says it happened
	ReceivedUTC string   `json:"received_utc"`        // when the monitor saw it
	Host        string   `json:"host"`
	Ruleset     string   `json:"ruleset_digest,omitempty"`
	Operator    string   `json:"operator,omitempty"` // operator requests: as asserted, not authenticated
}

// Segment is one held capture file.
type Segment struct {
	Path       string `json:"path"`
	Source     string `json:"source"`
	CreatedUTC string `json:"created_utc"`
	SizeAtHold int64  `json:"size_at_hold"`
	// Filled by the build.
	ArtifactID   string `json:"artifact_id,omitempty"`
	CopiedBytes  int64  `json:"copied_bytes,omitempty"`
	JournalCheck string `json:"journal_check,omitempty"` // verified | unverifiable: ... | MISMATCH: ...
}

// Incident is one preservation window and what became of it.
type Incident struct {
	ID            string    `json:"incident_id"`
	State         string    `json:"state"`
	Phase         string    `json:"phase,omitempty"`
	Host          string    `json:"host"`
	Triggers      []Trigger `json:"triggers"`
	Duplicates    int       `json:"duplicate_triggers"`
	WindowFromUTC string    `json:"window_from_utc"`
	WindowToUTC   string    `json:"window_to_utc"`
	HeldUTC       string    `json:"held_utc"`
	HoldLatencyMS int64     `json:"trigger_to_hold_ms"`
	ClosedUTC     string    `json:"closed_utc,omitempty"`
	CompletedUTC  string    `json:"completed_utc,omitempty"`
	Segments      []Segment `json:"segments"`
	Coverage      []string  `json:"coverage_notes,omitempty"` // what the window could not hold because it never existed or was pruned before the hold
	Missing       []string  `json:"missing,omitempty"`        // held or selected evidence not in the case: INCOMPLETE
	Case          string    `json:"case,omitempty"`
	SealSHA256    string    `json:"seal_sha256,omitempty"`
	CaseBytes     int64     `json:"case_bytes,omitempty"`
	Attempts      int       `json:"attempts,omitempty"`
	Error         string    `json:"error,omitempty"`
	ReleasedUTC   string    `json:"released_utc,omitempty"`
	ReleaseReason string    `json:"release_reason,omitempty"`
}

// FreezeDoc is holds.json, and the JSON `monitor freeze status --json`
// prints.
type FreezeDoc struct {
	Schema     string     `json:"schema"`
	UpdatedUTC string     `json:"updated_utc,omitempty"`
	Incidents  []Incident `json:"incidents"`
}

// held reports whether an incident still protects its captures.
func (inc *Incident) held() bool { return inc.ReleasedUTC == "" }

// Holds is the hold registry: holds.json plus the lock retention takes
// before each deletion.
type Holds struct {
	mu  sync.Mutex
	dir string
	doc FreezeDoc
	err error // holds.json unreadable: treat every capture as held
}

// OpenHolds reads holds.json from a state directory (absent = no holds).
// On error the returned registry still works as a guard: it reports every
// capture held, so retention deletes nothing until the file is fixed.
func OpenHolds(dir string) (*Holds, error) {
	h := &Holds{dir: dir, doc: FreezeDoc{Schema: FreezeSchema}}
	p := filepath.Join(dir, HoldsFile)
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return h, nil
	}
	if err == nil && !fi.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err == nil && fi.Size() > maxHoldsBytes {
		err = fmt.Errorf("%d bytes, over the %d-byte bound", fi.Size(), maxHoldsBytes)
	}
	var b []byte
	if err == nil {
		b, err = os.ReadFile(p)
	}
	if err == nil {
		err = json.Unmarshal(b, &h.doc)
	}
	if err != nil {
		h.err = fmt.Errorf("%s unreadable (%v): every capture is treated as held until it is fixed or removed", p, err)
		return h, h.err
	}
	return h, nil
}

// Err is the load error, if holds.json could not be read.
func (h *Holds) Err() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err
}

// IsHeld reports whether retention must keep path.
func (h *Holds) IsHeld(path string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.err != nil || h.heldLocked(path) != ""
}

// heldLocked returns the incident holding path, or "". An incident still
// in its post-window also holds every capture created since the hold, so a
// file rolled over during the window is protected before it is listed.
func (h *Holds) heldLocked(path string) string {
	for i := range h.doc.Incidents {
		inc := &h.doc.Incidents[i]
		if !inc.held() {
			continue
		}
		for _, s := range inc.Segments {
			if s.Path == path {
				return inc.ID
			}
		}
		if inc.State == FreezePending && inc.Phase == PhasePostWindow && filepath.Dir(path) == h.dir {
			stamp, ok := CaptureStamp(filepath.Base(path))
			heldAt, _ := time.Parse(time.RFC3339Nano, inc.HeldUTC)
			to, _ := time.Parse(time.RFC3339Nano, inc.WindowToUTC)
			if ok && !stamp.Before(heldAt.Truncate(time.Second)) && !stamp.After(to) {
				return inc.ID
			}
		}
	}
	return ""
}

// unlessHeld runs del with the registry locked when path is not held, and
// returns "" ; otherwise it returns what holds it. Deletion and hold
// placement are serialized here, which is what makes prune versus hold
// race-free.
func (h *Holds) unlessHeld(path string, del func()) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err != nil {
		return "holds.json unreadable"
	}
	if id := h.heldLocked(path); id != "" {
		return "incident " + id
	}
	del()
	return ""
}

// Place registers a new incident and holds every capture overlapping
// [from, to], atomically with respect to retention.
func (h *Holds) Place(inc Incident, from, to, now time.Time) (Incident, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err != nil {
		return inc, h.err
	}
	inc.State, inc.Phase = FreezePending, PhasePostWindow
	inc.WindowFromUTC = from.UTC().Format(time.RFC3339Nano)
	inc.WindowToUTC = to.UTC().Format(time.RFC3339Nano)
	inc.HeldUTC = now.UTC().Format(time.RFC3339Nano)
	inc.Segments, inc.Coverage = selectSegments(h.dir, from, to)
	h.doc.Incidents = append(h.doc.Incidents, inc)
	return inc, h.saveLocked(now)
}

// selectSegments lists the captures with bytes in [from, to] and notes,
// per source, a window start the recording on disk does not reach.
func selectSegments(dir string, from, to time.Time) ([]Segment, []string) {
	bySrc := map[string][]string{}
	var srcs []string
	for _, p := range CaptureFiles(dir) {
		s := CaptureSource(filepath.Base(p))
		if _, ok := bySrc[s]; !ok {
			srcs = append(srcs, s)
		}
		bySrc[s] = append(bySrc[s], p)
	}
	sort.Strings(srcs)
	var segs []Segment
	var notes []string
	for _, s := range srcs {
		covered := false
		var first time.Time
		for _, p := range bySrc[s] {
			stamp, ok := CaptureStamp(filepath.Base(p))
			fi, err := os.Stat(p)
			if !ok || err != nil || stamp.After(to) {
				continue
			}
			if stamp.Before(from) && fi.ModTime().Before(from) {
				covered = true // ended before the window: the source was recording then
				continue
			}
			if !stamp.After(from) {
				covered = true
			}
			if first.IsZero() || stamp.Before(first) {
				first = stamp
			}
			segs = append(segs, Segment{Path: p, Source: s, CreatedUTC: stamp.UTC().Format(time.RFC3339), SizeAtHold: fi.Size()})
		}
		if !covered && !first.IsZero() {
			notes = append(notes, fmt.Sprintf("source %s: recorded from %s, after the window start %s; nothing earlier is on disk (not recorded yet, or pruned before the hold)",
				s, first.UTC().Format(time.RFC3339), from.UTC().Format(time.RFC3339)))
		}
	}
	if len(segs) == 0 {
		notes = append(notes, "no recorder capture overlaps the window")
	}
	return segs, notes
}

// coalesce adds t to an open incident on the same host whose post-window
// has not ended at recv, extending the window to t's own end (at most two
// post-windows after the first trigger). Returns the incident id or "".
func (h *Holds) coalesce(t Trigger, recv time.Time, post time.Duration, now time.Time) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.doc.Incidents {
		inc := &h.doc.Incidents[i]
		if inc.State != FreezePending || inc.Phase != PhasePostWindow || inc.Host != t.Host {
			continue
		}
		to, _ := time.Parse(time.RFC3339Nano, inc.WindowToUTC)
		if recv.After(to) {
			continue
		}
		first, _ := time.Parse(time.RFC3339Nano, inc.Triggers[0].ReceivedUTC)
		end := recv.Add(post)
		if limit := first.Add(2 * post); end.After(limit) {
			end = limit
		}
		if end.After(to) {
			inc.WindowToUTC = end.UTC().Format(time.RFC3339Nano)
		}
		inc.Triggers = append(inc.Triggers, t)
		return inc.ID, h.saveLocked(now)
	}
	return "", nil
}

// duplicate counts t against the incident that already has its ID.
func (h *Holds) duplicate(id string, now time.Time) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.doc.Incidents {
		for _, x := range h.doc.Incidents[i].Triggers {
			if x.ID == id {
				h.doc.Incidents[i].Duplicates++
				return h.doc.Incidents[i].ID, h.saveLocked(now)
			}
		}
	}
	return "", nil
}

// closeWindow moves an incident from its post-window to collecting and
// adds the captures created during the window. ok is false when it is not
// in its post-window (already closed: no double finalization).
func (h *Holds) closeWindow(id string, now time.Time) (Incident, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	inc := h.findLocked(id)
	if inc == nil || inc.State != FreezePending || inc.Phase != PhasePostWindow {
		return Incident{}, false, nil
	}
	from, _ := time.Parse(time.RFC3339Nano, inc.WindowFromUTC)
	to, _ := time.Parse(time.RFC3339Nano, inc.WindowToUTC)
	have := map[string]bool{}
	for _, s := range inc.Segments {
		have[s.Path] = true
	}
	segs, _ := selectSegments(h.dir, from, to)
	for _, s := range segs {
		if !have[s.Path] {
			inc.Segments = append(inc.Segments, s)
		}
	}
	inc.Phase = PhaseCollecting
	inc.ClosedUTC = now.UTC().Format(time.RFC3339Nano)
	inc.Attempts++
	return copyIncident(*inc), true, h.saveLocked(now)
}

func (h *Holds) findLocked(id string) *Incident {
	for i := range h.doc.Incidents {
		if h.doc.Incidents[i].ID == id {
			return &h.doc.Incidents[i]
		}
	}
	return nil
}

// Update changes one incident and persists the registry.
func (h *Holds) Update(id string, fn func(*Incident)) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	inc := h.findLocked(id)
	if inc == nil {
		return fmt.Errorf("no incident %s", id)
	}
	fn(inc)
	return h.saveLocked(time.Now())
}

// Release drops an incident's hold, so retention may prune its captures
// again. A sealed incident keeps its state; any other becomes RELEASED.
func (h *Holds) Release(id, reason string, now time.Time) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err != nil {
		return h.err
	}
	inc := h.findLocked(id)
	switch {
	case inc == nil:
		return fmt.Errorf("no incident %s", id)
	case !inc.held():
		return fmt.Errorf("incident %s was already released at %s", id, inc.ReleasedUTC)
	case inc.State == FreezePending && inc.Phase == PhaseCollecting:
		return fmt.Errorf("incident %s is being collected; release it once it is %s, %s or %s", id, FreezeSealed, FreezeIncomplete, FreezeFailed)
	}
	inc.ReleasedUTC, inc.ReleaseReason = now.UTC().Format(time.RFC3339Nano), reason
	if inc.State != FreezeSealed {
		inc.State, inc.Phase = FreezeReleased, ""
	}
	return h.saveLocked(now)
}

// Incidents returns a copy of every incident.
func (h *Holds) Incidents() []Incident {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Incident, len(h.doc.Incidents))
	for i, inc := range h.doc.Incidents {
		out[i] = copyIncident(inc)
	}
	return out
}

func copyIncident(inc Incident) Incident {
	inc.Triggers = append([]Trigger(nil), inc.Triggers...)
	inc.Segments = append([]Segment(nil), inc.Segments...)
	inc.Coverage = append([]string(nil), inc.Coverage...)
	inc.Missing = append([]string(nil), inc.Missing...)
	return inc
}

// saveLocked writes holds.json atomically (fresh temp file, fsync, rename).
// A failed write keeps the in-memory holds, which still guard retention.
func (h *Holds) saveLocked(now time.Time) error {
	released := 0
	for _, inc := range h.doc.Incidents {
		if !inc.held() {
			released++
		}
	}
	if drop := released - maxReleasedKept; drop > 0 {
		kept := h.doc.Incidents[:0]
		for _, inc := range h.doc.Incidents { // oldest first: incidents are appended in order
			if drop > 0 && !inc.held() {
				drop--
				continue
			}
			kept = append(kept, inc)
		}
		h.doc.Incidents = kept
	}
	h.doc.UpdatedUTC = now.UTC().Format(time.RFC3339Nano)
	b, err := json.MarshalIndent(h.doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(h.dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(h.dir, "holds-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(append(b, '\n'))
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(h.dir, HoldsFile)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// FreezeJournal is what the freezer needs from internal/journal.
type FreezeJournal interface {
	Freeze(kind string, fields map[string]any)
}

// FreezeSummary is the freeze part of status.json.
type FreezeSummary struct {
	On                  string `json:"on"`
	PreSec              int64  `json:"pre_sec"`
	PostSec             int64  `json:"post_sec"`
	BudgetBytes         int64  `json:"budget_bytes"`
	TotalBudgetBytes    int64  `json:"total_budget_bytes"`
	CaseDir             string `json:"case_dir"`
	HoldsFile           string `json:"holds_file"`
	Pending             int    `json:"pending"`
	Sealed              int    `json:"sealed"`
	Incomplete          int    `json:"incomplete"`
	Failed              int    `json:"failed"`
	Released            int    `json:"released"`
	Rejected            int    `json:"rejected"`
	QueueDropped        int    `json:"queue_dropped"`
	LastTriggerToHoldMS int64  `json:"last_trigger_to_hold_ms,omitempty"`
	Problem             string `json:"problem,omitempty"`
}

// Freezer turns triggers into holds and closed windows into cases.
type Freezer struct {
	Dir         string // recorder state directory
	CaseDir     string // where cases are written (--freeze-dir)
	On          string // the criteria, for status
	Holds       *Holds
	Journal     FreezeJournal
	Pre, Post   time.Duration
	Budget      int64 // per incident (enforced by Build)
	TotalBudget int64 // bytes under CaseDir before new incidents are refused
	MaxActive   int   // open incidents (PENDING)
	Host        string
	// Build copies an incident's evidence into a sealed case and returns
	// the incident with State, Case, Missing, Error and so on set. It runs
	// outside every freezer lock.
	Build func(Incident) Incident
	// Flush journals what the captures hold before segments are selected.
	Flush func()
	// Analyze, when set, runs after a case's result is recorded (SEALED
	// or INCOMPLETE): derived analysis is not part of preservation, so a
	// slow analysis never delays or changes the incident's state.
	Analyze func(Incident)

	accept    sync.Mutex // serializes trigger decisions
	analyzing sync.Mutex // one analysis at a time
	mu        sync.Mutex
	queue     chan Trigger
	rejected  int
	dropped   int
	lastLat   int64
	now       func() time.Time
	stop      chan struct{}
	wg        sync.WaitGroup
}

// SetClock replaces the clock (tests).
func (f *Freezer) SetClock(now func() time.Time) { f.now = now }

func (f *Freezer) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

func (f *Freezer) journal(kind string, fields map[string]any) {
	if f.Journal != nil {
		f.Journal.Freeze(kind, fields)
	}
}

func (f *Freezer) initQueue() {
	f.mu.Lock()
	if f.queue == nil {
		f.queue = make(chan Trigger, FreezeQueueCap)
	}
	f.mu.Unlock()
}

// Offer queues a trigger without blocking. A full queue refuses it, and
// the refusal is journaled and counted: never a silent discard.
func (f *Freezer) Offer(t Trigger) bool {
	f.initQueue()
	select {
	case f.queue <- t:
		return true
	default:
		f.mu.Lock()
		f.dropped++
		f.mu.Unlock()
		f.journal("freeze_trigger", map[string]any{"state": "dropped", "trigger_id": t.ID, "rule_id": t.RuleID,
			"reason": fmt.Sprintf("freeze queue full (%d waiting)", cap(f.queue))})
		return false
	}
}

// freezeWindow is the window for a trigger: from one pre-window before the
// event (or receipt, if the event time is missing or in the future) to one
// post-window after receipt. An event time far in the past (late, or
// spoofed) starts the window no earlier than two pre-windows before
// receipt.
func freezeWindow(event, recv time.Time, pre, post time.Duration) (time.Time, time.Time) {
	start := recv
	if !event.IsZero() && event.Before(recv) {
		start = event
	}
	from := start.Add(-pre)
	if limit := recv.Add(-2 * pre); from.Before(limit) {
		from = limit
	}
	return from, recv.Add(post)
}

// Accept decides what one trigger does: duplicate, joins an open window,
// opens a new one, or is rejected (with the reason journaled).
func (f *Freezer) Accept(t Trigger) {
	f.accept.Lock()
	defer f.accept.Unlock()
	now := f.clock()
	recv, err := time.Parse(time.RFC3339Nano, t.ReceivedUTC)
	if err != nil {
		recv = now
		t.ReceivedUTC = now.UTC().Format(time.RFC3339Nano)
	}
	if t.Host == "" {
		t.Host = f.Host
	}
	base := map[string]any{"trigger_id": t.ID, "source": t.Source, "rule_id": t.RuleID, "severity": t.Severity, "reason": t.Reason,
		"received_utc": t.ReceivedUTC, "event_utc": t.EventUTC}
	with := func(kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	if id, err := f.Holds.duplicate(t.ID, now); id != "" {
		f.journal("freeze_trigger", with("state", "duplicate", "incident", id, "save_error", errString(err)))
		return
	}
	if id, err := f.Holds.coalesce(t, recv, f.Post, now); id != "" {
		f.journal("freeze_trigger", with("state", "coalesced", "incident", id, "save_error", errString(err)))
		return
	}
	pending := 0
	for _, inc := range f.Holds.Incidents() {
		if inc.State == FreezePending {
			pending++
		}
	}
	reject := ""
	switch {
	case f.MaxActive > 0 && pending >= f.MaxActive:
		reject = fmt.Sprintf("%d incident window(s) already open (limit %d)", pending, f.MaxActive)
	case f.TotalBudget > 0 && f.CaseDir != "":
		if used := dirBytes(f.CaseDir); used >= f.TotalBudget {
			reject = fmt.Sprintf("incident directory %s holds %d bytes, at or over the %d-byte total budget; move or delete old cases", f.CaseDir, used, f.TotalBudget)
		}
	}
	if reject != "" {
		f.mu.Lock()
		f.rejected++
		f.mu.Unlock()
		f.journal("freeze_trigger", with("state", "rejected", "why", reject))
		return
	}
	ev, _ := time.Parse(time.RFC3339Nano, t.EventUTC)
	from, to := freezeWindow(ev, recv, f.Pre, f.Post)
	if f.Flush != nil {
		f.Flush()
	}
	held := f.clock()
	short := t.ID
	if len(short) > 8 {
		short = short[:8]
	}
	inc := Incident{ID: "inc-" + recv.UTC().Format("20060102T150405Z") + "-" + short, Host: t.Host, Triggers: []Trigger{t},
		HoldLatencyMS: held.Sub(recv).Milliseconds()}
	inc, err = f.Holds.Place(inc, from, to, held)
	f.mu.Lock()
	f.lastLat = inc.HoldLatencyMS
	f.mu.Unlock()
	f.journal("freeze_trigger", with("state", "accepted", "incident", inc.ID))
	var bytes int64
	segs := make([]string, 0, len(inc.Segments))
	for _, s := range inc.Segments {
		bytes += s.SizeAtHold
		segs = append(segs, filepath.Base(s.Path))
	}
	f.journal("freeze_hold", map[string]any{"incident": inc.ID, "trigger_id": t.ID, "window_from_utc": inc.WindowFromUTC,
		"window_to_utc": inc.WindowToUTC, "segments": segs, "held_bytes": bytes, "coverage_notes": inc.Coverage,
		"trigger_to_hold_ms": inc.HoldLatencyMS, "save_error": errString(err)})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Poll reads operator requests and closes every window whose post-window
// has ended, building its case.
func (f *Freezer) Poll() {
	f.readRequests()
	now := f.clock()
	for _, inc := range f.Holds.Incidents() {
		to, _ := time.Parse(time.RFC3339Nano, inc.WindowToUTC)
		if inc.State == FreezePending && inc.Phase == PhasePostWindow && !now.Before(to) {
			f.finish(inc.ID)
		}
	}
}

// Resume finishes what a previous run left: incidents caught mid-build
// (crash, kill, power loss) are built again, FAILED ones are retried up to
// three attempts, and windows that ended while the monitor was down are
// noted and closed.
func (f *Freezer) Resume() {
	now := f.clock()
	for _, inc := range f.Holds.Incidents() {
		switch {
		case !inc.held():
		case inc.State == FreezePending && inc.Phase == PhaseCollecting,
			inc.State == FreezeFailed && inc.Attempts < maxBuildAttempts:
			_ = f.Holds.Update(inc.ID, func(i *Incident) { i.State, i.Phase = FreezePending, PhasePostWindow })
			f.finish(inc.ID)
		case inc.State == FreezePending && inc.Phase == PhasePostWindow:
			if to, _ := time.Parse(time.RFC3339Nano, inc.WindowToUTC); now.After(to) {
				note := "the monitor was not running when the post-window closed at " + inc.WindowToUTC + "; post-window coverage ends where recording stopped"
				_ = f.Holds.Update(inc.ID, func(i *Incident) { i.Coverage = append(i.Coverage, note) })
			}
		}
	}
}

// finish closes one window and builds its case.
func (f *Freezer) finish(id string) {
	if f.Flush != nil {
		f.Flush()
	}
	inc, ok, err := f.Holds.closeWindow(id, f.clock())
	if !ok {
		return
	}
	f.journal("freeze_collect", map[string]any{"incident": id, "segments": len(inc.Segments), "attempt": inc.Attempts, "save_error": errString(err)})
	out := inc
	if f.Build != nil {
		out = f.Build(inc)
	} else {
		out.State, out.Error = FreezeFailed, "no case builder configured"
	}
	if out.State == FreezePending || out.State == "" {
		out.State, out.Error = FreezeFailed, "case builder returned no result"
	}
	now := f.clock()
	out.Phase = ""
	out.CompletedUTC = now.UTC().Format(time.RFC3339Nano)
	_ = f.Holds.Update(id, func(i *Incident) { *i = out })
	f.journal("freeze_result", map[string]any{"incident": id, "state": out.State, "case": out.Case, "seal_sha256": out.SealSHA256,
		"case_bytes": out.CaseBytes, "missing": out.Missing, "error": out.Error, "attempt": out.Attempts})
	if out.State == FreezeSealed {
		if err := f.Holds.Release(id, "case sealed and verified", now); err == nil {
			f.journal("freeze_release", map[string]any{"incident": id, "reason": "case sealed and verified", "by": "monitor"})
		}
	}
	if f.Analyze != nil && (out.State == FreezeSealed || out.State == FreezeIncomplete) {
		// Off the poll loop and one at a time: a long analysis never holds
		// up another window. Stop does not wait for it; an interrupted
		// analysis only leaves the overlay to rebuild (agentdfir analyze).
		go func() {
			f.analyzing.Lock()
			defer f.analyzing.Unlock()
			f.Analyze(out)
		}()
	}
}

// FreezeRequest is an operator request file (monitor freeze, monitor
// freeze release).
type FreezeRequest struct {
	Action       string `json:"action"` // freeze | release
	Reason       string `json:"reason,omitempty"`
	Incident     string `json:"incident,omitempty"`
	Operator     string `json:"operator,omitempty"`
	RequestedUTC string `json:"requested_utc,omitempty"`
}

// WriteFreezeRequest drops a request for a running monitor to pick up.
func WriteFreezeRequest(dir string, r FreezeRequest) error {
	rd := filepath.Join(dir, RequestDir)
	if err := os.MkdirAll(rd, 0o700); err != nil {
		return err
	}
	if r.RequestedUTC == "" {
		r.RequestedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(b) > maxRequestBytes {
		return fmt.Errorf("request is %d bytes, over the %d-byte bound (shorten --reason)", len(b), maxRequestBytes)
	}
	f, err := os.CreateTemp(rd, "req-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(b)
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return os.Rename(tmp, filepath.Join(rd, time.Now().UTC().Format("20060102T150405.000000000Z")+"-"+hex.EncodeToString(rnd[:])+".json"))
}

// readRequests consumes up to maxRequestsPerPoll request files. A request
// file is never followed if it is a link, is bounded in size, and is
// removed once read, valid or not.
func (f *Freezer) readRequests() {
	rd := filepath.Join(f.Dir, RequestDir)
	ents, err := os.ReadDir(rd)
	if err != nil {
		return
	}
	n := 0
	for _, e := range ents {
		if filepath.Ext(e.Name()) != ".json" {
			continue
		}
		if n++; n > maxRequestsPerPoll {
			return
		}
		p := filepath.Join(rd, e.Name())
		var r FreezeRequest
		fi, err := os.Lstat(p)
		switch {
		case err != nil:
			continue
		case !fi.Mode().IsRegular():
			err = errors.New("not a regular file")
		case fi.Size() > maxRequestBytes:
			err = fmt.Errorf("%d bytes, over the %d-byte bound", fi.Size(), maxRequestBytes)
		default:
			var b []byte
			if b, err = os.ReadFile(p); err == nil {
				err = json.Unmarshal(b, &r)
			}
		}
		_ = os.Remove(p)
		if err != nil {
			f.journal("freeze_request", map[string]any{"state": "invalid", "file": e.Name(), "why": err.Error()})
			continue
		}
		switch r.Action {
		case "freeze":
			now := f.clock()
			id := sha16(f.Host, "operator", r.Operator, r.Reason, r.RequestedUTC)
			f.Accept(Trigger{ID: id, Source: "operator", Summary: boundStr("operator request: "+r.Reason, 300), Reason: "explicit operator request",
				EventUTC: r.RequestedUTC, ReceivedUTC: now.UTC().Format(time.RFC3339Nano), Host: f.Host, Operator: boundStr(r.Operator, 100)})
		case "release":
			reason := boundStr(r.Reason, 300)
			err := f.Holds.Release(r.Incident, reason, f.clock())
			f.journal("freeze_release", map[string]any{"incident": r.Incident, "reason": reason, "by": "operator", "operator": boundStr(r.Operator, 100), "error": errString(err)})
		default:
			f.journal("freeze_request", map[string]any{"state": "invalid", "file": e.Name(), "why": "unknown action " + boundStr(r.Action, 40)})
		}
	}
}

func boundStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Summary is the freeze part of status.json.
func (f *Freezer) Summary() *FreezeSummary {
	s := &FreezeSummary{On: f.On, PreSec: int64(f.Pre / time.Second), PostSec: int64(f.Post / time.Second), BudgetBytes: f.Budget,
		TotalBudgetBytes: f.TotalBudget, CaseDir: f.CaseDir, HoldsFile: filepath.Join(f.Dir, HoldsFile)}
	for _, inc := range f.Holds.Incidents() {
		switch inc.State {
		case FreezePending:
			s.Pending++
		case FreezeSealed:
			s.Sealed++
		case FreezeIncomplete:
			s.Incomplete++
		case FreezeFailed:
			s.Failed++
		case FreezeReleased:
			s.Released++
		}
	}
	if err := f.Holds.Err(); err != nil {
		s.Problem = err.Error()
	}
	f.mu.Lock()
	s.Rejected, s.QueueDropped, s.LastTriggerToHoldMS = f.rejected, f.dropped, f.lastLat
	f.mu.Unlock()
	return s
}

// Start resumes unfinished incidents, then runs two goroutines: one takes
// triggers off the queue (so a hold is never stuck behind a case build),
// the other polls requests and closes windows every second.
func (f *Freezer) Start() {
	f.initQueue()
	f.stop = make(chan struct{})
	f.wg.Add(2)
	go func() {
		defer f.wg.Done()
		for {
			select {
			case t := <-f.queue:
				f.Accept(t)
			case <-f.stop:
				for {
					select {
					case t := <-f.queue:
						f.Accept(t)
					default:
						return
					}
				}
			}
		}
	}()
	go func() {
		defer f.wg.Done()
		f.Resume()
		tk := time.NewTicker(time.Second)
		defer tk.Stop()
		for {
			select {
			case <-tk.C:
				f.Poll()
			case <-f.stop:
				return
			}
		}
	}()
}

// Stop drains the queue (holds for what was accepted) and waits for a
// build in progress. Windows still open stay PENDING and held, with a
// coverage note saying when recording stopped, and are closed by the next
// start (Resume): sealing now would cut the window short for good. Safe
// on nil and more than once.
func (f *Freezer) Stop() {
	if f == nil || f.stop == nil {
		return
	}
	select {
	case <-f.stop:
		f.wg.Wait()
		return
	default:
		close(f.stop)
	}
	f.wg.Wait()
	now := f.clock().UTC().Format(time.RFC3339Nano)
	for _, inc := range f.Holds.Incidents() {
		if inc.State == FreezePending && inc.Phase == PhasePostWindow {
			note := "the monitor stopped at " + now + ", before the post-window ended at " + inc.WindowToUTC + "; nothing was recorded from then until the next start"
			_ = f.Holds.Update(inc.ID, func(i *Incident) { i.Coverage = append(i.Coverage, note) })
		}
	}
}

// dirBytes is the size of the regular files under dir (links not
// followed).
func dirBytes(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// sha16 is the first 16 bytes (hex) of the SHA-256 of the parts joined by
// newlines: a stable trigger identity.
func sha16(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}
