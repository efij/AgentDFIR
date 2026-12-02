package recorder

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeFJ records freeze journal records by kind.
type fakeFJ struct {
	mu   sync.Mutex
	recs []map[string]any
}

func (j *fakeFJ) Freeze(kind string, fields map[string]any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	m := map[string]any{"kind": kind}
	for k, v := range fields {
		m[k] = v
	}
	j.recs = append(j.recs, m)
}

func (j *fakeFJ) count(kind, state string) int {
	j.mu.Lock()
	defer j.mu.Unlock()
	n := 0
	for _, r := range j.recs {
		if r["kind"] == kind && (state == "" || r["state"] == state) {
			n++
		}
	}
	return n
}

func TestPruneNeverDeletesHeldSegments(t *testing.T) {
	dir := t.TempDir()
	jn, _ := openJournal(t, dir)
	defer jn.Close()
	ps := makeCaptures(t, dir, jn, 5)
	h, err := OpenHolds(dir)
	if err != nil {
		t.Fatal(err)
	}
	created, _ := CaptureStamp(filepath.Base(ps[1]))
	inc, err := h.Place(Incident{ID: "inc-1", Host: "h"}, created.Add(-time.Second), created.Add(time.Second), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(inc.Segments) != 1 || inc.Segments[0].Path != ps[1] {
		t.Fatalf("held %+v, want only %s", inc.Segments, ps[1])
	}
	ret := Retention{MaxAge: time.Hour, Held: h}
	pruned, problems := ret.Prune(dir, known(t, dir), nil, jn, time.Now())
	if len(pruned) != 4 {
		t.Fatalf("pruned %v (problems %v)", pruned, problems)
	}
	if _, err := os.Stat(ps[1]); err != nil {
		t.Fatalf("held segment deleted: %v", err)
	}
	if !strings.Contains(strings.Join(problems, "\n"), "held by incident inc-1") {
		t.Fatalf("held skip not reported: %v", problems)
	}
	// The hold survives a restart: a fresh registry reads holds.json.
	h2, err := OpenHolds(dir)
	if err != nil || !h2.IsHeld(ps[1]) {
		t.Fatalf("hold not persisted: %v", err)
	}
	// Released: the next prune may take it.
	if err := h2.Release("inc-1", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if h2.IsHeld(ps[1]) {
		t.Fatal("released hold still holds")
	}
}

// Prune and hold registration race; a segment the hold reports as held must
// still exist afterwards, every time.
func TestPruneVersusHoldRace(t *testing.T) {
	for i := 0; i < 25; i++ {
		dir := t.TempDir()
		jn, _ := openJournal(t, dir)
		ps := makeCaptures(t, dir, jn, 6)
		h, err := OpenHolds(dir)
		if err != nil {
			t.Fatal(err)
		}
		kn := known(t, dir)
		ret := Retention{MaxAge: time.Hour, Held: h}
		var wg sync.WaitGroup
		var inc Incident
		wg.Add(2)
		go func() { defer wg.Done(); ret.Prune(dir, kn, nil, jn, time.Now()) }()
		go func() {
			defer wg.Done()
			inc, _ = h.Place(Incident{ID: "inc-r", Host: "h"}, time.Now().Add(-40*24*time.Hour), time.Now(), time.Now())
		}()
		wg.Wait()
		for _, s := range inc.Segments {
			if _, err := os.Stat(s.Path); err != nil {
				t.Fatalf("iteration %d: held segment %s was deleted", i, s.Path)
			}
		}
		// Whatever was not held was pruned, and the two add up.
		left := 0
		for _, p := range ps {
			if _, err := os.Stat(p); err == nil {
				left++
			}
		}
		if left != len(inc.Segments) {
			t.Fatalf("iteration %d: %d files left, %d held", i, left, len(inc.Segments))
		}
		_ = jn.Close()
	}
}

func TestUnreadableHoldsPausesPruning(t *testing.T) {
	dir := t.TempDir()
	jn, _ := openJournal(t, dir)
	defer jn.Close()
	ps := makeCaptures(t, dir, jn, 3)
	if err := os.WriteFile(filepath.Join(dir, HoldsFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := OpenHolds(dir)
	if err == nil {
		t.Fatal("corrupt holds.json accepted")
	}
	pruned, problems := Retention{MaxAge: time.Hour, Held: h}.Prune(dir, known(t, dir), nil, jn, time.Now())
	if len(pruned) != 0 || !strings.Contains(strings.Join(problems, " "), "holds") {
		t.Fatalf("pruned %v with unreadable holds (problems %v)", pruned, problems)
	}
	for _, p := range ps {
		if _, err := os.Stat(p); err != nil {
			t.Fatal("deleted with unreadable holds")
		}
	}
}

// newTestFreezer builds a freezer over dir with a fake clock and a build
// func that marks incidents SEALED.
func newTestFreezer(t *testing.T, dir string, now *time.Time) (*Freezer, *fakeFJ, *[]string) {
	t.Helper()
	h, err := OpenHolds(dir)
	if err != nil {
		t.Fatal(err)
	}
	fj := &fakeFJ{}
	var built []string
	f := &Freezer{Dir: dir, Holds: h, Journal: fj, Pre: 15 * time.Minute, Post: 5 * time.Minute, MaxActive: 2, Host: "h",
		Build: func(inc Incident) Incident {
			built = append(built, inc.ID)
			inc.State, inc.Case = FreezeSealed, "/cases/"+inc.ID
			return inc
		}}
	f.SetClock(func() time.Time { return *now })
	return f, fj, &built
}

func trig(id string, at time.Time) Trigger {
	return Trigger{ID: id, Source: "detection", RuleID: "R_" + id, Severity: "HIGH", ReceivedUTC: at.UTC().Format(time.RFC3339Nano), Host: "h"}
}

func TestFreezerHoldCoalesceDedupeAndClose(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	f, fj, built := newTestFreezer(t, dir, &now)

	f.Accept(trig("a", now))
	incs := f.Holds.Incidents()
	if len(incs) != 1 || incs[0].State != FreezePending || incs[0].Phase != PhasePostWindow {
		t.Fatalf("after first trigger: %+v", incs)
	}
	// Same trigger again: a duplicate, counted, not a second incident.
	f.Accept(trig("a", now))
	// A distinct trigger inside the open window joins it.
	now = now.Add(time.Minute)
	f.Accept(trig("b", now))
	incs = f.Holds.Incidents()
	if len(incs) != 1 || len(incs[0].Triggers) != 2 || incs[0].Duplicates != 1 {
		t.Fatalf("coalescing: %+v", incs)
	}
	if fj.count("freeze_trigger", "duplicate") != 1 || fj.count("freeze_trigger", "coalesced") != 1 || fj.count("freeze_hold", "") != 1 {
		t.Fatalf("journal: %+v", fj.recs)
	}
	// The post-window was extended to b's own end.
	to, _ := time.Parse(time.RFC3339Nano, incs[0].WindowToUTC)
	if !to.Equal(now.Add(5 * time.Minute)) {
		t.Fatalf("window end %s, want %s", to, now.Add(5*time.Minute))
	}
	// Not closed before the post-window ends.
	f.Poll()
	if len(*built) != 0 {
		t.Fatal("built before the post-window closed")
	}
	now = now.Add(5*time.Minute + time.Second)
	f.Poll()
	f.Poll() // no double finalization
	incs = f.Holds.Incidents()
	if len(*built) != 1 || incs[0].State != FreezeSealed {
		t.Fatalf("built %v state %+v", *built, incs)
	}
	if !strings.HasPrefix(incs[0].ReleasedUTC, now.Format("2006")) {
		t.Fatalf("sealed incident's hold not released: %+v", incs[0])
	}
}

func TestFreezerRejectsOverMaxActiveAndQueueFull(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	f, fj, _ := newTestFreezer(t, dir, &now)
	f.MaxActive = 1
	f.Accept(trig("a", now))
	now = now.Add(time.Hour) // outside the first window, which is still open (not polled)
	f.Accept(trig("b", now))
	if n := len(f.Holds.Incidents()); n != 1 {
		t.Fatalf("%d incidents, want 1", n)
	}
	if fj.count("freeze_trigger", "rejected") != 1 || f.Summary().Rejected != 1 {
		t.Fatalf("rejection not journaled/counted: %+v", fj.recs)
	}
	// The queue is bounded: offers past capacity are refused and counted.
	f.queue = make(chan Trigger, 1)
	if !f.Offer(trig("c", now)) || f.Offer(trig("d", now)) {
		t.Fatal("bounded queue did not refuse")
	}
	if f.Summary().QueueDropped != 1 || fj.count("freeze_trigger", "dropped") != 1 {
		t.Fatalf("queue drop not journaled: %+v", f.Summary())
	}
}

func TestFreezerResumesCollectingAfterCrash(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	f, _, _ := newTestFreezer(t, dir, &now)
	f.Accept(trig("a", now))
	inc := f.Holds.Incidents()[0]
	// Simulate a crash mid-copy: the incident was persisted in the
	// collecting phase and the process died.
	if err := f.Holds.Update(inc.ID, func(i *Incident) { i.Phase = PhaseCollecting }); err != nil {
		t.Fatal(err)
	}
	f2, fj2, built := newTestFreezer(t, dir, &now)
	f2.Resume()
	if len(*built) != 1 || f2.Holds.Incidents()[0].State != FreezeSealed {
		t.Fatalf("not resumed: %v %+v", *built, f2.Holds.Incidents())
	}
	if fj2.count("freeze_collect", "") != 1 {
		t.Fatalf("resume not journaled: %+v", fj2.recs)
	}
}

func TestFreezerOperatorRequest(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	f, _, _ := newTestFreezer(t, dir, &now)
	if err := WriteFreezeRequest(dir, FreezeRequest{Action: "freeze", Reason: "analyst saw beaconing", Operator: "alice"}); err != nil {
		t.Fatal(err)
	}
	// A symlink planted in the request dir is not followed.
	_ = os.Symlink("/etc/hosts", filepath.Join(dir, RequestDir, "evil.json"))
	f.Poll()
	incs := f.Holds.Incidents()
	if len(incs) != 1 || incs[0].Triggers[0].Source != "operator" || incs[0].Triggers[0].Operator != "alice" {
		t.Fatalf("operator trigger: %+v", incs)
	}
	ents, _ := os.ReadDir(filepath.Join(dir, RequestDir))
	if len(ents) != 0 {
		t.Fatalf("requests left behind: %v", ents)
	}
	if err := WriteFreezeRequest(dir, FreezeRequest{Action: "release", Incident: incs[0].ID, Reason: "false positive", Operator: "alice"}); err != nil {
		t.Fatal(err)
	}
	f.Poll()
	if got := f.Holds.Incidents()[0]; got.State != FreezeReleased {
		t.Fatalf("release request: %+v", got)
	}
}

func TestWindowClampsSpoofedEventTime(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	from, to := freezeWindow(time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC), now, 15*time.Minute, 5*time.Minute)
	if !from.Equal(now.Add(-30*time.Minute)) || !to.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("window %s..%s", from, to)
	}
	from, _ = freezeWindow(now.Add(time.Hour), now, 15*time.Minute, 5*time.Minute) // future event time
	if !from.Equal(now.Add(-15 * time.Minute)) {
		t.Fatalf("future event time moved the window: %s", from)
	}
	from, _ = freezeWindow(now.Add(-10*time.Minute), now, 15*time.Minute, 5*time.Minute) // late event
	if !from.Equal(now.Add(-25 * time.Minute)) {
		t.Fatalf("late event window start %s", from)
	}
}

// A capture rolled over during the post-window is held before it is ever
// listed, and joins the incident when the window closes.
func TestRolloverDuringPostWindowIsHeld(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	f, _, _ := newTestFreezer(t, dir, &now)
	f.Accept(trig("a", now))
	later := now.Add(2 * time.Minute)
	c := NewCapture(dir, "tail-x", ".jsonl", nil, nil)
	c.SetClock(func() time.Time { return later })
	_, _ = c.Write([]byte("{\"x\":1}\n"))
	_ = c.Close()
	if !f.Holds.IsHeld(c.Path()) {
		t.Fatal("rolled-over capture not held during the post-window")
	}
	now = now.Add(6 * time.Minute)
	inc, ok, err := f.Holds.closeWindow(f.Holds.Incidents()[0].ID, now)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	found := false
	for _, s := range inc.Segments {
		found = found || s.Path == c.Path()
	}
	if !found {
		t.Fatalf("rolled-over capture not in the closed incident: %+v", inc.Segments)
	}
}

func TestHoldsKeepsBoundedReleasedHistory(t *testing.T) {
	dir := t.TempDir()
	h, _ := OpenHolds(dir)
	now := time.Now()
	for i := 0; i < maxReleasedKept+10; i++ {
		id := "inc-" + time.Duration(i).String()
		if _, err := h.Place(Incident{ID: id, Host: "h"}, now, now, now); err != nil {
			t.Fatal(err)
		}
		if err := h.Release(id, "test", now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.Place(Incident{ID: "open", Host: "h"}, now, now, now); err != nil {
		t.Fatal(err)
	}
	incs := h.Incidents()
	if len(incs) != maxReleasedKept+1 || incs[len(incs)-1].ID != "open" || incs[0].ID != "inc-10ns" {
		t.Fatalf("kept %d, first %s", len(incs), incs[0].ID)
	}
}

// A monitor stopped during the post-window leaves the incident PENDING and
// held (nothing is sealed short), notes when recording stopped, and the
// next start seals it with both coverage notes.
func TestFreezerStopDuringPostWindow(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	f, _, built := newTestFreezer(t, dir, &now)
	f.Start()
	f.Accept(trig("a", now))
	notes := len(f.Holds.Incidents()[0].Coverage)
	f.Stop() // the clock is read by Start's goroutine: move it only once stopped
	f.Stop() // safe twice, one note
	now = now.Add(time.Minute)
	inc := f.Holds.Incidents()[0]
	if inc.State != FreezePending || inc.Phase != PhasePostWindow || len(*built) != 0 || !inc.held() {
		t.Fatalf("stopped mid-window: %+v", inc)
	}
	if len(inc.Coverage) != notes+1 || !strings.Contains(inc.Coverage[notes], "monitor stopped at") {
		t.Fatalf("stop not noted: %q", inc.Coverage)
	}
	now = now.Add(10 * time.Minute)
	f2, _, built2 := newTestFreezer(t, dir, &now)
	f2.Resume()
	f2.Poll()
	inc = f2.Holds.Incidents()[0]
	if len(*built2) != 1 || inc.State != FreezeSealed || len(inc.Coverage) != notes+2 {
		t.Fatalf("not sealed on the next start: %+v", inc)
	}
}
