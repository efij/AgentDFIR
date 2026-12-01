package realtime

// Agent stores that are not append-only transcripts: whole-file JSON
// documents an agent rewrites, and SQLite databases (Codex state and
// thread history, with their write-ahead log). Each poll takes a
// read-only snapshot of a changed store, parses it with the same parser
// the offline path uses, and feeds only events the previous snapshot did
// not have into the detection engine.
//
// The snapshot is held in memory and never written to disk. The live
// files are only ever opened O_RDONLY and no SQLite library touches them,
// so no -shm, -journal or lock file is created and no checkpoint runs.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/parsers/codexdb"
	"github.com/efij/AgentDFIR/v5/internal/parsers/genericchat"
	"github.com/efij/AgentDFIR/v5/internal/parsers/sqlitero"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// storeAttempts bounds how often a store that keeps changing under the
// read is re-read before the snapshot is used and marked partial.
const storeAttempts = 3

// storeRetryWait is the pause between attempts.
var storeRetryWait = 50 * time.Millisecond

// Test hooks: afterStoreRead runs between reading a store and checking
// that it did not change; storeEventHook sees every event fed to detection.
var (
	afterStoreRead func(path string)
	storeEventHook func(schema.Event)
)

type storeState struct {
	sig  string         // size and mtime of the files at the last stable snapshot; "" = re-read next poll
	last map[string]int // multiset of event identities in the last snapshot
	seen map[string]int // most of each identity any snapshot held: a torn or partial read in between does not re-raise old events
}

// storeRule names the collector rule whose offline parser reads this
// file, or "" when the file is not a supported store.
func storeRule(path string) string {
	p := filepath.ToSlash(path)
	base := filepath.Base(p)
	match := func(pattern string) bool { ok, _ := filepath.Match(pattern, base); return ok }
	switch {
	case match("state_*.sqlite"):
		return codexdb.RuleState
	case match("thread_history_*.sqlite"):
		return codexdb.RuleHistory
	case !strings.HasSuffix(base, ".json"):
		return ""
	case strings.Contains(p, "/.gemini/tmp/"): // the offline gemini.sessions scope
		return "gemini.sessions"
	case base == "ui_messages.json" || base == "api_conversation_history.json":
		if strings.Contains(p, "/rooveterinaryinc.roo-cline/") {
			return "roo.tasks"
		}
		return "cline.tasks"
	case strings.Contains(p, "/.continue/sessions/"):
		return "continue.sessions"
	case strings.Contains(p, "/chatSessions/"):
		return "copilotchat.sessions"
	}
	return ""
}

func isDBRule(rule string) bool { return rule == codexdb.RuleState || rule == codexdb.RuleHistory }

// PollStores snapshots every changed store under the engine's roots. The
// first call records what exists as history and raises nothing, the same
// way the transcript tail starts at each file's current end.
func (e *Engine) PollStores() {
	baseline := e.stores == nil
	if baseline {
		e.stores = map[string]*storeState{}
	}
	seen := map[string]bool{}
	for _, r := range e.roots {
		_ = filepath.WalkDir(r.Path, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || seen[path] {
				return nil
			}
			rule := storeRule(path)
			if rule == "" {
				return nil
			}
			if info, err := d.Info(); err != nil || !info.Mode().IsRegular() {
				return nil
			}
			seen[path] = true
			e.pollStore(path, rule, baseline)
			return nil
		})
	}
	for p := range e.stores {
		if !seen[p] {
			delete(e.stores, p) // gone; if it comes back, all of it is new
		}
	}
}

func (e *Engine) pollStore(path, rule string, baseline bool) {
	db := isDBRule(rule)
	st := e.stores[path]
	sig := storeSig(path, db)
	if st != nil && st.sig == sig {
		return
	}
	limit := int64(genericchat.MaxFileBytes)
	if db {
		limit = sqlitero.MaxDBBytes
	}
	snap := snapshotStore(path, db, limit)
	var evs []schema.Event
	sink := func(ev schema.Event) { evs = append(evs, ev) }
	switch {
	case snap.err != nil:
		// Not parsed at all: one counted loss, never a silent skip.
		evs = append(evs, schema.Event{EventType: schema.EventTraceGap, ActorType: schema.ActorSystem,
			Result: "store_unreadable", Summary: snap.err.Error(), SourcePath: path, Host: e.Host,
			Corroboration: schema.StateObserved})
	case db:
		codexdb.ParseImage(rule, path, e.Host, snap.db, snap.wal, rollouts(filepath.Dir(path)), sink)
	default:
		if _, _, err := genericchat.ParseData(rule, path, e.Host, snap.db, sink); err != nil {
			evs = append(evs, schema.Event{EventType: schema.EventTraceGap, ActorType: schema.ActorSystem,
				Result: "store_unparsed", Summary: err.Error(), SourcePath: path, Host: e.Host,
				Corroboration: schema.StateObserved})
		}
	}

	keys := map[string]int{}
	for _, ev := range evs {
		keys[eventKey(ev)]++
	}
	next := &storeState{sig: sig, last: keys, seen: map[string]int{}}
	if st != nil {
		for k, n := range st.seen {
			next.seen[k] = n
		}
	}
	for k, n := range keys {
		next.seen[k] = max(next.seen[k], n)
	}
	if snap.partial {
		next.sig = "" // read it again next poll
	}
	e.stores[path] = next
	if baseline {
		return
	}

	var fresh []schema.Event
	removed := 0
	if st == nil {
		fresh = evs // a store that appeared after the start: all of it is new
	} else {
		left := map[string]int{}
		for k, n := range st.seen {
			left[k] = n
		}
		for _, ev := range evs {
			if k := eventKey(ev); left[k] > 0 {
				left[k]--
				continue
			}
			fresh = append(fresh, ev)
		}
		for k, n := range st.last {
			removed += max(0, n-keys[k])
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.stats.StoreSnapshots++
	e.stats.StoreRemoved += removed
	now := time.Now().UTC().Format(time.RFC3339)
	if snap.partial {
		e.stats.StorePartial++
		fmt.Fprintf(e.Out, "%s STORE-PARTIAL %s: changed during %d read attempts; parsed as read, re-read next poll\n",
			now, sanitize.Terminal(path), storeAttempts)
	}
	gaps := 0
	for _, ev := range fresh {
		if ev.EventType == schema.EventTraceGap {
			gaps++
			fmt.Fprintf(e.Out, "%s STORE-LOSS %s: %s\n", now, sanitize.Terminal(path), sanitize.Terminal(trimRunes(ev.Summary, 200)))
		}
		if storeEventHook != nil {
			storeEventHook(ev)
		}
		e.onEvent(ev)
	}
	e.stats.StoreGaps += gaps
	if removed > 0 {
		fmt.Fprintf(e.Out, "%s STORE-REWRITE %s: %d earlier event(s) no longer in the store\n", now, sanitize.Terminal(path), removed)
	}
	if e.OnStore != nil {
		state := "complete"
		if snap.partial {
			state = "partial"
		}
		e.OnStore(path, state, snap.sha, snap.size, len(fresh), gaps)
	}
}

// eventKey is an event's identity across snapshots: its content without
// the per-parse numbering and without byte offsets, which shift when an
// agent rewrites a JSON file or SQLite moves a row. A tool call's outcome
// fields are left out because they fill in once its result is written.
func eventKey(ev schema.Event) string {
	ev.EventID, ev.CaseID, ev.Sequence = "", "", 0
	ev.SourceArtifact, ev.SourceOffset, ev.SourceLine = "", 0, 0
	ev.ResultRef = ""
	if ev.EventType == schema.EventToolCall {
		ev.ResultStatus, ev.ApprovalState = "", ""
	}
	b, _ := json.Marshal(ev)
	return string(b)
}

// rollouts lists the transcript files under a Codex home. Threads they
// cover already reach detection through the transcript tail.
func rollouts(dir string) []string {
	var out []string
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".jsonl") {
			out = append(out, filepath.Base(path))
		}
		return nil
	})
	return out
}

type storeSnap struct {
	db, wal []byte
	partial bool
	err     error
	sha     string
	size    int64
}

// storeSig is the change detector between polls: size and mtime of the
// store and, for SQLite, of its write-ahead log.
func storeSig(path string, withWAL bool) string {
	sig := fileSig(path)
	if withWAL {
		sig += "|" + fileSig(path+"-wal")
	}
	return sig
}

func fileSig(path string) string {
	fi, err := os.Lstat(path)
	if err != nil {
		return "-"
	}
	return fmt.Sprintf("%d@%d", fi.Size(), fi.ModTime().UnixNano())
}

// snapshotStore reads the store (and its WAL) read-only. The read counts
// as consistent only when every file has the same identity, size and
// mtime after the read as before it, and its header bytes still match
// what was read (SQLite bumps the change counter and resalts the WAL in
// place, which size alone would miss). Otherwise it retries, and after
// storeAttempts returns the last read marked partial.
func snapshotStore(path string, withWAL bool, limit int64) storeSnap {
	files := []string{path}
	if withWAL {
		files = append(files, path+"-wal")
	}
	var last storeSnap
	for attempt := 0; attempt < storeAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(storeRetryWait * time.Duration(attempt))
		}
		before := make([]os.FileInfo, len(files))
		for i, f := range files {
			before[i], _ = os.Lstat(f)
		}
		bufs := make([][]byte, len(files))
		stable := true
		var err error
		if before[0] == nil {
			return storeSnap{err: fmt.Errorf("store vanished before it could be read: %w", fs.ErrNotExist)}
		}
		for i, f := range files {
			if before[i] == nil {
				continue // no WAL: nothing uncheckpointed
			}
			var same bool
			bufs[i], same, err = readStoreFile(f, before[i], limit)
			if err != nil {
				break
			}
			stable = stable && same
		}
		if afterStoreRead != nil {
			afterStoreRead(path)
		}
		last = storeSnap{db: bufs[0], err: err}
		if withWAL {
			last.wal = bufs[1]
		}
		if err != nil {
			if errors.Is(err, errOverBound) {
				return last // retrying cannot help
			}
			continue
		}
		for i, f := range files {
			if !unchanged(f, before[i], bufs[i]) {
				stable = false
			}
		}
		if stable {
			break
		}
		last.partial = true
	}
	h := sha256.New()
	h.Write(last.db)
	h.Write(last.wal)
	last.sha = hex.EncodeToString(h.Sum(nil))
	last.size = int64(len(last.db) + len(last.wal))
	return last
}

var errOverBound = errors.New("store over the snapshot bound")

// readStoreFile opens f read-only, confirms the descriptor is the object
// Lstat saw (a symlink swapped in after the walk is not followed), and
// reads at most limit bytes.
func readStoreFile(f string, lst os.FileInfo, limit int64) (data []byte, same bool, err error) {
	if lst.Size() > limit {
		return nil, false, fmt.Errorf("%w: %s is %d bytes, bound %d", errOverBound, filepath.Base(f), lst.Size(), limit)
	}
	h, err := os.Open(f)
	if err != nil {
		return nil, false, err
	}
	defer h.Close()
	opened, err := h.Stat()
	if err != nil {
		return nil, false, err
	}
	data, err = io.ReadAll(io.LimitReader(h, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, false, fmt.Errorf("%w: %s grew past %d bytes", errOverBound, filepath.Base(f), limit)
	}
	return data, os.SameFile(lst, opened), nil
}

// unchanged reports whether f still looks exactly as it did before the
// read: same presence, identity, size and mtime, and the same leading
// header bytes as the copy.
func unchanged(f string, before os.FileInfo, data []byte) bool {
	after, err := os.Lstat(f)
	if before == nil || err != nil {
		return before == nil && err != nil
	}
	if !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return false
	}
	if int64(len(data)) != after.Size() {
		return false
	}
	head := make([]byte, min(len(data), 100))
	h, err := os.Open(f)
	if err != nil {
		return false
	}
	defer h.Close()
	if _, err := io.ReadFull(h, head); err != nil {
		return false
	}
	return bytes.Equal(head, data[:len(head)])
}

func trimRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}
