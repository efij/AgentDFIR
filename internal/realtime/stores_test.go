package realtime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/collector"
	"github.com/efij/AgentDFIR/v5/internal/detect"
	"github.com/efij/AgentDFIR/v5/internal/parsers/codexdb"
	"github.com/efij/AgentDFIR/v5/internal/parsers/genericchat"
	"github.com/efij/AgentDFIR/v5/internal/products"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// storeEngine returns an engine over root and a pointer to every event
// the store poller fed to detection.
func storeEngine(t *testing.T, root, product string) (*Engine, *memSink, *[]schema.Event, *bytes.Buffer) {
	t.Helper()
	var fed []schema.Event
	storeEventHook = func(ev schema.Event) { fed = append(fed, ev) }
	storeRetryWait = 0
	t.Cleanup(func() { storeEventHook, afterStoreRead = nil, nil })
	sink := &memSink{}
	out := &bytes.Buffer{}
	eng := New("h1", []Root{{Path: root, Product: product}}, detect.Options{})
	eng.Sinks = []Sink{sink}
	eng.Out = out
	return eng, sink, &fed, out
}

// offline collects the profile with the product's real collector manifest,
// seals it, and parses it with the offline parser.
func offline(t *testing.T, profile, configRoot, product string, parse func(string) (*schema.Normalized, error)) []schema.Event {
	t.Helper()
	pkg := filepath.Join(t.TempDir(), "case.adfir")
	b, err := casepkg.New(pkg, "STORES-T", casepkg.CaseInfo{OperatorOSUser: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	man, err := products.Manifest(product)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := collector.Run(b, man, collector.Options{ProfileRoot: profile, ConfigRoot: configRoot, SystemRoot: profile, Product: product}); err != nil {
		t.Fatal(err)
	}
	if err := b.Seal(); err != nil {
		t.Fatal(err)
	}
	res, err := parse(pkg)
	if err != nil {
		t.Fatal(err)
	}
	return res.Events
}

// sameEvents compares two event lists as multisets, ignoring per-parse
// numbering and where the bytes came from (live path vs package path).
func sameEvents(t *testing.T, live, off []schema.Event) {
	t.Helper()
	norm := func(evs []schema.Event) []string {
		var out []string
		for _, ev := range evs {
			ev.SourcePath, ev.Host, ev.User = "", "", ""
			out = append(out, eventKey(ev))
		}
		sort.Strings(out)
		return out
	}
	a, b := norm(live), norm(off)
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("live snapshots and offline parser differ:\nlive (%d):\n%s\noffline (%d):\n%s", len(a), strings.Join(a, "\n"), len(b), strings.Join(b, "\n"))
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// dirHashes maps every file in dir to its SHA-256.
func dirHashes(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			s := sha256.Sum256(b)
			out[p] = hex.EncodeToString(s[:])
		}
		return nil
	})
	return out
}

func TestCodexStoreWALRowsAreLiveAndMatchOfflineParser(t *testing.T) {
	profile := t.TempDir()
	codex := filepath.Join(profile, ".codex")
	if err := os.MkdirAll(codex, 0o755); err != nil {
		t.Fatal(err)
	}
	eng, sink, fed, _ := storeEngine(t, codex, "codex-cli")
	eng.PollStores() // baseline: nothing there yet

	db := filepath.Join(codex, "thread_history_1.sqlite")
	copyFile(t, filepath.Join("testdata", "history_wal.sqlite"), db)
	eng.PollStores()
	checkpointed := len(*fed)
	if checkpointed == 0 {
		t.Fatal("new database produced no events")
	}
	for _, ev := range *fed {
		if strings.Contains(ev.Command, "stage2") || ev.SessionID == "thread-c" {
			t.Fatalf("WAL-only row seen before the WAL exists: %+v", ev)
		}
	}

	// Two rows that exist only in the uncheckpointed WAL.
	copyFile(t, filepath.Join("testdata", "history_wal.sqlite-wal"), db+"-wal")
	before := dirHashes(t, codex)
	eng.PollStores()
	eng.PollStores() // unchanged store: no re-read, nothing new
	walRows := (*fed)[checkpointed:]
	var stage2, threadC bool
	for _, ev := range walRows {
		stage2 = stage2 || strings.Contains(ev.Command, "evil.example/stage2.sh")
		threadC = threadC || ev.SessionID == "thread-c"
	}
	if !stage2 || !threadC {
		t.Fatalf("uncheckpointed WAL rows not fed: %+v", walRows)
	}
	if len(walRows) < 2 || len(walRows) > 3 { // two rows, plus a session_meta if the parser opens thread-c
		t.Fatalf("only the WAL rows should be new, got %d: %+v", len(walRows), walRows)
	}
	if len(sink.fs) == 0 {
		t.Fatal("no finding raised from store rows")
	}

	// Read-only: no byte changed, no -shm or journal created.
	if after := dirHashes(t, codex); len(after) != len(before) {
		t.Fatalf("files appeared or vanished in the store dir: %v -> %v", before, after)
	} else {
		for p, h := range before {
			if after[p] != h {
				t.Fatalf("%s changed during live snapshots", p)
			}
		}
	}

	off := offline(t, profile, codex, "codex-cli", codexdb.ParsePackage)
	sameEvents(t, *fed, off)
	if st := eng.Snapshot(); st.StoreSnapshots != 2 || st.StorePartial != 0 || st.StoreGaps != 1 || st.StoreRemoved != 0 {
		// The fixture's malformed row 10 is one counted loss, reported once.
		t.Fatalf("store stats: %+v", st)
	}
}

func TestJSONStoreRewriteTruncationAndOfflineParity(t *testing.T) {
	profile := t.TempDir()
	gem := filepath.Join(profile, ".gemini")
	dir := filepath.Join(gem, "tmp", "abc123")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	eng, _, fed, out := storeEngine(t, gem, "gemini-cli")
	ckpt := filepath.Join(dir, "checkpoint-deploy.json")
	write := func(s string) {
		if err := os.WriteFile(ckpt, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	v1 := `[
  {"role":"user","parts":[{"text":"deploy the app"}]},
  {"role":"model","parts":[{"text":"Running the deploy now."},{"functionCall":{"name":"run_shell_command","args":{"command":"./deploy.sh --prod"}}}]}
]`
	v2 := `[
  {"role":"user","parts":[{"text":"deploy the app"}]},
  {"role":"model","parts":[{"text":"Running the deploy now."},{"functionCall":{"name":"run_shell_command","args":{"command":"./deploy.sh --prod"}}}]},
  {"role":"user","parts":[{"functionResponse":{"name":"run_shell_command","response":{"output":"deployed"}}}]},
  {"role":"model","parts":[{"functionCall":{"name":"run_shell_command","args":{"command":"rm -rf /srv/backups"}}}]}
]`
	write(v1)
	eng.PollStores() // baseline: v1 is history
	if len(*fed) != 0 {
		t.Fatalf("baseline raised events: %+v", *fed)
	}

	write(v2[:len(v2)/2]) // agent caught mid-rewrite
	eng.PollStores()
	if st := eng.Snapshot(); st.StoreGaps != 1 || !strings.Contains(out.String(), "STORE-LOSS") {
		t.Fatalf("truncated JSON not counted as loss: %+v\n%s", st, out.String())
	}

	write(v2)
	eng.PollStores()
	var fresh []schema.Event
	for _, ev := range *fed {
		if ev.EventType != schema.EventTraceGap {
			fresh = append(fresh, ev)
		}
	}
	var rm bool
	for _, ev := range fresh {
		rm = rm || ev.Command == "rm -rf /srv/backups"
		if ev.Command == "./deploy.sh --prod" {
			t.Fatalf("v1 tool call re-fed after rewrite: %+v", ev)
		}
	}
	if !rm || len(fresh) != 2 {
		t.Fatalf("want the 2 appended messages only, got %d: %+v", len(fresh), fresh)
	}

	// Live (baseline v1 parsed now + what was fed) equals offline over the final file.
	base, _, err := genericchat.ParseData("gemini.sessions", ckpt, "h1", []byte(v1), nil)
	if err != nil {
		t.Fatal(err)
	}
	all := append(append([]schema.Event{}, base.Events...), fresh...)
	sameEvents(t, all, offline(t, profile, gem, "gemini-cli", genericchat.ParsePackage))
}

func TestStoreReplacedDuringCopyIsRetriedThenMarkedPartial(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".gemini", "tmp", "x")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "checkpoint-a.json")
	msg := func(n int) string {
		return `[{"role":"user","parts":[{"text":"message ` + strings.Repeat("x", n) + `"}]}]`
	}
	if err := os.WriteFile(f, []byte(msg(1)), 0o644); err != nil {
		t.Fatal(err)
	}
	eng, _, _, out := storeEngine(t, filepath.Dir(filepath.Dir(dir)), "gemini-cli")
	eng.PollStores()

	// Replaced once (atomic rename by the agent): the retry reads it clean.
	n := 1
	replace := func(string) {
		n++
		tmp := f + ".tmp"
		_ = os.WriteFile(tmp, []byte(msg(n)), 0o644)
		_ = os.Rename(tmp, f)
	}
	replace(f) // a change, so the next poll reads
	afterStoreRead = func(p string) { replace(p); afterStoreRead = nil }
	eng.PollStores()
	if st := eng.Snapshot(); st.StorePartial != 0 || st.StoreSnapshots != 1 {
		t.Fatalf("one replacement should be absorbed by a retry: %+v", st)
	}

	// Replaced on every attempt: used as read, marked partial, re-read next poll.
	replace(f)
	afterStoreRead = replace
	eng.PollStores()
	if st := eng.Snapshot(); st.StorePartial != 1 || !strings.Contains(out.String(), "STORE-PARTIAL") {
		t.Fatalf("persistent instability not marked partial: %+v\n%s", st, out.String())
	}
	if eng.stores[f].sig != "" {
		t.Fatal("partial snapshot must be re-read next poll")
	}
	afterStoreRead = nil
	eng.PollStores()
	if st := eng.Snapshot(); st.StorePartial != 1 || st.StoreSnapshots != 3 {
		t.Fatalf("stable re-read after partial: %+v", st)
	}
}

func TestSnapshotRefusesOverBoundAndVanishedStores(t *testing.T) {
	f := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(f, make([]byte, 64), 0o644); err != nil {
		t.Fatal(err)
	}
	if s := snapshotStore(f, false, 10); s.err == nil {
		t.Fatal("over-bound store read")
	}
	if s := snapshotStore(f+".gone", false, 10); s.err == nil {
		t.Fatal("missing store read")
	}
}
