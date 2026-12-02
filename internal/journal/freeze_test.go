package journal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFreezeRecordsAndWindowLookups(t *testing.T) {
	dir := t.TempDir()
	jp := filepath.Join(dir, "journal.jsonl")
	j, err := Open(jp)
	if err != nil {
		t.Fatal(err)
	}
	tr := filepath.Join(dir, "session.jsonl")
	if err := os.WriteFile(tr, []byte("{\"a\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	j.Grow(tr, 0, 8)
	f, _ := os.OpenFile(tr, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("{\"b\":2}\n")
	f.Close()
	j.Grow(tr, 8, 16)
	j.Store("/x/store.json", "complete", "abc", 10, 1, 0)
	j.Freeze("freeze_hold", map[string]any{"incident": "inc-1", "path": "must not appear", "segments": []string{"a"}})
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(jp)
	if !strings.Contains(string(b), `"kind":"freeze_hold"`) || strings.Contains(string(b), "must not appear") {
		t.Fatalf("freeze record: %s", b)
	}
	data, _ := os.ReadFile(tr)
	whole := sha(data)
	if got, ok, err := PrefixAt(jp, tr, 16); err != nil || !ok || got != whole {
		t.Fatalf("PrefixAt(16) = %s %v %v, want %s", got, ok, err, whole)
	}
	if got, ok, _ := PrefixAt(jp, tr, 8); !ok || got != sha(data[:8]) {
		t.Fatalf("PrefixAt(8) = %s %v", got, ok)
	}
	if _, ok, _ := PrefixAt(jp, tr, 12); ok {
		t.Fatal("no record ends at 12 bytes")
	}
	files, stores, err := WindowPaths(jp, time.Now().Add(-time.Minute), time.Now().Add(time.Minute))
	if err != nil || len(files) != 1 || files[0] != tr || len(stores) != 1 || stores[0] != "/x/store.json" {
		t.Fatalf("WindowPaths: %v %v %v", files, stores, err)
	}
	if files, _, _ := WindowPaths(jp, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)); len(files) != 0 {
		t.Fatalf("outside the window: %v", files)
	}
}
