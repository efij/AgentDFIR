//go:build linux || darwin

package realtime

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// SQLite locks with POSIX advisory locks. A writer holding the exclusive
// lock must not stop the snapshot, and the snapshot must not take a lock.
func TestLockedDatabaseIsStillSnapshotReadOnly(t *testing.T) {
	codex := filepath.Join(t.TempDir(), ".codex")
	if err := os.MkdirAll(codex, 0o755); err != nil {
		t.Fatal(err)
	}
	eng, _, fed, _ := storeEngine(t, codex, "codex-cli")
	eng.PollStores()

	db := filepath.Join(codex, "thread_history_1.sqlite")
	copyFile(t, filepath.Join("testdata", "history_wal.sqlite"), db)
	copyFile(t, filepath.Join("testdata", "history_wal.sqlite-wal"), db+"-wal")
	h, err := os.OpenFile(db, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	lk := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 0}
	if err := syscall.FcntlFlock(h.Fd(), syscall.F_SETLK, &lk); err != nil {
		t.Fatal(err)
	}
	before := dirHashes(t, codex)
	eng.PollStores()
	if len(*fed) == 0 {
		t.Fatal("locked database not snapshotted")
	}
	after := dirHashes(t, codex)
	for p, s := range before {
		if after[p] != s {
			t.Fatalf("%s changed", p)
		}
	}
	if len(after) != len(before) {
		t.Fatal("snapshot created files beside a locked database")
	}
}
