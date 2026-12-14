//go:build !windows

package endpoint

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/yarasub"
)

func TestYaraWalkHostileTree(t *testing.T) {
	rs, _ := yarasub.Parse("t.yar", []byte(testRules))
	root := t.TempDir()
	write := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("ok/hit.txt", "TREE-MARKER-1")
	write("locked/secret.txt", "TREE-MARKER-1")
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "x.txt"), []byte("TREE-MARKER-1"), 0o644); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Symlink(filepath.Join(root, "loop"), filepath.Join(root, "loop")))  // symlink loop
	must(os.Symlink(outside, filepath.Join(root, "out")))                       // out of root
	must(os.Symlink(filepath.Join(outside, "x.txt"), filepath.Join(root, "f"))) // file out of root
	must(syscall.Mkfifo(filepath.Join(root, "pipe"), 0o644))
	// Sparse and far over the bound: never opened, never read.
	sp, err := os.Create(filepath.Join(root, "sparse.img"))
	must(err)
	must(sp.Truncate(64 << 30))
	sp.Close()
	unreadable := os.Geteuid() != 0 // root reads a 000 file anyway
	if unreadable {
		must(os.Chmod(filepath.Join(root, "locked/secret.txt"), 0))
		t.Cleanup(func() { os.Chmod(filepath.Join(root, "locked/secret.txt"), 0o644) })
	}

	res, err := ScanTree(os.DirFS(root), ".", rs, YaraLimits{})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, r := range res.Records {
		paths = append(paths, r.FilePath)
	}
	want := []string{"locked/secret.txt", "ok/hit.txt"}
	if unreadable {
		want = want[1:]
	}
	if !slices.Equal(paths, want) {
		t.Errorf("matched %v, want %v (symlinks must not be followed)", paths, want)
	}
	notes := strings.Join(res.Problems, "\n")
	for _, w := range []string{"3 symlink(s) not followed", "1 FIFO, device or socket", "1 file(s) over the 536870912-byte bound not read (first: sparse.img)"} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q:\n%s", w, notes)
		}
	}
	if unreadable && !strings.Contains(notes, "1 unreadable") {
		t.Errorf("notes lack the unreadable count:\n%s", notes)
	}
}
