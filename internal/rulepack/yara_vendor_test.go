package rulepack

import (
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVendoredYaraIsTheLockedUpstream: every file in rules/upstream/yara is
// the upstream blob the lockfile names, byte for byte, and every
// frameworks/*/yara file the lockfile names is vendored.
func TestVendoredYaraIsTheLockedUpstream(t *testing.T) {
	b, err := os.ReadFile("../../rules/upstream/threatdefence.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Files []struct{ Path, Blob string }
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, f := range lock.Files {
		if strings.HasPrefix(f.Path, "frameworks/") && strings.HasSuffix(f.Path, ".yar") {
			want[filepath.Base(f.Path)] = f.Blob
		}
	}
	got, _ := filepath.Glob("../../rules/upstream/yara/*.yar")
	if len(want) != 71 || len(got) != len(want) {
		t.Fatalf("lock names %d .yar files, %d vendored; want 71 each", len(want), len(got))
	}
	for _, p := range got {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		h := sha1.New()
		fmt.Fprintf(h, "blob %d\x00", len(data))
		h.Write(data)
		if blob := fmt.Sprintf("%x", h.Sum(nil)); blob != want[filepath.Base(p)] {
			t.Errorf("%s: blob %s, lock says %q", p, blob, want[filepath.Base(p)])
		}
	}
}
