package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// ARTEX has no config dir (it is found by marker files), so collect must
// not index ConfigDirs[0].
func TestCollectProductWithoutConfigDir(t *testing.T) {
	t.Setenv("AGENTDFIR_HOME", t.TempDir())
	src := filepath.Join("..", "parsers", "claudejsonl", "testdata", "norma")
	out := filepath.Join(t.TempDir(), "artex.adfir")
	if code, o := capture(t, "collect", "--product", "artex", "--path", src, "--out", out, "--no-sign"); code != 0 {
		t.Fatalf("collect exit %d: %s", code, o)
	} else if !strings.Contains(o, "2 artifacts") {
		t.Fatalf("want the main and subagent transcripts acquired: %s", o)
	}
}
