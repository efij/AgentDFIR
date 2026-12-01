package diskimage

import (
	"testing"
	"testing/fstest"

	"github.com/efij/AgentDFIR/v5/internal/products"
)

// Issue #79 in an image: the startup files that name a relocation
// variable are extracted (so the import pass can report them), and a
// plain /etc/environment path is resolved inside the image and its
// config-root files are extracted.
func TestFindCandidatesFollowsRelocationHints(t *testing.T) {
	fsys := fstest.MapFS{
		"home/alice/.bashrc":                      {Data: []byte("export CLAUDE_CONFIG_DIR=/srv/claude-alice\n")},
		"home/alice/notes.txt":                    {Data: []byte("x")},
		"etc/environment":                         {Data: []byte("CLAUDE_CONFIG_DIR=/srv/claude-env\n")},
		"etc/hostname":                            {Data: []byte("h")},
		"srv/claude-alice/projects/p/s.jsonl":     {Data: []byte("{}\n")},
		"srv/claude-env/projects/p/s.jsonl":       {Data: []byte("{}\n")},
		"srv/claude-env/unrelated/not-config.bin": {Data: []byte("x")},
	}
	prods, _ := products.All()
	c := FindCandidates(fsys, prods, Limits{})
	for _, want := range []string{"home/alice/.bashrc", "etc/environment", "srv/claude-env/projects/p/s.jsonl"} {
		if !contains(c.Files, want) {
			t.Errorf("%s not extracted: %v", want, c.Files)
		}
	}
	for _, not := range []string{"srv/claude-alice/projects/p/s.jsonl", "home/alice/notes.txt", "etc/hostname", "srv/claude-env/unrelated/not-config.bin"} {
		if contains(c.Files, not) {
			t.Errorf("%s extracted: %v", not, c.Files)
		}
	}
	if len(c.Profiles) != 0 {
		t.Errorf("a home without an agent became a profile: %+v", c.Profiles)
	}
}
