package endpoint

import (
	"os"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/yarasub"
)

// TestYaraBenignTree: no vendored YARA rule matches the repo's testdata or
// the embedded corpus. testdata/upstream/threatdefence is excluded: it is
// the upstream rules' own sample data. testdata/artex is the ARTEX attack
// scenario (it holds artex-probe-12345 on purpose): there only ARTEX_*
// rules may match. (The vendored .yar files and the synthesized positives
// in internal/yarasub are not under these trees.)
func TestYaraBenignTree(t *testing.T) {
	rs, err := yarasub.Upstream()
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{"../../testdata", "../corpus"} {
		res, err := ScanTree(os.DirFS(root), ".", rs, YaraLimits{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range res.Records {
			if strings.HasPrefix(r.FilePath, "upstream/threatdefence/") ||
				strings.HasPrefix(r.FilePath, "artex/") && strings.HasPrefix(r.Operation, "ARTEX_") {
				continue
			}
			t.Errorf("%s: %s matched %s", root, r.Operation, r.FilePath)
		}
	}
}
