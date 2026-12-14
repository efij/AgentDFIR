package yarasub

import (
	"bytes"
	"io/fs"
	"os"
	"slices"
	"testing"
)

func TestEmbeddedRulesMatchVendored(t *testing.T) {
	emb, _ := fs.Glob(upstreamFS, "rules/*.yar")
	vend, _ := fs.Glob(os.DirFS(upstreamDir), "*.yar")
	for i := range emb {
		emb[i] = emb[i][len("rules/"):]
	}
	if !slices.Equal(emb, vend) {
		t.Fatalf("embedded %v\nvendored %v\nrun scripts/sync-packs.sh", emb, vend)
	}
	for _, n := range vend {
		a, _ := fs.ReadFile(upstreamFS, "rules/"+n)
		b, _ := os.ReadFile(upstreamDir + "/" + n)
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs from rules/upstream/yara; run scripts/sync-packs.sh", n)
		}
	}
	rs, err := Upstream()
	if err != nil || len(rs.Rules()) != 211 {
		t.Fatalf("Upstream(): %v, %d rules", err, len(rs.Rules()))
	}
}
