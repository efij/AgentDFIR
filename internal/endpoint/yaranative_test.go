package endpoint

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/efij/AgentDFIR/v5/internal/yarasub"
)

const testRules = `
rule Tree_Marker { strings: $a = "TREE-MARKER-1" condition: filesize < 1MB and $a }
rule Tree_Header { condition: uint32(0) == 0x464c457f }
`

func TestYaraNativeRecordShape(t *testing.T) {
	rs, err := yarasub.Parse("t.yar", []byte(testRules))
	if err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{
		"a/hit.txt":  {Data: []byte("xx TREE-MARKER-1 yy")},
		"a/miss.txt": {Data: []byte("nothing")},
	}
	res, err := ScanTree(fsys, ".", rs, YaraLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Records) != 1 {
		t.Fatalf("records %+v", res.Records)
	}
	r := res.Records[0]
	if r.Kind != KindExternalAlert || r.Source != "yara-native" || r.Operation != "Tree_Marker" || r.FilePath != "a/hit.txt" {
		t.Errorf("record %+v", r)
	}
	if got := r.Raw["rule"]; !slices.Equal(got, []string{"Tree_Marker"}) {
		t.Errorf("rule field %v", got)
	}
	if got := r.Raw["strings"]; !slices.Equal(got, []string{"0x3:13:$a"}) {
		t.Errorf("strings field %v", got)
	}
	if !strings.Contains(r.Detection, "(AgentDFIR YARA subset)") {
		t.Errorf("detection %q", r.Detection)
	}
}

// readerOnlyFS hides io.ReaderAt on its files, so ScanTree takes the
// streaming path.
type readerOnlyFS struct{ fstest.MapFS }

type readerOnlyFile struct{ fs.File }

func (r readerOnlyFS) Open(name string) (fs.File, error) {
	f, err := r.MapFS.Open(name)
	if err != nil {
		return nil, err
	}
	return readerOnlyFile{f}, nil
}

func TestYaraNativeStreamFallback(t *testing.T) {
	rs, _ := yarasub.Parse("t.yar", []byte(testRules))
	m := fstest.MapFS{"bin": {Data: append([]byte("\x7fELF"), "TREE-MARKER-1"...)}}
	a, _ := ScanTree(m, ".", rs, YaraLimits{})
	b, _ := ScanTree(readerOnlyFS{m}, ".", rs, YaraLimits{})
	if len(a.Records) != 2 || len(b.Records) != 2 {
		t.Fatalf("ReaderAt %d records, stream %d; want 2 each", len(a.Records), len(b.Records))
	}
}

func TestYaraWalkEntryCap(t *testing.T) {
	rs, _ := yarasub.Parse("t.yar", []byte(testRules))
	m := fstest.MapFS{}
	for _, n := range []string{"a", "b", "c", "d"} {
		m[n] = &fstest.MapFile{Data: []byte("TREE-MARKER-1")}
	}
	res, _ := ScanTree(m, ".", rs, YaraLimits{MaxEntries: 3})
	if len(res.Records) != 2 || !strings.Contains(strings.Join(res.Problems, "\n"), "entry cap 3 reached") {
		t.Errorf("records %d, notes %v; want 2 records (root counts) and the cap noted", len(res.Records), res.Problems)
	}
}
