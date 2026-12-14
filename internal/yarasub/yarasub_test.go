package yarasub

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const upstreamDir = "../../rules/upstream/yara"

// upstream parses every vendored .yar file into one ruleset.
func upstream(t testing.TB) *Ruleset {
	t.Helper()
	rs, err := ParseFS(os.DirFS(upstreamDir), "*.yar")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func mustParse(t *testing.T, src string) *Ruleset {
	t.Helper()
	rs, err := Parse("test.yar", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func scanBytes(t *testing.T, rs *Ruleset, b []byte) []string {
	t.Helper()
	ms, err := rs.ScanReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range ms {
		names = append(names, m.Rule)
	}
	return names
}

func TestParseAllUpstreamRules(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(upstreamDir, "*.yar"))
	if len(files) != 71 {
		t.Fatalf("%d vendored .yar files, want 71", len(files))
	}
	rs := upstream(t)
	names := rs.Rules()
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("duplicate rule %s", n)
		}
		seen[n] = true
	}
	if len(names) != 211 {
		t.Fatalf("%d rules, want 211", len(names))
	}
}

func TestParseRejectsUnsupported(t *testing.T) {
	for _, c := range []struct{ src, want string }{
		{"rule a { strings: $a = \"x\" condition: for any i in (1..#a): (@a[i] < 10) }", `"for"`},
		{"rule a { condition: pe.is_pe }", `"pe.is_pe"`},
		{"import \"pe\"\nrule a { condition: filesize < 1 }", `"import"`},
		{"rule a { strings: $a = \"x\" condition: not $a }", `"not"`},
		{"rule a { strings: $a = \"x\" condition: @a[1] == 0 }", `"@a"`},
		{"rule a { strings: $a = \"x\" condition: !a == 1 }", `"!a"`},
		{"rule a { strings: $a = \"x\" condition: $a and filesize != 3 }", `"!="`},
		{"rule a { strings: $a = \"x\" xor condition: $a }", `"xor"`},
		{"rule a { strings: $a = \"x\" fullword condition: $a }", `"fullword"`},
		{"rule a { strings: $a = \"x\" base64 condition: $a }", `"base64"`},
		{"rule a { strings: $a = \"x\" private condition: $a }", `"private"`},
		{"private rule a { condition: filesize < 1 }", `"private"`},
		{"global rule a { condition: filesize < 1 }", `"global"`},
		{"rule a : tag { condition: filesize < 1 }", `tags`},
		{"rule a { strings: $a = { 41 ?? 42 } condition: $a }", `"??"`},
		{"rule a { strings: $a = { 41 [2] 42 } condition: $a }", `"["`},
		{"rule a { strings: $a = { 41 ( 42 | 43 ) } condition: $a }", `"("`},
		{"rule a { strings: $a = /ab/i condition: $a }", `regex flag "i"`},
		{"rule a { strings: $a = /a\\bb/ condition: $a }", `\b`},
		{"rule a { strings: $a = /ab/ nocase condition: $a }", `"nocase"`},
		{"rule a { strings: $a = \"x\" condition: $a matches /x/ }", `"matches"`},
		{"rule a { strings: $a = \"x\" condition: $b }", `undefined string "$b"`},
		{"rule a { strings: $a = \"x\" $b = \"y\" condition: $a }", `unreferenced string "$b"`},
		{"rule a { condition: filesize < 1 }\nrule a { condition: filesize < 1 }", `duplicate rule "a"`},
		{"include \"x.yar\"", `"include"`},
		{"rule a { strings: $a = \"x\\q\" condition: $a }", `unsupported escape`},
		{"rule a { strings: $a = \"x\" condition: #a > filesize }", `count`},
		{"rule a { strings: $a = \"x\" condition: $a at filesize }", `constant`},
		{"rule a { condition: int32(0) == 1 }", `"int32"`},
		{"rule a { condition: filesize < 1 }\n/* open", `test.yar:2: unterminated /* comment`},
		{"rule a { condition: " + strings.Repeat("uint8(", 100) + "0" + strings.Repeat(")", 100) + " == 0 }", `nested deeper`},
		{"rule a { strings: $a = /[\\s]/ condition: $a }", `inside a class`},
		{"rule a {\n strings:\n  $a = \"x\"\n  $b = \"y\"\n condition: $a }", `test.yar:4: rule a: unreferenced string "$b"`},
		{"rule a { strings: $a = \"x\" condition: $a in (0..5000) }", `past 4096`},
		{"rule a { condition: uint32(0) * 2 == 1 }", `"*"`},
	} {
		_, err := Parse("test.yar", []byte(c.src))
		if err == nil {
			t.Errorf("%q parsed; want an error naming %s", c.src, c.want)
			continue
		}
		if !strings.Contains(err.Error(), c.want) || !strings.HasPrefix(err.Error(), "test.yar:") {
			t.Errorf("%q: error %q does not name test.yar:line and %s", c.src, err, c.want)
		}
	}
}

// \s is YARA's whitespace class, vertical tab included (Go's \s has no \v).
func TestRegexWhitespaceClass(t *testing.T) {
	rs := mustParse(t, `rule r { strings: $a = /a\sb\Sc/ condition: $a }`)
	if got := scanBytes(t, rs, []byte("a\vb.c")); len(got) != 1 {
		t.Errorf("a\\vb.c: %v", got)
	}
	if got := scanBytes(t, rs, []byte("a\vb\vc")); len(got) != 0 {
		t.Errorf("\\S matched a vertical tab: %v", got)
	}
}

func TestStringKinds(t *testing.T) {
	rs := mustParse(t, `
rule text { strings: $a = "plain\x41\"q\\" condition: $a }
rule wideonly { strings: $a = "wid" wide condition: $a }
rule both { strings: $a = "bth" ascii wide condition: $a }
rule nc { strings: $a = "NoCase" ascii nocase condition: $a }
rule hex { strings: $a = { 48 45 58 C2 B7 } condition: $a }
rule re { strings: $a = /re-[0-9]{3}x/ condition: $a }
rule rewide { strings: $a = /rw-[0-9]{2}/ ascii wide condition: $a }
`)
	w := func(s string) string {
		var b []byte
		for i := 0; i < len(s); i++ {
			b = append(b, s[i], 0)
		}
		return string(b)
	}
	for _, c := range []struct {
		in   string
		want []string
	}{
		{`..plainA"q\..`, []string{"text"}},
		{"plainA", nil},
		{w("wid"), []string{"wideonly"}},
		{"wid", nil},
		{"bth", []string{"both"}},
		{w("bth"), []string{"both"}},
		{"nOcAsE", []string{"nc"}},
		{"HEX\xc2\xb7", []string{"hex"}},
		{"hex\xc2\xb7", nil},
		{"re-123x", []string{"re"}},
		{"re-12x", nil},
		{"rw-42", []string{"rewide"}},
		{w("rw-42"), []string{"rewide"}},
	} {
		if got := scanBytes(t, rs, []byte(c.in)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.in, got, c.want)
		}
	}
}

// gguf builds an ELF with a model of n bytes appended and the declared
// size (little-endian uint64) in the last 8 bytes, the Virga layout.
func gguf(n int, declared uint64) []byte {
	b := make([]byte, 1<<20+512)
	copy(b, "\x7fELF")
	model := make([]byte, n)
	copy(model, "GGUF")
	b = append(b, model...)
	return binary.LittleEndian.AppendUint64(b, declared)
}

func TestConditionsVirga(t *testing.T) {
	rs := upstream(t)
	const want = "Virga_Beacon_With_Appended_GGUF_Model"
	if got := scanBytes(t, rs, gguf(2048, 2048)); !reflect.DeepEqual(got, []string{want}) {
		t.Fatalf("GGUF trailer: got %v, want [%s]", got, want)
	}
	for _, d := range []uint64{2047, 2049} {
		if got := scanBytes(t, rs, gguf(2048, d)); len(got) != 0 {
			t.Errorf("trailer off by one (%d): got %v, want no match", d, got)
		}
	}
}

func TestAtAndIn(t *testing.T) {
	rs := mustParse(t, `rule r { strings: $start = "ST" $key = "KEY" condition: $start at 0 and $key in (0..400) }`)
	put := func(start, key int) []byte {
		b := bytes.Repeat([]byte{'.'}, 1000)
		copy(b[start:], "ST")
		copy(b[key:], "KEY")
		return b
	}
	for _, c := range []struct {
		start, key int
		match      bool
	}{{0, 400, true}, {0, 2, true}, {0, 401, false}, {1, 100, false}} {
		if got := len(scanBytes(t, rs, put(c.start, c.key))) == 1; got != c.match {
			t.Errorf("start %d key %d: match %v, want %v", c.start, c.key, got, c.match)
		}
	}
}

func TestCounts(t *testing.T) {
	rs := mustParse(t, `
rule lit { strings: $ps1 = "PS1" condition: #ps1 > 2 }
rule re { strings: $r = /\[DCPTN:\d{1,3}\] / condition: #r > 2 }
`)
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"PS1 PS1", nil},
		{"PS1 PS1 PS1", []string{"lit"}},
		{"[DCPTN:1] [DCPTN:22] ", nil},
		{"[DCPTN:1] [DCPTN:22] [DCPTN:333] ", []string{"re"}},
	} {
		if got := scanBytes(t, rs, []byte(c.in)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.in, got, c.want)
		}
	}
}

func TestChunkBoundary(t *testing.T) {
	rs := mustParse(t, `
rule lit { strings: $a = "STRADDLE" condition: #a == 1 }
rule re { strings: $r = /RX-[0-9]{4}-END/ condition: #r == 1 }
`)
	b := bytes.Repeat([]byte{'.'}, 3<<20)
	copy(b[chunkSize-3:], "STRADDLE")
	copy(b[2*chunkSize-5:], "RX-1234-END")
	ms, err := rs.ScanReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 {
		t.Fatalf("got %+v, want both rules", ms)
	}
	if h := ms[0].Strings[0]; h.Offset != chunkSize-3 || h.Len != 8 {
		t.Errorf("literal hit %+v, want offset %d len 8", h, chunkSize-3)
	}
	if h := ms[1].Strings[0]; h.Offset != 2*chunkSize-5 || h.Len != 11 {
		t.Errorf("regex hit %+v, want offset %d len 11", h, 2*chunkSize-5)
	}
}

type failReader struct{ reads int }

func (f *failReader) ReadAt([]byte, int64) (int, error) { f.reads++; return 0, errors.New("read") }

func TestFilesizeSkipNoRead(t *testing.T) {
	rs := mustParse(t, `
rule a { strings: $a = "x" condition: filesize < 1MB and $a }
rule b { strings: $b = "y" condition: $b and filesize <= 64KB }
`)
	f := &failReader{}
	ms, err := rs.ScanReader(f, 64<<30)
	if err != nil || len(ms) != 0 || f.reads != 0 {
		t.Fatalf("64 GiB over every filesize bound: matches %v err %v reads %d; want skipped unread", ms, err, f.reads)
	}
	// A rule with no top-level bound forces the read, and the error surfaces.
	rs2 := mustParse(t, `rule c { strings: $a = "x" condition: $a or filesize < 10 }`)
	if _, err := rs2.ScanReader(f, 64<<30); err == nil {
		t.Fatal("unbounded rule: want the read error")
	}
}

// readerOnly hides ReadAt.
type readerOnly struct{ io.Reader }

func TestScanStreamEqualsReaderAt(t *testing.T) {
	rs := upstream(t)
	big := bytes.Repeat([]byte("filler line\n"), 300000)
	copy(big[chunkSize-4:], "Virga MCP Server")
	samples := [][]byte{
		gguf(2048, 2048),
		gguf(2048, 2047),
		big,
		[]byte("{\"type\": \"session\", \"x\": 1}"),
		nil,
	}
	for i, b := range samples {
		ra, err := rs.ScanReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		st, err := rs.ScanStream(readerOnly{bytes.NewReader(b)}, int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(ra, st) {
			t.Errorf("sample %d: ReaderAt %+v, stream %+v", i, ra, st)
		}
	}
	if ms, _ := rs.ScanReader(bytes.NewReader(big), int64(len(big))); len(ms) != 1 {
		t.Errorf("big sample: %+v, want Virga_Server_CLI_Or_Source", ms)
	}
}

func TestStreamReadsNoMoreThanSize(t *testing.T) {
	rs := mustParse(t, `rule a { strings: $a = "TAIL" condition: $a }`)
	// A stream that yields more than its declared size (decompressed
	// content larger than claimed): bytes past size are never read.
	b := append(bytes.Repeat([]byte{'.'}, 100), "TAIL"...)
	r := bytes.NewReader(b)
	ms, err := rs.ScanStream(readerOnly{r}, 100)
	if err != nil || len(ms) != 0 || r.Len() != 4 {
		t.Fatalf("matches %v err %v unread %d; want no match and 4 bytes unread", ms, err, r.Len())
	}
	// A short stream is an error, not a silent partial scan.
	if _, err := rs.ScanStream(readerOnly{bytes.NewReader(b)}, 200); err == nil {
		t.Fatal("short stream: want an error")
	}
}

func FuzzParse(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join(upstreamDir, "*.yar"))
	for _, p := range files[:min(len(files), 8)] {
		b, _ := os.ReadFile(p)
		f.Add(b)
	}
	f.Add([]byte(`rule a { strings: $a = { 41 } condition: ((((($a)))) }`))
	f.Fuzz(func(t *testing.T, src []byte) {
		rs, err := Parse("f.yar", src)
		if err == nil {
			rs.ScanReader(bytes.NewReader(src), int64(len(src)))
		}
	})
}

func FuzzScan(f *testing.F) {
	rs := upstream(f)
	f.Add(gguf(2048, 2048))
	f.Add([]byte("Virga MCP Server"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		ra, err := rs.ScanReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		st, err := rs.ScanStream(readerOnly{bytes.NewReader(b)}, int64(len(b)))
		if err != nil || !reflect.DeepEqual(ra, st) {
			t.Fatalf("stream %v %+v != ReaderAt %+v", err, st, ra)
		}
	})
}

// $ matches at the end of the file even when the match starts in an
// earlier 1 MiB round (both scan paths share the round logic).
func TestRegexEndAnchorAcrossRound(t *testing.T) {
	rs := mustParse(t, `rule r { strings: $a = /@ECHIDNA\$\s*(\n|$)/ condition: $a }`)
	b := bytes.Repeat([]byte{'.'}, chunkSize+5)
	copy(b[chunkSize-4:], "@ECHIDNA$")
	ra, _ := rs.ScanReader(bytes.NewReader(b), int64(len(b)))
	st, _ := rs.ScanStream(readerOnly{bytes.NewReader(b)}, int64(len(b)))
	if len(ra) != 1 || len(st) != 1 {
		t.Fatalf("match at %d ending at EOF: ReaderAt %v, stream %v", chunkSize-4, ra, st)
	}
	up := upstream(t)
	for _, n := range []int{4096, chunkSize + 10} {
		f := bytes.Repeat([]byte{'.'}, n-len("\nPS1=op@ECHIDNA$"))
		f = append(f, "\nPS1=op@ECHIDNA$"...)
		got := scanBytes(t, up, f)
		if !slices.Contains(got, "Echidna_Shell_History") {
			t.Errorf("%d-byte history: got %v, want Echidna_Shell_History", n, got)
		}
	}
}
