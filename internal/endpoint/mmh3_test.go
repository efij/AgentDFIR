package endpoint

import (
	"bytes"
	"encoding/base64"
	"testing"
)

// Published MurmurHash3 x86_32 vectors: the verification table in
// https://stackoverflow.com/a/31929528 (checked there against the
// smhasher reference), and the Python mmh3 README example
// mmh3.hash("foo") == -156908512 (https://pypi.org/project/mmh3/).
func TestMMH3Vectors(t *testing.T) {
	for _, v := range []struct {
		in   string
		seed uint32
		want uint32
	}{
		{"", 0, 0},
		{"", 1, 0x514e28b7},
		{"", 0xffffffff, 0x81f16f39},
		{"\x00\x00\x00\x00", 0, 0x2362f9de},
		{"\xff\xff\xff\xff", 0, 0x76293b50},
		{"\x21\x43\x65\x87", 0, 0xf55b516b},
		{"\x21\x43\x65\x87", 0x5082edee, 0x2362f9de},
		{"\x21\x43\x65", 0, 0x7e4a8634},
		{"\x21\x43", 0, 0xa0f7b07a},
		{"\x21", 0, 0x72661cf4},
		{"aaaa", 0x9747b28c, 0x5a97808a},
		{"abc", 0x9747b28c, 0xc84a62dd},
		{"Hello, world!", 0x9747b28c, 0x24884cba},
		{"The quick brown fox jumps over the lazy dog", 0x9747b28c, 0x2fa826cd},
	} {
		if got := mmh3x86_32([]byte(v.in), v.seed); got != v.want {
			t.Errorf("mmh3(%q, %#x) = %#x, want %#x", v.in, v.seed, got, v.want)
		}
	}
	if got := int32(mmh3x86_32([]byte("foo"), 0)); got != -156908512 {
		t.Errorf("mmh3(foo) = %d", got)
	}
}

// TestFaviconHashShodanLayout: the hashed text is Python's
// base64.encodebytes output, a newline after each 76 characters and after
// the last line. Checked once by hand (not vendored): the stock Vite
// vite.svg (MD5 8e3a10e157f75ada21ab742c022d5430) hashes to -1207029254,
// the value of upstream iocs/indicators.csv line 1035.
func TestFaviconHashShodanLayout(t *testing.T) {
	body := bytes.Repeat([]byte{0x89, 'P', 'N', 'G'}, 40) // 160 bytes: 216 base64 characters
	enc := base64.StdEncoding.EncodeToString(body)
	want := enc[:76] + "\n" + enc[76:152] + "\n" + enc[152:] + "\n"
	if got := faviconHash(body); got != int32(mmh3x86_32([]byte(want), 0)) {
		t.Errorf("faviconHash = %d, not the hash of the encodebytes layout", got)
	}
	exact := bytes.Repeat([]byte("x"), 57) // exactly 76 characters: one line, one newline
	if got := faviconHash(exact); got != int32(mmh3x86_32([]byte(base64.StdEncoding.EncodeToString(exact)+"\n"), 0)) {
		t.Errorf("76-character body: %d", got)
	}
	if faviconHash(nil) != 0 {
		t.Error("empty body must hash the empty string")
	}
}
