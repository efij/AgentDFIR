package endpoint

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

// captures.jsonl is upstream's MIT lab/tls-fingerprints/captures.jsonl
// (blob 91d45aa6 at 093444b, locked in rules/upstream/threatdefence.lock.json):
// one recorded ClientHello per line with the JA4 that upstream checked
// against Wireshark and Suricata 8.0.8.
func captureHellos(t *testing.T) []struct{ Hello, JA4, SNI, Label string } {
	t.Helper()
	f, err := os.Open("testdata/tls/captures.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []struct{ Hello, JA4, SNI, Label string }
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var c struct{ Hello, JA4, SNI, Label string }
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// helloOf returns the ClientHello body inside one TLS record.
func helloOf(t *testing.T, hexRecord string) []byte {
	t.Helper()
	rec, err := hex.DecodeString(hexRecord)
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	tlsHandshakes(rec, func(typ byte, b []byte) bool {
		if typ == 1 {
			body = b
		}
		return false
	})
	if body == nil {
		t.Fatal("no ClientHello in record")
	}
	return body
}

func TestJA4KnownVectors(t *testing.T) {
	lock, _ := os.ReadFile("../../rules/upstream/threatdefence.lock.json")
	data, _ := os.ReadFile("testdata/tls/captures.jsonl")
	if !bytes.Contains(lock, []byte(`"blob": "`+gitBlob(data)+`",
      "path": "lab/tls-fingerprints/captures.jsonl"`)) {
		t.Errorf("captures.jsonl (blob %s) is not the file locked in threatdefence.lock.json", gitBlob(data))
	}
	cs := captureHellos(t)
	if len(cs) != 227 {
		t.Fatalf("captures.jsonl has %d lines, want 227", len(cs))
	}
	for i, c := range cs {
		sni, ja4, ok := parseClientHello(helloOf(t, c.Hello))
		if !ok || ja4 != c.JA4 || sni != c.SNI {
			t.Errorf("line %d (%s): ja4 %q sni %q ok %v, want %q %q", i+1, c.Label, ja4, sni, ok, c.JA4, c.SNI)
		}
	}
	// The JA4.md worked example, from its raw (sorted) lists.
	var ciphers, exts, sigs []uint16
	for _, s := range strings.Split("1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035", ",") {
		ciphers = append(ciphers, hex16(s))
	}
	for _, s := range strings.Split("001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015", ",") {
		exts = append(exts, hex16(s))
	}
	for _, s := range strings.Split("0403,0804,0401,0503,0805,0501,0806,0601", ",") {
		sigs = append(sigs, hex16(s))
	}
	if got := ja4String('t', 0x0303, ciphers, exts, sigs, []uint16{0x0a0a, 0x0304, 0x0303}, []byte("h2")); got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Errorf("JA4.md example: %s", got)
	}
	// JA4.md ALPN rules for non-alphanumeric first or last bytes.
	for in, want := range map[string]string{"\xab": "ab", "\x20": "20", "\xab\xcd": "ad", "\x20\x61": "21", "\x30\xab": "3b",
		"\x61\x20": "60", "\x30\x31\xab\xcd": "3d", "\x30\xab\xcd\x31": "01", "h": "hh"} {
		if got := ja4String('t', 0x0303, nil, nil, nil, nil, []byte(in))[8:10]; got != want {
			t.Errorf("ALPN %x: %s, want %s", in, got, want)
		}
	}
	if got := ja4String('t', 0x0303, nil, nil, nil, nil, nil); got != "t12i000000_000000000000_000000000000" {
		t.Errorf("empty hello: %s", got)
	}
}

func hex16(s string) uint16 {
	b, _ := hex.DecodeString(s)
	return uint16(b[0])<<8 | uint16(b[1])
}

// TestJA4UpstreamArtex: frameworks/artex/source-code-signals.md:21 gives
// t13d131100_f57a46bbacb6_ab7e3b40a677 for go-mitmproxy's upstream legs
// (Go crypto/tls, no ALPN). No vendored pcap carries TLS, so the hello is
// synthetic: upstream's recorded Go 1.25/1.26 net/http hello
// (t13d1312h2_f57a46bbacb6_ab7e3b40a677) with its ALPN extension removed,
// which is what the proxy sends when the client offered no ALPN.
func TestJA4UpstreamArtex(t *testing.T) {
	var goHello []byte
	for _, c := range captureHellos(t) {
		if c.JA4 == "t13d1312h2_f57a46bbacb6_ab7e3b40a677" {
			goHello = helloOf(t, c.Hello)
			break
		}
	}
	if goHello == nil {
		t.Fatal("no Go hello in captures.jsonl")
	}
	sni, ja4, ok := parseClientHello(withoutExtension(t, goHello, 16))
	if !ok || ja4 != "t13d131100_f57a46bbacb6_ab7e3b40a677" || sni != "localhost" {
		t.Errorf("got %q %q %v", sni, ja4, ok)
	}
}

// withoutExtension rewrites a ClientHello body without extension typ.
func withoutExtension(t *testing.T, body []byte, typ int) []byte {
	t.Helper()
	c := &tlsCur{b: body}
	c.bytes(34)
	c.vec(1)
	c.vec(2)
	c.vec(1)
	head := body[:len(body)-len(c.b)]
	ec := c.vec(2)
	var exts []byte
	for len(ec.b) > 0 {
		start := ec.b
		k := ec.uint(2)
		ec.vec(2)
		if k != typ {
			exts = append(exts, start[:len(start)-len(ec.b)]...)
		}
	}
	out := append(append([]byte(nil), head...), byte(len(exts)>>8), byte(len(exts)))
	return append(out, exts...)
}

// testCert is a leaf certificate (C=AU, O=Example Lab, CN=lab.example.test)
// signed by a test CA (CN=Example Lab CA).
func testCert(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := func(n int64, name pkix.Name) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(n), Subject: name, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0),
			IsCA: n == 1, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	}
	ca := tmpl(1, pkix.Name{CommonName: "Example Lab CA"})
	leaf := tmpl(2, pkix.Name{Country: []string{"AU"}, Organization: []string{"Example Lab"}, CommonName: "lab.example.test"})
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestTLSMalformedNoPanic: flipped bytes and truncations of every recorded
// ClientHello and of a certificate never panic the parsers.
func TestTLSMalformedNoPanic(t *testing.T) {
	for _, c := range captureHellos(t) {
		rec, _ := hex.DecodeString(c.Hello)
		for i := 0; i < len(rec); i += 7 {
			b := append([]byte(nil), rec...)
			b[i] ^= 0xff
			tlsHandshakes(b, func(typ byte, body []byte) bool {
				parseClientHello(body)
				serverHelloIsTLS13(body)
				certificateNames(body)
				return true
			})
			tlsHandshakes(rec[:i], func(typ byte, body []byte) bool { parseClientHello(body); return true })
		}
	}
	cert := testCert(t)
	for i := range cert {
		b := append([]byte(nil), cert...)
		b[i] ^= 0x55
		n := len(b)
		body := append([]byte{byte((n + 3) >> 16), byte((n + 3) >> 8), byte(n + 3), byte(n >> 16), byte(n >> 8), byte(n)}, b...)
		certificateNames(body)
		certificateNames(body[:i])
	}
}
