package endpoint

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// TestPcapHTTPOverHostileStreams: reassembly decides what HTTP sees:
// the overlapping bytes seen first, and a body cut by RST read as far as
// it goes.
func TestPcapHTTPOverHostileStreams(t *testing.T) {
	web := conv{c: "10.0.0.50:41000", s: "198.51.100.7:80"}
	overlap := append(web.syn(),
		pkt{src: web.c, dst: web.s, seq: 1001 + 4, flags: tcpACK, data: "/first.html HTTP/1.1\r\nHost: a\r\n\r\n"},
		pkt{src: web.c, dst: web.s, seq: 1001 + 4, flags: tcpACK, data: "/later.html HTTP/1.1\r\nHost: a\r\n\r\n"},
		pkt{src: web.c, dst: web.s, seq: 1001, flags: tcpACK, data: "GET /overlap"})
	if h := byOp(loadPcapT(t, writePcap(t, overlap)), "GET"); len(h) != 1 || raw1(h[0], "http.url") != "/first.html" {
		t.Errorf("overlap: %d records %v", len(h), h)
	}
	rst := append(web.syn(), pkt{src: web.c, dst: web.s, seq: 1001, flags: tcpACK,
		data: "POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\nonly ten b"}, pkt{src: web.c, dst: web.s, seq: 2000, flags: tcpRST})
	res := loadPcapT(t, writePcap(t, rst))
	if h := byOp(res, "POST"); len(h) != 1 || raw1(h[0], "http.http_request_body") != "only ten b" || !hasProblem(res, "cut at the end of their stream") {
		t.Errorf("RST mid-body: %v; problems %q", h, res.Problems)
	}
}

func TestPcapHTTPTransaction(t *testing.T) {
	v := conv{c: "10.0.0.50:41000", s: "198.51.100.7:80"}
	pkts := v.syn()
	pkts = append(pkts, v.send("GET //a?q=1 HTTP/1.1\r\nHost: shop.example.test:8080\r\nUser-Agent: ua1\r\nCookie: s=1\r\nX-A: 1 \r\nx-a: 2\r\n\r\n"+
		"HEAD /b HTTP/1.1\r\nHost: shop.example.test\r\n\r\n"+
		"GET /static/icon.png HTTP/1.1\r\nHost: shop.example.test\r\n\r\n"))
	pkts = append(pkts, v.reply("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: t=2\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel\x01o\r\n0\r\n\r\n"))
	pkts = append(pkts, v.reply("HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\n\r\n"))
	icon := "\x89PNG\r\n\x1a\nicon bytes"
	pkts = append(pkts, v.reply(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n%s", len(icon), icon)))
	pkts = append(pkts, v.fin()...)
	res := loadPcapT(t, writePcap(t, pkts))
	var h []Record
	for _, r := range res.Records {
		if raw1(r, "app_proto") == "http" {
			h = append(h, r)
		}
	}
	if len(h) != 3 || res.Skipped != 0 {
		t.Fatalf("%d http records, %d skipped, problems %q", len(h), res.Skipped, res.Problems)
	}
	a, hd, ic := h[0], h[1], h[2]
	for k, want := range map[string]string{
		"http.url": "//a?q=1", "http.uri": "/a?q=1", "http.hostname": "shop.example.test", "http.http_method": "GET",
		"http.http_user_agent": "ua1", "http.status": "200", "http.cookie": "s=1", "http.response_cookie": "t=2",
		"http.header":            "Host: shop.example.test:8080\r\nUser-Agent: ua1\r\nX-A: 1, 2\r\n",
		"http.header_names":      "\r\nHost\r\nUser-Agent\r\nCookie\r\nX-A\r\nx-a\r\n\r\n",
		"cs-headers":             "Host: shop.example.test:8080\nUser-Agent: ua1\nCookie: s=1\nX-A: 1\nx-a: 2",
		"sc-headers":             "Content-Type: text/html\nSet-Cookie: t=2\nTransfer-Encoding: chunked",
		"http.response_header":   "Content-Type: text/html\r\nTransfer-Encoding: chunked\r\n",
		"http.http_content_type": "text/html", "http.http_response_body": "hel.o", "cs-uri-query": "q=1",
		"c-useragent": "ua1", "sc-status": "200", "app_proto": "http", "src_port": "41000", "dest_port": "80",
	} {
		if got := raw1(a, k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if !strings.HasPrefix(raw1(a, "tcp.payload"), "GET //a") || raw1(hd, "tcp.payload") != "" {
		t.Errorf("tcp.payload belongs on the stream's first record only")
	}
	if hd.Operation != "HEAD" || raw1(hd, "http.status") != "404" || hd.Failed != "HTTP 404" || raw1(hd, "http.http_response_body") != "" {
		t.Errorf("HEAD transaction: %s %v %q", hd.Operation, hd.Raw, hd.Failed)
	}
	if got := raw1(ic, "http.favicon_mmh3"); got != fmt.Sprint(faviconHash([]byte(icon))) {
		t.Errorf("favicon_mmh3 %q", got)
	}
	if raw1(a, "http.favicon_mmh3") != "" {
		t.Error("a text/html response got a favicon hash")
	}
}

// TestPcapGzipBombCapped: a gzip body that expands to 1 GiB yields at
// most pcapMaxBody decoded bytes and a cap note.
func TestPcapGzipBombCapped(t *testing.T) {
	var gz bytes.Buffer
	z, _ := gzip.NewWriterLevel(&gz, gzip.BestSpeed)
	zero := make([]byte, 1<<20)
	for i := 0; i < 1024; i++ {
		z.Write(zero)
	}
	z.Close()
	v := conv{c: "10.0.0.50:41000", s: "198.51.100.7:80"}
	pkts := append(v.syn(), v.send("GET /bomb HTTP/1.1\r\nHost: a\r\n\r\n"),
		v.reply(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", gz.Len())))
	for body := gz.Bytes(); len(body) > 0; {
		n := min(len(body), 1400)
		pkts = append(pkts, v.reply(string(body[:n])))
		body = body[n:]
	}
	res := loadPcapT(t, writePcap(t, append(pkts, v.fin()...)))
	var body string
	for _, r := range res.Records {
		if r.Operation == "GET" {
			body = raw1(r, "http.http_response_body")
		}
	}
	if body == "" || len(body) > pcapMaxBody || strings.Trim(body, ".") != "" || !hasProblem(res, "pcapMaxBody") {
		t.Fatalf("body %d bytes; problems %q", len(body), res.Problems)
	}
}

// TestNoJA4PlusComputed: the records carry JA4 (tls.ja4) and no other
// fingerprint of the JA4 family: no other key names ja4.
func TestNoJA4PlusComputed(t *testing.T) {
	res := loadPcapT(t, tlsPcap(t, false))
	files, _ := filepath.Glob("testdata/pcap/*.pcap")
	for _, f := range files {
		res.Records = append(res.Records, loadPcapT(t, f).Records...)
	}
	ja4 := 0
	for _, r := range res.Records {
		for k := range r.Raw {
			switch {
			case k == "tls.ja4":
				ja4++
			case strings.Contains(strings.ToLower(k), "ja4"):
				t.Errorf("%s has %s", r.Ref, k)
			}
		}
	}
	if ja4 == 0 {
		t.Error("no tls.ja4 at all")
	}
}

// tlsPcap is one TLS handshake: upstream's recorded Go ClientHello and a
// ServerHello, then (TLS 1.2) a Certificate message, or (TLS 1.3, with
// supported_versions) encrypted records.
func tlsPcap(t *testing.T, tls13 bool) string {
	var hello string
	for _, c := range captureHellos(t) {
		if c.JA4 == "t13d1312h2_f57a46bbacb6_ab7e3b40a677" {
			hello = c.Hello
			break
		}
	}
	rec, _ := hex.DecodeString(hello)
	sh := []byte{3, 3}
	sh = append(sh, make([]byte, 32)...)
	sh = append(sh, 0, 0x13, 0x01, 0)
	if tls13 {
		sh = append(sh, 0, 6, 0, 43, 0, 2, 3, 4)
	} else {
		sh = append(sh, 0, 0)
	}
	srv := tlsRecord(2, sh)
	cert := testCert(t)
	if tls13 {
		srv = append(srv, 0x17, 3, 3, 0, 4, 1, 2, 3, 4)
	} else {
		body := []byte{0, byte((len(cert) + 3) >> 8), byte(len(cert) + 3), 0, byte(len(cert) >> 8), byte(len(cert))}
		body[0] = byte((len(cert) + 3) >> 16)
		srv = append(srv, tlsRecord(11, append(body, cert...))...)
	}
	v := conv{c: "10.0.0.50:41000", s: "198.51.100.7:443"}
	pkts := append(v.syn(), v.send(string(rec)), v.reply(string(srv)))
	return writePcap(t, append(pkts, v.fin()...))
}

func tlsRecord(typ byte, body []byte) []byte {
	hs := append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 3, 3, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func TestTLS13CertNotClaimed(t *testing.T) {
	for _, tls13 := range []bool{false, true} {
		tlsRecs := byOp(loadPcapT(t, tlsPcap(t, tls13)), "TLS")
		if len(tlsRecs) != 1 {
			t.Fatalf("tls13 %v: %d TLS records", tls13, len(tlsRecs))
		}
		r := tlsRecs[0]
		if raw1(r, "tls.ja4") != "t13d1312h2_f57a46bbacb6_ab7e3b40a677" || raw1(r, "tls.sni") != "localhost" || r.DestHost != "localhost" {
			t.Errorf("tls13 %v: %v", tls13, r.Raw)
		}
		subj, iss := raw1(r, "tls.subject"), raw1(r, "tls.issuerdn")
		if tls13 && (subj != "" || iss != "") || !tls13 && (subj != "C=AU, O=Example Lab, CN=lab.example.test" || iss != "CN=Example Lab CA") {
			t.Errorf("tls13 %v: subject %q issuer %q", tls13, subj, iss)
		}
	}
}

// TestPcapHTTPTinySegments: a 64 KiB POST sent one byte per segment is
// parsed a bounded number of times (not once per segment), and still read
// whole.
func TestPcapHTTPTinySegments(t *testing.T) {
	v := conv{c: "10.0.0.50:41000", s: "198.51.100.7:80"}
	body := strings.Repeat("a", 60<<10)
	msg := fmt.Sprintf("POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	pkts := v.syn()
	for i := range msg {
		pkts = append(pkts, v.send(msg[i:i+1]))
	}
	pkts = append(pkts, v.reply("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	var b bytes.Buffer
	writePcapTo(&b, 1, append(pkts, v.fin()...))
	res := &LoadResult{}
	a := readPcap(&b, "tiny.pcap", res)
	var post []Record
	for _, r := range res.Records {
		if r.Operation == "POST" {
			post = append(post, r)
		}
	}
	if len(post) != 1 || raw1(post[0], "http.status") != "200" || a.httpParses > 100 {
		t.Fatalf("%d POST records, %d parse attempts for %d segments; problems %q", len(post), a.httpParses, len(msg), res.Problems)
	}
}

// TestPcapPendingRequestsCounted: requests waiting for a response count
// against pcapMaxBuffered like unparsed bytes.
func TestPcapPendingRequestsCounted(t *testing.T) {
	v := conv{c: "10.0.0.50:41000", s: "198.51.100.7:80"}
	req := fmt.Sprintf("POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 32768\r\n\r\n%s", strings.Repeat("b", 32768))
	pkts := v.syn()
	for i := 0; i < 60; i++ {
		pkts = append(pkts, v.send(req))
	}
	var b bytes.Buffer
	writePcapTo(&b, 1, pkts)
	res := &LoadResult{}
	a := readPcap(&b, "pending.pcap", res)
	if a.maxBuffered < 60*32768 || len(byOp(res, "POST")) != 60 {
		t.Fatalf("max buffered %d, %d POST records", a.maxBuffered, len(byOp(res, "POST")))
	}
}
