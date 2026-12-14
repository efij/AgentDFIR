package endpoint

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// pkt is one TCP segment for the test writer. snap > 0 cuts the frame to
// that many captured bytes.
type pkt struct {
	src, dst string // ip:port
	seq      uint32
	flags    byte
	data     string
	snap     int
}

// ipFrame builds an IPv4 or IPv6 packet carrying one TCP segment.
func ipFrame(p pkt) []byte {
	s, d := netip.MustParseAddrPort(p.src), netip.MustParseAddrPort(p.dst)
	tcp := make([]byte, 20, 20+len(p.data))
	binary.BigEndian.PutUint16(tcp, s.Port())
	binary.BigEndian.PutUint16(tcp[2:], d.Port())
	binary.BigEndian.PutUint32(tcp[4:], p.seq)
	tcp[12], tcp[13] = 5<<4, p.flags
	tcp = append(tcp, p.data...)
	if s.Addr().Is4() {
		ip := make([]byte, 20, 20+len(tcp))
		ip[0], ip[8], ip[9] = 0x45, 64, 6
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(tcp)))
		copy(ip[12:], s.Addr().AsSlice())
		copy(ip[16:], d.Addr().AsSlice())
		return append(ip, tcp...)
	}
	ip := make([]byte, 40, 40+len(tcp))
	ip[0], ip[6], ip[7] = 0x60, 6, 64
	binary.BigEndian.PutUint16(ip[4:], uint16(len(tcp)))
	copy(ip[8:], s.Addr().AsSlice())
	copy(ip[24:], d.Addr().AsSlice())
	return append(ip, tcp...)
}

func ethFrame(p pkt) []byte {
	et := []byte{0x08, 0x00}
	if netip.MustParseAddrPort(p.src).Addr().Is6() {
		et = []byte{0x86, 0xdd}
	}
	return append(append(make([]byte, 12), et...), ipFrame(p)...)
}

var pcapT0 = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

// writePcapTo writes a little-endian microsecond pcap with Ethernet
// frames (or raw frames for any other link type).
func writePcapTo(w io.Writer, link uint32, pkts []pkt) {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h, 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 65535)
	binary.LittleEndian.PutUint32(h[20:], link)
	w.Write(h)
	for i, p := range pkts {
		f := ipFrame(p)
		if link == 1 {
			f = ethFrame(p)
		}
		wire := len(f)
		if p.snap > 0 && p.snap < len(f) {
			f = f[:p.snap]
		}
		ts := pcapT0.Add(time.Duration(i) * time.Millisecond)
		r := make([]byte, 16)
		binary.LittleEndian.PutUint32(r, uint32(ts.Unix()))
		binary.LittleEndian.PutUint32(r[4:], uint32(ts.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(r[8:], uint32(len(f)))
		binary.LittleEndian.PutUint32(r[12:], uint32(wire))
		w.Write(append(r, f...))
	}
}

func writePcap(t testing.TB, pkts []pkt) string {
	var b bytes.Buffer
	writePcapTo(&b, 1, pkts)
	return writePcapFile(t, b.Bytes())
}

func writePcapFile(t testing.TB, b []byte) string {
	p := filepath.Join(t.TempDir(), "in.pcap")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// conv is a client and server pair; its methods build segments with
// running sequence numbers.
type conv struct {
	c, s     string
	cseq, ss uint32
}

func (v *conv) syn() []pkt {
	v.cseq, v.ss = 1001, 5001
	return []pkt{{src: v.c, dst: v.s, seq: 1000, flags: tcpSYN}, {src: v.s, dst: v.c, seq: 5000, flags: tcpSYN | tcpACK}}
}

func (v *conv) send(data string) pkt {
	p := pkt{src: v.c, dst: v.s, seq: v.cseq, flags: tcpACK, data: data}
	v.cseq += uint32(len(data))
	return p
}

func (v *conv) reply(data string) pkt {
	p := pkt{src: v.s, dst: v.c, seq: v.ss, flags: tcpACK, data: data}
	v.ss += uint32(len(data))
	return p
}

func (v *conv) fin() []pkt {
	return []pkt{{src: v.c, dst: v.s, seq: v.cseq, flags: tcpFIN | tcpACK}, {src: v.s, dst: v.c, seq: v.ss, flags: tcpFIN | tcpACK}}
}

func loadPcapT(t *testing.T, path string) *LoadResult {
	t.Helper()
	res, err := Load(path, FormatPcap)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func raw1(r Record, k string) string { return strings.Join(r.Raw[k], "|") }

// gitBlob is git's object id of a file's bytes.
func gitBlob(b []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// TestPcapReadsUpstreamSamples reads every vendored upstream pcap (MIT,
// ThreatDefence at 093444b): each is the blob the lockfile records, loads
// without a skipped packet and yields records.
func TestPcapReadsUpstreamSamples(t *testing.T) {
	var lock struct {
		Files []struct{ Path, Blob string } `json:"files"`
	}
	b, err := os.ReadFile("../../rules/upstream/threatdefence.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		t.Fatal(err)
	}
	locked := map[string]string{}
	for _, f := range lock.Files {
		locked[filepath.Base(f.Path)] = f.Blob
	}
	files, _ := filepath.Glob("testdata/pcap/*.pcap")
	if len(files) != 10 {
		t.Fatalf("%d vendored pcaps, want 10", len(files))
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if gitBlob(data) != locked[filepath.Base(f)] {
			t.Errorf("%s: blob %s is not the locked %q", f, gitBlob(data), locked[filepath.Base(f)])
		}
		if ff, _ := Sniff(f); ff != FormatPcap {
			t.Errorf("%s sniffed as %q", f, ff)
		}
		res := loadPcapT(t, f)
		if res.Skipped != 0 || len(res.Records) == 0 {
			t.Errorf("%s: %d records, %d skipped, problems %q", f, len(res.Records), res.Skipped, res.Problems)
		}
	}
}

// TestPcapHostileStreams: broken and hostile captures give counted
// problems and the asserted records, never a panic. streams counts the
// records that carry a stream's first segment, flags the SYN and refused
// connection records.
func TestPcapHostileStreams(t *testing.T) {
	web := conv{c: "10.0.0.50:41000", s: "198.51.100.7:80"}
	req := "GET /index.html HTTP/1.1\r\nHost: shop.example.test\r\n\r\n"
	resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	first := "GET /first.html HTTP/1.1\r\nHost: a\r\n\r\n"
	cases := []struct {
		name           string
		file           []byte // used instead of pkts when set
		pkts           []pkt
		link           uint32
		streams, flags int
		skipped        int
		payload, toCli string // of the first stream record
		problem        string
	}{
		{name: "truncated snaplen", pkts: append(web.syn(), pkt{src: web.c, dst: web.s, seq: 1001, flags: tcpACK, data: req, snap: 60}),
			streams: 1, flags: 1, skipped: 1, payload: req[:6], problem: "snaplen-truncated"},
		{name: "missing SYN", pkts: []pkt{{src: web.c, dst: web.s, seq: 7, flags: tcpACK, data: req}, {src: web.s, dst: web.c, seq: 9, flags: tcpACK, data: resp}},
			streams: 1, payload: req, toCli: resp, problem: "without a SYN"},
		{name: "retransmits", pkts: append(web.syn(), pkt{src: web.c, dst: web.s, seq: 1001, flags: tcpACK, data: req},
			pkt{src: web.c, dst: web.s, seq: 1001, flags: tcpACK, data: req}, pkt{src: web.s, dst: web.c, seq: 5001, flags: tcpACK, data: resp}),
			streams: 1, flags: 1, payload: req, toCli: resp, problem: "retransmitted"},
		{name: "reversed segments", pkts: append(web.syn(), pkt{src: web.c, dst: web.s, seq: 1001 + 10, flags: tcpACK, data: req[10:]},
			pkt{src: web.c, dst: web.s, seq: 1001, flags: tcpACK, data: req[:10]}, pkt{src: web.s, dst: web.c, seq: 5001, flags: tcpACK, data: resp}),
			streams: 1, flags: 1, payload: req, toCli: resp},
		{name: "overlapping segments, first data wins", pkts: append(web.syn(),
			pkt{src: web.c, dst: web.s, seq: 1001 + 4, flags: tcpACK, data: first[4:]},
			pkt{src: web.c, dst: web.s, seq: 1001 + 4, flags: tcpACK, data: "/later.html HTTP/1.1\r\nHost: a\r\n\r\n"},
			pkt{src: web.c, dst: web.s, seq: 1001, flags: tcpACK, data: "GET /overlap"}),
			streams: 1, flags: 1, payload: first},
		{name: "RST mid-body", pkts: append(web.syn(), pkt{src: web.c, dst: web.s, seq: 1001, flags: tcpACK,
			data: "POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\nonly ten b"}, pkt{src: web.c, dst: web.s, seq: 2000, flags: tcpRST}),
			streams: 1, flags: 1, payload: "POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\nonly ten b"},
		{name: "refused connection", pkts: []pkt{{src: web.c, dst: web.s, seq: 1, flags: tcpSYN}, {src: web.s, dst: web.c, flags: tcpRST | tcpACK}},
			flags: 2},
		{name: "0-byte file", file: []byte{}, skipped: 1, problem: "too short"},
		{name: "unknown linktype", link: 147, pkts: []pkt{web.send(req)}, skipped: 1, problem: "unknown link type 147"},
		{name: "truncated file", file: func() []byte {
			var b bytes.Buffer
			writePcapTo(&b, 1, []pkt{web.send(req)})
			return b.Bytes()[:b.Len()-5]
		}(), skipped: 1, problem: "unexpected EOF"},
		{name: "pcapng, two interfaces", file: pcapng(web, req, resp), streams: 2, payload: req, toCli: resp},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := c.file
			if b == nil {
				var buf bytes.Buffer
				writePcapTo(&buf, max(c.link, 1), c.pkts)
				b = buf.Bytes()
			}
			res := loadPcapT(t, writePcapFile(t, b))
			var streams []Record
			flags := 0
			for _, r := range res.Records {
				if r.Raw["tcp.first_segment_len"] != nil {
					streams = append(streams, r)
				}
				if r.Raw["tcp.flags"] != nil {
					flags++
				}
			}
			if len(streams) != c.streams || flags != c.flags || res.Skipped != c.skipped || (c.problem != "" && !hasProblem(res, c.problem)) {
				t.Fatalf("streams %d flags %d skipped %d, want %d %d %d with %q; problems %q",
					len(streams), flags, res.Skipped, c.streams, c.flags, c.skipped, c.problem, res.Problems)
			}
			if len(streams) > 0 && (raw1(streams[0], "tcp.payload") != c.payload || raw1(streams[0], "tcp.toclient.payload") != c.toCli) {
				t.Errorf("payload %q / %q, want %q / %q", raw1(streams[0], "tcp.payload"), raw1(streams[0], "tcp.toclient.payload"), c.payload, c.toCli)
			}
		})
	}
}

// pcapng builds a big-endian pcapng file with an Ethernet interface and a
// raw IPv6 interface (nanosecond timestamps), one transaction on each.
func pcapng(v4 conv, req, resp string) []byte {
	be := binary.BigEndian
	var b bytes.Buffer
	block := func(typ uint32, body []byte) {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		n := uint32(12 + len(body))
		binary.Write(&b, be, typ)
		binary.Write(&b, be, n)
		b.Write(body)
		binary.Write(&b, be, n)
	}
	block(0x0a0d0d0a, []byte{0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	block(1, []byte{0, 1, 0, 0, 0, 0, 0xff, 0xff})
	block(1, []byte{0, 229, 0, 0, 0, 0, 0xff, 0xff, 0, 9, 0, 1, 9, 0, 0, 0, 0, 0, 0, 0}) // if_tsresol 9
	block(0x0bad, []byte("custom block, skipped"))
	v6 := conv{c: "[2001:db8::50]:41000", s: "[2001:db8::7]:80"}
	ts := uint64(pcapT0.UnixMicro())
	for i, p := range []pkt{v4.send(req), v4.reply(resp)} {
		f := ethFrame(p)
		body := be.AppendUint32(nil, 0)
		body = be.AppendUint32(be.AppendUint32(body, uint32((ts+uint64(i))>>32)), uint32(ts+uint64(i)))
		body = be.AppendUint32(be.AppendUint32(body, uint32(len(f))), uint32(len(f)))
		block(6, append(body, f...))
	}
	for i, p := range []pkt{v6.send(req), v6.reply(resp)} {
		f := ipFrame(p)
		ns := uint64(pcapT0.UnixNano()) + uint64(i)
		body := be.AppendUint32(nil, 1)
		body = be.AppendUint32(be.AppendUint32(body, uint32(ns>>32)), uint32(ns))
		body = be.AppendUint32(be.AppendUint32(body, uint32(len(f))), uint32(len(f)))
		block(6, append(body, f...))
	}
	return b.Bytes()
}

// FuzzPcap: random bytes, seeded with the vendored samples and the test
// writer's output. Plain go test runs the seeds only; the fuzzing runs in
// CI (go test -run '^$' -fuzz '^FuzzPcap$' -fuzztime 120s ./internal/endpoint).
func FuzzPcap(f *testing.F) {
	files, _ := filepath.Glob("testdata/pcap/*.pcap")
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil && len(b) < 64<<10 {
			f.Add(b)
		}
	}
	web := conv{c: "10.0.0.50:41000", s: "198.51.100.7:80"}
	f.Add(pcapng(web, "GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		res := &LoadResult{}
		a := readPcap(bytes.NewReader(b), "fuzz", res)
		if len(res.Records) > pcapMaxRecords || a.maxBuffered > pcapMaxBuffered || a.buffered != 0 || len(a.streams) != 0 {
			t.Fatalf("records %d max buffered %d buffered %d streams %d", len(res.Records), a.maxBuffered, a.buffered, len(a.streams))
		}
	})
}

// TestPcapGlobalBufferCap: 100,000 streams that each leave a gap hold at
// most pcapMaxBuffered bytes; the streams evicted for it are counted.
func TestPcapGlobalBufferCap(t *testing.T) {
	pr, pw := io.Pipe()
	go func() {
		writePcapTo(pw, 101, nil)
		gap := strings.Repeat("x", 1100)
		for i := 0; i < 100_000; i++ {
			c := fmt.Sprintf("10.%d.%d.%d:40000", i>>16, i>>8&255, i&255)
			writePcapToNoHeader(pw, []pkt{{src: c, dst: "198.51.100.7:9000", seq: 1, flags: tcpSYN},
				{src: c, dst: "198.51.100.7:9000", seq: 5000, flags: tcpACK, data: gap}})
		}
		pw.Close()
	}()
	res := &LoadResult{}
	a := readPcap(pr, "many.pcap", res)
	if a.maxBuffered > pcapMaxBuffered || a.caps["buffered"] == 0 || !hasProblem(res, "pcapMaxBuffered") {
		t.Fatalf("max buffered %d (cap %d), evictions %d, problems %q", a.maxBuffered, pcapMaxBuffered, a.caps["buffered"], res.Problems)
	}
	t.Logf("max buffered %d bytes, %d evictions for the buffer cap, %d for the stream cap", a.maxBuffered, a.caps["buffered"], a.caps["streams"])

	// 70,000 open streams that buffer nothing hit pcapMaxStreams instead.
	var b bytes.Buffer
	writePcapTo(&b, 101, nil)
	for i := 0; i < 70_000; i++ {
		c := fmt.Sprintf("10.%d.%d.%d:40000", i>>16, i>>8&255, i&255)
		writePcapToNoHeader(&b, []pkt{{src: c, dst: "198.51.100.7:9000", seq: 1, flags: tcpSYN}})
	}
	res = &LoadResult{}
	a = readPcap(&b, "syns.pcap", res)
	if a.caps["streams"] != 70_000-pcapMaxStreams || len(res.Records) != pcapMaxRecords || !hasProblem(res, "pcapMaxStreams") || !hasProblem(res, "pcapMaxRecords") {
		t.Errorf("stream evictions %d, records %d, problems %q", a.caps["streams"], len(res.Records), res.Problems)
	}
}

// writePcapToNoHeader writes raw-IP packet records only.
func writePcapToNoHeader(w io.Writer, pkts []pkt) {
	var b bytes.Buffer
	writePcapTo(&b, 101, pkts)
	w.Write(b.Bytes()[24:])
}

// TestPcapRecordBytes measures what a pcap record costs on the heap, over
// the vendored samples, and checks the caps keep a file's records under
// 128 MiB: pcapMaxRecords at the measured average, and the per-record
// overhead used by pcapMaxRecordBytes.
func TestPcapRecordBytes(t *testing.T) {
	files, _ := filepath.Glob("testdata/pcap/*.pcap")
	var keep []*LoadResult
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	n, rawBytes := 0, 0
	for _, f := range files {
		res := loadPcapT(t, f)
		res.Health = nil
		keep = append(keep, res)
		for _, r := range res.Records {
			n++
			rawBytes += r.rawBytes
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	perRecord := float64(m1.HeapAlloc-m0.HeapAlloc) / float64(n)
	overhead := perRecord - float64(rawBytes)/float64(n)
	allocs := testing.AllocsPerRun(3, func() { loadPcapT(t, "testdata/pcap/artex-sample.pcap") })
	runtime.KeepAlive(keep)
	t.Logf("%d records: %.0f heap bytes per record (%.0f besides Raw values); %.0f allocations per load of artex-sample.pcap", n, perRecord, overhead, allocs)
	if pcapMaxRecords*perRecord > 128<<20 {
		t.Errorf("pcapMaxRecords %d x %.0f bytes > 128 MiB", pcapMaxRecords, perRecord)
	}
	if overhead > pcapRecordOverhead {
		t.Errorf("measured overhead %.0f > pcapRecordOverhead %d", overhead, pcapRecordOverhead)
	}
}

func TestAutoSniffDoesNotClaimTextLogs(t *testing.T) {
	n := 0
	for _, root := range []string{"testdata", filepath.Join("..", "..", "testdata")} {
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasPrefix(p, filepath.Join("testdata", "pcap")) {
				return nil
			}
			n++
			if f, _ := Sniff(p); f == FormatPcap {
				t.Errorf("%s sniffed as pcap", p)
			}
			return nil
		})
	}
	if n < 100 {
		t.Fatalf("only %d fixtures checked", n)
	}
}
