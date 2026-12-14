package endpoint

import (
	"bufio"
	"container/list"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"time"
)

// pcap and pcapng capture files (FormatPcap), read packet by packet. The
// reader decodes Ethernet (with 802.1Q tags), Linux cooked (SLL) and raw
// IPv4/IPv6 link types, reassembles TCP (tcpstream.go) and emits records
// only for:
//
//   - each HTTP/1.x transaction (request paired with its response, also
//     pipelined): Suricata EVE http.* names plus the webserver/proxy
//     aliases, so one rule set serves EVE and pcap;
//   - each TLS handshake: tls.sni, tls.ja4 (tlsmeta.go), and for TLS 1.2
//     and older the certificate's tls.subject and tls.issuerdn;
//   - each other TCP stream that carried data: its first segment;
//   - each SYN, and each RST that refused a connection (tcp.flags).
//
// Every stream record carries tcp.first_segment_len and tcp.payload (the
// first pcapMaxPayload bytes) for the client direction and
// tcp.toclient.first_segment_len and tcp.toclient.payload for the server
// direction. UDP, ICMP and non-IP frames give no record. Inputs are hostile:
// every buffer is capped and each cap hit is reported in Problems.
//
// HTTP buffers follow the Suricata 8.0.8 documentation
// (https://docs.suricata.io/en/suricata-8.0.8/rules/http-keywords.html):
//
//	http.header        "Name: value\r\n" lines, no request or status line,
//	                   Cookie (Set-Cookie for a response) left out,
//	                   duplicate names joined with ", ", trailing blanks
//	                   trimmed (8.13.2, 8.13.29, 8.13.30)
//	http.header_names  "\r\n" + each name + "\r\n", then an extra "\r\n" (8.13.32)
//	http.cookie        the Cookie value, no leading space or CRLF (8.13.29)
//	http.content_type  the Content-Type value
//	http.uri           the request target with a leading "//" made "/", the
//	                   one normalization the docs show (8.13.14); http.url
//	                   is the target as sent
//
// The http.response_* names are the same buffers for the response.
// Bodies (http.http_request_body, http.http_response_body) are decoded
// (chunked, gzip), capped at pcapMaxBody, printable (bytes outside
// printable ASCII, tab, CR and LF become "."), and share the record's
// MaxRawBytes budget.

const (
	FormatPcap Format = "pcap"

	pcapMaxStreams    = 65536
	pcapMaxOutOfOrder = 256 << 10
	pcapMaxBuffered   = 64 << 20
	pcapMaxBody       = 64 << 10
	pcapMaxPayload    = 4 << 10
	// pcapMaxSegments bounds the out-of-order segments held per direction,
	// so inserting one costs at most that many moves. pcapSegOverhead is
	// what one buffered segment costs besides its bytes (the tcpSeg in a
	// slice that may be twice its length, the allocation's size class),
	// charged against pcapMaxOutOfOrder and pcapMaxBuffered;
	// TestPcapSegmentCost checks it against the measured heap.
	pcapMaxSegments = 1024
	pcapSegOverhead = 96
	pcapMaxIfaces   = 1024 // pcapng interfaces kept per section
	// pcapMaxMessage bounds the bytes held per direction for one
	// unfinished HTTP message or TLS handshake.
	pcapMaxMessage = pcapMaxBody + 32<<10
	// pcapMaxPacket bounds one captured packet or pcapng block; a larger
	// length means a corrupt file.
	pcapMaxPacket = 256 << 10
	// pcapMaxRecords and pcapMaxRecordBytes keep the records of one file
	// under 128 MiB: each record is charged pcapRecordOverhead (the Record
	// struct, the Raw map and its slices) plus its Raw bytes.
	// TestPcapRecordBytes checks both against the measured heap cost.
	pcapMaxRecords     = 30_000
	pcapMaxRecordBytes = 128 << 20
	pcapRecordOverhead = 4096
	pcapMaxPending     = 64 // requests waiting for their response, or responses for a request still arriving, per stream
)

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

func init() { sightingSources["pcap"] = true }

// sniffPcap recognizes the pcap magic numbers (both byte orders,
// microsecond and nanosecond) and a pcapng Section Header Block with its
// byte-order magic.
func sniffPcap(head []byte) bool {
	if len(head) < 12 {
		return false
	}
	switch binary.BigEndian.Uint32(head) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		return true
	case 0x0a0d0d0a:
		bom := binary.BigEndian.Uint32(head[8:])
		return bom == 0x1a2b3c4d || bom == 0x4d3c2b1a
	}
	return false
}

func loadPcap(path string) (*LoadResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	res := &LoadResult{}
	readPcapSafe(f, baseName(path), res)
	return res, nil
}

// readPcapSafe turns a panic of the reader into a problem of that file, so
// a hostile capture cannot crash hunt; the records read before it are kept.
func readPcapSafe(r io.Reader, name string, res *LoadResult) {
	defer func() {
		if v := recover(); v != nil {
			res.problem(fmt.Sprintf("%s: reader failed (%v); rest of the file not read", name, v))
		}
	}()
	readPcap(r, name, res)
}

type pcapIface struct {
	link  uint32
	tsres byte
}

type pcapReader struct {
	br     *bufio.Reader
	order  binary.ByteOrder
	ng     bool
	link   uint32
	nano   bool
	ifaces []pcapIface
	buf    []byte
	extra  int // interfaces past pcapMaxIfaces, not kept
}

func (p *pcapReader) read(n int) ([]byte, error) {
	if cap(p.buf) < n {
		p.buf = make([]byte, n)
	}
	b := p.buf[:n]
	_, err := io.ReadFull(p.br, b)
	return b, err
}

// body reads n bytes that a header announced: a clean end of file there
// is a truncated file.
func (p *pcapReader) body(n int) ([]byte, error) {
	b, err := p.read(n)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return b, err
}

// errBadBlock is a pcapng packet block that cannot be read (no such
// interface, a length past the block): it is counted and skipped.
var errBadBlock = errors.New("malformed pcapng packet block")

func newPcapReader(br *bufio.Reader) (*pcapReader, error) {
	p := &pcapReader{br: br}
	head, err := br.Peek(24)
	if len(head) < 12 {
		if err == nil || err == io.EOF {
			err = errors.New("too short for a pcap or pcapng header")
		}
		return nil, err
	}
	if !sniffPcap(head) {
		return nil, errors.New("not a pcap or pcapng file (unknown magic)")
	}
	if binary.BigEndian.Uint32(head) == 0x0a0d0d0a {
		p.ng = true
		return p, nil
	}
	if len(head) < 24 {
		return nil, errors.New("truncated pcap file header")
	}
	switch binary.BigEndian.Uint32(head) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		p.order = binary.BigEndian
	default:
		p.order = binary.LittleEndian
	}
	p.nano = head[0] == 0xa1 && head[2] == 0x3c || head[0] == 0x4d
	p.link = p.order.Uint32(head[20:]) & 0xffff // the upper bits carry FCS flags
	_, _ = br.Discard(24)
	return p, nil
}

// next returns the next packet: its time, link type and captured bytes
// (valid until the next call).
func (p *pcapReader) next() (time.Time, uint32, []byte, error) {
	if !p.ng {
		h, err := p.read(16)
		if err != nil {
			return time.Time{}, 0, nil, err
		}
		sec, frac, incl := p.order.Uint32(h), p.order.Uint32(h[4:]), p.order.Uint32(h[8:])
		if incl > pcapMaxPacket {
			return time.Time{}, 0, nil, fmt.Errorf("captured length %d over the %d-byte bound (corrupt file)", incl, pcapMaxPacket)
		}
		ns := int64(frac)
		if !p.nano {
			ns *= 1000
		}
		data, err := p.body(int(incl))
		return time.Unix(int64(sec), ns).UTC(), p.link, data, err
	}
	for {
		h, err := p.read(8)
		if err != nil {
			return time.Time{}, 0, nil, err
		}
		typ := binary.BigEndian.Uint32(h)
		if typ == 0x0a0d0d0a { // the byte order follows in the body
			bom, err := p.br.Peek(4)
			if err != nil {
				return time.Time{}, 0, nil, io.ErrUnexpectedEOF
			}
			p.order = binary.LittleEndian
			if binary.BigEndian.Uint32(bom) == 0x1a2b3c4d {
				p.order = binary.BigEndian
			}
		} else if p.order == nil {
			return time.Time{}, 0, nil, errors.New("pcapng block before the section header")
		} else {
			typ = p.order.Uint32(h)
		}
		n := p.order.Uint32(h[4:])
		if n < 12 || n%4 != 0 {
			return time.Time{}, 0, nil, fmt.Errorf("pcapng block length %d invalid", n)
		}
		switch typ {
		case 0x0a0d0d0a, 1, 3, 6:
		default: // other block types are skipped unread
			if _, err := io.CopyN(io.Discard, p.br, int64(n-8)); err != nil {
				return time.Time{}, 0, nil, io.ErrUnexpectedEOF
			}
			continue
		}
		if n > pcapMaxPacket {
			return time.Time{}, 0, nil, fmt.Errorf("pcapng block of %d bytes over the %d-byte bound (corrupt file)", n, pcapMaxPacket)
		}
		b, err := p.body(int(n - 8))
		if err != nil {
			return time.Time{}, 0, nil, err
		}
		b = b[:len(b)-4] // trailing block length
		switch typ {
		case 0x0a0d0d0a:
			p.ifaces = p.ifaces[:0]
		case 1: // Interface Description Block
			if len(b) < 8 {
				return time.Time{}, 0, nil, errors.New("short pcapng interface block")
			}
			ifc := pcapIface{link: uint32(p.order.Uint16(b)), tsres: 6}
			for o := b[8:]; len(o) >= 4; {
				code, l := p.order.Uint16(o), int(p.order.Uint16(o[2:]))
				if code == 0 || 4+l > len(o) {
					break
				}
				if code == 9 && l >= 1 { // if_tsresol
					ifc.tsres = o[4]
				}
				o = o[min(len(o), 4+(l+3)&^3):]
			}
			if len(p.ifaces) < pcapMaxIfaces {
				p.ifaces = append(p.ifaces, ifc)
			} else {
				p.extra++
			}
		case 3: // Simple Packet Block: interface 0, no timestamp
			if len(b) < 4 || len(p.ifaces) == 0 {
				return time.Time{}, 0, nil, errBadBlock
			}
			data := b[4:]
			if orig := p.order.Uint32(b); uint64(orig) < uint64(len(data)) {
				data = data[:orig]
			}
			return time.Time{}, p.ifaces[0].link, data, nil
		case 6: // Enhanced Packet Block
			if len(b) < 20 {
				return time.Time{}, 0, nil, errBadBlock
			}
			id, capLen := p.order.Uint32(b), p.order.Uint32(b[12:])
			if uint64(id) >= uint64(len(p.ifaces)) || uint64(capLen) > uint64(len(b)-20) {
				return time.Time{}, 0, nil, errBadBlock
			}
			ifc := p.ifaces[id]
			ts := uint64(p.order.Uint32(b[4:]))<<32 | uint64(p.order.Uint32(b[8:]))
			return pcapngTime(ts, ifc.tsres), ifc.link, b[20 : 20+capLen], nil
		}
	}
}

// pcapngTime converts a timestamp in if_tsresol units: 10^-v seconds, or
// 2^-v when the high bit is set.
func pcapngTime(ts uint64, res byte) time.Time {
	v := uint(res & 0x7f)
	if res&0x80 != 0 {
		if v >= 64 {
			return time.Time{}
		}
		hi, lo := bits.Mul64(ts&(1<<v-1), 1e9)
		ns, _ := bits.Div64(hi, lo, 1<<v)
		return time.Unix(int64(ts>>v), int64(ns)).UTC()
	}
	if v > 19 {
		return time.Time{}
	}
	ups := uint64(1)
	for i := uint(0); i < v; i++ {
		ups *= 10
	}
	hi, lo := bits.Mul64(ts%ups, 1e9)
	ns, _ := bits.Div64(hi, lo, ups)
	return time.Unix(int64(ts/ups), int64(ns)).UTC()
}

// pcapAsm turns packets into records.
type pcapAsm struct {
	res         *LoadResult
	name        string
	streams     map[flowKey]*tcpStream
	lru         *list.List
	buffered    int
	maxBuffered int
	records     int
	recordBytes int
	ts          time.Time // current packet
	pkt         int
	counts      map[string]int // packets not read, by reason (counted as skipped)
	notes       map[string]int // things the operator should know, not skips
	caps        map[string]int
	httpParses  int // HTTP parse attempts, for the tiny-segment test
}

func newPcapAsm(res *LoadResult, name string) *pcapAsm {
	return &pcapAsm{res: res, name: name, streams: map[flowKey]*tcpStream{}, lru: list.New(),
		counts: map[string]int{}, notes: map[string]int{}, caps: map[string]int{}}
}

func readPcap(r io.Reader, name string, res *LoadResult) *pcapAsm {
	a := newPcapAsm(res, name)
	pr, err := newPcapReader(bufio.NewReaderSize(r, 64<<10))
	if err != nil {
		res.problem(name + ": " + err.Error())
		return a
	}
	for a.pkt = 1; ; a.pkt++ {
		ts, link, data, err := pr.next()
		if err == io.EOF {
			break
		}
		if err == errBadBlock {
			a.counts["malformed pcapng packet blocks not read"]++
			continue
		}
		if err != nil {
			res.problem(fmt.Sprintf("%s: packet %d: %v; rest of the file not read", name, a.pkt, err))
			break
		}
		a.ts = ts
		a.packet(link, data)
	}
	for a.lru.Len() > 0 {
		a.close(a.lru.Back().Value.(*tcpStream))
	}
	a.caps["interfaces"] = pr.extra
	// Cap hits go first: LoadResult keeps only the first 10 Problems.
	for _, c := range pcapCapNotes {
		if n := a.caps[c.key]; n > 0 {
			res.note(fmt.Sprintf("%s: cap hit: %d %s", name, n, c.msg))
		}
	}
	for i, m := range []map[string]int{a.counts, a.notes} {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if i == 0 {
				res.Skipped += m[k]
			}
			res.note(fmt.Sprintf("%s: %d %s", name, m[k], k))
		}
	}
	return a
}

// packet decodes one frame down to TCP and feeds the reassembly.
func (a *pcapAsm) packet(link uint32, b []byte) {
	switch link {
	case 1: // Ethernet, with 802.1Q/802.1ad tags
		if len(b) < 14 {
			a.counts["frames too short for their link header"]++
			return
		}
		et, off := binary.BigEndian.Uint16(b[12:]), 14
		for (et == 0x8100 || et == 0x88a8) && len(b) >= off+4 {
			et, off = binary.BigEndian.Uint16(b[off+2:]), off+4
		}
		if et != 0x0800 && et != 0x86dd {
			a.notes["non-IP frames (no record)"]++
			return
		}
		b = b[off:]
	case 113: // Linux cooked capture (SLL)
		if len(b) < 16 {
			a.counts["frames too short for their link header"]++
			return
		}
		if et := binary.BigEndian.Uint16(b[14:]); et != 0x0800 && et != 0x86dd {
			a.notes["non-IP frames (no record)"]++
			return
		}
		b = b[16:]
	case 101, 228, 229: // raw IP
	default:
		a.counts[fmt.Sprintf("packets of unknown link type %d not read", link)]++
		return
	}
	var src, dst netip.Addr
	var tcp []byte
	missing := 0
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		ihl, total := int(b[0]&15)*4, int(binary.BigEndian.Uint16(b[2:]))
		if ihl < 20 || total < ihl || len(b) < ihl {
			a.counts["malformed IP headers"]++
			return
		}
		if binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
			a.counts["IP fragments not reassembled"]++
			return
		}
		if b[9] != 6 {
			a.notes["non-TCP packets (no record)"]++
			return
		}
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		missing = max(0, total-len(b))
		tcp = b[ihl:min(total, len(b))]
	case len(b) >= 40 && b[0]>>4 == 6:
		nh, end, off := b[6], 40+int(binary.BigEndian.Uint16(b[4:])), 40
		for nh == 0 || nh == 43 || nh == 60 { // hop-by-hop, routing, destination options
			if len(b) < off+8 {
				a.counts["malformed IP headers"]++
				return
			}
			nh, off = b[off], off+(int(b[off+1])+1)*8
		}
		if nh == 44 {
			a.counts["IP fragments not reassembled"]++
			return
		}
		if nh != 6 {
			a.notes["non-TCP packets (no record)"]++
			return
		}
		if end < off || len(b) < off {
			a.counts["malformed IP headers"]++
			return
		}
		src, dst = netip.AddrFrom16([16]byte(b[8:24])).Unmap(), netip.AddrFrom16([16]byte(b[24:40])).Unmap()
		missing = max(0, end-len(b))
		tcp = b[off:min(end, len(b))]
	default:
		a.counts["malformed IP headers"]++
		return
	}
	if len(tcp) < 20 || int(tcp[12]>>4)*4 < 20 || len(tcp) < int(tcp[12]>>4)*4 {
		a.counts["truncated or malformed TCP headers"]++
		return
	}
	sp, dp := binary.BigEndian.Uint16(tcp), binary.BigEndian.Uint16(tcp[2:])
	seq, flags, payload := binary.BigEndian.Uint32(tcp[4:]), tcp[13], tcp[int(tcp[12]>>4)*4:]
	s, dir := a.stream(netip.AddrPortFrom(src, sp), netip.AddrPortFrom(dst, dp), flags, len(payload)+missing > 0)
	if s == nil {
		return
	}
	h := &s.half[dir]
	switch {
	case flags&tcpSYN != 0:
		if !h.seenData { // a late duplicate SYN must not rewind the stream
			h.next, h.init = seq+1, true
		}
		if flags&tcpACK != 0 {
			s.established = true
		} else {
			a.emitFlags(s, dir, flags)
		}
		seq++
	case flags&tcpRST != 0 && flags&tcpACK != 0 && dir == 1 && !s.established:
		a.emitFlags(s, dir, flags) // a refused connection
	}
	if len(payload) > 0 || missing > 0 {
		a.segment(s, dir, seq, payload, missing)
	}
	if a.streams[s.key] != s {
		return // evicted while its segment was buffered
	}
	if flags&tcpFIN != 0 {
		h.fin = true
	}
	if flags&tcpRST != 0 || s.half[0].fin && s.half[1].fin {
		a.close(s)
	}
}

// emit keeps a record within pcapMaxRecords and pcapMaxRecordBytes.
func (a *pcapAsm) emit(r Record) {
	cost := pcapRecordOverhead + r.rawBytes
	if a.records >= pcapMaxRecords || a.recordBytes+cost > pcapMaxRecordBytes {
		a.capHit("records")
		return
	}
	a.records++
	a.recordBytes += cost
	a.res.Records = append(a.res.Records, r)
}

// streamRecord is a network record for one stream, with its addresses
// under their EVE names.
func (a *pcapAsm) streamRecord(s *tcpStream, pkt int, t time.Time) Record {
	r := Record{Time: t, Kind: "network", Source: "pcap", Ref: fmt.Sprintf("%s packet %d", a.name, pkt), Operation: "TCP",
		SourceIP: s.client.Addr().String(), DestIP: s.server.Addr().String(), DestPort: int(s.server.Port())}
	r.SetRaw("src_ip", r.SourceIP)
	r.SetRaw("src_port", strconv.Itoa(int(s.client.Port())))
	r.SetRaw("dest_ip", r.DestIP)
	r.SetRaw("dest_port", strconv.Itoa(r.DestPort))
	r.SetRaw("proto", "TCP")
	return r
}

// tcpFields adds the first segment and payload of both directions, once
// per stream.
func (a *pcapAsm) tcpFields(r *Record, s *tcpStream) {
	if s.tcpEmitted {
		return
	}
	s.tcpEmitted = true
	for dir, pre := range []string{"tcp.", "tcp.toclient."} {
		if h := &s.half[dir]; h.seenData {
			r.SetRaw(pre+"first_segment_len", strconv.Itoa(h.firstLen))
			r.SetRaw(pre+"payload", string(h.payload))
		}
	}
}

func (a *pcapAsm) emitFlags(s *tcpStream, dir int, flags byte) {
	r := a.streamRecord(s, a.pkt, a.ts)
	r.SetRaw("tcp.flags", fmt.Sprintf("%02x", flags))
	a.emit(r)
}
