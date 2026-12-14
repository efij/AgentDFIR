package endpoint

import (
	"container/list"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// Bounded TCP reassembly for the pcap reader. Each stream keeps, per
// direction, the in-order bytes its parser has not consumed yet, the
// first pcapMaxPayload in-order bytes and the out-of-order segments past a
// gap. Every buffer is capped: per direction (pcapMaxOutOfOrder bytes, each
// segment charged pcapSegOverhead, pcapMaxSegments segments, and
// pcapMaxMessage for one unfinished message), per file (pcapMaxStreams
// concurrent streams, pcapMaxBuffered bytes over all streams, payloads
// included, evicting the least recently active stream). Overlapping bytes
// keep the data seen first: a segment keeps only the bytes no read or
// buffered segment holds yet. A gap that never fills, a snaplen-truncated
// segment or a cap ends reassembly of that direction: what was read so far
// is still parsed. Sequence numbers are compared as int64 deltas: a delta
// of exactly 2^31 is old data.

type flowKey struct{ a, b netip.AddrPort }

func keyOf(x, y netip.AddrPort) flowKey {
	if y.Compare(x) < 0 {
		x, y = y, x
	}
	return flowKey{x, y}
}

type tcpSeg struct {
	seq uint32
	b   []byte
}

type tcpHalf struct {
	next     uint32
	init     bool
	ooo      []tcpSeg
	oooBytes int
	data     []byte // in-order bytes the parser has not consumed
	start    time.Time
	startPkt int
	seenData bool
	firstLen int
	payload  []byte // the first pcapMaxPayload bytes
	stop     bool   // no more bytes are reassembled or parsed
	retry    int    // an incomplete message is parsed again once data reaches this length
	skip     bool   // dropping the rest of a body past pcapMaxMessage (skipBody)
	skipLeft int64
	chunk    byte
	scan     int // data[:scan] holds no HTTP header end
	fin      bool
}

type tcpStream struct {
	key            flowKey
	client, server netip.AddrPort
	elem           *list.Element
	pkt            int // first packet
	time           time.Time
	half           [2]tcpHalf // 0: client to server, 1: server to client
	proto          byte       // 0 not yet known, 'h' HTTP/1.x, 't' TLS, 'o' other
	established    bool
	bytes          int           // buffered bytes counted in pcapAsm.buffered
	wait           [2][]*httpMsg // requests waiting for their response, or responses for their request
	alone          [2]int        // messages to emit alone: their partner was emitted alone past pcapMaxPending
	tcpEmitted     bool
	sni, ja4       string
	subject        string
	issuer         string
	tls13          bool
	tlsDone        [2]bool
}

// stream returns the stream of a packet and the packet's direction,
// creating the stream (and evicting the least recent one at the cap) for a
// SYN or a segment with data.
func (a *pcapAsm) stream(src, dst netip.AddrPort, flags byte, data bool) (*tcpStream, int) {
	k := keyOf(src, dst)
	s := a.streams[k]
	if s == nil {
		if flags&tcpSYN == 0 && !data {
			return nil, 0 // a bare ACK, FIN or RST of a stream not seen or already closed
		}
		if len(a.streams) >= pcapMaxStreams {
			a.capHit("streams")
			a.close(a.lru.Back().Value.(*tcpStream))
		}
		s = &tcpStream{key: k, client: src, server: dst, pkt: a.pkt, time: a.ts}
		switch {
		case flags&tcpSYN != 0 && flags&tcpACK != 0:
			s.client, s.server = dst, src
		case flags&tcpSYN == 0:
			a.notes["streams without a SYN (the first sender is taken as the client)"]++
		}
		s.elem = a.lru.PushFront(s)
		a.streams[k] = s
	} else {
		a.lru.MoveToFront(s.elem)
	}
	if src == s.client {
		return s, 0
	}
	return s, 1
}

// segment reassembles one TCP payload. missing is the number of payload
// bytes the capture cut off (snaplen).
func (a *pcapAsm) segment(s *tcpStream, dir int, seq uint32, p []byte, missing int) {
	h := &s.half[dir]
	if !h.seenData {
		h.seenData, h.firstLen = true, len(p)+missing
	}
	if !h.init {
		h.next, h.init = seq, true
	}
	if h.stop {
		return
	}
	if d := int64(int32(seq - h.next)); d < 0 {
		if -d >= int64(len(p)) {
			if len(p) > 0 {
				a.notes["retransmitted segments ignored"]++
			}
			return
		}
		p, seq = p[-d:], h.next // overlap: the bytes already read win
	} else if d > 0 {
		if missing > 0 || !a.buffer(h, seq, p) {
			a.capHit("ooo")
			h.stop, h.ooo, h.oooBytes = true, nil, 0
		}
		a.account(s)
		return
	}
	if len(h.ooo) > 0 { // buffered bytes this segment overlaps were there first: they win
		if lim := int64(h.ooo[0].seq - seq); lim < int64(len(p)) { // buffered segments lie ahead of next
			if !a.buffer(h, seq+uint32(lim), p[lim:]) {
				a.capHit("ooo") // the tail is lost: the gap stays open
			}
			p = p[:lim]
		}
	}
	a.deliver(s, dir, p)
	h.next += uint32(len(p))
	for len(h.ooo) > 0 && !h.stop && h.ooo[0].seq == h.next { // buffered segments never overlap
		sg := h.ooo[0]
		h.ooo = h.ooo[1:]
		h.oooBytes -= len(sg.b) + pcapSegOverhead
		a.deliver(s, dir, sg.b)
		h.next += uint32(len(sg.b))
	}
	if missing > 0 {
		a.counts["snaplen-truncated segments (reassembly of that direction stops)"]++
		h.stop, h.ooo, h.oooBytes = true, nil, 0
	}
	a.account(s)
}

// buffer keeps the bytes of an out-of-order segment ahead of h.next that
// no buffered segment holds (first data wins), as sorted, disjoint
// segments within pcapMaxOutOfOrder and pcapMaxSegments. Offsets from
// h.next are unsigned: every buffered byte lies ahead of it.
func (a *pcapAsm) buffer(h *tcpHalf, seq uint32, p []byte) bool {
	lo := int64(seq - h.next)
	end := func(i int) int64 { return int64(h.ooo[i].seq-h.next) + int64(len(h.ooo[i].b)) }
	i := sort.Search(len(h.ooo), func(i int) bool { return end(i) > lo })
	for len(p) > 0 {
		hi := lo + int64(len(p))
		if i < len(h.ooo) {
			start, e := int64(h.ooo[i].seq-h.next), end(i)
			if start <= lo { // segment i holds these bytes
				if e > hi {
					e = hi
				}
				p, lo, i = p[e-lo:], e, i+1
				continue
			}
			if start < hi {
				hi = start
			}
		}
		n := int(hi - lo)
		if len(h.ooo) >= pcapMaxSegments || h.oooBytes+n+pcapSegOverhead > pcapMaxOutOfOrder {
			return false
		}
		h.ooo = slices.Insert(h.ooo, i, tcpSeg{h.next + uint32(lo), append([]byte(nil), p[:n]...)})
		h.oooBytes += n + pcapSegOverhead
		p, lo, i = p[n:], hi, i+1
	}
	return true
}

// deliver hands in-order bytes to the stream's parser.
func (a *pcapAsm) deliver(s *tcpStream, dir int, p []byte) {
	h := &s.half[dir]
	if n := pcapMaxPayload - len(h.payload); n > 0 {
		h.payload = append(h.payload, p[:min(n, len(p))]...)
	}
	if s.proto == 0 {
		s.proto = classify(s.half[0].payload, dir == 1)
	}
	if s.proto == 'o' || h.stop || (s.proto == 't' && s.tlsDone[dir]) {
		h.data = nil
		return
	}
	if len(h.data) == 0 {
		h.start, h.startPkt = a.ts, a.pkt
	}
	h.data = append(h.data, p...)
	switch s.proto {
	case 'h':
		a.parseHTTP(s, dir, false)
	case 't':
		a.parseTLS(s, dir)
	default:
		if len(h.data) > pcapMaxMessage {
			s.proto = 'o'
			h.data = nil
		}
	}
}

// classify names the protocol from the client's first bytes: an HTTP/1.x
// method token and a space, or a TLS handshake record. Server bytes before
// any client byte mean a server-first protocol.
func classify(c []byte, serverFirst bool) byte {
	if len(c) == 0 {
		if serverFirst {
			return 'o'
		}
		return 0
	}
	if len(c) >= 2 && c[0] == 0x16 && c[1] == 3 {
		return 't'
	}
	for i, ch := range c {
		switch {
		case ch == ' ' && i >= 3:
			return 'h'
		case ch < 'A' || ch > 'Z' || i >= 12:
			return 'o'
		}
	}
	return 0
}

// account updates the global buffered-bytes total after a stream changed
// and evicts least recently active streams past pcapMaxBuffered.
func (a *pcapAsm) account(s *tcpStream) {
	if a.streams[s.key] != s {
		return // closed: its bytes were released
	}
	n := 0
	for i := range s.half {
		n += len(s.half[i].data) + s.half[i].oooBytes + cap(s.half[i].payload)
	}
	for _, w := range s.wait {
		for _, m := range w {
			n += m.size
		}
	}
	a.buffered += n - s.bytes
	s.bytes = n
	for a.buffered > pcapMaxBuffered && a.lru.Len() > 0 {
		a.capHit("buffered")
		a.close(a.lru.Back().Value.(*tcpStream))
	}
	a.maxBuffered = max(a.maxBuffered, a.buffered)
}

// close parses what the stream still holds, emits its records and
// forgets it.
func (a *pcapAsm) close(s *tcpStream) {
	if a.streams[s.key] != s {
		return
	}
	delete(a.streams, s.key)
	a.lru.Remove(s.elem)
	switch s.proto {
	case 'h':
		a.parseHTTP(s, 0, true)
		a.parseHTTP(s, 1, true)
		for _, m := range s.wait[0] {
			a.emitHTTP(s, m, nil)
		}
		for _, m := range s.wait[1] {
			a.emitHTTP(s, nil, m)
		}
		s.wait = [2][]*httpMsg{}
	case 't':
		for dir := range s.half {
			if !s.tlsDone[dir] {
				s.half[dir].retry = 0
				a.parseTLS(s, dir)
			}
		}
		a.emitTLS(s)
	}
	if !s.tcpEmitted && (s.half[0].seenData || s.half[1].seenData) { // also an HTTP stream with no message read
		r := a.streamRecord(s, s.pkt, s.time)
		a.tcpFields(&r, s)
		a.emit(r)
	}
	for i := range s.half {
		s.half[i].data, s.half[i].ooo, s.half[i].oooBytes, s.half[i].stop = nil, nil, 0, true
	}
	a.buffered -= s.bytes
	s.bytes = 0
}

// capHit counts a cap hit, reported once per file in Problems.
func (a *pcapAsm) capHit(which string) { a.caps[which]++ }

var pcapCapNotes = []struct{ key, msg string }{
	{"records", fmt.Sprintf("records not kept past pcapMaxRecords=%d or %d bytes of record fields (pcapMaxRecordBytes)", pcapMaxRecords, pcapMaxRecordBytes)},
	{"streams", fmt.Sprintf("streams evicted (least recently active) at pcapMaxStreams=%d concurrent streams", pcapMaxStreams)},
	{"buffered", fmt.Sprintf("streams evicted (least recently active) at pcapMaxBuffered=%d bytes buffered over all streams", pcapMaxBuffered)},
	{"ooo", fmt.Sprintf("stream directions stopped at a gap: out-of-order bytes past pcapMaxOutOfOrder=%d or segments past pcapMaxSegments=%d, or a gap after a truncated segment", pcapMaxOutOfOrder, pcapMaxSegments)},
	{"interfaces", fmt.Sprintf("pcapng interfaces past pcapMaxIfaces=%d per section not kept (their packets count as malformed blocks)", pcapMaxIfaces)},
	{"message", fmt.Sprintf("HTTP messages or TLS handshakes cut at pcapMaxMessage=%d bytes (rest of that direction not parsed)", pcapMaxMessage)},
	{"body", fmt.Sprintf("HTTP bodies cut at pcapMaxBody=%d bytes (decompressed)", pcapMaxBody)},
}
