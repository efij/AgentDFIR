package endpoint

import (
	"container/list"
	"fmt"
	"net/netip"
	"sort"
	"time"
)

// Bounded TCP reassembly for the pcap reader. Each stream keeps, per
// direction, the first pcapMaxPayload in-order bytes and the out-of-order
// segments past a gap. Every buffer is capped: per direction
// (pcapMaxOutOfOrder), per file (pcapMaxStreams concurrent streams,
// pcapMaxBuffered bytes over all streams, evicting the least recently
// active stream). Overlapping bytes keep the data seen first: a segment at
// the same sequence number as a buffered one, or an in-order segment that
// overlaps buffered bytes, loses to them. A gap that never fills, a
// snaplen-truncated segment or a cap ends reassembly of that direction.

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
	seenData bool
	firstLen int
	payload  []byte // the first pcapMaxPayload bytes
	stop     bool   // no more bytes are reassembled
	fin      bool
}

type tcpStream struct {
	key            flowKey
	client, server netip.AddrPort
	elem           *list.Element
	pkt            int // first packet
	time           time.Time
	half           [2]tcpHalf // 0: client to server, 1: server to client
	established    bool
	bytes          int // buffered bytes counted in pcapAsm.buffered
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
	if d := int32(seq - h.next); d < 0 {
		if int(-d) >= len(p) {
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
		if lim := int(int32(h.ooo[0].seq - seq)); lim < len(p) {
			if !a.buffer(h, seq+uint32(lim), p[lim:]) {
				a.capHit("ooo") // the tail is lost: the gap stays open
			}
			p = p[:lim]
		}
	}
	a.deliver(s, dir, p)
	h.next += uint32(len(p))
	for len(h.ooo) > 0 && !h.stop {
		sg := h.ooo[0]
		d := int32(sg.seq - h.next)
		if d > 0 {
			break
		}
		h.ooo = h.ooo[1:]
		h.oooBytes -= len(sg.b)
		if int(-d) < len(sg.b) {
			a.deliver(s, dir, sg.b[-d:])
			h.next += uint32(len(sg.b) + int(d))
		}
	}
	if missing > 0 {
		a.counts["snaplen-truncated segments (reassembly of that direction stops)"]++
		h.stop, h.ooo, h.oooBytes = true, nil, 0
	}
	a.account(s)
}

// buffer keeps an out-of-order segment, after any buffered at the same
// sequence number, within pcapMaxOutOfOrder.
func (a *pcapAsm) buffer(h *tcpHalf, seq uint32, p []byte) bool {
	if h.oooBytes+len(p) > pcapMaxOutOfOrder {
		return false
	}
	i := sort.Search(len(h.ooo), func(i int) bool { return int32(h.ooo[i].seq-seq) > 0 })
	h.ooo = append(h.ooo, tcpSeg{})
	copy(h.ooo[i+1:], h.ooo[i:])
	h.ooo[i] = tcpSeg{seq, append([]byte(nil), p...)}
	h.oooBytes += len(p)
	return true
}

// deliver keeps the first pcapMaxPayload in-order bytes.
func (a *pcapAsm) deliver(s *tcpStream, dir int, p []byte) {
	h := &s.half[dir]
	if n := pcapMaxPayload - len(h.payload); n > 0 {
		h.payload = append(h.payload, p[:min(n, len(p))]...)
	}
}

// account updates the global buffered-bytes total after a stream changed
// and evicts least recently active streams past pcapMaxBuffered.
func (a *pcapAsm) account(s *tcpStream) {
	if a.streams[s.key] != s {
		return // closed: its bytes were released
	}
	n := 0
	for i := range s.half {
		n += s.half[i].oooBytes
	}
	a.buffered += n - s.bytes
	s.bytes = n
	for a.buffered > pcapMaxBuffered && a.lru.Len() > 0 {
		a.capHit("buffered")
		a.close(a.lru.Back().Value.(*tcpStream))
	}
	a.maxBuffered = max(a.maxBuffered, a.buffered)
}

// close emits the stream's record and forgets it.
func (a *pcapAsm) close(s *tcpStream) {
	if a.streams[s.key] != s {
		return
	}
	delete(a.streams, s.key)
	a.lru.Remove(s.elem)
	if s.half[0].seenData || s.half[1].seenData {
		r := a.streamRecord(s, s.pkt, s.time)
		a.tcpFields(&r, s)
		a.emit(r)
	}
	for i := range s.half {
		s.half[i].ooo, s.half[i].oooBytes, s.half[i].stop = nil, 0, true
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
	{"ooo", fmt.Sprintf("stream directions stopped at a gap: out-of-order bytes past pcapMaxOutOfOrder=%d, or a gap after a truncated segment", pcapMaxOutOfOrder)},
}
