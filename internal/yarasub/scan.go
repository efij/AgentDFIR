package yarasub

import (
	"encoding/binary"
	"fmt"
	"io"
	"slices"
)

const (
	chunkSize = 1 << 20  // bytes per read and per regex round
	reOverlap = 64 << 10 // regex lookahead past a round
	window    = 64 << 10 // head kept by ScanStream for uintN reads
)

// Match is one rule that matched.
type Match struct {
	Rule, Namespace string
	Strings         []StringHit // the first hit of each matched string
}

// StringHit is where a string first matched.
type StringHit struct {
	ID     string
	Offset int64
	Len    int
}

func (rs *Ruleset) candidate(size int64) bool {
	for _, r := range rs.rules {
		if size >= r.min && size <= r.max {
			return true
		}
	}
	return false
}

// ScanReader scans size bytes of r. A size outside every rule's top-level
// filesize bound returns no match without reading.
func (rs *Ruleset) ScanReader(r io.ReaderAt, size int64) ([]Match, error) {
	if !rs.candidate(size) {
		return nil, nil
	}
	st := rs.newState(size)
	st.readAt = func(b []byte, off int64) bool {
		n, _ := r.ReadAt(b, off)
		return n == len(b)
	}
	if _, _, err := st.feed(io.NewSectionReader(r, 0, size)); err != nil {
		return nil, err
	}
	return st.matches(), nil
}

// ScanStream scans a reader that cannot seek, reading at most size bytes:
// a stream that yields more (decompressed content larger than declared)
// is cut at size. uintN reads are served from the first 64 KiB and from
// the last bytes still buffered at the end (at least 64 KiB).
//
// shortcut: a uintN offset that depends on file data and falls between
// those windows reads as undefined (false), unlike ScanReader; upgrade by
// keeping a sparse index if a rule ever needs it. Every filesystem reader
// in internal/diskimage implements io.ReaderAt, so hunt never takes this
// path for them.
func (rs *Ruleset) ScanStream(r io.Reader, size int64) ([]Match, error) {
	if !rs.candidate(size) {
		return nil, nil
	}
	st := rs.newState(size)
	st.keepHead = true
	tail, tailOff, err := st.feed(io.LimitReader(r, size))
	if err != nil {
		return nil, err
	}
	head := st.head
	st.readAt = func(b []byte, off int64) bool {
		switch {
		case off+int64(len(b)) <= int64(len(head)):
			copy(b, head[off:])
		case off >= tailOff:
			copy(b, tail[off-tailOff:])
		default:
			return false
		}
		return true
	}
	return st.matches(), nil
}

type state struct {
	rs        *Ruleset
	size      int64
	count     []int
	first     []int64
	flen      []int
	offs      [][]int64 // hit offsets up to rs.maxOff
	atomStart []int64   // last regex atom hit, -1 none
	readAt    func([]byte, int64) bool
	keepHead  bool
	head      []byte
}

func (rs *Ruleset) newState(size int64) *state {
	n := len(rs.strs)
	st := &state{rs: rs, size: size, count: make([]int, n), first: make([]int64, n),
		flen: make([]int, n), offs: make([][]int64, n), atomStart: make([]int64, n)}
	for i := range st.first {
		st.first[i], st.atomStart[i] = -1, -1
	}
	return st
}

func (st *state) hit(i int, start int64, n int) {
	if st.count[i] < st.rs.strs[i].cap {
		st.count[i]++
	}
	if st.first[i] < 0 {
		st.first[i], st.flen[i] = start, n
	}
	if start <= st.rs.maxOff {
		st.offs[i] = append(st.offs[i], start)
	}
}

// done: nothing more about string i can change a condition.
func (st *state) done(i int, next int64) bool {
	return st.count[i] >= st.rs.strs[i].cap && next > st.rs.maxOff
}

// feed reads r to the end and records every string hit. Literals run
// through the automata, whose state carries across reads, so nothing is
// missed or counted twice at a boundary. Regexes run per 1 MiB round over
// the round plus 64 KiB of lookahead; a match is kept only if it starts
// inside the round. When the buffer reaches the end of the file, $ may
// match there whatever round the match starts in. It returns the bytes still
// buffered at the end and their file offset.
//
// shortcut: an unbounded regex (\s*) match longer than 64 KiB across a
// chunk boundary is missed; upgrade by carrying regex state if an
// upstream rule ever needs it.
func (st *state) feed(r io.Reader) ([]byte, int64, error) {
	buf := make([]byte, 0, min(chunkSize+reOverlap, st.size))
	var base, acc, read int64 // file offsets: buf[0], round start, bytes read
	var s1, s2 int32
	emit := func(a *automaton) func(int32, int64) {
		return func(p int32, start int64) {
			for _, t := range a.tgt[p] {
				if t >= 0 {
					st.hit(int(t), start, a.plen[p])
				} else {
					st.atomStart[^t] = start
				}
			}
		}
	}
	emitC, emitF := emit(st.rs.ac), emit(st.rs.acFold)
	stalls := 0
	for {
		for len(buf) < cap(buf) && read < st.size {
			n, err := r.Read(buf[len(buf):cap(buf)])
			if n > 0 {
				stalls = 0
				nb := buf[len(buf) : len(buf)+n]
				s1 = st.rs.ac.scan(s1, nb, read, emitC)
				s2 = st.rs.acFold.scan(s2, nb, read, emitF)
				buf, read = buf[:len(buf)+n], read+int64(n)
			} else if stalls++; stalls > 100 {
				err = io.ErrNoProgress
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, 0, err
			}
		}
		if read < st.size && len(buf) < cap(buf) {
			return nil, 0, fmt.Errorf("short read: %d of %d bytes", read, st.size)
		}
		if st.keepHead && base == 0 && st.head == nil {
			st.head = slices.Clone(buf[:min(len(buf), window)])
		}
		end, eof := base+int64(len(buf)), read == st.size
		accEnd := min(acc+chunkSize, end)
		st.regex(buf, base, acc, accEnd, eof)
		if eof && accEnd == end {
			return buf, base, nil
		}
		buf = buf[:copy(buf, buf[accEnd-base:])]
		base, acc = accEnd, accEnd
	}
}

// regex finds the regex hits starting in [acc, accEnd). atEOF: buf ends
// at the end of the file, so $ may match there.
func (st *state) regex(buf []byte, base, acc, accEnd int64, atEOF bool) {
	for i := range st.rs.strs {
		x := st.rs.strs[i].re
		if x == nil || st.done(i, acc) || x.atoms != nil && st.atomStart[i] < acc {
			continue
		}
		for p := acc; p < accEnd; {
			v := 0
			if p > 0 {
				v |= 1
			}
			if !atEOF {
				v |= 2
			}
			loc := x.vars[v].FindIndex(buf[p-base:])
			if loc == nil {
				break
			}
			start := p + int64(loc[0])
			if start >= accEnd {
				break
			}
			st.hit(i, start, loc[1]-loc[0])
			if st.done(i, start+1) {
				break
			}
			p = start + 1
		}
	}
}

func (st *state) matches() []Match {
	var out []Match
	for _, r := range st.rs.rules {
		if st.size < r.min || st.size > r.max || !r.cond.eval(st) {
			continue
		}
		m := Match{Rule: r.name, Namespace: r.ns}
		for _, i := range r.strs {
			if st.count[i] > 0 {
				m.Strings = append(m.Strings, StringHit{ID: st.rs.strs[i].id, Offset: st.first[i], Len: st.flen[i]})
			}
		}
		out = append(out, m)
	}
	return out
}

// Condition nodes.
type node interface{ eval(*state) bool }

type boolN struct {
	and  bool
	subs []node
}

func (b boolN) eval(st *state) bool {
	for _, s := range b.subs {
		if s.eval(st) != b.and {
			return !b.and
		}
	}
	return b.and
}

type strN int

func (s strN) eval(st *state) bool { return st.count[s] > 0 }

type atN struct {
	s   int
	off int64
}

func (a atN) eval(st *state) bool { return slices.Contains(st.offs[a.s], a.off) }

type inN struct {
	s      int
	lo, hi int64
}

func (n inN) eval(st *state) bool {
	return slices.ContainsFunc(st.offs[n.s], func(o int64) bool { return o >= n.lo && o <= n.hi })
}

type ofN struct {
	n   int
	set []int
}

func (o ofN) eval(st *state) bool {
	k := 0
	for _, i := range o.set {
		if st.count[i] > 0 {
			k++
		}
	}
	return k >= o.n
}

type cmpN struct {
	op   string
	a, b expr
}

// eval: an undefined side (a uintN read outside the file) makes the
// comparison false, as in YARA.
func (c cmpN) eval(st *state) bool {
	a, ok1 := c.a.val(st)
	b, ok2 := c.b.val(st)
	if !ok1 || !ok2 {
		return false
	}
	switch c.op {
	case "<":
		return a < b
	case "<=":
		return a <= b
	case ">":
		return a > b
	case ">=":
		return a >= b
	}
	return a == b
}

// Integer expressions: the bool is false when the value is undefined.
type expr interface{ val(*state) (int64, bool) }

type constE int64

func (c constE) val(*state) (int64, bool) { return int64(c), true }

type sizeE struct{}

func (sizeE) val(st *state) (int64, bool) { return st.size, true }

type countE int

func (c countE) val(st *state) (int64, bool) { return int64(st.count[c]), true }

type binE struct {
	op   byte
	a, b expr
}

func (e binE) val(st *state) (int64, bool) {
	a, ok1 := e.a.val(st)
	b, ok2 := e.b.val(st)
	if e.op == '-' {
		b = -b
	}
	return a + b, ok1 && ok2
}

type uintE struct {
	n   int // bytes: 1, 2 or 4
	be  bool
	off expr
}

func (u uintE) val(st *state) (int64, bool) {
	off, ok := u.off.val(st)
	if !ok || off < 0 || off > st.size-int64(u.n) {
		return 0, false
	}
	var b [4]byte
	if !st.readAt(b[:u.n], off) {
		return 0, false
	}
	switch {
	case u.n == 1:
		return int64(b[0]), true
	case u.n == 2 && u.be:
		return int64(binary.BigEndian.Uint16(b[:])), true
	case u.n == 2:
		return int64(binary.LittleEndian.Uint16(b[:])), true
	case u.be:
		return int64(binary.BigEndian.Uint32(b[:])), true
	}
	return int64(binary.LittleEndian.Uint32(b[:])), true
}
