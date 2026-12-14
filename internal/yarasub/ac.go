package yarasub

import (
	"slices"
	"sort"
)

// automaton is an Aho-Corasick automaton. States up to denseDepth deep,
// where ordinary data keeps the automaton, have a complete 256-entry
// transition row; deeper states keep their edges in a byte-sorted slice
// and follow fail links (about 1,300 literals: a row for every state would
// cost tens of MiB).
type automaton struct {
	fold  bool // input is ASCII-folded before lookup
	rows  [][256]int32
	row   []int32 // state -> index in rows, or -1
	next  [][]edge
	fail  []int32
	dict  []int32   // nearest state on the fail chain with output, or 0
	emits []bool    // the state or its dict chain has output
	out   [][]int32 // pattern ids ending here
	plen  []int     // pattern lengths
	tgt   [][]int32 // per pattern: string index, or ^string index for a regex atom
}

const denseDepth = 3

type edge struct {
	b  byte
	to int32
}

// patSet collects distinct patterns and who wants them.
type patSet struct {
	idx  map[string]int
	pats [][]byte
	tgt  [][]int32
}

func (ps *patSet) add(p []byte, t int32) {
	if ps.idx == nil {
		ps.idx = map[string]int{}
	}
	i, ok := ps.idx[string(p)]
	if !ok {
		i = len(ps.pats)
		ps.idx[string(p)] = i
		ps.pats = append(ps.pats, p)
		ps.tgt = append(ps.tgt, nil)
	}
	ps.tgt[i] = append(ps.tgt[i], t)
}

func (ps *patSet) build(fold bool) *automaton {
	a := &automaton{fold: fold, next: [][]edge{nil}, out: [][]int32{nil}, tgt: ps.tgt}
	depth := []int{0}
	for id, p := range ps.pats {
		s := int32(0)
		for _, c := range p {
			es := a.next[s]
			i := sort.Search(len(es), func(i int) bool { return es[i].b >= c })
			if i == len(es) || es[i].b != c {
				a.next[s] = slices.Insert(es, i, edge{c, int32(len(a.next))})
				a.next = append(a.next, nil)
				a.out = append(a.out, nil)
				depth = append(depth, depth[s]+1)
			}
			s = a.next[s][i].to
		}
		a.out[s] = append(a.out[s], int32(id))
		a.plen = append(a.plen, len(p))
	}
	a.fail = make([]int32, len(a.next))
	a.dict = make([]int32, len(a.next))
	a.row = make([]int32, len(a.next))
	for i := range a.row {
		a.row[i] = -1
	}
	queue := []int32{0}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		if depth[u] <= denseDepth {
			var r [256]int32
			for c := range r {
				if t, ok := a.edge(u, byte(c)); ok {
					r[c] = t
				} else if u != 0 {
					r[c] = a.rows[a.row[a.fail[u]]][c]
				}
			}
			a.row[u] = int32(len(a.rows))
			a.rows = append(a.rows, r)
		}
		for _, e := range a.next[u] {
			if u == 0 {
				queue = append(queue, e.to) // fail and dict stay 0
				continue
			}
			f := a.step(a.fail[u], e.b)
			a.fail[e.to] = f
			if len(a.out[f]) > 0 {
				a.dict[e.to] = f
			} else {
				a.dict[e.to] = a.dict[f]
			}
			queue = append(queue, e.to)
		}
	}
	a.emits = make([]bool, len(a.next))
	for i := range a.emits {
		a.emits[i] = len(a.out[i]) > 0 || a.dict[i] != 0
	}
	return a
}

func (a *automaton) edge(s int32, c byte) (int32, bool) {
	for _, e := range a.next[s] {
		if e.b >= c {
			return e.to, e.b == c
		}
	}
	return 0, false
}

// step follows c from s (c already folded when a.fold).
func (a *automaton) step(s int32, c byte) int32 {
	for {
		if r := a.row[s]; r >= 0 {
			return a.rows[r][c]
		}
		if t, ok := a.edge(s, c); ok {
			return t
		}
		s = a.fail[s]
	}
}

// scan runs b (starting at file offset off) from state s and calls emit
// for every pattern occurrence with its start offset.
func (a *automaton) scan(s int32, b []byte, off int64, emit func(pat int32, start int64)) int32 {
	for i, c := range b {
		if a.fold {
			c = lower[c]
		}
		s = a.step(s, c)
		if !a.emits[s] {
			continue
		}
		for t := s; t != 0; t = a.dict[t] {
			for _, p := range a.out[t] {
				emit(p, off+int64(i)+1-int64(a.plen[p]))
			}
		}
	}
	return s
}

// compile builds the automata over every string of the ruleset.
func (rs *Ruleset) compile() {
	var cs, fs patSet
	for i, s := range rs.strs {
		for _, p := range s.pats {
			if s.nocase {
				fs.add(p, int32(i))
			} else {
				cs.add(p, int32(i))
			}
		}
		if s.re != nil {
			for _, a := range s.re.atoms {
				cs.add(a, ^int32(i))
			}
		}
	}
	rs.ac, rs.acFold = cs.build(false), fs.build(true)
}
