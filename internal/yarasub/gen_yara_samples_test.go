package yarasub

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"math/rand/v2"
	"regexp/syntax"
	"slices"
	"testing"
)

// sampleBuilder synthesizes a file that satisfies a rule condition: fixed
// bytes at offsets, strings floated after them, and filesize bounds.
type sampleBuilder struct {
	rs     *Ruleset
	fixed  map[int64]byte
	float  [][]byte
	placed []int64 // offset of every string occurrence placed (floats resolved in render)
	lo, hi int64
	rnd    *rand.Rand // nil: first branch, first strings
}

func (b *sampleBuilder) clone() *sampleBuilder {
	c := *b
	c.fixed = maps.Clone(b.fixed)
	c.float = slices.Clone(b.float)
	return &c
}

func (b *sampleBuilder) fix(off int64, data []byte) bool {
	for i, c := range data {
		if v, ok := b.fixed[off+int64(i)]; ok && v != c {
			return false
		}
	}
	for i, c := range data {
		b.fixed[off+int64(i)] = c
	}
	return true
}

func (b *sampleBuilder) fixedEnd() int64 {
	var e int64
	for o := range b.fixed {
		e = max(e, o+1)
	}
	return e
}

// material is a byte form of string i that matches it.
func (b *sampleBuilder) material(i int) []byte {
	s := b.rs.strs[i]
	if s.re == nil {
		return s.pats[0]
	}
	re, _ := syntax.Parse(s.re.src, syntax.Perl)
	return []byte(genRe(re)) // the ascii form: no upstream regex is wide-only
}

func genRe(re *syntax.Regexp) string {
	switch re.Op {
	case syntax.OpLiteral:
		return string(re.Rune)
	case syntax.OpCharClass:
		for _, c := range "a0A _-.:" {
			for i := 0; i < len(re.Rune); i += 2 {
				if c >= re.Rune[i] && c <= re.Rune[i+1] {
					return string(c)
				}
			}
		}
		return string(re.Rune[0])
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return "a"
	case syntax.OpCapture:
		return genRe(re.Sub[0])
	case syntax.OpConcat:
		s := ""
		for _, x := range re.Sub {
			s += genRe(x)
		}
		return s
	case syntax.OpAlternate:
		for _, x := range re.Sub {
			if !hasAnchor(x) {
				return genRe(x)
			}
		}
	case syntax.OpPlus:
		return genRe(re.Sub[0])
	case syntax.OpRepeat:
		s := ""
		for range re.Min {
			s += genRe(re.Sub[0])
		}
		return s
	}
	return ""
}

func hasAnchor(re *syntax.Regexp) bool {
	if re.Op == syntax.OpBeginText || re.Op == syntax.OpEndText {
		return true
	}
	return slices.ContainsFunc(re.Sub, hasAnchor)
}

func (b *sampleBuilder) solve(n node) bool {
	switch n := n.(type) {
	case boolN:
		if n.and {
			for _, s := range n.subs {
				if !b.solve(s) {
					return false
				}
			}
			return true
		}
		order := make([]int, len(n.subs))
		for i := range order {
			order[i] = i
		}
		if b.rnd != nil {
			order = b.rnd.Perm(len(n.subs))
		}
		for _, i := range order {
			if c := b.clone(); c.solve(n.subs[i]) {
				*b = *c
				return true
			}
		}
		return false
	case strN:
		b.float = append(b.float, b.material(int(n)))
		return true
	case atN:
		return b.fix(n.off, b.material(n.s))
	case inN:
		m := b.material(n.s)
		if b.fix(n.lo, m) {
			return true
		}
		return b.fixedEnd()+int64(len(m)) <= n.hi && b.fix(b.fixedEnd(), m)
	case ofN:
		set := n.set
		if b.rnd != nil {
			set = slices.Clone(set)
			b.rnd.Shuffle(len(set), func(i, j int) { set[i], set[j] = set[j], set[i] })
		}
		for _, i := range set[:n.n] {
			b.float = append(b.float, b.material(i))
		}
		return true
	case cmpN:
		return b.cmp(n)
	}
	return false
}

func (b *sampleBuilder) cmp(c cmpN) bool {
	k, ok := c.b.(constE)
	if !ok {
		return false
	}
	v := int64(k)
	switch a := c.a.(type) {
	case sizeE:
		switch c.op {
		case "<":
			b.hi = min(b.hi, v-1)
		case "<=":
			b.hi = min(b.hi, v)
		case ">":
			b.lo = max(b.lo, v+1)
		case ">=", "==":
			b.lo = max(b.lo, v)
		}
		return true
	case countE:
		want := map[string]int64{">": v + 1, ">=": v, "==": v}[c.op]
		for range want {
			b.float = append(b.float, b.material(int(a)))
		}
		return want > 0
	case uintE:
		off, ok := a.off.(constE)
		if !ok || c.op != "==" {
			return false
		}
		buf := make([]byte, 4)
		if a.be {
			binary.BigEndian.PutUint32(buf, uint32(v)<<(8*(4-a.n)))
		} else {
			binary.LittleEndian.PutUint32(buf, uint32(v))
		}
		return b.fix(int64(off), buf[:a.n])
	}
	return false
}

// render lays the sample out and returns it with the offsets of every
// placed string occurrence (first fixed ones, then floats).
func (b *sampleBuilder) render() []byte {
	b.placed = nil
	out := bytes.Repeat([]byte{'\n'}, int(b.fixedEnd()))
	for o, c := range b.fixed {
		out[o] = c
	}
	for _, f := range b.float {
		out = append(out, '\n')
		b.placed = append(b.placed, int64(len(out)))
		out = append(out, f...)
	}
	out = append(out, '\n')
	if pad := b.lo - int64(len(out)); pad > 0 {
		out = append(out, bytes.Repeat([]byte{'\n'}, int(pad))...)
	}
	return out
}

func scanNames(rs *Ruleset, b []byte) []string {
	ms, _ := rs.ScanReader(bytes.NewReader(b), int64(len(b)))
	var out []string
	for _, m := range ms {
		out = append(out, m.Rule)
	}
	return out
}

// alsoMatches lists the rules whose every positive necessarily matches
// another rule too: ClaudeRed_Offensive_Skill is ClaudeRed_Offensive_Skill_Broad
// (front matter at 0, filesize < 2MB) plus a $checklist string.
var alsoMatches = map[string]string{"ClaudeRed_Offensive_Skill": "ClaudeRed_Offensive_Skill_Broad"}

// want is what a positive for rule matches, in ruleset order.
func want(rule string) []string {
	if o, ok := alsoMatches[rule]; ok {
		return []string{rule, o}
	}
	return []string{rule}
}

// samples builds a positive that matches only r and a negative, the
// positive with one placed string blanked out (or its first fixed byte
// flipped when it places none), that does not match r. It tries the
// first-choice solution, then seeded alternatives (other or-branches,
// other "N of" subsets), then the same padded past the filesize bound of
// a rule that also matched.
func samples(rs *Ruleset, r rule) (pos, neg []byte, err error) {
	if r.name == "Virga_Beacon_With_Appended_GGUF_Model" {
		// The data-dependent offset is out of the solver's reach.
		return gguf(2048, 2048), gguf(2048, 2047), nil
	}
	err = fmt.Errorf("no solution")
	for try := range 128 {
		seed, pad := try%64, try >= 64 // padding (big samples) only when no seed avoids it
		b := &sampleBuilder{rs: rs, fixed: map[int64]byte{}, hi: 1 << 40}
		if seed > 0 {
			b.rnd = rand.New(rand.NewPCG(uint64(seed), 7))
		}
		if !b.solve(r.cond) {
			continue
		}
		pos = b.render()
		got := scanNames(rs, pos)
		// A rule that also matches only below some size: pad past it.
		for _, o := range rs.rules {
			if pad && o.name != r.name && slices.Contains(got, o.name) && o.max < b.hi && o.max >= b.lo {
				b.lo = o.max + 1
				pos = b.render()
				got = scanNames(rs, pos)
			}
		}
		if int64(len(pos)) > b.hi || !slices.Equal(got, want(r.name)) {
			err = fmt.Errorf("positive matched %v", got)
			continue
		}
		var negs [][]byte
		for i, at := range b.placed {
			n := slices.Clone(pos)
			copy(n[at:], bytes.Repeat([]byte{0x01}, len(b.float[i])))
			negs = append(negs, n)
		}
		if len(b.fixed) > 0 {
			n := slices.Clone(pos)
			n[slices.Min(slices.Collect(maps.Keys(b.fixed)))] ^= 0xff
			negs = append(negs, n)
		}
		for _, n := range negs {
			if !slices.Contains(scanNames(rs, n), r.name) {
				return pos, n, nil
			}
		}
		err = fmt.Errorf("no negative: blanking any one placed string still matches")
	}
	return nil, nil, err
}

func TestYaraFixturesPerRule(t *testing.T) {
	rs := upstream(t)
	if len(rs.rules) != 211 {
		t.Fatalf("%d rules, want 211", len(rs.rules))
	}
	for _, r := range rs.rules {
		pos, neg, err := samples(rs, r)
		if err != nil {
			t.Errorf("%s: %v", r.name, err)
			continue
		}
		if got := scanNames(rs, pos); !slices.Equal(got, want(r.name)) {
			t.Errorf("%s positive matched %v", r.name, got)
		}
		if slices.Contains(scanNames(rs, neg), r.name) {
			t.Errorf("%s negative still matches", r.name)
		}
	}
}
