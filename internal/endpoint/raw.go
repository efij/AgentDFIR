package endpoint

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Helpers that fill Record.Raw, the original-field view rules match on
// (see SetRaw). Adapters copy source fields under their own names; the
// Sigma-style aliases (Image, CommandLine, TargetFilename, QueryName …)
// are set only from a source field that holds exactly that value, per the
// tables in docs/endpoint-corroboration.md.

// maxRawDepth bounds how deep rawJSON descends into nested objects;
// a deeper subtree is counted in RawTruncated, not read.
const maxRawDepth = 32

// rawJSON flattens a decoded JSON value into r.Raw: object keys joined
// with ".", arrays (also arrays of objects) as multiple values under one
// key, keys visited in sorted order so the caps cut deterministically. An
// array element that is an object or array is also stored whole under the
// array's key as Python's str() of it, the text the ThreatDefence
// reference runner matches a list element against.
func rawJSON(r *Record, prefix string, v any) { rawWalk(r, prefix, v, 0) }

func rawWalk(r *Record, prefix string, v any, depth int) {
	if depth > maxRawDepth {
		r.RawTruncated++
		return
	}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			rawWalk(r, key, t[k], depth+1)
		}
	case []any:
		for _, e := range t {
			switch e.(type) {
			case map[string]any, []any:
				r.SetRaw(prefix, pyRepr(e))
			}
			rawWalk(r, prefix, e, depth+1)
		}
	case nil:
	case string:
		r.SetRaw(prefix, t)
	case float64:
		r.SetRaw(prefix, strconv.FormatFloat(t, 'f', -1, 64))
	case bool:
		r.SetRaw(prefix, strconv.FormatBool(t))
	}
}

// rawMap copies a field map into r.Raw in sorted key order, skipping
// empty values.
func rawMap(r *Record, m map[string]string) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if m[k] != "" {
			r.SetRaw(k, m[k])
		}
	}
}

// alias sets key to val when the source gave a value. Aliases go in
// before the source fields so the per-record caps never drop them.
func alias(r *Record, key, val string) {
	if val != "" {
		r.SetRaw(key, val)
	}
}

// WithoutRaw returns the record without its Raw view, for comparing the
// normalized mapping of two inputs whose source fields differ (an XML
// export without Computer against the native .evtx).
func (r Record) WithoutRaw() Record {
	r.Raw, r.RawTruncated, r.rawBytes = nil, 0, 0
	return r
}

// KindExternalAlert is a record that is another engine's verdict (a
// Wazuh alert, a Suricata alert, a YARA match), not an observation.
// Detection says which engine; the claim is never AgentDFIR's own.
const KindExternalAlert = "external-alert"

// IsExternalAlert reports whether a record is another engine's alert.
func IsExternalAlert(r Record) bool { return r.Kind == KindExternalAlert }

// pyRepr renders a decoded JSON value as Python's str() prints the same
// value decoded by json.load.
// shortcut: object keys print sorted (Go maps lose the source order), a
// whole-number float (2.0) prints as an int and integers past 2^53 lose
// digits; exact only for the common CloudTrail shapes. Upgrade to an
// order-preserving decoder if a rule matches whole objects with equals.
func pyRepr(v any) string {
	var b strings.Builder
	pyReprTo(&b, v, 0)
	return b.String()
}

func pyReprTo(b *strings.Builder, v any, depth int) {
	if depth > maxRawDepth {
		b.WriteString("...")
		return
	}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(", ")
			}
			pyStrRepr(b, k)
			b.WriteString(": ")
			pyReprTo(b, t[k], depth+1)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteString(", ")
			}
			pyReprTo(b, e, depth+1)
		}
		b.WriteByte(']')
	case nil:
		b.WriteString("None")
	case bool:
		b.WriteString(map[bool]string{true: "True", false: "False"}[t])
	case string:
		pyStrRepr(b, t)
	case float64:
		b.WriteString(pyFloat(t))
	}
}

// pyFloat follows Python's repr: JSON integers stay ints, other floats
// use positional notation for decimal exponents -4..15, else e-notation
// with at least two exponent digits.
func pyFloat(f float64) string {
	if f == math.Trunc(f) && math.Abs(f) < 1e16 {
		return strconv.FormatFloat(f, 'f', 0, 64)
	}
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return strconv.FormatFloat(f, 'g', -1, 64)
	}
	if exp := math.Floor(math.Log10(math.Abs(f))); exp >= -4 && exp < 16 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return strconv.FormatFloat(f, 'e', -1, 64)
}

// pyStrRepr writes s quoted the way Python's repr quotes a str.
func pyStrRepr(b *strings.Builder, s string) {
	q := byte('\'')
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		q = '"'
	}
	b.WriteByte(q)
	for _, c := range s {
		switch {
		case c == rune(q) || c == '\\':
			b.WriteByte('\\')
			b.WriteRune(c)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c < 0x80 && (c < ' ' || c == 0x7f), c >= 0x80 && !unicode.IsPrint(c) && c < 0x100:
			fmt.Fprintf(b, `\x%02x`, c)
		case c >= 0x80 && !unicode.IsPrint(c) && c < 0x10000:
			fmt.Fprintf(b, `\u%04x`, c)
		case c >= 0x80 && !unicode.IsPrint(c):
			fmt.Fprintf(b, `\U%08x`, c)
		default:
			b.WriteRune(c)
		}
	}
	b.WriteByte(q)
}
