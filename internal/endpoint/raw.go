package endpoint

import (
	"sort"
	"strconv"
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
// key, keys visited in sorted order so the caps cut deterministically.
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
