package rulepack

import (
	"path"
	"slices"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// derivedFields are field names a rule may use that no adapter stores;
// each is computed from what the record does hold. compileCond binds one
// only for a rule that names it, and condProg.eval calls it only when Raw
// lacks the field, so other rules pay nothing. The record is passed by
// value: a pointer through this indirect call would move every evaluated
// record to the heap (TestMatchRecordDoesNotAllocate).
var derivedFields = map[string]func(endpoint.Record) []string{
	"TargetDirectory": func(r endpoint.Record) []string { return dirs(r, "TargetFilename") },
	"ImageDirectory":  func(r endpoint.Record) []string { return dirs(r, "Image") },
	// QueryParent drops the first label; no public-suffix logic.
	"QueryParent": func(r endpoint.Record) []string {
		var out []string
		for _, q := range r.Raw["QueryName"] {
			if _, p, ok := strings.Cut(q, "."); ok && p != "" {
				out = append(out, p)
			}
		}
		return out
	},
	// FileOp is the normalized create/modify/delete/open, which Linux and
	// macOS adapters hold only on the record (U31 file deletion).
	"FileOp": func(r endpoint.Record) []string {
		if r.FileOp == "" {
			return nil
		}
		return []string{r.FileOp}
	},
	// Suricata 8.0.8 sticky buffers (rules/http-keywords 8.13) for the
	// native TD_SURI_<sid>_NATIVE rules. pcap records hold most of them;
	// EVE http records get them from http.url and, with dump-all-headers,
	// the logged headers. http.uri normalizes only a leading "//" (8.13.14).
	"http.uri": func(r endpoint.Record) []string {
		urls := r.Raw["http.url"]
		if !slices.ContainsFunc(urls, func(u string) bool { return strings.HasPrefix(u, "//") }) {
			return urls // the common case, without a copy
		}
		out := make([]string, len(urls))
		for i, u := range urls {
			for strings.HasPrefix(u, "//") {
				u = u[1:]
			}
			out[i] = u
		}
		return out
	},
	"http.header":                func(r endpoint.Record) []string { return headerBlock(reqHeaders(r), "Cookie") },
	"http.header_names":          func(r endpoint.Record) []string { return headerNames(reqHeaders(r)) },
	"http.cookie":                func(r endpoint.Record) []string { return headerValue(reqHeaders(r), "Cookie") },
	"http.content_type":          func(r endpoint.Record) []string { return headerValue(reqHeaders(r), "Content-Type") },
	"http.accept":                func(r endpoint.Record) []string { return headerValue(reqHeaders(r), "Accept") },
	"http.accept_lang":           func(r endpoint.Record) []string { return headerValue(reqHeaders(r), "Accept-Language") },
	"http.response_header":       func(r endpoint.Record) []string { return headerBlock(respHeaders(r), "Set-Cookie") },
	"http.response_header_names": func(r endpoint.Record) []string { return headerNames(respHeaders(r)) },
	"http.response_cookie":       func(r endpoint.Record) []string { return headerValue(respHeaders(r), "Set-Cookie") },
	"http.response_content_type": func(r endpoint.Record) []string { return headerValue(respHeaders(r), "Content-Type") },
	"http.server":                func(r endpoint.Record) []string { return headerValue(respHeaders(r), "Server") },
	"http.location": func(r endpoint.Record) []string {
		if v := headerValue(respHeaders(r), "Location"); v != nil {
			return v
		}
		return r.Raw["http.redirect"] // EVE without dump-all-headers
	},
	// dns.query is the name as queried (EVE dns.rrname, or dns.queries[].rrname in version 3).
	"dns.query": func(r endpoint.Record) []string {
		if v := r.Raw["dns.rrname"]; len(v) > 0 {
			return v
		}
		return r.Raw["dns.queries.rrname"]
	},
}

// reqHeaders are the request header lines "Name: value" a record logged:
// cs-headers (EVE with dump-all-headers, pcap) split per line.
func reqHeaders(r endpoint.Record) [][2]string { return headerLines(r.Raw["cs-headers"]) }

// respHeaders: pcap's sc-headers, else EVE's response_headers pairs.
func respHeaders(r endpoint.Record) [][2]string {
	if v := r.Raw["sc-headers"]; len(v) > 0 {
		return headerLines(v)
	}
	names, vals := r.Raw["http.response_headers.name"], r.Raw["http.response_headers.value"]
	if len(names) != len(vals) { // a value lost to the Raw cap would pair names with the wrong values
		return nil
	}
	out := make([][2]string, len(names))
	for i := range names {
		out[i] = [2]string{names[i], vals[i]}
	}
	return out
}

func headerLines(blocks []string) [][2]string {
	var out [][2]string
	for _, b := range blocks {
		for _, l := range strings.Split(b, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSuffix(l, "\r"), ":"); ok {
				out = append(out, [2]string{k, v})
			}
		}
	}
	return out
}

// headerBlock is Suricata's http.header buffer (8.13.30): "Name: value\r\n"
// per header in first-seen order, values trimmed, duplicates joined with
// ", " (8.13.2), and the cookie header left out. It is the buffer the pcap
// reader builds (endpoint headerBuffer).
func headerBlock(hs [][2]string, cookie string) []string {
	if len(hs) == 0 {
		return nil
	}
	var b strings.Builder
	seen := map[string]bool{}
	for i, h := range hs {
		lk := strings.ToLower(h[0])
		if seen[lk] || strings.EqualFold(h[0], cookie) {
			continue
		}
		seen[lk] = true
		var vals []string
		for _, o := range hs[i:] {
			if strings.EqualFold(o[0], h[0]) {
				vals = append(vals, strings.TrimSpace(o[1]))
			}
		}
		b.WriteString(h[0] + ": " + strings.Join(vals, ", ") + "\r\n")
	}
	if b.Len() == 0 {
		return nil
	}
	return []string{b.String()}
}

// headerNames is http.header_names (8.13.32): every name in wire order,
// each after a CRLF, and a closing CRLF CRLF.
func headerNames(hs [][2]string) []string {
	if len(hs) == 0 {
		return nil
	}
	names := make([]string, len(hs))
	for i, h := range hs {
		names[i] = h[0]
	}
	return []string{"\r\n" + strings.Join(names, "\r\n") + "\r\n\r\n"}
}

// headerValue is one header's value (http.cookie, http.accept, ...):
// trimmed, duplicates joined with ", ".
func headerValue(hs [][2]string, name string) []string {
	var vals []string
	for _, h := range hs {
		if strings.EqualFold(strings.TrimSpace(h[0]), name) {
			vals = append(vals, strings.TrimSpace(h[1]))
		}
	}
	if vals == nil {
		return nil
	}
	return []string{strings.Join(vals, ", ")}
}

// dirs is the directory of each value of field: Windows rules for a
// Windows source or a drive-letter or UNC path, else POSIX. A bare name
// has no directory.
func dirs(r endpoint.Record, field string) []string {
	win := contains([]string{"sysmon", "security", "eventlog"}, osSource(r)) // Windows sources less export
	var out []string
	for _, v := range r.Raw[field] {
		if win || (len(v) > 2 && v[1] == ':' && (v[2] == '\\' || v[2] == '/')) || strings.HasPrefix(v, `\\`) {
			i := strings.LastIndexAny(v, `\/`)
			if i < 0 {
				continue
			}
			d := v[:i]
			if i == 0 { // a root-level file: the root itself
				d = v[:1]
			} else if len(d) == 2 && d[1] == ':' {
				d += `\`
			}
			out = append(out, d)
		} else if strings.Contains(v, "/") {
			out = append(out, path.Dir(v))
		}
	}
	return out
}
