package rulepack

import (
	"path"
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
	// QueryParent is the last two labels, lowercased, of a name with more
	// than two: upstream's parent() (general/suricata-eve/eve_hunts.py:75-77),
	// with no public-suffix logic (a name under co.uk counts under co.uk).
	"QueryParent": func(r endpoint.Record) []string {
		var out []string
		for _, q := range r.Raw["QueryName"] {
			labels := strings.Split(strings.ToLower(strings.TrimSuffix(q, ".")), ".")
			if len(labels) > 2 {
				out = append(out, labels[len(labels)-2]+"."+labels[len(labels)-1])
			}
		}
		return out
	},
	// IpAddressPlain is the Windows Security IpAddress without the IPv4-mapped
	// prefix ::ffff:, as Kusto's trim_start(@"::ffff:", IpAddress) gives it.
	"IpAddressPlain": func(r endpoint.Record) []string {
		var out []string
		for _, a := range r.Raw["IpAddress"] {
			out = append(out, strings.TrimPrefix(a, "::ffff:"))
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
	// EVE http records get them from http.url (logged raw) and, with
	// dump-all-headers, the logged headers. http.uri is the normalized URI
	// (suricataURI).
	"http.uri": func(r endpoint.Record) []string {
		urls := r.Raw["http.url"]
		var out []string
		for i, u := range urls {
			n, ok := suricataURI(u)
			if out == nil && ok && n == u {
				continue // unchanged so far: the Raw slice serves
			}
			if out == nil {
				out = append(make([]string, 0, len(urls)), urls[:i]...)
			}
			if ok {
				out = append(out, n)
			}
		}
		if out == nil {
			return urls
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
	// Zeek's first sniffed response type (resp_mime_types[0]); a set column
	// is split into several Raw values in order.
	"resp_mime_types[0]": func(r endpoint.Record) []string {
		if v := r.Raw["resp_mime_types"]; len(v) > 0 {
			return v[:1]
		}
		return nil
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
	type header struct {
		name string
		vals []string
	}
	idx := map[string]int{}
	var order []header
	for _, h := range hs {
		if strings.EqualFold(h[0], cookie) {
			continue
		}
		lk := strings.ToLower(h[0])
		i, ok := idx[lk]
		if !ok {
			i, idx[lk] = len(order), len(order)
			order = append(order, header{name: h[0]})
		}
		order[i].vals = append(order[i].vals, strings.TrimSpace(h[1]))
	}
	if len(order) == 0 {
		return nil
	}
	var b strings.Builder
	for _, h := range order {
		b.WriteString(h.name + ": " + strings.Join(h.vals, ", ") + "\r\n")
	}
	return []string{b.String()}
}

// headerNames is http.header_names (8.13.32): each name once (a repeated
// header is one entry, as in the header table Suricata builds), in wire
// order, each after a CRLF, and a closing CRLF CRLF.
func headerNames(hs [][2]string) []string {
	if len(hs) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var b strings.Builder
	for _, h := range hs {
		if lk := strings.ToLower(h[0]); !seen[lk] {
			seen[lk] = true
			b.WriteString("\r\n" + h[0])
		}
	}
	return []string{b.String() + "\r\n\r\n"}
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
