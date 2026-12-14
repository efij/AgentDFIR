package rulepack

import "strings"

// suricataURI is the http.uri buffer: Suricata 8.0.8's normalized request
// URI, written from the behaviour of its libhtp (rust/htp, read in the
// pinned source tarball; no code copied) with Suricata's default
// configuration: personality IDS with lowercase conversion turned off
// (src/app-layer-htp.c), uri-include-all no, double-decode no,
// query-plusspace-decode no. That gives:
//   - only path, "?query" and "#fragment", also for an absolute-form target
//   - in the path: %XX and %uXXXX decoded (%2f and %5c too), "\" made "/",
//     runs of "/" made one, then RFC 3986 dot segments removed the way
//     libhtp does (a trailing "/" after "/." or "/.." is not kept)
//   - in the query and fragment: %XX and %uXXXX decoded, "+" kept
//   - an invalid or short escape keeps its "%"
//
// Not reproduced: the best-fit table that maps %uXXXX above 0x00FF and
// UTF-8 path characters to one byte (a %u code point gives "?", the
// table's default, and UTF-8 stays as it is).
func suricataURI(raw string) (string, bool) {
	if strings.HasPrefix(raw, "/") && !strings.ContainsAny(raw, `%\`) && !strings.Contains(raw, "//") && !strings.Contains(raw, "/.") {
		return raw, true // nothing to normalize: the usual case, without a copy
	}
	rest := raw
	if !strings.HasPrefix(rest, "/") {
		if i := strings.IndexByte(rest, ':'); i >= 0 { // a scheme: drop it and the authority
			rest = uriAuthority(rest[i+1:])
		}
	}
	var path, query, frag string
	hasQ, hasF := false, false
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		path, rest = rest[:i], rest[i:]
	} else {
		path, rest = rest, ""
	}
	if strings.HasPrefix(rest, "?") {
		hasQ = true
		if j := strings.IndexByte(rest, '#'); j >= 0 {
			query, rest = rest[1:j], rest[j:]
		} else {
			query, rest = rest[1:], ""
		}
	}
	if strings.HasPrefix(rest, "#") {
		hasF, frag = true, rest[1:]
	}
	var b strings.Builder
	if path != "" {
		b.WriteString(removeDots(uriDecode(path, true)))
	}
	if hasQ {
		b.WriteString("?" + uriDecode(query, false))
	}
	if hasF {
		b.WriteString("#" + uriDecode(frag, false))
	}
	return b.String(), b.Len() > 0
}

// uriAuthority skips credentials, host and port after "scheme:".
func uriAuthority(s string) string {
	if strings.HasPrefix(s, "//") && !strings.HasPrefix(s[2:], "/") {
		if i := strings.IndexByte(s[2:], '@'); i >= 0 {
			s = s[2+i+1:]
		}
	}
	h := strings.TrimPrefix(s, "//")
	if strings.HasPrefix(h, "/") {
		return s // no host: the rest is a path
	}
	h = strings.TrimLeft(h, " ")
	n := 0
	if strings.HasPrefix(h, "[") {
		if n = 1 + strings.IndexAny(h[1:], "/?#]"); n == 0 {
			n = len(h)
		}
		if n == 1 {
			return s
		}
		if n < len(h) && h[n] == ']' {
			n++
		}
	} else if n = strings.IndexAny(h, "/?#:"); n < 0 {
		n = len(h)
	}
	if n == 0 {
		return s
	}
	h = h[n:]
	if strings.HasPrefix(h, ":") { // a port needs one character that is not / ? #
		p := strings.TrimLeft(h[1:], " ")
		if m := strings.IndexAny(p, "/?#"); m != 0 && p != "" {
			if m < 0 {
				m = len(p)
			}
			h = p[m:]
		}
	}
	return h
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func hexByte(s string) (byte, bool) {
	hi, ok1 := unhex(s[0])
	lo, ok2 := unhex(s[1])
	return hi<<4 | lo, ok1 && ok2
}

// uriDecode decodes %XX and %uXXXX. For a path it also makes "\" a "/"
// and collapses runs of "/".
func uriDecode(s string, path bool) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+1 < len(s) {
			if s[i+1] == 'u' || s[i+1] == 'U' {
				if i+5 < len(s) {
					if hi, ok := hexByte(s[i+2 : i+4]); ok {
						if lo, ok := hexByte(s[i+4 : i+6]); ok {
							c = lo
							if hi != 0 {
								c = '?' // best-fit table not reproduced
							}
							i += 5
						}
					}
				}
			} else if i+2 < len(s) {
				if v, ok := hexByte(s[i+1 : i+3]); ok {
					c = v
					i += 2
				}
			}
		}
		if path {
			if c == '\\' {
				c = '/'
			}
			if c == '/' && len(out) > 0 && out[len(out)-1] == '/' {
				continue
			}
		}
		out = append(out, c)
	}
	return string(out)
}

// removeDots removes "." and ".." segments as libhtp does: "./" and "../"
// at the start go, "/./" is "/", "/../" drops the segment before it, and a
// path ending in "/." or "/.." (or a "/" right after one) ends without "/".
func removeDots(p string) string {
	out := make([]byte, 0, len(p))
	back := func() { // drop the last segment and its slash
		for len(out) > 0 && out[len(out)-1] != '/' {
			out = out[:len(out)-1]
		}
		if len(out) > 0 {
			out = out[:len(out)-1]
		}
	}
	const (
		start = iota
		dot
		dotdot
		slash
		slashDot
		slashDotDot
		afterDots // a "/" ended "/./" or "/../"
		regular
	)
	st := start
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch st {
		case start:
			switch c {
			case '.':
				st = dot
			case '/':
				st = slash
			default:
				out, st = append(out, c), regular
			}
		case dot:
			switch c {
			case '.':
				st = dotdot
			case '/':
				st = start
			default:
				out, st = append(out, '.', c), regular
			}
		case dotdot:
			if c == '/' {
				st = start
			} else {
				out, st = append(out, '.', '.', c), regular
			}
		case slash, afterDots:
			if c == '.' {
				st = slashDot
			} else {
				out, st = append(out, '/', c), regular
			}
		case slashDot:
			switch c {
			case '/':
				st = afterDots
			case '.':
				st = slashDotDot
			default:
				out, st = append(out, '/', '.', c), regular
			}
		case slashDotDot:
			if c == '/' {
				back()
				st = afterDots
			} else {
				out, st = append(out, '/', '.', '.', c), regular
			}
		case regular:
			if c == '/' {
				st = slash
			} else {
				out = append(out, c)
			}
		}
	}
	switch st {
	case slash:
		out = append(out, '/')
	case slashDotDot:
		back()
	}
	return string(out)
}
