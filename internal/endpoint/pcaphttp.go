package endpoint

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// httpMsg is one parsed HTTP request or response.
type httpMsg struct {
	pkt        int
	time       time.Time
	method     string
	target     string
	proto      string
	status     string
	lines      []string // "Name: value" as sent, in order
	names      []string
	body       []byte
	bodyCapped bool
	size       int // header and body bytes held, counted in pcapMaxBuffered while pending
}

func (m *httpMsg) get(name string) string {
	var vals []string
	for _, l := range m.lines {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			vals = append(vals, strings.TrimSpace(v))
		}
	}
	return strings.Join(vals, ", ")
}

// parseHTTP reads every complete message from one direction. With final
// set (the stream ended), an incomplete message is read as far as it goes.
// A message still incomplete past pcapMaxMessage is read the same way;
// the rest of its body is then dropped unbuffered (skipBody) when its
// length is known, else parsing of that direction ends. An incomplete
// message is parsed again only when h.retry bytes are there (its
// Content-Length, or 1/8 more), so tiny segments cannot make the work
// quadratic.
func (a *pcapAsm) parseHTTP(s *tcpStream, dir int, final bool) {
	h := &s.half[dir]
	for len(h.data) > 0 && !h.stop {
		if h.skip {
			done, bad := h.skipBody()
			if len(h.data) == 0 {
				h.data = nil // do not pin the large buffer the body was cut from
			}
			if bad {
				a.notes["HTTP chunked bodies with bad chunk framing (rest of that direction not parsed)"]++
				h.stop = true
			}
			if !done {
				break
			}
			h.skip, h.start, h.startPkt = false, a.ts, a.pkt
			continue
		}
		cut := final || len(h.data) > pcapMaxMessage
		if !cut && len(h.data) < h.retry {
			break
		}
		m, used, partial := a.readHTTP(h, dir, s, cut)
		if used < 0 {
			a.notes["HTTP stream directions with unparsable data (rest of that direction not parsed)"]++
			h.stop = true
			break
		}
		if cut && !final && (m == nil || partial) {
			if h.skip {
				a.notes["HTTP bodies past pcapMaxMessage skipped unread (parsing goes on after them)"]++
			} else {
				a.capHit("message")
				h.stop = true
			}
		}
		if m == nil {
			break
		}
		if h.data = h.data[used:]; len(h.data) == 0 {
			h.data = nil
		}
		h.start, h.startPkt, h.retry, h.scan = a.ts, a.pkt, 0, 0
		if dir == 1 {
			switch code, _ := strconv.Atoi(m.status); {
			case code == 101: // protocol switch: the rest is not HTTP
				s.half[0].stop, s.half[1].stop = true, true
			case code >= 100 && code < 200:
				continue
			}
		}
		a.pairHTTP(s, dir, m)
	}
	if h.stop {
		h.data = nil
	}
	a.account(s)
}

// pairHTTP emits m (a request, dir 0, or a response) with the oldest
// message of the other direction waiting for it, or queues it. A response
// waits only while the client holds part of a request: responses come in
// request order, so it answers that request. Past pcapMaxPending the
// oldest waiting message is emitted alone, and the next message of the
// other direction (its partner) is emitted alone too.
func (a *pcapAsm) pairHTTP(s *tcpStream, dir int, m *httpMsg) {
	pair := func(x, y *httpMsg) {
		if dir == 1 {
			x, y = y, x
		}
		a.emitHTTP(s, x, y)
	}
	switch other := s.wait[1-dir]; {
	case s.alone[dir] > 0:
		s.alone[dir]--
		pair(m, nil)
	case len(other) > 0:
		s.wait[1-dir] = other[1:]
		pair(m, other[0])
	case dir == 1 && len(s.half[0].data) == 0:
		pair(m, nil)
	default:
		s.wait[dir] = append(s.wait[dir], m)
		if len(s.wait[dir]) > pcapMaxPending {
			a.notes["HTTP messages emitted without their request or response past pcapMaxPending waiting (the partner is emitted alone too)"]++
			old := s.wait[dir][0]
			s.wait[dir] = s.wait[dir][1:]
			s.alone[1-dir]++
			pair(old, nil)
		}
	}
}

// skipBody drops the rest of a body past pcapMaxMessage as it arrives:
// skipLeft bytes, then for a chunked body chunk by chunk (chunk: 1 size
// line, 2 the line end after chunk data, 3 trailer lines). Only a partial
// line of at most 1 KiB stays buffered. done means the body ended.
func (h *tcpHalf) skipBody() (done, bad bool) {
	for {
		n := len(h.data)
		if h.skipLeft < int64(n) {
			n = int(h.skipLeft)
		}
		h.data, h.skipLeft = h.data[n:], h.skipLeft-int64(n)
		if h.skipLeft > 0 || h.chunk == 0 {
			return h.skipLeft == 0, false
		}
		i := bytes.IndexByte(h.data, '\n')
		if i < 0 {
			if len(h.data) > 1<<10 {
				return false, true
			}
			h.data = append([]byte(nil), h.data...) // let the large buffer go
			return false, false
		}
		line := strings.TrimSpace(string(h.data[:i]))
		h.data = h.data[i+1:]
		switch h.chunk {
		case 2:
			if line != "" {
				return false, true
			}
			h.chunk = 1
		case 3:
			if line == "" {
				h.chunk = 0
				return true, false
			}
		default:
			size, _, _ := strings.Cut(line, ";")
			v, err := strconv.ParseUint(strings.TrimSpace(size), 16, 62)
			if err != nil {
				return false, true
			}
			h.skipLeft, h.chunk = int64(v), 2
			if v == 0 {
				h.chunk = 3
			}
		}
	}
}

// headerEnd returns the length of the header block at the start of data,
// its blank line included, searching from i; lines may end in CRLF or a
// bare LF as net/http allows. It returns -1 while the block is incomplete.
func headerEnd(data []byte, i int) int {
	for {
		j := bytes.IndexByte(data[i:], '\n')
		if j < 0 {
			return -1
		}
		i += j + 1
		switch {
		case i < len(data) && data[i] == '\n':
			return i + 1
		case i+1 < len(data) && data[i] == '\r' && data[i+1] == '\n':
			return i + 2
		}
	}
}

// readHTTP parses one message at the start of h.data with net/http. It
// returns nil while the message is incomplete (unless cut), used < 0 for
// data that is not HTTP/1.x, and partial for a message read only as far
// as the data goes.
func (a *pcapAsm) readHTTP(h *tcpHalf, dir int, s *tcpStream, cut bool) (m *httpMsg, used int, partial bool) {
	data := h.data
	h.scan = min(h.scan, len(data))
	end := headerEnd(data, h.scan)
	if end < 0 {
		h.scan = max(0, len(data)-2)
		if cut {
			a.notes["HTTP messages cut inside their headers (not read)"]++
		}
		return nil, 0, true
	}
	a.httpParses++
	grow := len(data) + len(data)/8 + 1
	rd := bytes.NewReader(data)
	br := bufio.NewReader(rd)
	m = &httpMsg{pkt: h.startPkt, time: h.start}
	var body io.ReadCloser
	var gz, chunked bool
	clen := int64(-1)
	if dir == 0 {
		req, err := http.ReadRequest(br)
		if err != nil {
			return nil, -1, false
		}
		m.method, m.target, m.proto, body = req.Method, req.RequestURI, req.Proto, req.Body
		gz = strings.EqualFold(req.Header.Get("Content-Encoding"), "gzip")
		chunked = len(req.TransferEncoding) > 0
		if !chunked {
			clen = req.ContentLength
		}
	} else {
		method := "GET"
		if w := s.wait[0]; len(w) > 0 {
			method = w[0].method
		} else if c := s.half[0].data; len(c) > 0 { // the request still arriving
			method, _, _ = strings.Cut(string(c[:min(len(c), 16)]), " ")
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: method})
		if err != nil {
			return nil, -1, false
		}
		m.proto, m.status, body = resp.Proto, strconv.Itoa(resp.StatusCode), resp.Body
		gz = strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip")
		chunked = len(resp.TransferEncoding) > 0
		if !chunked {
			clen = resp.ContentLength
		}
		if resp.Body != http.NoBody && resp.ContentLength < 0 && !chunked {
			if !cut {
				h.retry = grow
				return nil, 0, true // the body runs to the end of the stream
			}
			partial = true
		}
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		if !cut {
			h.retry = grow
			if clen >= 0 {
				h.retry = pcapMaxMessage + 1
				if need := int64(end) + clen; need <= pcapMaxMessage {
					h.retry = int(need)
				}
			}
			return nil, 0, true
		}
		partial = true
		a.notes["HTTP messages cut at the end of their stream or at pcapMaxMessage"]++
		if len(data) > pcapMaxMessage && (chunked || clen >= 0) {
			// drop the rest of the body from its start: used is the header block
			h.skip, h.skipLeft, h.chunk = true, clen, 0
			if chunked {
				h.skipLeft, h.chunk = 0, 1
			}
		}
	}
	for _, l := range strings.Split(strings.TrimRight(string(data[:end]), "\r\n"), "\n")[1:] {
		l = strings.TrimRight(l, " \t\r")
		m.lines = append(m.lines, l)
		if k, _, ok := strings.Cut(l, ":"); ok {
			m.names = append(m.names, k)
		}
	}
	m.body = raw
	if gz && len(raw) > 0 {
		zr, zerr := gzip.NewReader(bytes.NewReader(raw))
		m.body = nil
		if zerr == nil {
			m.body, zerr = io.ReadAll(io.LimitReader(zr, pcapMaxBody+1)) // a bomb stops at the cap
		}
		if zerr != nil {
			m.bodyCapped = true // no favicon hash over what did decode
			if err == nil {
				a.notes["HTTP gzip bodies that did not decode (kept as far as they went)"]++
			}
		}
	}
	if len(m.body) > pcapMaxBody {
		m.body, m.bodyCapped = m.body[:pcapMaxBody], true
		a.capHit("body")
	}
	m.bodyCapped = m.bodyCapped || err != nil
	m.size = end + len(m.body)
	if h.skip {
		return m, end, partial
	}
	return m, len(data) - br.Buffered() - rd.Len(), partial
}

// headerBuffer builds Suricata's http.header: lines "Name: value\r\n"
// without the cookie header, duplicate names joined with ", ".
func headerBuffer(m *httpMsg, cookie string) string {
	var order []string
	vals := map[string][]string{}
	names := map[string]string{}
	for _, l := range m.lines {
		k, v, ok := strings.Cut(l, ":")
		if !ok || strings.EqualFold(k, cookie) {
			continue
		}
		lk := strings.ToLower(k)
		if _, seen := vals[lk]; !seen {
			order, names[lk] = append(order, lk), k
		}
		vals[lk] = append(vals[lk], strings.TrimSpace(v))
	}
	var b strings.Builder
	for _, lk := range order {
		b.WriteString(names[lk] + ": " + strings.Join(vals[lk], ", ") + "\r\n")
	}
	return b.String()
}

// headerNames is Suricata's http.header_names: each name once (the first
// spelling, as in Suricata's header table), in wire order, each after a
// CRLF, then a closing CRLF CRLF.
func headerNames(names []string) string {
	var b strings.Builder
	seen := map[string]bool{}
	for _, n := range names {
		if lk := strings.ToLower(n); !seen[lk] {
			seen[lk] = true
			b.WriteString("\r\n" + n)
		}
	}
	return b.String() + "\r\n\r\n"
}

// printable keeps printable ASCII, tab, CR, LF and printable UTF-8 text
// (unicode.IsGraphic: a page in any script); every byte of anything else
// (controls, invalid UTF-8, format characters such as bidi overrides and
// zero-width spaces) becomes ".".
func printable(b []byte) string {
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r == '\t' || r == '\r' || r == '\n' || (r >= 0x20 && r < 0x7f) || (r >= 0x80 && r != utf8.RuneError && unicode.IsGraphic(r)) {
			out = append(out, b[:n]...)
		} else {
			out = append(out, "...."[:n]...)
		}
		b = b[n:]
	}
	return string(out)
}

// setRawCut stores v under key cut to the record's remaining Raw budget.
func setRawCut(r *Record, key, v string) {
	if room := MaxRawBytes - r.rawBytes - len(key); len(v) > room {
		r.RawTruncated++
		if room <= 0 {
			return
		}
		v = v[:room]
	}
	alias(r, key, v)
}

var imageExt = []string{".ico", ".png", ".svg", ".gif", ".jpg", ".jpeg"}

// emitHTTP emits one transaction; req or resp may be missing.
func (a *pcapAsm) emitHTTP(s *tcpStream, req, resp *httpMsg) {
	m := req
	if m == nil {
		m = resp
	}
	r := a.streamRecord(s, m.pkt, m.time)
	if req == nil {
		req = &httpMsg{}
	}
	host := req.get("Host")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	r.URL, r.Operation = req.target, req.method
	r.DestHost = strings.ToLower(firstNonEmpty(host, r.DestIP))
	status := ""
	if resp != nil {
		status = resp.status
		if code, _ := strconv.Atoi(status); code >= 400 {
			r.Failed = "HTTP " + status
		}
	}
	httpAlias(&r, host, req.target, req.method, req.get("User-Agent"), req.get("Referer"), status)
	alias(&r, "cs-headers", strings.Join(req.lines, "\n"))
	// http.uri is not set here: rulepack derives Suricata's normalized URI
	// from http.url, as for EVE records.
	for _, f := range [][2]string{{"http.hostname", host}, {"http.url", req.target},
		{"http.http_method", req.method}, {"http.http_user_agent", req.get("User-Agent")},
		{"http.http_refer", req.get("Referer")}, {"http.protocol", req.proto}, {"http.cookie", req.get("Cookie")},
		{"http.content_type", req.get("Content-Type")}} {
		alias(&r, f[0], f[1])
	}
	if len(req.names) > 0 {
		alias(&r, "http.header", headerBuffer(req, "Cookie"))
		alias(&r, "http.header_names", headerNames(req.names))
	}
	if resp != nil {
		alias(&r, "sc-headers", strings.Join(resp.lines, "\n"))
		ct := resp.get("Content-Type")
		for _, f := range [][2]string{{"http.status", status}, {"http.http_content_type", ct}, {"http.response_content_type", ct},
			{"http.response_cookie", resp.get("Set-Cookie")}} {
			alias(&r, f[0], f[1])
		}
		if len(resp.names) > 0 {
			alias(&r, "http.response_header", headerBuffer(resp, "Set-Cookie"))
			alias(&r, "http.response_header_names", headerNames(resp.names))
		}
		stem, _, _ := strings.Cut(strings.ToLower(req.target), "?")
		img := strings.HasPrefix(strings.ToLower(ct), "image/")
		for _, x := range imageExt {
			img = img || strings.HasSuffix(stem, x)
		}
		if img && len(resp.body) > 0 && !resp.bodyCapped {
			alias(&r, "http.favicon_mmh3", strconv.Itoa(int(faviconHash(resp.body))))
		}
	}
	r.SetRaw("app_proto", "http")
	a.tcpFields(&r, s)
	setRawCut(&r, "http.http_request_body", printable(req.body))
	if resp != nil {
		setRawCut(&r, "http.http_response_body", printable(resp.body))
	}
	a.emit(r)
}
