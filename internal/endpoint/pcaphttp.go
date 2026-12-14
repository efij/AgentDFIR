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
// A message still incomplete past pcapMaxMessage is read the same way and
// ends parsing of that direction. An incomplete message is parsed again
// only when h.retry bytes are there (its Content-Length, or 1/8 more), so
// tiny segments cannot make the work quadratic.
func (a *pcapAsm) parseHTTP(s *tcpStream, dir int, final bool) {
	h := &s.half[dir]
	for len(h.data) > 0 && !h.stop {
		cut := final || len(h.data) > pcapMaxMessage
		if !cut && len(h.data) < h.retry {
			break
		}
		if dir == 1 && !final && len(s.half[0].data) > 0 {
			s.half[0].retry = 0 // pair with every request already complete
			if a.parseHTTP(s, 0, false); h.stop || len(h.data) == 0 {
				break // the stream was evicted meanwhile
			}
		}
		a.httpParses++
		m, used, partial := a.readHTTP(h, dir, s, cut)
		if used < 0 {
			a.notes["HTTP stream directions with unparsable data (rest of that direction not parsed)"]++
			h.stop = true
			break
		}
		if cut && !final && (m == nil || partial) {
			a.capHit("message")
			h.stop = true
		}
		if m == nil {
			break
		}
		if h.data = h.data[used:]; len(h.data) == 0 {
			h.data = nil
		}
		h.start, h.startPkt, h.retry, h.scan = a.ts, a.pkt, 0, 0
		if dir == 0 {
			s.pending = append(s.pending, m)
			if len(s.pending) > pcapMaxPending {
				a.emitHTTP(s, s.pending[0], nil)
				s.pending = s.pending[1:]
			}
			continue
		}
		switch code, _ := strconv.Atoi(m.status); {
		case code == 101: // protocol switch: the rest is not HTTP
			s.half[0].stop, s.half[1].stop = true, true
		case code >= 100 && code < 200:
			continue
		}
		var req *httpMsg
		if len(s.pending) > 0 {
			req, s.pending = s.pending[0], s.pending[1:]
		}
		a.emitHTTP(s, req, m)
	}
	if h.stop {
		h.data = nil
	}
	a.account(s)
}

// readHTTP parses one message at the start of h.data with net/http. It
// returns nil while the message is incomplete (unless cut), used < 0 for
// data that is not HTTP/1.x, and partial for a message read only as far
// as the data goes.
func (a *pcapAsm) readHTTP(h *tcpHalf, dir int, s *tcpStream, cut bool) (m *httpMsg, used int, partial bool) {
	data := h.data
	h.scan = min(h.scan, len(data))
	end := bytes.Index(data[h.scan:], []byte("\r\n\r\n"))
	if end < 0 {
		h.scan = max(0, len(data)-3)
		if cut {
			a.notes["HTTP messages cut inside their headers (not read)"]++
		}
		return nil, 0, true
	}
	end += h.scan
	grow := len(data) + len(data)/8 + 1
	rd := bytes.NewReader(data)
	br := bufio.NewReader(rd)
	m = &httpMsg{pkt: h.startPkt, time: h.start}
	var body io.ReadCloser
	var gz bool
	clen := int64(-1)
	if dir == 0 {
		req, err := http.ReadRequest(br)
		if err != nil {
			return nil, -1, false
		}
		m.method, m.target, m.proto, body = req.Method, req.RequestURI, req.Proto, req.Body
		gz = strings.EqualFold(req.Header.Get("Content-Encoding"), "gzip")
		if len(req.TransferEncoding) == 0 {
			clen = req.ContentLength
		}
	} else {
		method := "GET"
		if len(s.pending) > 0 {
			method = s.pending[0].method
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: method})
		if err != nil {
			return nil, -1, false
		}
		m.proto, m.status, body = resp.Proto, strconv.Itoa(resp.StatusCode), resp.Body
		gz = strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip")
		if len(resp.TransferEncoding) == 0 {
			clen = resp.ContentLength
		}
		if resp.Body != http.NoBody && resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 {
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
				if need := int64(end) + 4 + clen; need <= pcapMaxMessage {
					h.retry = int(need)
				}
			}
			return nil, 0, true
		}
		partial = true
		a.notes["HTTP messages cut at the end of their stream or at pcapMaxMessage"]++
	}
	for _, l := range strings.Split(string(data[:end]), "\r\n")[1:] {
		m.lines = append(m.lines, strings.TrimRight(l, " \t"))
		if k, _, ok := strings.Cut(l, ":"); ok {
			m.names = append(m.names, k)
		}
	}
	m.body = raw
	if gz && len(raw) > 0 {
		m.body = nil
		if zr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
			m.body, _ = io.ReadAll(io.LimitReader(zr, pcapMaxBody+1)) // a bomb stops at the cap
		}
	}
	if len(m.body) > pcapMaxBody {
		m.body, m.bodyCapped = m.body[:pcapMaxBody], true
		a.capHit("body")
	}
	m.bodyCapped = m.bodyCapped || err != nil
	m.size = end + len(m.body)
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

func printable(b []byte) string {
	out := []byte(string(b))
	for i, c := range out {
		if (c < 0x20 || c > 0x7e) && c != '\t' && c != '\r' && c != '\n' {
			out[i] = '.'
		}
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
	uri := req.target
	for strings.HasPrefix(uri, "//") {
		uri = uri[1:]
	}
	for _, f := range [][2]string{{"http.hostname", host}, {"http.url", req.target}, {"http.uri", uri},
		{"http.http_method", req.method}, {"http.http_user_agent", req.get("User-Agent")},
		{"http.http_refer", req.get("Referer")}, {"http.protocol", req.proto}, {"http.cookie", req.get("Cookie")},
		{"http.content_type", req.get("Content-Type")}} {
		alias(&r, f[0], f[1])
	}
	if len(req.names) > 0 {
		alias(&r, "http.header", headerBuffer(req, "Cookie"))
		alias(&r, "http.header_names", "\r\n"+strings.Join(req.names, "\r\n")+"\r\n\r\n")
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
			alias(&r, "http.response_header_names", "\r\n"+strings.Join(resp.names, "\r\n")+"\r\n\r\n")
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
