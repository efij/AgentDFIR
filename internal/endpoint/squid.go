package endpoint

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Squid access.log, the forward proxy's record of every request it
// handled, in the two stock formats:
//
//	native: 1698228000.123    180 10.0.0.5 TCP_MISS/200 411 GET http://example.com/x - HIER_DIRECT/93.184.216.34 text/html
//	common: 10.0.0.5 - dev [25/Oct/2026:10:00:00 +0000] "CONNECT example.com:443 HTTP/1.1" 200 5120 TCP_TUNNEL:HIER_DIRECT
//
// HTTPS through a proxy is a CONNECT host:port: the host is known, the
// path is not.

var (
	squidNativeRe = regexp.MustCompile(`^\d{9,10}\.\d{3}\s+-?\d+\s+\S+\s+[A-Z_]+/\d{3}\s+\d+\s+[A-Z_]+\s+\S+`)
	// webTailRe reads the combined format's "referer" "user-agent" pair
	// (Squid's combined logformat and web server access logs).
	webTailRe     = regexp.MustCompile(`^\s*"((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"(.*)$`)
	squidCommonRe = regexp.MustCompile(`^(\S+) \S+ (\S+) \[([^\]]+)\] "([A-Z_]+) (\S+)(?: [^"]*)?" (\d{3}) (-|\d+)(?: (\S+))?`)
)

// isSquidCommon accepts a common-format line only when it looks like a
// proxy's (absolute URL, CONNECT, or a Squid result code), not a web
// server's access log.
func isSquidCommon(l string) bool {
	m := squidCommonRe.FindStringSubmatch(l)
	if m == nil {
		return false
	}
	return m[4] == "CONNECT" || strings.Contains(m[5], "://") || strings.Contains(m[8], "TCP_") || strings.Contains(m[8], "HIER_")
}

func loadSquid(path string) (*LoadResult, error) {
	res := &LoadResult{}
	base := baseName(path)
	err := scanLines(path, res, func(line string, n int) {
		if strings.TrimSpace(line) == "" {
			return
		}
		at := fmt.Sprintf("%s:%d", base, n)
		var r Record
		switch {
		case squidNativeRe.MatchString(line):
			f := strings.Fields(line)
			t, ok := parseTime(f[0])
			if !ok {
				res.problem(at + ": unreadable timestamp")
				return
			}
			code, status, _ := strings.Cut(f[3], "/")
			r = Record{Time: t, SourceIP: f[2], Operation: f[5], URL: f[6]}
			if len(f) > 7 && f[7] != "-" {
				r.User = f[7]
			}
			if len(f) > 8 {
				if _, ip, ok := strings.Cut(f[8], "/"); ok && ip != "-" && ip != "" {
					r.DestIP = ip
				}
			}
			r.Failed = squidFailure(code, status)
			alias(&r, "timestamp", f[0])
			alias(&r, "sc-status", status)
			alias(&r, "sc-bytes", f[4])
			alias(&r, "x-squid-result", code)
			if len(f) > 8 {
				alias(&r, "x-squid-hierarchy", f[8])
			}
		case squidCommonRe.MatchString(line):
			m := squidCommonRe.FindStringSubmatch(line)
			t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[3])
			if err != nil {
				res.problem(at + ": unreadable timestamp " + m[3])
				return
			}
			r = Record{Time: t.UTC(), SourceIP: m[1], Operation: m[4], URL: m[5]}
			if m[2] != "-" {
				r.User = m[2]
			}
			code, _, _ := strings.Cut(m[8], ":")
			// combined: "referer" "user-agent" follow the size, then the result code
			if t := webTailRe.FindStringSubmatch(line[len(m[0])-len(m[8]):]); t != nil {
				alias(&r, "cs-referrer", dash(unescapeLog(t[1])))
				alias(&r, "c-useragent", dash(unescapeLog(t[2])))
				code, _, _ = strings.Cut(strings.TrimSpace(t[3]), ":")
			}
			r.Failed = squidFailure(code, m[6])
			alias(&r, "timestamp", m[3])
			alias(&r, "sc-status", m[6])
			alias(&r, "sc-bytes", dash(m[7]))
			alias(&r, "x-squid-result", code)
		default:
			res.problem(at + ": not a Squid access.log line")
			return
		}
		host, port, _ := hostOfURL(r.URL)
		if host == "" || host == "-" {
			res.problem(at + ": request without a host")
			return
		}
		r.Kind, r.DestHost, r.DestPort, r.Source, r.Ref = "network", host, port, "squid", at
		squidRaw(&r, host)
		if r.Operation == "CONNECT" && r.DestPort == 0 {
			r.DestPort = 443
		}
		res.Records = append(res.Records, r)
	})
	return res, err
}

// squidRaw adds the fields both formats share, under the Sigma proxy
// names (c-ip and src_ip are the same client address). Squid logs no
// separate resolved name, so r-dns is not set.
func squidRaw(r *Record, host string) {
	alias(r, "c-ip", r.SourceIP)
	alias(r, "src_ip", r.SourceIP)
	alias(r, "cs-method", r.Operation)
	alias(r, "c-uri", r.URL)
	alias(r, "cs-host", host)
	alias(r, "cs-username", r.User)
}

// dash maps the access-log placeholder "-" to "".
func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// squidFailure: denied requests and HTTP errors are recorded, not dropped.
func squidFailure(code, status string) string {
	if strings.Contains(code, "DENIED") {
		return code
	}
	if s, _ := strconv.Atoi(status); s >= 400 {
		return "HTTP " + status
	}
	return ""
}

// unescapeLog undoes the quoting access logs apply inside "…": Apache's
// \" and \\, and Nginx's \xHH.
func unescapeLog(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch c := s[i+1]; {
			case c == 'x' && i+3 < len(s):
				if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 3
					continue
				}
			case c == '"' || c == '\\':
				b.WriteByte(c)
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
