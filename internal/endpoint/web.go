package endpoint

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Web server access logs and structured proxy/WAF records.
//
// webaccess reads Apache and Nginx access logs in the common and combined
// formats, and the vhost variant with "host[:port] " in front (Apache
// vhost_combined):
//
//	10.0.0.5 - dev [25/Oct/2026:10:00:00 +0000] "GET /a?b=1 HTTP/1.1" 200 512 "https://ref/" "curl/8.7.1"
//	www.example.test:443 10.0.0.5 - - [25/Oct/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "curl/8.7.1"
//
// proxy-json reads JSON records from a proxy or WAF export: the W3C/Sigma
// proxy names as keys, or the common alternatives in proxyAliases. Both
// see only the requests that reached them, and only metadata: an HTTPS
// body or header the log does not write is not visible.
//
// iis-w3c reads IIS logs in the W3C extended format: "#Fields:" names the
// space-separated columns (a later "#Fields:" line redefines them), "-" is
// an empty value, and IIS writes a space inside a value as "+". date and
// time are UTC by the format's definition, whatever the server's zone.
// Columns get the webaccess names, so the webserver rules read both.

const (
	FormatWebAccess Format = "webaccess"
	FormatProxyJSON Format = "proxy-json"
	FormatIIS       Format = "iis-w3c"
)

var webAccessRe = regexp.MustCompile(`^(?:(\S+?)(?::(\d+))? )?(\S+) (\S+) (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\S+)(.*)$`)

func init() {
	for _, s := range []string{"webaccess", "proxy-json", "iis-w3c"} {
		sightingSources[s] = true
	}
}

func loadWebAccess(path string) (*LoadResult, error) {
	res := &LoadResult{}
	base := baseName(path)
	err := scanLines(path, res, func(line string, n int) {
		if strings.TrimSpace(line) == "" {
			return
		}
		at := fmt.Sprintf("%s:%d", base, n)
		m := webAccessRe.FindStringSubmatch(line)
		if m == nil {
			res.problem(at + ": not a common/combined access-log line")
			return
		}
		t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[6])
		if err != nil {
			res.problem(at + ": unreadable timestamp " + m[6])
			return
		}
		r := Record{Time: t.UTC(), Kind: "network", Source: "webaccess", Ref: at, SourceIP: m[3], User: dash(m[5])}
		alias(&r, "timestamp", m[6])
		alias(&r, "c-ip", m[3])
		alias(&r, "cs-username", r.User)
		if m[1] != "" {
			r.DestHost = strings.ToLower(m[1])
			r.DestPort, _ = strconv.Atoi(m[2])
			alias(&r, "cs-host", m[1])
			alias(&r, "s-port", m[2])
		}
		req := unescapeLog(m[7])
		if parts := strings.Split(req, " "); len(parts) == 3 {
			r.Operation, r.URL = parts[0], parts[1]
			stem, query, hasQ := strings.Cut(parts[1], "?")
			alias(&r, "cs-method", parts[0])
			alias(&r, "cs-uri", parts[1])
			alias(&r, "cs-uri-stem", stem)
			if hasQ {
				alias(&r, "cs-uri-query", query)
			}
			alias(&r, "cs-version", parts[2])
		} else {
			alias(&r, "request", req) // a probe or TLS bytes on a plain port: kept as written
		}
		alias(&r, "sc-status", m[8])
		alias(&r, "sc-bytes", dash(m[9]))
		if s, _ := strconv.Atoi(m[8]); s >= 400 {
			r.Failed = "HTTP " + m[8]
		}
		if tl := webTailRe.FindStringSubmatch(m[10]); tl != nil {
			alias(&r, "cs-referer", dash(unescapeLog(tl[1])))
			alias(&r, "cs-user-agent", dash(unescapeLog(tl[2])))
		}
		res.Records = append(res.Records, r)
	})
	return res, err
}

// iisNames maps the IIS column names that differ from the webaccess ones.
var iisNames = map[string]string{"cs(User-Agent)": "cs-user-agent", "cs(Referer)": "cs-referer"}

func loadIIS(path string) (*LoadResult, error) {
	res := &LoadResult{}
	base := baseName(path)
	var fields []string
	err := scanLines(path, res, func(line string, n int) {
		at := fmt.Sprintf("%s:%d", base, n)
		if strings.HasPrefix(line, "#") {
			if f, ok := strings.CutPrefix(line, "#Fields:"); ok {
				fields = strings.Fields(f)
			}
			return
		}
		vals := strings.Fields(line)
		if len(vals) == 0 {
			return
		}
		if len(vals) != len(fields) {
			res.problem(fmt.Sprintf("%s: %d values for %d #Fields columns", at, len(vals), len(fields)))
			return
		}
		get := map[string]string{}
		r := Record{Kind: "network", Source: "iis-w3c", Ref: at}
		for i, k := range fields {
			v := dash(vals[i])
			get[k] = v
			alias(&r, k, v)
			if name, ok := iisNames[k]; ok {
				if k == "cs(User-Agent)" {
					v = strings.ReplaceAll(v, "+", " ")
				}
				alias(&r, name, v)
			}
		}
		t, err := time.Parse("2006-01-02 15:04:05", get["date"]+" "+get["time"])
		if err != nil {
			res.problem(at + ": unreadable date/time")
			return
		}
		r.Time, r.SourceIP, r.User, r.Operation = t, get["c-ip"], get["cs-username"], get["cs-method"]
		r.DestHost = strings.ToLower(get["cs-host"])
		r.DestPort, _ = strconv.Atoi(get["s-port"])
		r.URL = get["cs-uri-stem"]
		if q := get["cs-uri-query"]; q != "" {
			r.URL += "?" + q
		}
		alias(&r, "cs-uri", r.URL)
		if s, _ := strconv.Atoi(get["sc-status"]); s >= 400 {
			r.Failed = "HTTP " + get["sc-status"]
		}
		res.Records = append(res.Records, r)
	})
	return res, err
}

// httpAlias gives a network sensor's http record (Zeek http.log, Suricata
// EVE http) the webserver and proxy field names, since the sensor cannot
// tell inbound from outbound.
func httpAlias(r *Record, host, uri, method, ua, referrer, status string) {
	alias(r, "cs-host", host)
	alias(r, "cs-method", method)
	alias(r, "cs-uri", uri)
	stem, query, _ := strings.Cut(uri, "?")
	alias(r, "cs-uri-stem", stem)
	alias(r, "cs-uri-query", query)
	alias(r, "cs-user-agent", ua)
	alias(r, "cs-referer", referrer)
	alias(r, "sc-status", status)
	alias(r, "c-useragent", ua)
	alias(r, "cs-referrer", referrer)
	if host != "" && strings.HasPrefix(uri, "/") {
		uri = "http://" + host + uri
	}
	alias(r, "c-uri", uri)
}

// proxyAliases: the Sigma proxy name and the JSON keys accepted for it
// when the record does not use the Sigma name itself, in order.
var proxyAliases = []struct {
	name string
	keys []string
}{
	{"c-uri", []string{"url", "url.full", "url.original", "request.url", "request_url", "http.url"}},
	{"cs-host", []string{"host", "hostname", "url.domain", "http.host", "request.host", "destination.domain"}},
	{"cs-method", []string{"method", "http.method", "http.request.method", "request.method"}},
	{"c-useragent", []string{"user_agent", "useragent", "user_agent.original", "http.user_agent", "http_user_agent"}},
	{"sc-status", []string{"status", "status_code", "http.status_code", "http.response.status_code", "response.status"}},
	{"c-ip", []string{"client_ip", "clientip", "src_ip", "source.ip", "client.ip"}},
	{"cs-referrer", []string{"referer", "referrer", "http.referer", "http.request.referrer"}},
	{"cs-username", []string{"username", "user", "user.name"}},
}

// proxyTimeKeys: the proxy names first, then the generic loader's time
// aliases, which read these lines before proxy-json existed (v5.5.0).
var proxyTimeKeys = append([]string{"@timestamp", "timestamp", "time", "datetime", "event_time", "ts"}, aliases["time"]...)

func loadProxyJSON(path string) (*LoadResult, error) {
	res := &LoadResult{}
	err := forEachJSONDoc(path, res, nil, func(doc map[string]any, ref string) {
		flat := flatten(doc)
		var r Record
		get := map[string]string{}
		for _, a := range proxyAliases {
			v := flat[a.name]
			for _, k := range a.keys {
				if v != "" {
					break
				}
				v = flat[k]
			}
			get[a.name] = v
			if flat[a.name] == "" {
				alias(&r, a.name, v) // the source's own key stays in Raw too
			}
		}
		ts := ""
		for _, k := range proxyTimeKeys {
			if ts = flat[k]; ts != "" {
				break
			}
		}
		t, ok := parseTime(ts)
		if !ok {
			res.problem(ref + ": no recognizable timestamp")
			return
		}
		host, port, _ := hostOfURL(get["c-uri"])
		if h := get["cs-host"]; h != "" {
			host, port, _ = hostOfURL(h)
		}
		if host == "" {
			res.problem(ref + ": proxy record without a host or URL")
			return
		}
		if get["cs-host"] == "" {
			alias(&r, "cs-host", host) // the host part of c-uri, as squid does
		}
		r.Time, r.Kind, r.Source, r.Ref = t, "network", "proxy-json", ref
		r.URL, r.DestHost, r.DestPort, r.Operation = get["c-uri"], host, port, get["cs-method"]
		r.SourceIP, r.User = get["c-ip"], get["cs-username"]
		if s, _ := strconv.Atoi(get["sc-status"]); s >= 400 {
			r.Failed = "HTTP " + get["sc-status"]
		}
		switch a := strings.ToLower(firstNonEmpty(flat["action"], flat["waf.action"])); a {
		case "block", "blocked", "deny", "denied", "drop", "reject":
			r.Failed = "action " + a
		}
		rawJSON(&r, "", doc)
		res.Records = append(res.Records, r)
	})
	return res, err
}
