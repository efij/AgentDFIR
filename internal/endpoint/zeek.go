package endpoint

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Zeek network-monitor logs, as TSV (with the #separator/#fields header)
// or as JSON lines (LogAscii::use_json): dns.log (client, query, answers),
// http.log (host, URI) and ssl.log (TLS SNI server_name), and, with the
// field names of the Zeek 9.0 log reference:
//
//	conn.log     → zeek-conn, kind network, Operation proto
//	notice.log   → zeek-notice, kind external-alert, Operation note
//	kerberos.log → zeek-kerberos, kind auth: Operation request_type,
//	               User client, Resource service, Failed error_msg
//	x509.log     → zeek-x509, kind network, Operation X509
//	files.log    → zeek-files, kind file, Operation source (no FilePath:
//	               filename is the name the protocol carried, not a path)
//	ssh.log      → zeek-ssh, kind network, Operation SSH
//
// Every column stays in Raw under its Zeek name. Other Zeek logs are
// reported as unsupported rather than guessed at.

func loadZeek(path string) (*LoadResult, error) {
	res := &LoadResult{}
	base := baseName(path)
	sep := "\t"
	unset, empty := "-", "(empty)"
	var fields, types []string
	setSep := ","
	logPath := ""
	unsupported := false
	err := scanLines(path, res, func(line string, n int) {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			return
		}
		at := fmt.Sprintf("%s:%d", base, n)
		if strings.HasPrefix(line, "{") {
			var doc map[string]any
			if err := json.Unmarshal([]byte(line), &doc); err != nil {
				res.problem(fmt.Sprintf("line %d: %v", n, err))
				return
			}
			flat := map[string]string{}
			for k, v := range doc {
				if l, ok := v.([]any); ok {
					var parts []string
					for _, x := range l {
						parts = append(parts, anyStr(x))
					}
					flat[k] = strings.Join(parts, ",")
				} else {
					flat[k] = anyStr(v)
				}
			}
			p := logPath
			if p == "" {
				p = zeekPathOf(flat)
			}
			n0 := len(res.Records)
			zeekRecord(res, p, flat, at)
			if len(res.Records) > n0 {
				r := &res.Records[n0]
				zeekAlias(r, flat)
				rawJSON(r, "", doc)
			}
			return
		}
		if strings.HasPrefix(line, "#") {
			key, val, _ := strings.Cut(line[1:], sep)
			if key == "separator" || strings.HasPrefix(line, "#separator ") {
				v := strings.TrimSpace(strings.TrimPrefix(line, "#separator"))
				if s, err := strconv.Unquote(`"` + v + `"`); err == nil && s != "" {
					sep = s
				}
				return
			}
			switch key {
			case "path":
				logPath = val
				unsupported = !zeekLogs[logPath]
				if unsupported {
					res.problem("UNSUPPORTED: Zeek " + logPath + ".log is not read (" + zeekLogList + " are)")
				}
			case "fields":
				fields = strings.Split(val, sep)
			case "types":
				types = strings.Split(val, sep)
			case "set_separator":
				setSep = val
			case "unset_field":
				unset = val
			case "empty_field":
				empty = val
			}
			return
		}
		if unsupported {
			res.ignore()
			return
		}
		if fields == nil {
			res.problem(at + ": data line before the #fields header")
			return
		}
		vals := strings.Split(line, sep)
		if len(vals) != len(fields) {
			res.problem(fmt.Sprintf("%s: %d fields, header has %d", at, len(vals), len(fields)))
			return
		}
		flat := map[string]string{}
		for i, f := range fields {
			if v := vals[i]; v != unset && v != empty {
				flat[f] = v
			}
		}
		p := logPath
		if p == "" {
			p = zeekPathOf(flat)
		}
		n0 := len(res.Records)
		zeekRecord(res, p, flat, at)
		if len(res.Records) > n0 {
			r := &res.Records[n0]
			zeekAlias(r, flat)
			for i, f := range fields { // set[...] / vector[...] columns hold several values
				if v, ok := flat[f]; ok {
					if i < len(types) && (strings.HasPrefix(types[i], "set[") || strings.HasPrefix(types[i], "vector[")) {
						r.SetRaw(f, strings.Split(v, setSep)...)
					} else {
						r.SetRaw(f, v)
					}
				}
			}
		}
	})
	return res, err
}

// zeekAlias sets QueryName for a dns.log record: the query as DestHost
// holds it (lower case, no trailing dot), like the other DNS sources.
// http.log records get the webserver and proxy names (httpAlias); ssl.log
// fields keep their Zeek names only.
func zeekAlias(r *Record, f map[string]string) {
	switch r.Source {
	case "zeek-dns":
		alias(r, "QueryName", r.DestHost)
	case "zeek-http":
		httpAlias(r, f["host"], f["uri"], f["method"], f["user_agent"], f["referrer"], f["status_code"])
	}
}

var zeekLogs = map[string]bool{"dns": true, "http": true, "ssl": true, "conn": true, "notice": true, "kerberos": true, "x509": true, "files": true, "ssh": true}

const zeekLogList = "dns, http, ssl, conn, notice, kerberos, x509, files and ssh"

// zeekPathOf infers which log a JSON line came from. kerberos.log also
// has a cipher column, so it is told apart from ssl.log first.
func zeekPathOf(f map[string]string) string {
	switch {
	case f["query"] != "" || f["qtype_name"] != "":
		return "dns"
	case f["uri"] != "" || f["method"] != "":
		return "http"
	case f["request_type"] != "":
		return "kerberos"
	case f["server_name"] != "" || f["ssl_history"] != "" || f["cipher"] != "":
		return "ssl"
	case f["note"] != "":
		return "notice"
	case f["conn_state"] != "" || f["history"] != "":
		return "conn"
	case f["certificate.subject"] != "" || f["certificate.serial"] != "":
		return "x509"
	case f["fuid"] != "" && f["source"] != "":
		return "files"
	case f["kex_alg"] != "" || f["auth_attempts"] != "" || f["host_key"] != "":
		return "ssh"
	}
	return ""
}

// zeekFalse reads a Zeek bool as TSV (F) or JSON (false) writes it.
func zeekFalse(v string) bool { return v == "F" || v == "false" }

func zeekRecord(res *LoadResult, logPath string, f map[string]string, at string) {
	t, ok := parseTime(f["ts"])
	if !ok {
		res.problem(at + ": no recognizable timestamp")
		return
	}
	port, _ := strconv.Atoi(f["id.resp_p"])
	switch logPath {
	case "dns":
		if f["query"] == "" {
			res.ignore() // a response without a question (or an empty query)
			return
		}
		res.Records = append(res.Records, Record{Time: t, Kind: "dns", DestHost: normName(f["query"]), SourceIP: f["id.orig_h"],
			Operation: f["qtype_name"], Answers: strings.ReplaceAll(f["answers"], ",", " "), Source: "zeek-dns", Ref: at})
	case "http":
		host := f["host"]
		if h, _, _ := hostOfURL(host); h != "" {
			host = h
		}
		if host == "" {
			host = f["id.resp_h"]
		}
		if host == "" {
			res.problem(at + ": http record without host")
			return
		}
		r := Record{Time: t, Kind: "network", DestHost: strings.ToLower(host), DestIP: f["id.resp_h"], DestPort: port, SourceIP: f["id.orig_h"],
			Operation: f["method"], URL: f["uri"], Source: "zeek-http", Ref: at}
		if c, _ := strconv.Atoi(f["status_code"]); c >= 400 {
			r.Failed = "HTTP " + f["status_code"]
		}
		res.Records = append(res.Records, r)
	case "ssl":
		if f["server_name"] == "" {
			res.ignore() // no SNI: nothing to match a hostname against
			return
		}
		res.Records = append(res.Records, Record{Time: t, Kind: "network", DestHost: normName(f["server_name"]), DestIP: f["id.resp_h"], DestPort: port,
			SourceIP: f["id.orig_h"], Operation: "TLS", Source: "zeek-ssl", Ref: at})
	case "conn":
		if f["id.resp_h"] == "" {
			res.problem(at + ": conn record without id.resp_h")
			return
		}
		res.Records = append(res.Records, Record{Time: t, Kind: "network", DestIP: f["id.resp_h"], DestPort: port, SourceIP: f["id.orig_h"],
			Operation: f["proto"], Source: "zeek-conn", Ref: at})
	case "notice":
		if f["note"] == "" {
			res.problem(at + ": notice without note")
			return
		}
		if p, err := strconv.Atoi(f["p"]); err == nil && port == 0 {
			port = p
		}
		res.Records = append(res.Records, Record{Time: t, Kind: KindExternalAlert, DestIP: firstNonEmpty(f["dst"], f["id.resp_h"]), DestPort: port,
			SourceIP: firstNonEmpty(f["src"], f["id.orig_h"]), Operation: f["note"], Source: "zeek-notice", Ref: at,
			Detection: fmt.Sprintf("zeek notice %s %q (third-party detection)", f["note"], trimText(f["msg"], 240))})
	case "kerberos":
		r := Record{Time: t, Kind: "auth", DestIP: f["id.resp_h"], DestPort: port, SourceIP: f["id.orig_h"], Operation: f["request_type"],
			User: f["client"], Resource: f["service"], Source: "zeek-kerberos", Ref: at}
		if zeekFalse(f["success"]) {
			r.Failed = firstNonEmpty(f["error_msg"], "failed")
		}
		res.Records = append(res.Records, r)
	case "x509":
		res.Records = append(res.Records, Record{Time: t, Kind: "network", Operation: "X509", Source: "zeek-x509", Ref: at})
	case "files":
		res.Records = append(res.Records, Record{Time: t, Kind: "file", DestIP: f["id.resp_h"], DestPort: port, SourceIP: f["id.orig_h"],
			Operation: f["source"], Source: "zeek-files", Ref: at})
	case "ssh":
		r := Record{Time: t, Kind: "network", DestIP: f["id.resp_h"], DestPort: port, SourceIP: f["id.orig_h"], Operation: "SSH", Source: "zeek-ssh", Ref: at}
		if zeekFalse(f["auth_success"]) {
			r.Failed = "auth failed"
		}
		res.Records = append(res.Records, r)
	default:
		res.problem(at + ": UNSUPPORTED Zeek record (not " + zeekLogList + ")")
	}
}
