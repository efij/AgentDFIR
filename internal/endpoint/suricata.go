package endpoint

import (
	"fmt"
	"strconv"
	"strings"
)

// Suricata EVE JSON (eve.json, one event per line). Mapping by
// event_type:
//
//	alert  → KindExternalAlert: Suricata's signature verdict (alert.signature_id,
//	         alert.signature), with the flow's addresses
//	dns    → kind dns for a query (dns.type query/request; dns.rrname, or
//	         dns.queries[].rrname in the version 3 format); answers are counted, not kept
//	http   → kind network: http.hostname, http.url, http.http_method; also
//	         the webserver and proxy field names (cs-host, c-useragent …) and
//	         cs-headers from http.request_headers when dump-all-headers is on
//	tls    → kind network: tls.sni. An event without SNI is kept when it
//	         carries a certificate (tls.subject, tls.issuerdn or tls.issuer,
//	         tls.fingerprint) or a client fingerprint (tls.ja3, tls.ja4, both
//	         need extended logging); otherwise it is counted, not kept.
//	         tls.issuer (the field list's name) is also stored as
//	         tls.issuerdn (the name every example prints). JA3/JA4 are
//	         passed through as logged, never computed here.
//	ssh    → kind network, Operation SSH: ssh.client.software_version and
//	         ssh.server.software_version
//	flow   → kind network: dest_ip, dest_port, proto, flow.bytes_toserver
//	         and flow.bytes_toclient
//
// Other event types are UNSUPPORTED and counted. Every field stays in
// Raw under its EVE name (src_ip, dest_port, alert.signature_id,
// http.http_user_agent, dns.rrname …); dns records also get QueryName.
// Suricata sees the traffic that crossed its sensor, and only metadata
// for encrypted sessions.

func loadSuricata(path string) (*LoadResult, error) {
	res := &LoadResult{}
	unsup := unsupportedCounter{}
	err := forEachJSONDoc(path, res, nil, func(doc map[string]any, ref string) {
		typ := leaf(doc, "event_type")
		if typ == "" {
			res.problem(ref + ": not a Suricata EVE event (no event_type)")
			return
		}
		t, ok := parseTime(leaf(doc, "timestamp"))
		if !ok {
			res.problem(ref + ": no recognizable timestamp")
			return
		}
		r := Record{Time: t, Source: "suricata", Ref: ref, SourceIP: leaf(doc, "src_ip"), DestIP: leaf(doc, "dest_ip"),
			DestPort: num(doc["dest_port"]), Host: leaf(doc, "host")}
		switch typ {
		case "alert":
			sid := leaf(doc, "alert.signature_id")
			if sid == "" {
				res.problem(ref + ": alert without alert.signature_id")
				return
			}
			r.Kind, r.Operation = KindExternalAlert, sid
			r.Detection = fmt.Sprintf("suricata signature %s %q severity %s (third-party detection)", sid,
				trimText(leaf(doc, "alert.signature"), 240), leaf(doc, "alert.severity"))
		case "dns":
			switch strings.ToLower(leaf(doc, "dns.type")) {
			case "answer", "response":
				res.ignore()
				return
			}
			name, qtype := leaf(doc, "dns.rrname"), leaf(doc, "dns.rrtype")
			if qs := asList(dig(doc, "dns.queries")); name == "" && len(qs) > 0 {
				name, qtype = leaf(asMap(qs[0]), "rrname"), leaf(asMap(qs[0]), "rrtype")
			}
			if name == "" {
				res.problem(ref + ": dns event without a query name")
				return
			}
			r.Kind, r.DestHost, r.Operation = "dns", normName(name), qtype
			alias(&r, "QueryName", r.DestHost)
		case "http":
			r.Kind, r.URL, r.Operation = "network", leaf(doc, "http.url"), leaf(doc, "http.http_method")
			r.DestHost = strings.ToLower(firstNonEmpty(leaf(doc, "http.hostname"), r.DestIP))
			if s, _ := strconv.Atoi(leaf(doc, "http.status")); s >= 400 {
				r.Failed = "HTTP " + leaf(doc, "http.status")
			}
			httpAlias(&r, leaf(doc, "http.hostname"), leaf(doc, "http.url"), leaf(doc, "http.http_method"),
				leaf(doc, "http.http_user_agent"), leaf(doc, "http.http_refer"), leaf(doc, "http.status"))
			if hs := asList(dig(doc, "http.request_headers")); len(hs) > 0 { // only with dump-all-headers
				lines := make([]string, 0, len(hs))
				for _, h := range hs {
					lines = append(lines, leaf(asMap(h), "name")+": "+leaf(asMap(h), "value"))
				}
				alias(&r, "cs-headers", strings.Join(lines, "\n"))
			}
		case "tls":
			issuer := firstNonEmpty(leaf(doc, "tls.issuerdn"), leaf(doc, "tls.issuer"))
			if leaf(doc, "tls.sni") == "" && issuer == "" && leaf(doc, "tls.subject") == "" && leaf(doc, "tls.fingerprint") == "" &&
				leaf(doc, "tls.ja3.hash") == "" && leaf(doc, "tls.ja3") == "" && leaf(doc, "tls.ja4") == "" {
				res.ignore()
				return
			}
			r.Kind, r.DestHost, r.Operation = "network", normName(leaf(doc, "tls.sni")), "TLS"
			if leaf(doc, "tls.issuerdn") == "" {
				alias(&r, "tls.issuerdn", issuer)
			}
		case "ssh":
			r.Kind, r.Operation = "network", "SSH"
		case "flow":
			if r.DestIP == "" {
				res.problem(ref + ": flow without dest_ip")
				return
			}
			r.Kind, r.Operation = "network", leaf(doc, "proto")
		default:
			unsup.add(res, "suricata "+typ)
			return
		}
		rawJSON(&r, "", doc)
		res.Records = append(res.Records, r)
	})
	unsup.flush(res, "no mapping for this EVE event type")
	return res, err
}
