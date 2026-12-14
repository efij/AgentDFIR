package rulepack_test

// External test package: these tests also run correlate.EvaluateExternal,
// and correlate imports rulepack.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
)

const firefoxUA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"

func loadOne(t *testing.T, f endpoint.Format, body string) []endpoint.Record {
	t.Helper()
	p := filepath.Join(t.TempDir(), "in.log")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := endpoint.Load(p, f)
	if err != nil {
		t.Fatal(err)
	}
	return res.Records
}

func tdPack(t *testing.T) []rulepack.Pack {
	t.Helper()
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range packs {
		if p.Pack == "threatdefence-sigma" {
			return []rulepack.Pack{p}
		}
	}
	t.Fatal("threatdefence-sigma not embedded")
	return nil
}

// ruleCounts runs the packs the way hunt --endpoint does and counts
// findings per rule ID.
func ruleCounts(recs []endpoint.Record, packs []rulepack.Pack) map[string]int {
	n := map[string]int{}
	for _, f := range correlate.EvaluateExternal(recs, packs, correlate.ExternalOptions{}).Findings {
		n[f.RuleID]++
	}
	return n
}

func wantOnce(t *testing.T, got map[string]int, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if got[id] != 1 {
			t.Errorf("%s fired %d time(s), want 1; fired %v", id, got[id], got)
		}
	}
}

// A sensor cannot tell inbound from outbound, so one Zeek http record
// raises the web rule and the proxy rule, each once.
func TestZeekHTTPReachesWebAndProxyRules(t *testing.T) {
	const line = `{"ts":1796551200.0,"uid":"C1","id.orig_h":"10.0.0.50","id.resp_h":"198.51.100.7","id.resp_p":80,"method":"GET","host":"shop.example.test","uri":"%s","user_agent":"%s","status_code":404}` + "\n"
	td := tdPack(t)
	hit := loadOne(t, endpoint.FormatZeek, fmt.Sprintf(line, "/zzz-nonexistent-xyz123", "norma/0.4"))
	if len(hit) != 1 {
		t.Fatalf("want 1 record, got %d", len(hit))
	}
	wantOnce(t, ruleCounts(hit, td), "TD_WEB_ARTEX_NORMA_USER_AGENT", "TD_PROXY_ARTEX_NORMA_USER_AGENT", "TD_WEB_ARTEX_PLACEHOLDER_PROBE_PATHS")
	if got := ruleCounts(loadOne(t, endpoint.FormatZeek, fmt.Sprintf(line, "/index.html", firefoxUA)), td); len(got) > 0 {
		t.Errorf("benign twin fired %v", got)
	}
}

func TestSuricataHTTPReachesProxyRulesAndHeaders(t *testing.T) {
	const line = `{"timestamp":"2026-12-06T10:00:00.000000+0000","flow_id":1,"event_type":"http","src_ip":"10.0.0.50","src_port":51000,"dest_ip":"198.51.100.7","dest_port":80,"proto":"TCP",` +
		`"http":{"hostname":"shop.example.test","url":"/","http_user_agent":"%s","http_method":"GET","status":200,"request_headers":[{"name":"Host","value":"shop.example.test"}%s]}}` + "\n"
	td := tdPack(t)
	hit := loadOne(t, endpoint.FormatSuricata, fmt.Sprintf(line, "norma/0.4", `,{"name":"X-ARTX-KEY","value":"k"}`))
	if len(hit) != 1 {
		t.Fatalf("want 1 record, got %d", len(hit))
	}
	wantOnce(t, ruleCounts(hit, td), "TD_PROXY_ARTEX_NORMA_USER_AGENT", "TD_WEB_ARTEX_PROBE_HEADER")
	if got := ruleCounts(loadOne(t, endpoint.FormatSuricata, fmt.Sprintf(line, firefoxUA, "")), td); len(got) > 0 {
		t.Errorf("benign twin fired %v", got)
	}
}

// suricata is in the webserver and proxy source lists, but only http
// events carry the web/proxy field names: an alert on an http flow must
// not fire a web rule next to its EXTERNAL_ALERT.
func TestSuricataNonHTTPMatchesNoWebOrProxyRule(t *testing.T) {
	const pre = `{"timestamp":"2026-12-06T10:00:0%d.000000+0000","flow_id":%d,"src_ip":"10.0.0.50","src_port":51000,"dest_ip":"198.51.100.7","dest_port":80,"proto":"TCP",`
	body := fmt.Sprintf(pre, 1, 1) + `"event_type":"alert","alert":{"action":"allowed","gid":1,"signature_id":2100498,"rev":7,"signature":"GPL ATTACK_RESPONSE id check returned root","severity":2},` +
		`"http":{"hostname":"shop.example.test","url":"/zzz-nonexistent-xyz123","http_user_agent":"norma/0.4"}}` + "\n" +
		fmt.Sprintf(pre, 2, 2) + `"event_type":"dns","dns":{"type":"query","id":1,"rrname":"shop.example.test","rrtype":"A","tx_id":0}}` + "\n" +
		fmt.Sprintf(pre, 3, 3) + `"event_type":"tls","tls":{"sni":"shop.example.test","issuerdn":"CN=mitmproxy, O=mitmproxy"}}` + "\n" +
		fmt.Sprintf(pre, 4, 4) + `"event_type":"flow","flow":{"pkts_toserver":3,"bytes_toserver":180}}` + "\n"
	recs := loadOne(t, endpoint.FormatSuricata, body)
	if len(recs) != 4 {
		t.Fatalf("want 4 records, got %d", len(recs))
	}
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range packs {
		for _, r := range p.Rules {
			ls := r.Match.Logsource
			if ls == nil || (ls.Category != "webserver" && ls.Category != "proxy") {
				continue
			}
			for _, rec := range recs {
				if ok, _ := r.MatchRecord(rec); ok {
					t.Errorf("%s matched suricata %s record %s", r.ID, rec.Kind, rec.Ref)
				}
			}
		}
	}
	deduped, _ := rulepack.Dedupe(packs)
	if got := ruleCounts(recs[:1], deduped); len(got) != 1 || got["EXTERNAL_ALERT"] != 1 {
		t.Errorf("alert record: findings %v, want exactly one EXTERNAL_ALERT", got)
	}
}

// App Gateway and Front Door URIs reach the web rules as logged: an
// overlong-UTF-8 traversal after // is not read as a host, and a Front
// Door URL keeps its raw query.
func TestAzureWebLogsReachWebRules(t *testing.T) {
	const (
		appgw = `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/GW1","operationName":"ApplicationGatewayAccess","category":"ApplicationGatewayAccessLog","properties":{"clientIP":"203.0.113.7","httpMethod":"GET","originalRequestUriWithArgs":"%s","userAgent":"curl/8.5.0","httpStatus":404,"host":"shop.example.com"}}]}`
		fd    = `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/FD1","operationName":"Microsoft.Cdn/Profiles/AccessLog/Write","category":"FrontDoorAccessLog","properties":{"httpMethod":"GET","requestUri":"%s","userAgent":"curl/8.5.0","clientIp":"198.51.100.4","httpStatusCode":"200"}}]}`
	)
	td := tdPack(t)
	wantOnce(t, ruleCounts(loadOne(t, endpoint.FormatCloud, fmt.Sprintf(appgw, "//%c0%ae%c0%ae/etc/passwd")), td), "TD_WEB_ENCODED_PATH_TRAVERSAL")
	wantOnce(t, ruleCounts(loadOne(t, endpoint.FormatCloud, fmt.Sprintf(fd, "https://shop.example.com/a b/x?q=<script>numasec-xss</script>")), td), "TD_WEB_NUMASEC_PROBE_MARKERS")
	if got := ruleCounts(loadOne(t, endpoint.FormatCloud, fmt.Sprintf(appgw, "//static/etc/app.css")), td); len(got) > 0 {
		t.Errorf("benign twin fired %v", got)
	}
}

// rawPcap writes a raw-IPv4 pcap of TCP segments from 10.0.0.50:41000
// (toServer) or 198.51.100.7:80, without handshake.
func rawPcap(t *testing.T, segs ...struct {
	toServer bool
	data     string
}) string {
	var b bytes.Buffer
	le := binary.LittleEndian
	b.Write(le.AppendUint32(le.AppendUint32(le.AppendUint32(le.AppendUint32(le.AppendUint32(nil, 0xa1b2c3d4), 4<<16|2), 0), 0), 65535))
	b.Write(le.AppendUint32(nil, 101))
	seq := [2]uint32{1, 1}
	for i, s := range segs {
		c, sv := []byte{10, 0, 0, 50, 0xa0, 0x28}, []byte{198, 51, 100, 7, 0, 80}
		src, dst, d := sv, c, 1
		if s.toServer {
			src, dst, d = c, sv, 0
		}
		ip := binary.BigEndian.AppendUint16([]byte{0x45, 0}, uint16(40+len(s.data)))
		ip = append(append(append(ip, 0, 0, 0, 0, 64, 6, 0, 0), src[:4]...), dst[:4]...)
		ip = append(append(ip, src[4:]...), dst[4:]...)
		ip = binary.BigEndian.AppendUint32(ip, seq[d])
		ip = append(append(ip, 0, 0, 0, 0, 5<<4, 0x18, 0, 0, 0, 0, 0, 0), s.data...)
		seq[d] += uint32(len(s.data))
		b.Write(le.AppendUint32(le.AppendUint32(le.AppendUint32(le.AppendUint32(nil, uint32(1796551200+i)), 0), uint32(len(ip))), uint32(len(ip))))
		b.Write(ip)
	}
	p := filepath.Join(t.TempDir(), "in.pcap")
	if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A pcap HTTP request carries cs-headers like Suricata EVE with
// dump-all-headers, so the existing header rule fires on it; the vendored
// benign capture fires no ThreatDefence rule.
func TestPcapHeadersMatchExistingWebRules(t *testing.T) {
	td := tdPack(t)
	type seg = struct {
		toServer bool
		data     string
	}
	load := func(p string) []endpoint.Record {
		res, err := endpoint.Load(p, endpoint.FormatAuto)
		if err != nil {
			t.Fatal(err)
		}
		return res.Records
	}
	hit := rawPcap(t, seg{true, "GET /api/health HTTP/1.1\r\nHost: shop.example.test\r\nX-ARTX-KEY: k1\r\nUser-Agent: " + firefoxUA + "\r\n\r\n"},
		seg{false, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"})
	wantOnce(t, ruleCounts(load(hit), td), "TD_WEB_ARTEX_PROBE_HEADER")
	// a body past the reader's message cap does not hide the next request
	var big []seg
	for b := fmt.Sprintf("POST /up HTTP/1.1\r\nHost: shop.example.test\r\nContent-Length: %d\r\n\r\n%s", 100<<10, strings.Repeat("a", 100<<10)); len(b) > 0; {
		n := min(len(b), 1400)
		big, b = append(big, seg{true, b[:n]}), b[n:]
	}
	big = append(big, seg{false, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"},
		seg{true, "GET /second HTTP/1.1\r\nHost: shop.example.test\r\nX-ARTX-KEY: k1\r\nUser-Agent: " + firefoxUA + "\r\n\r\n"},
		seg{false, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"})
	wantOnce(t, ruleCounts(load(rawPcap(t, big...)), td), "TD_WEB_ARTEX_PROBE_HEADER")
	twin := rawPcap(t, seg{true, "GET /api/health HTTP/1.1\r\nHost: shop.example.test\r\nX-Request-ID: k1\r\nUser-Agent: " + firefoxUA + "\r\n\r\n"},
		seg{false, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"})
	if got := ruleCounts(load(twin), td); len(got) > 0 {
		t.Errorf("benign twin fired %v", got)
	}
	if got := ruleCounts(load(filepath.Join("..", "endpoint", "testdata", "pcap", "benign-baseline.pcap")), td); len(got) > 0 {
		t.Errorf("benign-baseline.pcap fired %v", got)
	}
}
