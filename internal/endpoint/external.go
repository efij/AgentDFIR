package endpoint

import (
	"bytes"
	"fmt"
	"strings"
)

// External telemetry and alert exports added for transcript-free
// detection: web access logs and proxy JSON (web.go), Suricata EVE
// (suricata.go), pcap and pcapng captures (pcap.go), Okta System Log and Wazuh alerts (this file), YARA and
// YARA-X match output (yara.go) and OTLP JSON traces (otlp.go). Every
// one of them is a partial witness: its records are sightings (they may
// corroborate, never contradict or widen coverage), and the alert
// formats yield KindExternalAlert records that carry another engine's
// claim, not an AgentDFIR finding.

const (
	FormatSuricata Format = "suricata-eve"
	FormatOkta     Format = "okta"
	FormatWazuh    Format = "wazuh-alert"
	FormatYARA     Format = "yara-match"
	FormatOTLP     Format = "otlp-json"

	externalFormatList = "webaccess|iis-w3c|proxy-json|suricata-eve|pcap|okta|wazuh-alert|yara-match|otlp-json|external-alert-v1"

	// KindIdentity is an identity-provider event (Okta System Log).
	KindIdentity = "identity"
	// KindSpan is one OTLP trace span.
	KindSpan = "span"
)

func init() {
	for _, s := range []string{"suricata", "okta", "wazuh-alert", "yara", "otlp", string(FormatExternalAlertV1)} {
		sightingSources[s] = true
	}
}

func loadExternal(path string, f Format) (*LoadResult, bool, error) {
	var res *LoadResult
	var err error
	switch f {
	case FormatWebAccess:
		res, err = loadWebAccess(path)
	case FormatProxyJSON:
		res, err = loadProxyJSON(path)
	case FormatIIS:
		res, err = loadIIS(path)
	case FormatSuricata:
		res, err = loadSuricata(path)
	case FormatPcap:
		res, err = loadPcap(path)
	case FormatOkta:
		res, err = loadOkta(path)
	case FormatWazuh:
		res, err = loadWazuh(path)
	case FormatYARA:
		res, err = loadYARA(path)
	case FormatOTLP:
		res, err = loadOTLP(path)
	case FormatExternalAlertV1:
		res, err = loadExternalAlertV1(path)
	default:
		return nil, false, nil
	}
	return res, true, err
}

// sniffExternal recognizes the JSON formats above by keys only these
// formats combine. It runs before the other JSON sniffers because a
// Wazuh alert can embed a CloudTrail or Kubernetes event under data.*.
// webaccess is sniffed with the other access logs (sniffTelemetry) and
// yara-match text last (sniffYARAText).
func sniffExternal(head []byte) Format {
	if !bytes.HasPrefix(head, []byte("{")) && !bytes.HasPrefix(head, []byte("[")) {
		return ""
	}
	first := firstJSONRecord(head)
	has := func(k string) bool { return bytes.Contains(first, []byte(`"`+k+`"`)) }
	switch {
	case has("resourceSpans"):
		return FormatOTLP
	case has("rule") && has("decoder") && has("agent") && has("manager"):
		return FormatWazuh
	case has("engine") && has("rule_id") && has("time"), has("class_uid") && has("finding_info"):
		return FormatExternalAlertV1
	case has("eventType") && has("actor") && has("outcome") && (has("published") || has("uuid")):
		return FormatOkta
	case has("event_type") && has("timestamp") && (has("src_ip") || has("stats")): // a stats event has no addresses
		return FormatSuricata
	case has("matches") && has("version") && has("rule") && has("file"), has("path") && has("rules") && has("identifier"):
		return FormatYARA
	case has("c-uri") || has("cs-host") || has("c-useragent"):
		return FormatProxyJSON
	}
	return ""
}

// looksLikeProxyJSON reports a proxy export that uses plain JSON keys
// (url and a user agent) and no process keys, so an EDR network event
// that names a URL stays generic JSONL. Like sniffExternal, the first
// JSON line decides.
func looksLikeProxyJSON(head []byte) bool {
	first := firstJSONRecord(head)
	has := func(k string) bool { return bytes.Contains(first, []byte(`"`+k+`"`)) }
	return has("url") && (has("user_agent") || has("useragent") || has("http_user_agent")) &&
		!has("Image") && !has("CommandLine") && !has("EventID") && !has("process") &&
		!has("exe") && !has("pid") && !has("cmdline")
}

// firstJSONRecord is the first line of JSON Lines (the first record
// decides), or the whole head for a JSON array or a single document.
func firstJSONRecord(head []byte) []byte {
	if i := bytes.IndexByte(head, '\n'); i >= 0 && bytes.HasPrefix(head, []byte("{")) {
		if f := bytes.TrimSpace(head[:i]); len(f) > 1 {
			return f
		}
	}
	return head
}

// ---- Okta System Log ----

// loadOkta reads Okta System Log events (the /api/v1/logs JSON array, or
// one event per line): eventType, actor.*, client.*, outcome.*, target[]
// and the rest under their own dotted names. target[] objects flatten to
// one value per target under target.<field>.
func loadOkta(path string) (*LoadResult, error) {
	res := &LoadResult{}
	err := forEachJSONDoc(path, res, nil, func(doc map[string]any, ref string) {
		typ := leaf(doc, "eventType")
		if typ == "" {
			res.problem(ref + ": not an Okta event (no eventType)")
			return
		}
		t, ok := parseTime(leaf(doc, "published"))
		if !ok {
			res.problem(ref + ": no recognizable published time")
			return
		}
		r := Record{Time: t, Kind: KindIdentity, Provider: "okta", Source: "okta", Ref: ref, Operation: typ,
			User:     firstNonEmpty(leaf(doc, "actor.alternateId"), leaf(doc, "actor.id")),
			SourceIP: leaf(doc, "client.ipAddress")}
		if out := strings.ToUpper(leaf(doc, "outcome.result")); out != "" && out != "SUCCESS" && out != "ALLOW" {
			r.Failed = strings.TrimSpace(out + " " + leaf(doc, "outcome.reason"))
		}
		var targets []string
		for _, x := range asList(doc["target"]) {
			targets = append(targets, firstNonEmpty(leaf(asMap(x), "alternateId"), leaf(asMap(x), "id")))
		}
		r.Resource = trimText(strings.Join(dedupe(targets), " "), 1024)
		rawJSON(&r, "", doc)
		res.Records = append(res.Records, r)
	})
	return res, err
}

// ---- Wazuh alerts ----

// loadWazuh reads Wazuh manager alerts (alerts.json, one alert per
// line). The alert is Wazuh's verdict on a log line, so the record is
// KindExternalAlert with Detection naming the rule; rule.*, decoder.*,
// agent.*, manager.*, data.*, full_log, id and timestamp stay in Raw
// under their own names for later rules and for sealing.
func loadWazuh(path string) (*LoadResult, error) {
	res := &LoadResult{hashDocs: true}
	err := forEachJSONDoc(path, res, nil, func(doc map[string]any, ref string) {
		id := leaf(doc, "rule.id")
		if id == "" {
			res.problem(ref + ": not a Wazuh alert (no rule.id)")
			return
		}
		t, ok := parseTime(leaf(doc, "timestamp"))
		if !ok {
			res.problem(ref + ": no recognizable timestamp")
			return
		}
		r := Record{Time: t, Kind: KindExternalAlert, Source: "wazuh-alert", Ref: ref, Operation: id,
			Host:        firstNonEmpty(leaf(doc, "agent.name"), leaf(doc, "manager.name")),
			Detection:   fmt.Sprintf("wazuh rule %s level %s %q (third-party detection)", id, leaf(doc, "rule.level"), trimText(leaf(doc, "rule.description"), 240)),
			AlertSHA256: res.docSHA, Lineage: LineageOf(leaf(doc, "full_log"))}
		rawJSON(&r, "", doc)
		res.Records = append(res.Records, r)
	})
	return res, err
}
