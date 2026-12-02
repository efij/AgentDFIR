package endpoint

import (
	"fmt"
	"strings"
	"time"
)

// FormatExternalAlertV1 is the generic alert import contract
// (docs/schemas/external-alert-v1.json): one JSON object per line with
// engine, engine_version, rule_id, rule_name, severity, time, host,
// raw_ref and raw. The same adapter takes a minimal OCSF Detection
// Finding (class_uid 2004).
const FormatExternalAlertV1 Format = "external-alert-v1"

// OCSFDetectionFinding is the OCSF class_uid of a Detection Finding.
const OCSFDetectionFinding = "2004"

// loadExternalAlertV1 reads external-alert-v1 records and OCSF Detection
// Findings. Each is another engine's claim (KindExternalAlert); the
// original fields stay in Raw under their own names.
func loadExternalAlertV1(path string) (*LoadResult, error) {
	res := &LoadResult{hashDocs: true}
	err := forEachJSONDoc(path, res, nil, func(doc map[string]any, ref string) {
		ocsf := leaf(doc, "class_uid") != ""
		if ocsf && leaf(doc, "class_uid") != OCSFDetectionFinding {
			res.problem(ref + ": OCSF class_uid " + leaf(doc, "class_uid") + " is not a Detection Finding (2004)")
			return
		}
		r := Record{Kind: KindExternalAlert, Source: string(FormatExternalAlertV1), Ref: ref, AlertSHA256: res.docSHA}
		rawJSON(&r, "", doc)
		m := AlertMeta(r)
		if m.Engine == "" || m.RuleID == "" {
			res.problem(ref + ": alert without engine or rule_id")
			return
		}
		var ok bool
		if ocsf {
			r.Time, ok = epochMillis(leaf(doc, "time"))
			r.Host = leaf(doc, "device.hostname")
			r.Lineage = LineageOf(leaf(doc, "raw_data"))
		} else {
			r.Time, ok = parseTime(leaf(doc, "time"))
			r.Host = leaf(doc, "host")
			r.Lineage = LineageOf(firstNonEmpty(leaf(doc, "raw.full_log"), leaf(doc, "raw.message"), leaf(doc, "raw.event.original")))
		}
		if !ok {
			res.problem(ref + ": no recognizable time")
			return
		}
		r.Operation = m.RuleID
		r.Detection = fmt.Sprintf("%s rule %s severity %s %q (third-party detection)", trimText(m.Engine, 80), trimText(m.RuleID, 120), trimText(m.Severity, 20), trimText(m.RuleName, 240))
		res.Records = append(res.Records, r)
	})
	return res, err
}

func epochMillis(s string) (time.Time, bool) {
	var ms int64
	if _, err := fmt.Sscan(s, &ms); err != nil || ms <= 0 {
		return parseTime(s)
	}
	return time.UnixMilli(ms).UTC(), true
}

// Alert is what an external alert record says about itself.
type Alert struct {
	Engine, EngineVersion, RuleID, RuleName, RuleRev, Severity string
	// Confidence is the rule author's own confidence (Suricata rule
	// metadata "confidence High"), empty when the rule carries none.
	Confidence string
}

// AlertMeta reads an external alert record's engine, version, rule and
// severity from its Raw fields: Wazuh alerts.json, Suricata EVE alert,
// external-alert-v1 or OCSF Detection Finding. Fields the alert does not carry stay empty.
func AlertMeta(r Record) Alert {
	get := func(k string) string {
		if v := r.Raw[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	switch {
	case r.Source == "wazuh-alert":
		// Stock 4.x alerts carry no version; manager.version is read when present.
		return Alert{Engine: "wazuh", EngineVersion: get("manager.version"), RuleID: get("rule.id"), RuleName: get("rule.description"), Severity: get("rule.level")}
	case r.Source == "suricata":
		// alert.severity is the signature priority, 1 the highest. Rule
		// metadata reaches EVE as alert.metadata.<key>: [values].
		return Alert{Engine: "suricata", RuleID: get("alert.signature_id"), RuleName: get("alert.signature"), RuleRev: get("alert.rev"), Severity: get("alert.severity"), Confidence: get("alert.metadata.confidence")}
	case get("class_uid") != "":
		return Alert{Engine: get("metadata.product.name"), EngineVersion: get("metadata.product.version"),
			RuleID:   firstNonEmpty(get("finding_info.analytic.uid"), get("finding_info.uid")),
			RuleName: firstNonEmpty(get("finding_info.analytic.name"), get("finding_info.title")),
			Severity: strings.ToLower(firstNonEmpty(get("severity"), get("severity_id")))}
	default:
		return Alert{Engine: get("engine"), EngineVersion: get("engine_version"), RuleID: get("rule_id"), RuleName: get("rule_name"), Severity: strings.ToLower(get("severity"))}
	}
}
