package correlate

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/receipt"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// AlertContext is what alert import needs to know about the case.
type AlertContext struct {
	// Sealed reports whether a record reference points at bytes sealed in
	// the case (artifact_id:line) rather than an unsealed --endpoint path.
	Sealed func(ref string) bool
	// Sources maps a lineage key to the sealed reference of an underlying
	// record that is not an alert (a receipt line). Sealed non-alert
	// records in the record list are added automatically.
	Sources map[string]string
}

// ExternalAlerts turns Wazuh and external-alert-v1 alerts into findings
// that carry the other engine's claim, labelled as such: source_kind
// external_alert, the engine, rule and the alert's own digest, and
// proof_grade external_unverified. The same alert (same digest) yields one
// finding however often it was delivered. When the line the alert fired
// on is sealed in the case and an AgentDFIR finding (native) cites that
// line, the alert is recorded as a lead for that finding: it adds no
// second witness, because both come from the same record.
func ExternalAlerts(records []endpoint.Record, native []schema.Finding, ctx AlertContext) []schema.Finding {
	sealed := ctx.Sealed
	if sealed == nil {
		sealed = func(string) bool { return false }
	}
	sources := map[string]string{}
	for k, v := range ctx.Sources {
		sources[k] = v
	}
	for _, r := range records {
		if !endpoint.IsExternalAlert(r) && r.Lineage != "" && sealed(r.Ref) {
			if _, ok := sources[r.Lineage]; !ok {
				sources[r.Lineage] = r.Ref
			}
		}
	}
	citedBy := map[string]string{} // evidence ref → native rule id
	for _, f := range native {
		if f.SourceKind == sourceExternalAlert {
			continue
		}
		for _, ref := range f.EvidenceRefs {
			if _, ok := citedBy[ref]; !ok {
				citedBy[ref] = f.RuleID
			}
		}
	}
	seen := map[string]bool{}
	var out []schema.Finding
	for _, r := range records {
		if !endpoint.IsExternalAlert(r) || (r.Source != "wazuh-alert" && r.Source != string(endpoint.FormatExternalAlertV1)) {
			continue
		}
		key := r.AlertSHA256
		if key == "" {
			key = r.Source + "\x00" + r.Ref
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		m := endpoint.AlertMeta(r)
		f := schema.Finding{
			RuleID: "EXTERNAL_ALERT", Severity: alertSeverity(r.Source, m.Severity),
			Title:        trim(fmt.Sprintf("%s alert %s: %s", m.Engine, m.RuleID, m.RuleName), 200),
			EvidenceRefs: []string{r.Ref},
			Status:       schema.StateReported, Endpoint: schema.StateReported,
			Timestamp:  r.Time.UTC().Format(time.RFC3339Nano),
			SourceKind: sourceExternalAlert, ProofGrade: schema.ProofExternalUnverified,
			External:      &schema.ExternalAlert{Engine: m.Engine, EngineVersion: m.EngineVersion, RuleID: m.RuleID, AlertSHA256: r.AlertSHA256},
			FalsePositive: "This is the other engine's verdict, not an AgentDFIR detection; judge it by that engine's rule.",
		}
		desc := fmt.Sprintf("%s rule %s (severity %s) fired at %s on host %q. AgentDFIR did not raise this alert and does not vouch for it.",
			m.Engine, m.RuleID, m.Severity, f.Timestamp, r.Host)
		if !sealed(r.Ref) {
			desc += " The alert was read from an --endpoint path and is not sealed in the case (external, unsealed)."
		}
		if src, ok := sources[r.Lineage]; ok && r.Lineage != "" {
			if rule, ok := citedBy[src]; ok {
				f.Related = append(f.Related, fmt.Sprintf("lead for AgentDFIR finding %s on the same sealed line %s (one record, not a second witness)", rule, src))
			} else {
				f.Related = append(f.Related, "the line the alert fired on is sealed at "+src+"; no AgentDFIR finding cites it")
			}
		} else {
			desc += " The log line it fired on is not sealed in the case."
		}
		f.Description = desc
		out = append(out, f)
	}
	return out
}

// alertSeverity maps the other engine's severity onto ours, capped at
// HIGH: an unverified claim never becomes CRITICAL here.
func alertSeverity(source, s string) string {
	if source == "wazuh-alert" {
		lvl, err := strconv.Atoi(s)
		switch {
		case err != nil:
			return "INFO"
		case lvl >= 12:
			return "HIGH"
		case lvl >= 8:
			return "MEDIUM"
		case lvl >= 4:
			return "LOW"
		}
		return "INFO"
	}
	switch strings.ToLower(s) {
	case "critical", "fatal", "high", "4", "5", "6":
		return "HIGH"
	case "medium", "3":
		return "MEDIUM"
	case "low", "2":
		return "LOW"
	}
	return "INFO"
}

// Receipts turns one receipt file's verification report into findings
// with source_kind receipt. A receipt shows what a mediator decided, never
// what happened, so the findings carry proof_grade none: one INFO summary
// per file, and one HIGH finding when any receipt fails its signature,
// trust, chain or consistency checks. ref maps a receipt's line to its
// evidence reference (artifact_id:line for sealed bytes).
func Receipts(rep receipt.Report, ref func(line int) string) []schema.Finding {
	if len(rep.Results) == 0 {
		return nil
	}
	counts := map[string]int{}
	var bad []string
	var badRefs []string
	for _, r := range rep.Results {
		counts[string(r.Status)]++
		problem := ""
		switch r.Status {
		case receipt.StatusTrusted, receipt.StatusValidUnknownIssuer:
		default:
			problem = string(r.Status)
		}
		if r.ChainStatus != "" && r.ChainStatus != receipt.ChainOK && r.ChainStatus != receipt.ChainNotApplicable {
			problem = strings.TrimPrefix(problem+", chain "+r.ChainStatus, ", ")
		}
		if problem != "" && len(badRefs) < 20 {
			bad = append(bad, fmt.Sprintf("line %d: %s", r.Line, problem))
			badRefs = append(badRefs, ref(r.Line))
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	sort.Strings(keys)
	sum := schema.Finding{RuleID: "RECEIPT_REPORT", Severity: "INFO", Title: "Signed decision receipts verified",
		Description: fmt.Sprintf("%d receipt(s) checked with %s (%s): %s; chain %s. A receipt proves %s.",
			len(rep.Results), rep.ParserVersion, rep.Algorithm, strings.Join(keys, ", "), rep.ChainStatus, receipt.Proves),
		EvidenceRefs: []string{ref(rep.Results[0].Line)},
		Status:       schema.StateReported, Endpoint: schema.StateReported, SourceKind: sourceReceipt, ProofGrade: schema.ProofNone}
	out := []schema.Finding{sum}
	if len(bad) == 0 && len(rep.Conflicts) == 0 {
		return out
	}
	for _, c := range rep.Conflicts {
		bad = append(bad, fmt.Sprintf("action %s has conflicting verdicts %s", trim(c.ActionID, 80), strings.Join(c.Verdicts, "/")))
		for _, l := range c.Lines {
			if len(badRefs) < 20 {
				badRefs = append(badRefs, ref(l))
			}
		}
	}
	f := schema.Finding{RuleID: "RECEIPT_VERIFICATION_FAILED", Severity: "HIGH", MitreATTACK: "T1565.001",
		Title: "Decision Receipts Fail Verification",
		Description: "Receipts in this file fail signature, trust, chain or consistency checks: " + strings.Join(bad, "; ") +
			". The record of what the mediator decided is not intact; it says nothing either way about what the action did.",
		EvidenceRefs: dedupeRefs(badRefs),
		Status:       schema.StateReported, Endpoint: schema.StateReported, SourceKind: sourceReceipt, ProofGrade: schema.ProofNone,
		FalsePositive: "A key rotated without a key_transition marker, or receipts from two runs concatenated into one file."}
	return append(out, f)
}

func dedupeRefs(rs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range rs {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// Finding.SourceKind values set here.
const (
	sourceExternalAlert = "external_alert"
	sourceReceipt       = "receipt"
)
