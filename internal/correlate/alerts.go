package correlate

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/receipt"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// sevOrder ranks alertSeverity's results by their position.
const sevOrder = "INFO LOW MEDIUM HIGH"

// alertSeverity maps the other engine's severity onto ours, capped at
// HIGH: an unverified claim never becomes CRITICAL here.
func alertSeverity(source, s string) string {
	if source == "suricata" {
		// EVE alert.severity is the rule priority, 1 (highest) to 255.
		switch s {
		case "1":
			return "HIGH"
		case "2":
			return "MEDIUM"
		}
		return "LOW"
	}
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
const sourceReceipt = "receipt"
