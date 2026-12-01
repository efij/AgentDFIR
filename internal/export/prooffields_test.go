package export

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/schema"
)

func TestProofFieldsAbsentWhenEmpty(t *testing.T) {
	f := schema.Finding{RuleID: "R1", Severity: "HIGH", Title: "t"}
	for name, v := range map[string]any{"ocsf": OCSFFinding(f, "c", 0), "sarif": SARIF([]schema.Finding{f}, "c")} {
		b, _ := json.Marshal(v)
		for _, k := range []string{"proof_grade", "attribution", "source_kind", "external", "execution_state", "impact_state", "source_completeness"} {
			if strings.Contains(string(b), k) {
				t.Errorf("%s: %s present on a finding that does not carry it", name, k)
			}
		}
	}
}

func TestProofFieldsExported(t *testing.T) {
	f := schema.Finding{RuleID: "R1", Severity: "HIGH", Title: "t",
		ProofGrade: schema.ProofExternalUnverified, SourceKind: "external_alert", ImpactState: "UNKNOWN",
		Attribution: &schema.Attribution{Level: "unknown", Basis: []string{"no transcript"}},
		External:    &schema.ExternalAlert{Engine: "wazuh", RuleID: "100200", AlertSHA256: "ab"}}
	un := OCSFFinding(f, "c", 0)["unmapped"].(map[string]any)
	if un["agentdfir.proof_grade"] != "external_unverified" || un["agentdfir.impact_state"] != "UNKNOWN" ||
		un["agentdfir.external"].(*schema.ExternalAlert).Engine != "wazuh" {
		t.Fatalf("ocsf unmapped = %v", un)
	}
	if _, ok := un["agentdfir.execution_state"]; ok {
		t.Fatal("empty execution_state must stay out")
	}
	props := SARIF([]schema.Finding{f}, "c")["runs"].([]map[string]any)[0]["results"].([]map[string]any)[0]["properties"].(map[string]any)
	if props["proof_grade"] != "external_unverified" || props["attribution"].(*schema.Attribution).Level != "unknown" {
		t.Fatalf("sarif properties = %v", props)
	}
}
