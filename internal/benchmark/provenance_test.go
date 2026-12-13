package benchmark

import (
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// A rule-pack finding over an endpoint log that is not sealed in the case
// labels itself external_unverified; its citation is external, not dangling.
func TestRulePackFindingOnUnsealedLogIsExternal(t *testing.T) {
	if !isWitnessRule(schema.Finding{RuleID: "TD_X", SourceKind: "native", ProofGrade: schema.ProofExternalUnverified}) {
		t.Error("external_unverified finding not treated as citing an external log")
	}
	if isWitnessRule(schema.Finding{RuleID: "TD_X", SourceKind: "native", ProofGrade: schema.ProofVerified}) {
		t.Error("a finding on a sealed line must resolve inside the package")
	}
}
