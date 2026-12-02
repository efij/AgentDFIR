package repro

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// v5.5 proof and attribution fields are additive: an old case's findings
// keep their fingerprint, and setting the new fields does not change it.
func TestProofFieldsLeaveOldFingerprintUnchanged(t *testing.T) {
	const dir = "../../testdata/conformance/analysis-valid/package/detections/"
	data, err := os.ReadFile(dir + "findings.json")
	if err != nil {
		t.Fatal(err)
	}
	var man struct {
		FP string `json:"findings_fingerprint"`
	}
	mb, err := os.ReadFile(dir + "analysis-manifest.json")
	if err != nil || json.Unmarshal(mb, &man) != nil {
		t.Fatal(err)
	}
	fp, n, err := FingerprintJSON(data)
	if err != nil || n == 0 || fp != man.FP {
		t.Fatalf("old fixture fingerprint %s (%d) want %s: %v", fp, n, man.FP, err)
	}
	var fs []schema.Finding
	if err := json.Unmarshal(data, &fs); err != nil {
		t.Fatal(err)
	}
	for i := range fs {
		fs[i].ProofGrade, fs[i].SourceKind = schema.ProofUnverifiedNegative, "native"
		fs[i].Attribution = &schema.Attribution{Level: "medium", Basis: []string{"b"}, Hypotheses: []string{"human"}}
		fs[i].ExecutionState, fs[i].ImpactState, fs[i].SourceCompleteness = schema.ExecObserved, schema.ImpactAttemptRecorded, schema.CompletenessSequenced
	}
	if got := Fingerprint(RoundTrip(fs)); got != man.FP {
		t.Fatalf("new fields changed the fingerprint: %s", got)
	}
}
