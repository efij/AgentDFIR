package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// docs/schemas/impact-ledger-v1.json against the golden ledger the proof
// package builds (internal/proof/testdata/impact-ledger-example.json).
func TestImpactLedgerV1Schema(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "schemas", "impact-ledger-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join("..", "proof", "testdata", "impact-ledger-example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate(s, doc); len(errs) > 0 {
		t.Fatalf("example ledger does not validate: %v", errs)
	}
	if errs := validate(s, []byte(`{"schema":"agentdfir.impact-ledger/1","rows":[{"impact_state":"VERIFIED"}]}`)); len(errs) == 0 {
		t.Fatal("a ledger with an unknown class validated")
	}
}
