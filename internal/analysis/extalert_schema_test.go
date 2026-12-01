package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The external-alert-v1 contract accepts the adapter's positive fixture
// and rejects an alert without rule_id.
func TestExternalAlertV1Schema(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "schemas", "external-alert-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	fix, _ := os.ReadFile(filepath.Join("..", "endpoint", "testdata", "external", "external-alert-v1.jsonl"))
	first, _, _ := strings.Cut(string(fix), "\n")
	if errs := validate(s, []byte(first)); len(errs) > 0 {
		t.Fatalf("fixture line 1 does not validate: %v", errs)
	}
	if errs := validate(s, []byte(`{"engine":"e","time":"2026-01-01T00:00:00Z"}`)); len(errs) == 0 {
		t.Fatal("an alert without rule_id validated")
	}
}
