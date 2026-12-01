package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/overlay"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// analyze --endpoint runs the embedded fields rules over the log with no
// transcript tying it to an agent, and keeps the result for later runs.
func TestAnalyzeEndpointRunsFieldsRules(t *testing.T) {
	pkg := buildPkg(t)
	access := filepath.Join(t.TempDir(), "access.log")
	_ = os.WriteFile(access, []byte(
		`203.0.113.7 - - [01/Dec/2026:10:00:00 +0000] "GET /search?q=cainxss7f3a HTTP/1.1" 200 512 "-" "curl/8.5.0"`+"\n"+
			`203.0.113.8 - - [01/Dec/2026:10:00:01 +0000] "GET /search?q=cain+xss HTTP/1.1" 200 512 "-" "curl/8.5.0"`+"\n"), 0o600)
	res, err := Run(pkg, Options{EndpointLogs: []string{access}})
	if err != nil {
		t.Fatal(err)
	}
	var got []schema.Finding
	for _, f := range res.Findings {
		if f.RuleID == "TD_WEB_CAIN_AGENT_XSS_MARKER" {
			got = append(got, f)
		}
	}
	if len(got) != 1 || got[0].SourceKind != "native" || got[0].Attribution == nil || got[0].Attribution.Level != "unknown" ||
		got[0].EvidenceRefs[0] != "access.log:1" {
		t.Fatalf("fields finding: %+v", got)
	}
	var saved correlate.ExternalResult
	data, err := overlay.ReadFile(filepath.Join(pkg, "detections", "external.json"))
	if err != nil || json.Unmarshal(data, &saved) != nil {
		t.Fatalf("external.json: %v", err)
	}
	if saved.Records != 2 || len(saved.Coverage) == 0 || saved.Rules <= len(saved.Coverage) {
		t.Fatalf("saved result: records %d rules %d not evaluated %d", saved.Records, saved.Rules, len(saved.Coverage))
	}
	// A later analysis without --endpoint keeps the finding.
	res, err = Run(pkg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rules(res.Findings)["TD_WEB_CAIN_AGENT_XSS_MARKER"] != 1 {
		t.Fatalf("not carried forward: %v", rules(res.Findings))
	}
}
