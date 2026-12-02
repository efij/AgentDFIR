package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
)

const xssHit = `203.0.113.7 - - [01/Dec/2026:10:00:00 +0000] "GET /search?q=cainxss7f3a HTTP/1.1" 200 512 "-" "curl/8.5.0"` + "\n"

// hunt --endpoint works with no case: field rules over the log alone.
func TestHuntEndpointWithoutACase(t *testing.T) {
	dir := t.TempDir()
	hit := filepath.Join(dir, "access.log")
	benign := filepath.Join(dir, "benign.log")
	_ = os.WriteFile(hit, []byte(xssHit), 0o600)
	_ = os.WriteFile(benign, []byte(strings.Replace(xssHit, "cainxss7f3a", "cain+xss", 1)), 0o600)

	code, out := capture(t, "hunt", "--endpoint", hit, "--json")
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	var got struct {
		Endpoint correlate.ExternalResult `json:"endpoint"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	if len(got.Endpoint.Findings) != 1 || got.Endpoint.Findings[0].RuleID != "TD_WEB_CAIN_AGENT_XSS_MARKER" ||
		got.Endpoint.Findings[0].Attribution.Level != "unknown" {
		t.Fatalf("findings %+v", got.Endpoint.Findings)
	}
	code, out = capture(t, "hunt", "--endpoint", benign)
	if code != 0 || !strings.Contains(out, "0 finding(s)") || !strings.Contains(out, "attribution is UNKNOWN") {
		t.Fatalf("benign exit %d:\n%s", code, out)
	}
	if code, _ := capture(t, "hunt", "--endpoint", filepath.Join(dir, "missing.log")); code != 2 {
		t.Fatalf("missing file exit %d", code)
	}
}
