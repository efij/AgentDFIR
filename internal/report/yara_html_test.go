package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
)

// The vendored numasec.yar carries the string <script>numasec-xss</script>,
// and rule descriptions carry <slug>-style text. An imported yr match whose
// file path and matched string hold that markup must reach the HTML report
// as text only.
func TestYaraMatchMarkupIsEscapedInHTMLReport(t *testing.T) {
	const xss = "<script>numasec-xss</script>"
	dir := t.TempDir()
	out := filepath.Join(dir, "yr.json")
	doc := `{"version":"1.0.0","matches":[{"rule":"numasec_Binary_Or_Source","file":"/srv/` + xss + `.html",` +
		`"strings":[{"identifier":"$xss","offset":0,"match":"` + xss + `"}]},` +
		`{"rule":"numasec_Operation_Context","file":"/srv/.numasec/operation/<slug>/numasec.md"}]}`
	if err := os.WriteFile(out, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := endpoint.Load(out, endpoint.FormatYARA)
	if err != nil {
		t.Fatal(err)
	}
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	c := hostileCase()
	c.Findings = correlate.EvaluateExternal(res.Records, packs, correlate.ExternalOptions{}).Findings
	td := 0
	for _, f := range c.Findings {
		if strings.HasPrefix(f.RuleID, "TD_YARA_NUMASEC_") {
			td++
		}
	}
	if td != 2 {
		t.Fatalf("want 2 TD_YARA numasec findings, got %+v", c.Findings)
	}
	page := filepath.Join(dir, "report.html")
	if err := WriteHTML(c, page); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	if strings.Contains(html, xss) || strings.Contains(html, "<slug>") {
		t.Fatal("unescaped markup from a YARA match or rule description in the HTML report")
	}
	if !strings.Contains(html, "&lt;script&gt;numasec-xss&lt;/script&gt;") || !strings.Contains(html, "&lt;slug&gt;") {
		t.Fatal("the escaped text is missing: the test no longer reaches the report")
	}
}
