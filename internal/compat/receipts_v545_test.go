package compat

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/analysis"
	"github.com/efij/AgentDFIR/v5/internal/repro"
)

// 5.45 adds the rule-set digest and the receipt fields to the analysis
// manifest. For a case without receipts or external logs nothing about
// the findings may change: a trust policy given anyway leaves the findings
// fingerprint as it was, and a reproduction against a manifest written
// before the new fields existed reports no difference because of them.
func TestReceiptFieldsLeaveOldCasesAlone(t *testing.T) {
	trust := filepath.Join(t.TempDir(), "trust.json")
	os.WriteFile(trust, []byte(`{"keys":[{"public_key":"4655a7e605c12ebb00a46037881c33c5bca5eb74b45a02e8e7261a7ff5a21678","issuer":"x"}]}`), 0o600)
	for _, p := range Packages() {
		p := p
		t.Run(p.Version, func(t *testing.T) {
			plain, err := p.Extract(filepath.Join(t.TempDir(), "plain"))
			if err != nil {
				t.Fatal(err)
			}
			res, err := analysis.Run(plain, analysis.Options{})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range res.Findings {
				if f.SourceKind != "" || f.ProofGrade != "" {
					t.Errorf("old case gained a 5.45 field: %s %s %s", f.RuleID, f.SourceKind, f.ProofGrade)
				}
			}
			m, _ := repro.Read(repro.Path(plain))
			withTrust, _ := p.Extract(filepath.Join(t.TempDir(), "trust"))
			if _, err := analysis.Run(withTrust, analysis.Options{TrustKeys: trust}); err != nil {
				t.Fatal(err)
			}
			m2, _ := repro.Read(repro.Path(withTrust))
			if m == nil || m2 == nil || m.FindingsFingerprint != m2.FindingsFingerprint {
				t.Fatalf("a trust policy changed the findings of a case without receipts: %v vs %v", m, m2)
			}
			if m.Options.TrustKeys != nil || m.Options.ReceiptParser != "" || m2.Options.ReceiptParser == "" || m.RuleSet.Digest == "" {
				t.Errorf("manifest fields: plain %+v / trust %+v", m.Options, m2.Options)
			}
			old := *m // as a pre-5.45 binary wrote it
			old.RuleSet.Digest = ""
			c := repro.Compare(&old, m, nil, nil)
			if !c.Reproduced || len(c.Differences) != 0 {
				t.Errorf("an old manifest compares with differences: %+v", c.Differences)
			}
		})
	}
}
