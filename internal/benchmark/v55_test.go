package benchmark

import (
	"strings"
	"testing"
)

// TestV55Suites runs the upstream, external and kf suites the way the
// quick benchmark does and requires each to pass with every check listed.
func TestV55Suites(t *testing.T) {
	r := newReport()
	runV55Suites(r, Options{Quick: true}, t.TempDir())
	for _, name := range []string{"upstream conformance", "external", kfName} {
		s := suiteNamed(t, r, name)
		t.Logf("%s: %s", name, s.Summary)
		if s.Status != SuitePass {
			t.Errorf("%s %s: %s\n  %s", name, s.Status, s.Summary, strings.Join(r.Failures, "\n  "))
		}
	}
	for _, c := range append(r.V55.External, r.V55.KF...) {
		t.Logf("  %s: %s", c.Name, c.Got)
	}
	if u := r.V55.Upstream; u == nil || u.SupportedRules == 0 || u.SupportedAgree != u.SupportedEvents || u.Items == 0 {
		t.Errorf("upstream: %+v", u)
	}
	if len(r.V55.External) != len(adapterCases())+1 || len(r.V55.KF) < 20 || r.V55.ImpactEval == nil {
		t.Errorf("checks: external %d, kf %d, impact %v", len(r.V55.External), len(r.V55.KF), r.V55.ImpactEval)
	}
}

func TestUpstreamSkipsWithoutCheckout(t *testing.T) {
	defer func(f func(string) string) { repoFinder = f }(repoFinder)
	repoFinder = func(string) string { return "" }
	r := newReport()
	r.V55 = &V55{}
	upstreamSuite(r, Options{})
	if s := suiteNamed(t, r, "upstream conformance"); s.Status != SuiteSkip || len(r.Failures) != 0 {
		t.Fatalf("%+v %v", s, r.Failures)
	}
}

func TestGitBlob(t *testing.T) {
	// git hash-object of an empty file and of "hello\n".
	if gitBlob(nil) != "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391" || gitBlob([]byte("hello\n")) != "ce013625030ba8dba906f756967f9e9ca394464a" {
		t.Fatal(gitBlob(nil))
	}
}
