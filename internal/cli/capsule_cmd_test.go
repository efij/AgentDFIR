package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/export"
	"github.com/efij/AgentDFIR/v5/internal/seal"
	"github.com/efij/AgentDFIR/v5/internal/simulate"
)

// Planted values a default (redacted) capsule must never carry.
var plantedSecrets = []string{
	"AKIA" + "Q3EGRZJ7LMN2PX4T",
	"ghp_" + "R4nd0mT0k3nV4lu3F0rT3st1ngOnly000100",
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	"planted.analyst@example.org",
	"10.20.30.40",
}

func testKey(t *testing.T, dir, name string) (string, string) {
	t.Helper()
	priv := filepath.Join(dir, name+".key")
	if err := seal.GenerateKey(priv, filepath.Join(dir, name+".pub")); err != nil {
		t.Fatal(err)
	}
	pub, err := seal.PublicKeyHex(priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

// verifyBoth runs the Go and the Python verifier on a capsule and returns
// their status strings (python is "" when python3 is missing).
func verifyBoth(t *testing.T, dir string, args ...string) (string, string) {
	t.Helper()
	_, out := capture(t, append([]string{"verify", dir, "--json"}, args...)...)
	var g export.CapsuleCheck
	if err := json.Unmarshal([]byte(out), &g); err != nil {
		t.Fatalf("verify --json: %v\n%s", err, out)
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		return g.Status, ""
	}
	script, _ := filepath.Abs("../../tools/adfir-verify/adfir_verify.py")
	var pargs []string
	for i := 0; i+1 < len(args); i += 2 {
		if args[i] == "--pubkey" || args[i] == "--seal-pubkey" {
			pargs = append(pargs, args[i], args[i+1])
		}
	}
	pout, _ := exec.Command(py, append([]string{"-I", script, dir, "--json"}, pargs...)...).Output()
	var p struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(pout, &p); err != nil {
		t.Fatalf("python verifier: %v\n%s", err, pout)
	}
	return g.Status, p.Status
}

func wantBoth(t *testing.T, label, want, gs, ps string) {
	t.Helper()
	if gs != want || (ps != "" && ps != want) {
		t.Errorf("%s: go %s, python %s, want %s", label, gs, ps, want)
	}
}

func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "capsule")
	err := filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if fi.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// resign rewrites capsule.json through edit, refreshes the listed hashes
// and signs it with key: an exporter (or forger) that holds a key.
func resign(t *testing.T, dir, key string, edit func(m *export.Capsule)) {
	t.Helper()
	mp := filepath.Join(dir, export.CapsuleManifest)
	b, _ := os.ReadFile(mp)
	var m export.Capsule
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	edit(&m)
	for i, f := range m.Files {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path)))
		if err == nil {
			m.Files[i].SHA256, m.Files[i].Size = sha256Of(data), int64(len(data))
		}
	}
	out, _ := json.MarshalIndent(&m, "", "  ")
	if err := os.WriteFile(mp, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := seal.SignFile(mp, key, filepath.Join(dir, export.CapsuleSignature)); err != nil {
		t.Fatal(err)
	}
}

func approveDigest(t *testing.T, args ...string) string {
	t.Helper()
	code, out := capture(t, append(args, "--preview")...)
	m := regexp.MustCompile(`Disclosure digest: ([0-9a-f]{64})`).FindStringSubmatch(out)
	if code != 0 || m == nil {
		t.Fatalf("preview exit %d:\n%s", code, out)
	}
	return m[1]
}

func capsuleBytes(t *testing.T, dir string) string {
	var b strings.Builder
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			data, _ := os.ReadFile(p)
			b.Write(data)
			b.WriteString(p)
		}
		return nil
	})
	return b.String()
}

// KF02 acceptance: claims from two evidence sources, redacted and
// exact-source capsules, every mutation class through both verifiers, no
// planted secret in a default capsule, and agreement with the case.
func TestProofCapsule(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", filepath.Join(dir, "home"))
	issuer, issuerPub := testKey(t, dir, "issuer")
	_, otherPub := testKey(t, dir, "other")

	// Source 1: an agent transcript (process execution, resource effect).
	tc := scenarioPackage(t, "toxic-chain")
	if code, out := capture(t, "sign", "--key", issuer, tc); code != 0 {
		t.Fatalf("sign: %s", out)
	}
	analyzeJSON(t, tc)
	// Source 2: a SIEM alert sealed with --external-log, secrets planted.
	alert := strings.Replace(socAlert, `"full_log":"`, `"full_log":"token `+plantedSecrets[1]+` key `+plantedSecrets[0]+
		` mail `+plantedSecrets[3]+` from `+plantedSecrets[4]+` `, 1)
	soc := filepath.Join(dir, "soc.adfir")
	alerts := writeFile(t, filepath.Join(dir, "alerts.json"), alert+"\n")
	if code, out := capture(t, "collect", "--out", soc, "--external-log", alerts, "--source-name", "wazuh", "--no-sign"); code != 0 {
		t.Fatalf("collect: %s", out)
	}
	analyzeJSON(t, soc)

	// Default capsule: redacted, derivative only, no secret.
	red := filepath.Join(dir, "red.capsule")
	if code, out := capture(t, "export", tc, "--proof-capsule", "--finding", "SHELL_EXECUTION", "--finding", "LOG_DELETION",
		"--finding", "INSTRUCTION_FROM_TOOL_RESULT", "--finding", "PERMISSION_ESCALATION", "--finding", "MCP_WILDCARD_PERMISSIONS", "--sign", issuer, "--out", red); code != 0 {
		t.Fatalf("export: %s", out)
	}
	gs, ps := verifyBoth(t, red, "--pubkey", issuerPub)
	wantBoth(t, "redacted capsule", export.CapsuleDerivative, gs, ps)
	// Transcript findings carry no proof grade (action-proof.md, Compatibility):
	// the text output says so instead of printing an empty grade.
	if _, out := capture(t, "verify", red, "--pubkey", issuerPub); strings.Contains(out, `grade ""`) || !strings.Contains(out, "grade not set") {
		t.Errorf("ungraded claim printed as an empty grade:\n%s", out)
	}
	if py, err := exec.LookPath("python3"); err == nil {
		script, _ := filepath.Abs("../../tools/adfir-verify/adfir_verify.py")
		pout, _ := exec.Command(py, "-I", script, red, "--json", "--pubkey", issuerPub).Output()
		if strings.Contains(string(pout), `"proof_grade_asserted": ""`) {
			t.Errorf("python verifier emits an empty grade:\n%s", pout)
		}
	}
	socRed := filepath.Join(dir, "soc.capsule")
	if code, out := capture(t, "export", soc, "--proof-capsule", "--finding", "EXTERNAL_ALERT", "--sign", issuer, "--out", socRed); code != 0 {
		t.Fatalf("export soc: %s", out)
	}
	gs, ps = verifyBoth(t, socRed, "--pubkey", issuerPub)
	wantBoth(t, "soc capsule", export.CapsuleDerivative, gs, ps)
	for _, c := range []string{red, socRed} {
		all := capsuleBytes(t, c)
		for _, s := range plantedSecrets {
			if strings.Contains(all, s) {
				t.Errorf("%s: planted secret %q leaked", filepath.Base(c), s)
			}
		}
	}
	var rm export.Capsule
	b, _ := os.ReadFile(filepath.Join(red, export.CapsuleManifest))
	_ = json.Unmarshal(b, &rm)
	if len(rm.Claims) != 5 || len(rm.Artifacts) != 0 {
		t.Fatalf("redacted capsule: %d claims, %d artifacts", len(rm.Claims), len(rm.Artifacts))
	}
	withheld := 0
	for _, cl := range rm.Claims {
		for _, l := range cl.Evidence {
			if l.Withheld != "" {
				withheld++
			}
		}
	}
	if withheld == 0 {
		t.Error("a whole-artifact reference must be listed as withheld")
	}

	// With the case: bound and agreeing; without, reproduction refused.
	_, out := capture(t, "verify", red, "--pubkey", issuerPub, "--case", tc, "--json")
	var withCase export.CapsuleCheck
	_ = json.Unmarshal([]byte(out), &withCase)
	if withCase.Reproducibility != export.ReproAgrees || len(withCase.Problems) != 0 {
		t.Errorf("with --case: %+v", withCase)
	}
	_, out = capture(t, "verify", red, "--json")
	var alone export.CapsuleCheck
	_ = json.Unmarshal([]byte(out), &alone)
	if alone.Reproducibility != export.ReproNotPossible || alone.Issuer != export.IssuerUntrusted || alone.Status != export.CapsuleDerivative {
		t.Errorf("alone: %+v", alone)
	}

	// Raw disclosure needs the preview digest.
	args := []string{"export", tc, "--proof-capsule", "--finding", "SHELL_EXECUTION", "--finding", "LOG_DELETION", "--sign", issuer}
	art := rm.Excerpts[0].ArtifactID
	exact := filepath.Join(dir, "exact.capsule")
	raw := append(append([]string{}, args...), "--include-artifact", art, "--redact", "none", "--out", exact)
	if code, _ := capture(t, raw...); code != 2 {
		t.Fatal("raw disclosure without --approve must be refused")
	}
	if code, out := capture(t, append(raw, "--approve", approveDigest(t, raw...))...); code != 0 {
		t.Fatalf("approved export: %s", out)
	}
	sealPub := issuerPub // the case was signed with the same test key
	gs, ps = verifyBoth(t, exact, "--pubkey", issuerPub, "--seal-pubkey", sealPub)
	wantBoth(t, "exact-source capsule", export.CapsuleOriginalBound, gs, ps)
	gs, ps = verifyBoth(t, exact, "--pubkey", issuerPub)
	wantBoth(t, "exact-source capsule without the seal key", export.CapsuleDerivative, gs, ps)
	// Redacted excerpts with the artifact disclosed: agentdfir verify
	// reproduces the redaction and binds them; the Python verifier cannot,
	// so it does not.
	redArt := filepath.Join(dir, "redart.capsule")
	ra := append(append([]string{}, args...), "--include-artifact", art, "--out", redArt)
	if code, out := capture(t, append(ra, "--approve", approveDigest(t, ra...))...); code != 0 {
		t.Fatalf("redacted export with artifact: %s", out)
	}
	gs, ps = verifyBoth(t, redArt, "--pubkey", issuerPub, "--seal-pubkey", sealPub)
	if gs != export.CapsuleOriginalBound || (ps != "" && ps != export.CapsuleDerivative) {
		t.Errorf("redacted capsule with artifact: go %s (want %s), python %s (want %s)", gs, export.CapsuleOriginalBound, ps, export.CapsuleDerivative)
	}

	// Receipts: an exact capsule of a sealed signed receipt.
	src, err := os.ReadFile("../receipt/testdata/pipelock-v1/action-receipt-v1-chain.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	rc := filepath.Join(dir, "rc.adfir")
	if code, out := capture(t, "collect", "--out", rc, "--external-log", writeFile(t, filepath.Join(dir, "r.jsonl"), string(src)), "--no-sign"); code != 0 {
		t.Fatalf("collect receipts: %s", out)
	}
	analyzeJSON(t, rc)
	rcap := filepath.Join(dir, "rc.capsule")
	rargs := []string{"export", rc, "--proof-capsule", "--finding", "RECEIPT_REPORT", "--redact", "none", "--sign", issuer, "--out", rcap}
	if code, out := capture(t, append(rargs, "--approve", approveDigest(t, rargs...))...); code != 0 {
		t.Fatalf("receipt export: %s", out)
	}
	gs, ps = verifyBoth(t, rcap, "--pubkey", issuerPub)
	wantBoth(t, "receipt capsule", export.CapsuleDerivative, gs, ps)

	// Every mutation class, through both verifiers.
	mutations := []struct {
		name, base, want string
		args             []string
		mutate           func(d string)
	}{
		{"missing artifact", exact, export.FailArtifactMissing, nil, func(d string) {
			os.Remove(filepath.Join(d, "artifacts", art))
		}},
		{"missing excerpt", red, export.FailArtifactMissing, nil, func(d string) { os.Remove(filepath.Join(d, "excerpts", "e1.txt")) }},
		{"altered excerpt", red, export.FailExcerptAltered, nil, func(d string) {
			p := filepath.Join(d, "excerpts", "e1.txt")
			b, _ := os.ReadFile(p)
			os.WriteFile(p, append(b, '!'), 0o600)
		}},
		{"wrong key", red, export.FailSignerNotPinned, []string{"--pubkey", otherPub}, func(string) {}},
		{"substituted manifest", red, export.FailManifestSubstituted, nil, func(d string) {
			p := filepath.Join(d, export.CapsuleManifest)
			b, _ := os.ReadFile(p)
			os.WriteFile(p, []byte(strings.Replace(string(b), `"produced_at": "`, `"produced_at": "1`, 1)), 0o600)
		}},
		{"unsupported schema", red, export.FailUnsupportedSchema, nil, func(d string) {
			resign(t, d, issuer, func(m *export.Capsule) { m.Schema = "agentdfir.proof-capsule/2" })
		}},
		{"invalid signature", red, export.FailSignatureInvalid, nil, func(d string) {
			p := filepath.Join(d, export.CapsuleSignature)
			b, _ := os.ReadFile(p)
			s := string(b)
			i := strings.Index(s, "signature: ") + len("signature: ")
			c := byte('0')
			if s[i] == '0' {
				c = '1'
			}
			os.WriteFile(p, []byte(s[:i]+string(c)+s[i+1:]), 0o600)
		}},
		{"forged receipt", rcap, export.FailReceiptForged, nil, func(d string) {
			p := filepath.Join(d, "excerpts", "e1.txt")
			b, _ := os.ReadFile(p)
			forged := strings.Replace(string(b), `"verdict":"allow"`, `"verdict":"block"`, 1)
			if forged == string(b) {
				t.Fatal("receipt fixture has no allow verdict")
			}
			os.WriteFile(p, []byte(forged), 0o600)
			resign(t, d, issuer, func(m *export.Capsule) {
				m.Excerpts[0].SourceSHA256, m.Excerpts[0].Length = sha256Of([]byte(forged)), int64(len(forged))
			})
		}},
		{"misleading assertion", red, export.FailAssertion, nil, func(d string) {
			resign(t, d, issuer, func(m *export.Capsule) {
				cl := &m.Claims[0]
				r := cl.Finding.EvidenceRefs[0]
				r = regexp.MustCompile(`:(\d+) \(`).ReplaceAllString(r, ":99 (")
				cl.Finding.EvidenceRefs[0], cl.Evidence[0].Ref = r, r
			})
		}},
		{"grade without evidence", red, export.FailAssertion, nil, func(d string) {
			resign(t, d, issuer, func(m *export.Capsule) {
				cl := &m.Claims[0]
				cl.Finding.ProofGrade = "verified"
				for i := range cl.Evidence {
					cl.Evidence[i].Excerpt, cl.Evidence[i].Withheld = "", "not disclosed"
				}
			})
		}},
		{"altered disclosed artifact", exact, export.FailArtifactAltered, nil, func(d string) {
			p := filepath.Join(d, "artifacts", art)
			b, _ := os.ReadFile(p)
			b[len(b)/2] ^= 1
			os.WriteFile(p, b, 0o600)
		}},
		{"seal key not the case's", exact, export.FailBinding, []string{"--seal-pubkey", otherPub}, func(string) {}},
		{"symlinked directory", exact, export.FailPathUnsafe, nil, func(d string) {
			os.Rename(filepath.Join(d, "seal"), filepath.Join(d, "..", "seal-elsewhere"))
			os.Symlink(filepath.Join(d, "..", "seal-elsewhere"), filepath.Join(d, "seal"))
		}},
		{"unlisted file", red, export.FailUnlistedFile, nil, func(d string) {
			os.WriteFile(filepath.Join(d, "excerpts", "extra.txt"), []byte("x"), 0o600)
		}},
		{"excerpt not of the disclosed original", exact, export.FailExcerptAltered, []string{"--seal-pubkey", sealPub}, func(d string) {
			p := filepath.Join(d, "excerpts", "e1.txt")
			b, _ := os.ReadFile(p)
			b[0] ^= 0x20
			os.WriteFile(p, b, 0o600)
			resign(t, d, issuer, func(m *export.Capsule) { m.Excerpts[0].SourceSHA256 = sha256Of(b) })
		}},
		// An excerpt is bound only when its text was checked: an unknown
		// disclosure is refused, and a redaction the verifier cannot
		// reproduce leaves the altered text unbound (derivative).
		{"unknown disclosure", exact, export.FailAssertion, []string{"--seal-pubkey", sealPub}, func(d string) {
			p := filepath.Join(d, "excerpts", "e1.txt")
			b, _ := os.ReadFile(p)
			b[0] ^= 0x20
			os.WriteFile(p, b, 0o600)
			resign(t, d, issuer, func(m *export.Capsule) {
				for i := range m.Excerpts {
					m.Excerpts[i].Disclosure = ""
				}
			})
		}},
		{"unreproducible redaction", exact, export.CapsuleDerivative, []string{"--seal-pubkey", sealPub}, func(d string) {
			p := filepath.Join(d, "excerpts", "e1.txt")
			b, _ := os.ReadFile(p)
			b[0] ^= 0x20
			os.WriteFile(p, b, 0o600)
			resign(t, d, issuer, func(m *export.Capsule) {
				for i := range m.Excerpts {
					m.Excerpts[i].Disclosure = "redacted_excerpt"
				}
				m.Redaction.Exact, m.Redaction.Spec.Categories = false, []string{"custom"}
			})
		}},
	}
	seen := map[string]bool{}
	for _, mu := range mutations {
		d := copyDir(t, mu.base)
		mu.mutate(d)
		gs, ps := verifyBoth(t, d, mu.args...)
		wantBoth(t, mu.name, mu.want, gs, ps)
		seen[mu.want] = true
	}
	var codes []string
	for c := range seen {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	t.Logf("mutation outcomes: %s", strings.Join(codes, ", "))

	// Size relative to the full case.
	for _, p := range [][2]string{{tc, red}, {soc, socRed}, {rc, rcap}, {tc, exact}} {
		t.Logf("size: %s %d bytes, %s %d bytes (%.1f%% smaller)", filepath.Base(p[0]), dirSize(p[0]),
			filepath.Base(p[1]), dirSize(p[1]), 100*(1-float64(dirSize(p[1]))/float64(dirSize(p[0]))))
	}
}

// A capsule is refused from a case that does not verify.
func TestProofCapsuleRefusesUnverifiedCase(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", filepath.Join(dir, "home"))
	issuer, _ := testKey(t, dir, "issuer")
	pkg := scenarioPackage(t, "toxic-chain")
	analyzeJSON(t, pkg)
	blobs, _ := filepath.Glob(filepath.Join(pkg, "raw", "*"))
	if len(blobs) == 0 {
		t.Fatal("no blobs")
	}
	os.Chmod(blobs[0], 0o600)
	b, _ := os.ReadFile(blobs[0])
	b[0] ^= 1
	os.WriteFile(blobs[0], b, 0o600)
	if code, _ := capture(t, "export", pkg, "--proof-capsule", "--finding", "0", "--sign", issuer, "--out", filepath.Join(dir, "c")); code != 1 {
		t.Fatalf("export from a tampered case: exit %d", code)
	}
}

// Size of a capsule relative to its full case, per simulated scenario: one
// capsule per case carrying every finding whose rule fired (the largest
// capsule the case allows), redacted. Logged for release evidence.
func TestProofCapsuleSize(t *testing.T) {
	if testing.Short() {
		t.Skip("builds every scenario")
	}
	dir := t.TempDir()
	t.Setenv("HOME", filepath.Join(dir, "home"))
	issuer, _ := testKey(t, dir, "issuer")
	var ratios [2][]float64
	for _, sc := range simulate.Scenarios {
		pkg := scenarioPackage(t, sc)
		fs := analyzeJSON(t, pkg)
		if len(fs) == 0 {
			continue
		}
		args := []string{"export", pkg, "--proof-capsule", "--sign", issuer, "--out", filepath.Join(dir, sc+".capsule")}
		for i := range fs {
			args = append(args, "--finding", strconv.Itoa(i))
		}
		if code, out := capture(t, args...); code != 0 {
			t.Fatalf("%s: export exit %d: %s", sc, code, out)
		}
		one := filepath.Join(dir, sc+".one.capsule")
		if code, out := capture(t, "export", pkg, "--proof-capsule", "--sign", issuer, "--out", one, "--finding", "0"); code != 0 {
			t.Fatalf("%s: export exit %d: %s", sc, code, out)
		}
		cs, all, single := dirSize(pkg), dirSize(filepath.Join(dir, sc+".capsule")), dirSize(one)
		var m export.Capsule
		b, _ := os.ReadFile(filepath.Join(dir, sc+".capsule", export.CapsuleManifest))
		_ = json.Unmarshal(b, &m)
		refs, withheld := 0, 0
		for _, cl := range m.Claims {
			for _, l := range cl.Evidence {
				refs++
				if l.Withheld != "" {
					withheld++
				}
			}
		}
		ratios[0] = append(ratios[0], 1-float64(all)/float64(cs))
		ratios[1] = append(ratios[1], 1-float64(single)/float64(cs))
		t.Logf("size %-20s case %6d | all %2d findings: capsule %6d (%.1f%% smaller), %d/%d refs withheld | finding 0: capsule %5d (%.1f%% smaller)",
			sc, cs, len(fs), all, 100*ratios[0][len(ratios[0])-1], withheld, refs, single, 100*ratios[1][len(ratios[1])-1])
	}
	for i, label := range []string{"all-findings", "one-finding"} {
		if n := len(ratios[i]); n > 0 {
			sort.Float64s(ratios[i])
			t.Logf("median %s reduction over %d scenarios: %.1f%%", label, n, 100*(ratios[i][(n-1)/2]+ratios[i][n/2])/2)
		}
	}
}
