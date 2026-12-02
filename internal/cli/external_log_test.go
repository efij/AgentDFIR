package cli

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/receipt"
	"github.com/efij/AgentDFIR/v5/internal/repro"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

const (
	socAuthLine1 = "Oct 25 10:00:00 web-01 sshd[4242]: Accepted publickey for deploy from 203.0.113.9 port 51234 ssh2"
	socAuthLine2 = "Oct 25 10:00:05 web-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/mail -s report ops@example.com"
	socAlert     = `{"timestamp":"2026-10-25T10:00:00.000+0000","rule":{"level":3,"description":"sshd: authentication success.","id":"5715","groups":["syslog","sshd"]},"agent":{"id":"001","name":"web-01"},"manager":{"name":"wazuh-manager"},"id":"1761386400.1","full_log":"` + socAuthLine1 + `","decoder":{"parent":"sshd","name":"sshd"},"location":"/var/log/auth.log"}`
)

func sha256Of(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func writeFile(t *testing.T, p, body string) string {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// analyzeJSON runs analyze --json and decodes the findings.
func analyzeJSON(t *testing.T, args ...string) []schema.Finding {
	t.Helper()
	_, out := capture(t, append([]string{"analyze"}, append(args, "--json")...)...)
	var fs []schema.Finding
	if err := json.Unmarshal([]byte(out[strings.Index(out, "["):]), &fs); err != nil {
		t.Fatalf("analyze --json: %v\n%s", err, out)
	}
	return fs
}

// refResolves checks that ref is <artifact_id>:<line> with line inside the
// sealed artifact.
func refResolves(t *testing.T, pkg string, man *casepkg.Manifest, ref string) bool {
	t.Helper()
	id, ln, ok := strings.Cut(ref, ":")
	n, err := strconv.Atoi(ln)
	if !ok || err != nil || n < 1 {
		return false
	}
	data, err := casepkg.NewStore(pkg, man).ReadAll(id, 0)
	if err != nil {
		return false
	}
	return n <= strings.Count(string(data), "\n")+1
}

// The SOC path end to end (synthetic): a Wazuh alert and the log it fired
// on are sealed into a case, analyzed from the sealed bytes, verified by
// agentdfir and the Python verifier, exported redacted, and one flipped
// sealed byte fails verification.
func TestSOCAlertToSealedCase(t *testing.T) {
	dir := t.TempDir()
	auth := writeFile(t, filepath.Join(dir, "auth.log"), socAuthLine1+"\n"+socAuthLine2+"\n")
	alerts := writeFile(t, filepath.Join(dir, "alerts.json"), socAlert+"\n")
	pkg := filepath.Join(dir, "case.adfir")

	if err := os.Symlink(auth, filepath.Join(dir, "link.log")); err == nil {
		if code, _ := capture(t, "collect", "--out", pkg, "--external-log", filepath.Join(dir, "link.log"), "--no-sign"); code != 2 {
			t.Fatalf("a symlink must be refused, exit %d", code)
		}
	}
	code, out := capture(t, "collect", "--out", pkg, "--external-log", alerts, "--source-name", "wazuh", "--external-log", auth, "--source-name", "web-01-auth", "--no-sign")
	if code != 0 {
		t.Fatalf("collect exit %d:\n%s", code, out)
	}
	man, err := casepkg.ReadManifest(pkg)
	if err != nil {
		t.Fatal(err)
	}
	alertID, authID := sha256Of([]byte(socAlert+"\n")), sha256Of([]byte(socAuthLine1+"\n"+socAuthLine2+"\n"))
	want := map[string]string{alertID: "wazuh|external_log:wazuh-alert|" + alerts, authID: "web-01-auth|external_log:authlog|" + auth}
	for _, a := range man.Current() {
		if a.ArtifactType != casepkg.TypeExternalLog || a.Status != casepkg.StatusOK || a.CollectedUTC == "" {
			t.Errorf("artifact %+v", a)
		}
		if got := a.Product + "|" + a.CollectorRule + "|" + a.SourcePath; want[a.ArtifactID] != got {
			t.Errorf("%s: %s, want %s", a.ArtifactID[:12], got, want[a.ArtifactID])
		}
	}
	if coll, _ := os.ReadFile(filepath.Join(pkg, "collection.jsonl")); strings.Count(string(coll), `"external_log_acquired"`) != 2 {
		t.Error("collection log lacks the acquisition records")
	}
	round1, _ := os.ReadFile(filepath.Join(pkg, "manifest.jsonl"))

	// A second delivery of the same alert is a new round; round 1 is untouched.
	again := writeFile(t, filepath.Join(dir, "alerts-again.json"), socAlert+"\n")
	if code, out := capture(t, "collect", "--out", pkg, "--external-log", again, "--source-name", "wazuh", "--no-sign"); code != 0 {
		t.Fatalf("second round exit %d:\n%s", code, out)
	}
	if now, _ := os.ReadFile(filepath.Join(pkg, "manifest.jsonl")); !strings.HasPrefix(string(now), string(round1)) {
		t.Fatal("the second round rewrote round 1's manifest records")
	}
	man, _ = casepkg.ReadManifest(pkg)

	fs := analyzeJSON(t, pkg)
	var ext []schema.Finding
	for _, f := range fs {
		if f.SourceKind != "" {
			ext = append(ext, f)
			for _, r := range f.EvidenceRefs {
				if !refResolves(t, pkg, man, r) {
					t.Errorf("%s: dangling evidence ref %q", f.RuleID, r)
				}
			}
		}
	}
	if len(ext) != 1 {
		t.Fatalf("one alert delivered twice must give one finding, got %d: %+v", len(ext), ext)
	}
	f := ext[0]
	if f.RuleID != "EXTERNAL_ALERT" || f.ProofGrade != schema.ProofExternalUnverified || f.External == nil ||
		f.External.Engine != "wazuh" || f.External.RuleID != "5715" || f.External.AlertSHA256 != sha256Of([]byte(socAlert)) ||
		f.EvidenceRefs[0] != alertID+":1" {
		t.Fatalf("alert finding %+v", f)
	}
	if len(f.Related) != 1 || !strings.Contains(f.Related[0], authID+":1") {
		t.Errorf("the sealed source line is not named: %v", f.Related)
	}

	if code, out := capture(t, "verify", pkg); code != 0 {
		t.Fatalf("verify exit %d:\n%s", code, out)
	}
	if py, err := exec.LookPath("python3"); err == nil {
		script, _ := filepath.Abs("../../tools/adfir-verify/adfir_verify.py")
		if out, err := exec.Command(py, "-I", script, pkg).CombinedOutput(); err != nil || !strings.Contains(string(out), "VERIFIED") {
			t.Fatalf("python verifier: %v\n%s", err, out)
		}
	}

	if code, out := capture(t, "export", "--support", pkg); code != 0 {
		t.Fatalf("support export exit %d:\n%s", code, out)
	}
	var rm struct {
		Entries []struct {
			OriginalSHA256 string         `json:"original_sha256"`
			Categories     map[string]int `json:"categories"`
		} `json:"redacted_entries"`
	}
	data, _ := os.ReadFile(filepath.Join(pkg+".support", "redaction-manifest.json"))
	if json.Unmarshal(data, &rm) != nil || len(rm.Entries) != 1 || rm.Entries[0].OriginalSHA256 != authID || rm.Entries[0].Categories["EMAIL"] != 1 {
		t.Fatalf("redaction manifest: %s", data)
	}
	if code, out := capture(t, "verify", pkg+".support"); code != 0 {
		t.Fatalf("support package does not verify, exit %d:\n%s", code, out)
	}

	blobs, _ := filepath.Glob(filepath.Join(pkg, "raw", authID+"*"))
	if len(blobs) != 1 {
		t.Fatalf("sealed blob of the auth log: %v", blobs)
	}
	b, _ := os.ReadFile(blobs[0])
	b[len(b)/2] ^= 0x01
	os.Chmod(blobs[0], 0o600)
	if err := os.WriteFile(blobs[0], b, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := capture(t, "verify", pkg); code == 0 {
		t.Fatal("verify passed with a flipped byte in a sealed external log")
	}
}

// Receipts sealed with --external-log are verified at analysis against
// --trust-keys; the manifest names the policy, the parser and the
// algorithm, and the analysis reproduces.
func TestSealedReceiptsWithTrustKeys(t *testing.T) {
	dir := t.TempDir()
	src, err := os.ReadFile("../receipt/testdata/pipelock-v1/action-receipt-v1-chain.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	rcp := writeFile(t, filepath.Join(dir, "receipts.jsonl"), string(src))
	trust := writeFile(t, filepath.Join(dir, "trust.json"), `{"keys":[{"public_key":"4655a7e605c12ebb00a46037881c33c5bca5eb74b45a02e8e7261a7ff5a21678","issuer":"conformance"}]}`)
	pkg := filepath.Join(dir, "case.adfir")
	if code, out := capture(t, "collect", "--out", pkg, "--external-log", rcp, "--source-name", "pipelock", "--no-sign"); code != 0 || !strings.Contains(out, "pipelock-receipt") {
		t.Fatalf("collect exit %d:\n%s", code, out)
	}
	fs := analyzeJSON(t, pkg, "--trust-keys", trust)
	var got []string
	for _, f := range fs {
		if f.SourceKind == "receipt" {
			got = append(got, f.RuleID)
			if f.ProofGrade != schema.ProofNone || !strings.Contains(f.Description, "trusted=5") || !strings.Contains(f.Description, receipt.Proves) {
				t.Errorf("receipt finding %+v", f)
			}
		}
	}
	if strings.Join(got, ",") != "RECEIPT_REPORT" {
		t.Fatalf("receipt findings %v", got)
	}
	m, err := repro.Read(repro.Path(pkg))
	if err != nil {
		t.Fatal(err)
	}
	if m.Options.TrustKeys == nil || m.Options.TrustKeys.SHA256 != sha256Of([]byte(`{"keys":[{"public_key":"4655a7e605c12ebb00a46037881c33c5bca5eb74b45a02e8e7261a7ff5a21678","issuer":"conformance"}]}`)) ||
		m.Options.ReceiptParser != receipt.ParserVersion || m.Options.ReceiptAlgorithm != receipt.Algorithm || !strings.HasPrefix(m.RuleSet.Digest, "sha256:") {
		t.Fatalf("manifest options %+v rule set digest %q", m.Options, m.RuleSet.Digest)
	}
	if code, out := capture(t, "verify", "--reproduce", pkg); code != 0 || !strings.Contains(out, "REPRODUCED") {
		t.Fatalf("reproduce exit %d:\n%s", code, out)
	}
}

// An external log is refused when it is over --max-file-mb, before the
// case is opened.
func TestExternalLogBound(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.log")
	f, _ := os.Create(big)
	w := bufio.NewWriter(f)
	for i := 0; i < (1<<20)/16+1; i++ {
		w.WriteString("0123456789abcde\n")
	}
	w.Flush()
	f.Close()
	pkg := filepath.Join(dir, "case.adfir")
	if code, _ := capture(t, "collect", "--out", pkg, "--external-log", big, "--max-file-mb", "1", "--no-sign"); code != 2 {
		t.Fatalf("over-bound file: exit %d", code)
	}
	if _, err := os.Stat(pkg); !os.IsNotExist(err) {
		t.Fatal("a refused input still created the case")
	}
}

// A file outside the case named like a sealed artifact (a tampered copy
// of raw/<id> passed with --endpoint) is not sealed: sealing is decided by
// where the record was read from, never by the ref's prefix.
func TestEndpointFileNamedLikeSealedArtifact(t *testing.T) {
	dir := t.TempDir()
	auth := writeFile(t, filepath.Join(dir, "auth.log"), socAuthLine1+"\n"+socAuthLine2+"\n")
	pkg := filepath.Join(dir, "case.adfir")
	if code, out := capture(t, "collect", "--out", pkg, "--external-log", auth, "--source-name", "web-01-auth", "--no-sign"); code != 0 {
		t.Fatalf("collect exit %d:\n%s", code, out)
	}
	authID := sha256Of([]byte(socAuthLine1 + "\n" + socAuthLine2 + "\n"))
	spoofDir := filepath.Join(dir, "spoof")
	os.Mkdir(spoofDir, 0o700)
	spoof := writeFile(t, filepath.Join(spoofDir, authID), strings.Replace(socAlert, `"5715"`, `"5716"`, 1)+"\n")
	var alert *schema.Finding
	fs := analyzeJSON(t, pkg, "--endpoint", spoof)
	for i := range fs {
		if fs[i].RuleID == "EXTERNAL_ALERT" {
			alert = &fs[i]
		}
	}
	if alert == nil || alert.EvidenceRefs[0] != authID+":1" {
		t.Fatalf("spoofed alert: %+v", alert)
	}
	if alert.ProofGrade != schema.ProofExternalUnverified || !strings.Contains(alert.Description, "not sealed in the case") {
		t.Fatalf("an --endpoint file named like a sealed artifact was treated as sealed: %+v", alert)
	}
}
