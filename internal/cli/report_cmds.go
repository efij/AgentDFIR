package cli

import (
	"encoding/json"
	"flag"
	"time"

	"fmt"
	"github.com/efij/AgentDFIR/v5/internal/analysis"
	"github.com/efij/AgentDFIR/v5/internal/overlay"
	"github.com/efij/AgentDFIR/v5/internal/schema"
	"os"
	"path/filepath"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/encrypt"
	"github.com/efij/AgentDFIR/v5/internal/export"
	"github.com/efij/AgentDFIR/v5/internal/notes"
	"github.com/efij/AgentDFIR/v5/internal/report"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
	"github.com/efij/AgentDFIR/v5/internal/seal"
	"github.com/efij/AgentDFIR/v5/internal/supportpkg"
)

// cmdReport renders HTML/JSON/CSV/STIX/OTel outputs for a package.
func cmdReport(args []string) int {
	if len(args) > 0 && args[0] == "accountability" {
		return cmdReportAccountability(args[1:])
	}
	if isRSMFReport(args) {
		return cmdReportRSMF(args)
	}
	if isProofReport(args) {
		return cmdReportProof(args)
	}
	if isReportFormat(args, "impact") {
		return cmdReportImpact(args)
	}
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	format := fs.String("format", "html", "html|pdf|json|csv|stix|otel|ocsf|sarif|timesketch|l2tcsv|all")
	outDir := fs.String("out", "", "output directory (default: <package>/reports)")
	// Accept the package either first or last: `report pkg --format x` is how
	// people type it; `report --format x pkg` is how flag parsing wants it.
	pkg, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil || (pkg == "" && fs.NArg() != 1) || (pkg != "" && fs.NArg() != 0) {
		fmt.Fprintln(os.Stderr, "usage: agentdfir report <package-dir> [--format html|pdf|json|csv|stix|otel|ocsf|sarif|timesketch|l2tcsv|all] [--out dir]\n       agentdfir report <package-dir> --format rsmf [--out dir] [--session ID ...] [--redact ...]\n       agentdfir report <package-dir> --format proof [--json] [--session ID]\n       agentdfir report <package-dir> --format impact [--json] [--session ID] [--case PKG ...]")
		return 2
	}
	if pkg == "" {
		pkg = fs.Arg(0)
	}
	switch *format {
	case "html", "pdf", "json", "csv", "stix", "otel", "ocsf", "sarif", "timesketch", "l2tcsv", "all":
	default:
		fmt.Fprintf(os.Stderr, "unknown report format %q\n", sanitize.Terminal(*format))
		return 2
	}

	man, err := report.ReadManifest(pkg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	ci, _ := report.ReadCaseInfo(pkg)
	vres, _ := casepkg.Verify(pkg)
	// Reports render the SAME analysis run the analyst saw (states included).
	if _, err := analysis.Ensure(pkg, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	res := &schema.Normalized{Events: analysis.LoadEvents(pkg), Entities: analysis.LoadEntities(pkg)}
	findings := analysis.LoadFindings(pkg)

	c := &report.Case{
		Manifest: man, CaseInfo: ci, Verify: vres,
		Events: res.Events, Entities: res.Entities, Findings: findings,
	}
	if st, _ := notes.Open(pkg).Load(); st.Records > 0 {
		c.Notes = st // the analyst's verdicts, pins and notes travel with the report
	}

	dir := *outDir
	if dir == "" {
		dir = filepath.Join(pkg, "reports")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}

	var written []string
	do := func(name string, fn func() error) bool {
		if err := fn(); err != nil {
			fmt.Fprintln(os.Stderr, "error writing "+name+":", err)
			return false
		}
		written = append(written, filepath.Join(dir, name))
		return true
	}
	want := func(f string) bool { return *format == "all" || *format == f }

	ok := true
	undated := 0
	if want("html") {
		ok = do("report.html", func() error { return report.WriteHTML(c, filepath.Join(dir, "report.html")) }) && ok
	}
	if want("pdf") {
		ok = do("report.pdf", func() error {
			custody, _ := report.ReadCustody(pkg)
			sigState := "none (package is unsigned)"
			if sr, err := seal.Verify(pkg, ""); err != nil {
				sigState = "error: " + err.Error()
			} else if sr.Present && sr.Valid {
				sigState = "VALID (ed25519, key " + sr.PublicKey + ")"
			} else if sr.Present {
				sigState = "INVALID — " + sr.Reason
			}
			replaced, err := report.WritePDF(c, custody, sigState, filepath.Join(dir, "report.pdf"), report.PDFOptions{})
			if replaced > 0 {
				fmt.Printf("Note: %d character(s) outside the PDF core-font set rendered as '?' (evidence unaffected).\n", replaced)
			}
			return err
		}) && ok
	}
	if want("json") {
		ok = do("report.json", func() error { return report.WriteJSON(c, filepath.Join(dir, "report.json")) }) && ok
	}
	if want("csv") {
		ok = do("findings.csv", func() error { return report.WriteFindingsCSV(c, filepath.Join(dir, "findings.csv")) }) && ok
		ok = do("timeline.csv", func() error { return report.WriteTimelineCSV(c, filepath.Join(dir, "timeline.csv")) }) && ok
	}
	if want("stix") {
		ok = do("findings.stix.json", func() error {
			return export.WriteSTIXBundle(stixInput(pkg, man.CaseID, man.CreatedUTC, findings), filepath.Join(dir, "findings.stix.json"))
		}) && ok
	}
	if want("otel") {
		ok = do("events.otel.json", func() error { return export.WriteOTel(res.Events, filepath.Join(dir, "events.otel.json")) }) && ok
	}
	if want("ocsf") {
		ok = do("events.ocsf.jsonl", func() error { return export.WriteOCSFEvents(res.Events, filepath.Join(dir, "events.ocsf.jsonl")) }) && ok
		ok = do("findings.ocsf.jsonl", func() error {
			return export.WriteOCSFFindings(findings, man.CaseID, filepath.Join(dir, "findings.ocsf.jsonl"))
		}) && ok
	}
	if want("sarif") {
		ok = do("findings.sarif.json", func() error {
			return export.WriteSARIF(findings, man.CaseID, filepath.Join(dir, "findings.sarif.json"))
		}) && ok
	}
	if want("timesketch") {
		ok = do("timeline.timesketch.jsonl", func() error {
			st, err := report.WriteTimesketchJSONL(c, filepath.Join(dir, "timeline.timesketch.jsonl"))
			undated = st.Undated
			return err
		}) && ok
	}
	if want("l2tcsv") {
		ok = do("timeline.l2tcsv", func() error {
			_, err := report.WriteL2TCSV(c, filepath.Join(dir, "timeline.l2tcsv"))
			return err
		}) && ok
	}

	fmt.Printf("Report(s) written for case %s:\n", man.CaseID)
	for _, w := range written {
		fmt.Printf("  %s\n", w)
	}
	if undated > 0 {
		fmt.Printf("Note: %d event(s) without a timestamp were omitted from the Timesketch export (present in timeline.l2tcsv / timeline.csv).\n", undated)
	}
	if !ok {
		return 1
	}
	return 0
}

// cmdExport handles `export --support`, `export custody` and the portable
// case file.
func cmdExport(args []string) int {
	if len(args) > 0 && args[0] == "custody" {
		return cmdExportCustody(args[1:])
	}
	if hasFlag(args, "proof-capsule") {
		return cmdExportCapsule(args)
	}
	if hasFlag(args, "production") {
		return cmdExportProduction(args)
	}
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	support := fs.Bool("support", false, "produce a redacted support package instead of a portable case file")
	out := fs.String("out", "", "output path")
	pos, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil || fs.NArg() > 1 || (pos != "" && fs.NArg() != 0) {
		fmt.Fprintln(os.Stderr, "usage: agentdfir export [<case.adfir>] [--out case.adfir.tgz]      one file to open on another computer\n       agentdfir export --support <case.adfir> [--out support.adfir]   redacted package for vendor support")
		return 2
	}
	if pos == "" {
		pos = fs.Arg(0)
	}
	if !*support {
		return cmdExportCase(pos, *out)
	}
	if pos == "" {
		fmt.Fprintln(os.Stderr, "usage: agentdfir export --support <package-dir> [--out support.adfir]")
		return 2
	}
	src := pos
	dst := *out
	if dst == "" {
		dst = src + ".support"
	}
	rm, err := supportpkg.Export(src, dst)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	total := 0
	for _, e := range rm.RedactedEntries {
		for _, n := range e.Categories {
			total += n
		}
	}
	fmt.Printf("Support package written to %s\n", dst)
	fmt.Printf("Redacted %d secret/PII value(s) across %d artifact(s). Categories/counts recorded in redaction-manifest.json (no values stored).\n",
		total, len(rm.RedactedEntries))
	fmt.Println("Original forensic package is unmodified.")
	return 0
}

// cmdKeygen generates an ed25519 signing keypair.
func cmdKeygen(args []string) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	priv := fs.String("priv", "agentdfir.key", "private key output path")
	pub := fs.String("pub", "agentdfir.pub", "public key output path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := seal.GenerateKey(*priv, *pub); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("Wrote private key %s and public key %s (ed25519).\n", *priv, *pub)
	return 0
}

// cmdSign signs a package's SHA256SUMS, or (with --file) writes a
// detached signature for an arbitrary file such as a knowledge pack.
func cmdSign(args []string) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	key := fs.String("key", "", "private key path")
	file := fs.Bool("file", false, "sign an arbitrary file (detached .sig) instead of a package")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *key == "" {
		fmt.Fprintln(os.Stderr, "usage: agentdfir sign --key <private-key> [--file] <package-dir|file>")
		return 2
	}
	if *file {
		sig := fs.Arg(0) + ".sig"
		if err := seal.SignFile(fs.Arg(0), *key, sig); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		fmt.Printf("Signed %s -> %s (ed25519 detached).\n", fs.Arg(0), sig)
		return 0
	}
	if err := seal.Sign(fs.Arg(0), *key); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("Signed %s (SEAL.sig written).\n", fs.Arg(0))
	return 0
}

// cmdEncrypt encrypts a sealed package directory to a single file.
func cmdEncrypt(args []string) int {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	out := fs.String("out", "", "output .adfir.enc file")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: agentdfir encrypt <package-dir> [--out file.adfir.enc]")
		return 2
	}
	pass := os.Getenv("AGENTDFIR_PASSPHRASE")
	if pass == "" {
		fmt.Fprintln(os.Stderr, "set AGENTDFIR_PASSPHRASE (passphrase is never taken as a CLI argument)")
		return 2
	}
	dst := *out
	if dst == "" {
		dst = fs.Arg(0) + ".enc"
	}
	if err := encrypt.Encrypt(fs.Arg(0), dst, pass); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("Encrypted package written to %s (AES-256-GCM). Logical paths are not in the clear.\n", dst)
	return 0
}

// cmdDecrypt extracts an encrypted package.
func cmdDecrypt(args []string) int {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	out := fs.String("out", "", "output package directory")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: agentdfir decrypt <file.adfir.enc> [--out dir]")
		return 2
	}
	pass := os.Getenv("AGENTDFIR_PASSPHRASE")
	if pass == "" {
		fmt.Fprintln(os.Stderr, "set AGENTDFIR_PASSPHRASE")
		return 2
	}
	dst := *out
	if dst == "" {
		dst = strings.TrimSuffix(fs.Arg(0), ".enc")
	}
	if err := encrypt.Decrypt(fs.Arg(0), dst, pass); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("Decrypted package extracted to %s. Run `agentdfir verify %s` to confirm integrity.\n", dst, dst)
	return 0
}

// stixInput gathers what the STIX bundle needs beyond the findings: the
// known-incident IOC hunt and the case's creation time (the bundle's one
// timestamp, so a re-export is byte-identical).
func stixInput(pkg, caseID, createdUTC string, findings []schema.Finding) export.STIXInput {
	in := export.STIXInput{Findings: findings, CaseID: caseID}
	if t, err := time.Parse(time.RFC3339Nano, createdUTC); err == nil {
		in.Created = t
	}
	if data, err := overlay.ReadFile(filepath.Join(pkg, "detections", "hunt.json")); err == nil {
		_ = json.Unmarshal(data, &in.Hunt)
	}
	return in
}
