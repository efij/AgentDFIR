package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/analysis"
	"github.com/efij/AgentDFIR/v5/internal/custody"
	"github.com/efij/AgentDFIR/v5/internal/export"
	"github.com/efij/AgentDFIR/v5/internal/receipt"
	"github.com/efij/AgentDFIR/v5/internal/redact"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
	"github.com/efij/AgentDFIR/v5/internal/store"
)

const exportCapsuleUsage = `usage: agentdfir export <package-dir> --proof-capsule --finding <id> [--finding <id> ...]
                        [--out dir] [--redact secrets,emails,paths,ips[,custom:<file>] | --redact none]
                        [--include-artifact <artifact_id> ...] [--trust-keys file]
                        [--preview] [--approve <digest>] [--produced-at RFC3339] [--sign <key>]

Writes a proof capsule beside the case (default <package>.capsule): the
selected findings, the sealed line each evidence reference resolves to,
and capsule.json signed with this machine's key (or --sign). --finding is
an index, a finding key or a rule id. Excerpts are redacted by default
(all categories). --redact none (exact excerpts) and --include-artifact
(verbatim original artifact plus the case's SHA256SUMS, SEAL.sig and
manifest.jsonl) disclose raw bytes: run --preview first, then pass the
digest it prints with --approve. Check it with agentdfir verify <capsule>.
`

// cmdExportCapsule is `agentdfir export --proof-capsule`.
func cmdExportCapsule(args []string) int {
	fs := flag.NewFlagSet("export proof-capsule", flag.ContinueOnError)
	fs.Bool("proof-capsule", true, "write a proof capsule")
	out := fs.String("out", "", "output directory (default: <package>.capsule)")
	redactSpec := fs.String("redact", "all", "secrets,emails,paths,ips[,custom:<file>], or none for exact excerpts")
	trustKeys := fs.String("trust-keys", "", "receipt issuer trust policy for receipt statuses at export")
	preview := fs.Bool("preview", false, "print what would be disclosed and its digest; write nothing")
	approve := fs.String("approve", "", "disclosure digest from --preview (required for raw disclosure)")
	at := fs.String("produced-at", "", "fixed production time (RFC 3339); default SOURCE_DATE_EPOCH, then the clock")
	signKey := fs.String("sign", "", "ed25519 private key (default: this machine's key)")
	var findings, arts multiFlag
	fs.Var(&findings, "finding", "finding index, key or rule id (repeatable)")
	fs.Var(&arts, "include-artifact", "disclose this artifact verbatim (repeatable; needs --approve)")
	pkg, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil || fs.NArg() > 1 || (pkg != "" && fs.NArg() != 0) || len(findings) == 0 {
		fmt.Fprint(os.Stderr, exportCapsuleUsage)
		return 2
	}
	if pkg == "" {
		pkg = fs.Arg(0)
	}
	if pkg == "" {
		pkg = defaultCase()
	}
	if pkg == "" {
		fmt.Fprint(os.Stderr, exportCapsuleUsage)
		return 2
	}
	var r *redact.Redactor
	if *redactSpec != "none" {
		var err error
		if r, err = redact.Parse(*redactSpec); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		if r == nil {
			fmt.Fprintln(os.Stderr, "error: --redact needs categories, or none for exact excerpts")
			return 2
		}
	}
	when, _, err := producedAt(*at)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	var trust *receipt.Trust
	if *trustKeys != "" {
		if trust, err = receipt.LoadTrust(*trustKeys); err != nil {
			fmt.Fprintln(os.Stderr, "error: --trust-keys:", err)
			return 2
		}
	}
	c, err := loadReportCase(pkg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	binSHA := ""
	if exe, err := os.Executable(); err == nil {
		binSHA, _ = custody.FileSHA256(exe)
	}
	plan, err := export.PlanCapsule(pkg, c, export.CapsuleOptions{Findings: findings, Redactor: r, Artifacts: arts,
		Trust: trust, ProducedAt: when.Format("2006-01-02T15:04:05Z07:00"), BinarySHA256: binSHA})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if *preview {
		printCapsulePreview(plan)
		return 0
	}
	if plan.Raw && *approve != plan.Digest {
		fmt.Fprintln(os.Stderr, "error: this capsule discloses raw bytes (--redact none or --include-artifact); review them with --preview and pass the digest it prints with --approve")
		return 2
	}
	dst := *out
	if dst == "" {
		dst = strings.TrimRight(pkg, `/\`) + ".capsule"
	}
	key := *signKey
	if key == "" {
		if key, err = store.MachineKey(); err != nil {
			fmt.Fprintln(os.Stderr, "error: signing key:", err)
			return 1
		}
	}
	pub, sum, err := plan.Write(pkg, dst, key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	m := plan.Manifest
	if _, err := custody.Append(pkg, "proof_capsule_generated", map[string]any{
		"out": dst, "claims": len(m.Claims), "excerpts": len(m.Excerpts), "disclosed_artifacts": len(m.Artifacts),
		"manifest_sha256": sum, "disclosure_digest": plan.Digest, "redaction": strings.Join(m.Redaction.Spec.Categories, ","),
	}); err != nil {
		fmt.Fprintln(os.Stderr, "warning: custody activity not recorded:", err)
	}
	fmt.Printf("Proof capsule for case %s written to %s.\n", sanitize.Terminal(m.Case.CaseID), sanitize.Terminal(dst))
	fmt.Printf("  %d claim(s), %d excerpt(s) (%s), %d verbatim artifact(s)\n", len(m.Claims), len(m.Excerpts), disclosureWord(m), len(m.Artifacts))
	fmt.Printf("  %s sha256 %s, signed (ed25519, key %s)\n", export.CapsuleManifest, sum, pub)
	fmt.Printf("  %d limitation(s) listed in the manifest. Check it with: agentdfir verify %s --pubkey %s\n", len(m.Limitations), sanitize.Terminal(dst), pub)
	return 0
}

func disclosureWord(m *export.Capsule) string {
	if m.Redaction.Exact {
		return "exact"
	}
	return "redacted: " + strings.Join(m.Redaction.Spec.Categories, ",")
}

// printCapsulePreview shows every byte the capsule would disclose.
func printCapsulePreview(p *export.CapsulePlan) {
	data, _ := json.MarshalIndent(p.Manifest, "", "  ")
	fmt.Println("== capsule.json ==")
	fmt.Println(sanitize.Terminal(string(data)))
	for _, f := range p.Manifest.Files {
		if strings.HasPrefix(f.Path, "artifacts/") || strings.HasPrefix(f.Path, "seal/") {
			fmt.Printf("== %s (%d bytes, verbatim) ==\n", f.Path, f.Size)
			continue
		}
		fmt.Printf("== %s ==\n%s\n", f.Path, sanitize.Terminal(string(p.Files[f.Path])))
	}
	fmt.Printf("Disclosure digest: %s\n", p.Digest)
	if p.Raw {
		fmt.Println("This capsule discloses raw bytes. To write it, repeat the command with --approve " + p.Digest)
	}
}

// capsuleArg reports whether a positional argument of verify is a capsule.
func capsuleArg(args []string) bool {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") && export.IsCapsule(a) {
			return true
		}
	}
	return false
}

// cmdVerifyCapsule is `agentdfir verify <capsule>`.
func cmdVerifyCapsule(args []string) int {
	fs := flag.NewFlagSet("verify capsule", flag.ContinueOnError)
	pubkey := fs.String("pubkey", "", "pinned exporter public key (hex)")
	sealKey := fs.String("seal-pubkey", "", "pinned case seal public key (hex), to bind disclosed artifacts")
	casePkg := fs.String("case", "", "the original case, to check excerpts and claims against it")
	trustKeys := fs.String("trust-keys", "", "receipt issuer trust policy")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	pos, err := parseInterleaved(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "usage: agentdfir verify <capsule-dir> [--pubkey hex] [--seal-pubkey hex] [--case case.adfir] [--trust-keys file] [--json]")
		return 2
	}
	o := export.CapsuleVerifyOptions{IssuerKey: *pubkey, SealKey: *sealKey, Case: *casePkg}
	if *trustKeys != "" {
		if o.Trust, err = receipt.LoadTrust(*trustKeys); err != nil {
			fmt.Fprintln(os.Stderr, "error: --trust-keys:", err)
			return 2
		}
	}
	if o.Case != "" {
		o.CaseFindings = analysis.LoadFindings(o.Case)
	}
	c, err := export.VerifyCapsule(pos[0], o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if *asJSON {
		b, _ := json.MarshalIndent(c, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("Proof capsule:      %s\n", sanitize.Terminal(pos[0]))
		fmt.Printf("Integrity:          %s\n", c.Integrity)
		fmt.Printf("Issuer:             %s %s\n", c.Issuer, c.Signer)
		fmt.Printf("Original binding:   %s\n", c.Binding)
		fmt.Printf("Reproducibility:    %s\n", c.Reproducibility)
		for _, cl := range c.Claims {
			// Findings that predate proof grades carry none (docs/action-proof.md, Compatibility).
			grade := "grade not set"
			if cl.Grade != "" {
				grade = fmt.Sprintf("grade %q (asserted)", cl.Grade)
			}
			fmt.Printf("Claim %s\n    %s, %d disclosed, %d original-bound, %d withheld\n",
				sanitize.Terminal(cl.ID), grade, cl.Disclosed, cl.Bound, cl.Withheld)
			for _, r := range cl.Receipts {
				fmt.Printf("    receipt %s\n", sanitize.Terminal(r))
			}
		}
		for _, n := range c.Notes {
			fmt.Printf("  note: %s\n", sanitize.Terminal(n))
		}
		for _, p := range c.Problems {
			fmt.Printf("  - %s: %s\n", p.Code, sanitize.Terminal(p.Detail))
		}
		fmt.Printf("Status:             %s\n", c.Status)
	}
	if len(c.Problems) > 0 {
		return 1
	}
	return 0
}
