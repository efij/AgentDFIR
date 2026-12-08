// Package cli wires the agentdfir subcommands. Standard library only.
package cli

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"github.com/efij/AgentDFIR/v5/internal/export"
	"os"
	"os/user"
	"path/filepath"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/collector"
	"github.com/efij/AgentDFIR/v5/internal/hostpersist"
	"github.com/efij/AgentDFIR/v5/internal/integrity"
	"github.com/efij/AgentDFIR/v5/internal/live"
	"github.com/efij/AgentDFIR/v5/internal/macoshost"
	"github.com/efij/AgentDFIR/v5/internal/products"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
	"github.com/efij/AgentDFIR/v5/internal/seal"
	"github.com/efij/AgentDFIR/v5/internal/selfcheck"
	"github.com/efij/AgentDFIR/v5/internal/version"
)

const usage = `agentdfir — open-source DFIR for AI agents. Evidence in, verdicts out. Nothing leaves your machine.

ONE COMMAND (this machine, this user)
  agentdfir run                 detect → collect every agent → analyze → open the results in your browser
  agentdfir run --no-serve      same, print the findings and stop (scripts, CI)
     Writes to one case per host/user under $AGENTDFIR_HOME (default ~/.agentdfir), so running it
     again — from anywhere — adds a round to that case instead of copying every byte a second time.
     --out <dir> picks the location · --new starts a fresh case · --jobs N sets acquisition workers
     --recollect re-reads everything · --full-plugins includes node_modules/.git · --no-share keeps
     this case's bytes out of the shared store

THE 4-STEP WORKFLOW (the same thing, one step at a time)
  1. See what's installed      agentdfir detect
  2. Collect evidence          agentdfir collect --product claude            (sealed .adfir package)
  3. Analyze everything        agentdfir analyze <pkg>                        (detections, MCP audit, provenance…)
  4. Look at the results       agentdfir serve <pkg>                          (browser, 127.0.0.1 only)

COLLECT — where the evidence is
  agentdfir collect --product <claude|cowork|codex|cursor|gemini|copilot|…> [--live]  this machine, this user
  agentdfir collect --product claude --path /mnt/image/Users/x                  a copied home / mounted image
  agentdfir collect --import <kape-or-velociraptor-tree>                        every user, every agent, one package
  agentdfir collect --docker <container|export.tar>                            a container (read-only export)
  agentdfir collect --archive <zip|tar|tgz>                                    CI artifact, support bundle, vendor export
  agentdfir collect --ai-export <zip|dir>                                      ChatGPT / Claude.ai / DeepSeek / Gemini Takeout export, UFDR
  agentdfir collect --suite-export <path>                                      UFDR, AXIOM CSV / Portable Case, Plaso timeline, Autopsy report (docs/forensic-suite-interop.md)
  agentdfir collect --image <E01|raw|.001|vhd|vhdx|vmdk|qcow2|dmg|sparsebundle>  forensic disk image, read-only (NTFS, ext2/3/4, FAT, exFAT, XFS, Btrfs, LVM2, APFS, HFS+; docs/disk-images.md)
      --recover-deleted · --include-vss   NTFS: also seal recoverable deleted content (RECOVERED_UNVERIFIED) · read Volume Shadow Copies
      --include-browser   any mode above, and "run": also take browser history (opt-in; only AI-service visits are parsed)
      --include-macos-host  current-user / --path: also take macOS host state (launchd, BTM, TCC.db, keychain listing; opt-in)
  agentdfir collect --external-log <alerts.json> [--source-name wazuh] --out <pkg>   seal another system's log or alert export as received (repeatable)
  agentdfir verify <pkg>                                                       prove the package was not modified
  agentdfir verify --reproduce <pkg> [--manifest f]                            re-run the recorded analysis, compare findings fingerprints
  agentdfir compact <pkg>                                                      delete the regenerable analysis overlay (analyze rebuilds it)
  agentdfir store status | store gc                                            shared evidence store: what it holds, reclaim what no case uses

ANALYZE — one command runs every stage, in order
  agentdfir analyze <pkg>                                    detections + attack chains + MCP audit + provenance
      --endpoint <auditd.log|sysmon.xml|export.jsonl>        add OS telemetry: which tool calls the OS confirms or contradicts
      --gateway-log <gw.jsonl>                               add your MCP gateway log: which MCP calls it confirms
      --rules <dir>  --honeytokens <file>                    extra rule packs, planted canaries
      --trust-keys <policy.json>                             issuer keys for receipts sealed with collect --external-log
  (triage = same as analyze. Single stages, for scripts: correlate · mcp audit · provenance · normalize)

LOOK — same results, different views
  agentdfir serve <pkg> [--open]          browser: sessions, attack chains, timeline, raw evidence, search, case notes
  agentdfir timeline <pkg>                the unified timeline in your terminal
  agentdfir investigate <pkg>             interactive terminal explorer
  agentdfir replay <pkg>                  step through one session
  agentdfir replay ~/.agentdfir/monitor   step through a black-box recording (journal checked first)
  agentdfir explain <pkg>                 plain-language case digest (no AI, nothing sent anywhere)
  agentdfir gaps <pkg> [--json]           what the evidence does not show, and what to collect next
  agentdfir lineage <pkg> [--finding id|--session id] [--format text|json|mermaid|dot]   human → agent → tool → process → destination
  agentdfir correlate-cases <a> <b> [...] [--graph] [--json]   what several cases share; --graph: typed cross-case activity graph
  agentdfir reconstruct <pkg|case> [...] [--json|--mermaid|--dot] [--out f]   one incident across hosts: timeline, delegation, hand-offs, stages, missing evidence
  agentdfir supply-chain <pkg> [--json] [--out f] [--since T]   skills, plugins, hooks, MCP servers: origin, hash history, drift, invocations

MOVE A CASE — look at another computer's case here
  agentdfir export [<pkg>]                one file (<case>.adfir.tgz) + its SHA-256; default: this machine's case
  agentdfir open <file|pkg>               unpack, verify the seal, analyze and open the explorer

KNOWN INCIDENTS & UNTRUSTED REPOS
  agentdfir hunt [<pkg>] [--path ~/src]   was this machine hit by s1ngularity, Shai-Hulud, keyv, SANDWORM_MODE, postmark-mcp…?
      --incident id,… · --iocs <stix|misp|pack.json> · --list · --json      (exit 1 on a hit)
  agentdfir hunt --endpoint <log> [--rules <dir>]   rule packs' field rules over an OS, network or cloud log or alert export; no case needed
  agentdfir scan-repo [dir]               before an agent opens it: committed hooks, folderOpen tasks, MCP servers, injected instructions
      --sarif out.sarif · --fail-on critical|high|medium|none · --json       (CI gate; GitHub Action: efij/AgentDFIR)
  agentdfir decode [file|-]               unwrap base64/base32/hex/gzip/zlib/bzip2/UTF-16LE payloads offline, nothing executed

PROTECT — stop it happening again (the only command that changes files outside a case)
  agentdfir mitigate                      plan: guardrails for your agents' settings + fixes, nothing written
  agentdfir mitigate --apply              apply the default packs and fixes (asks per file; backed up, reversible)
  agentdfir mitigate --status | --revert <id> | --revert-all | --export managed

EXPORT — hand results to other tools
  agentdfir report <pkg> --format pdf|html|json|csv|stix|otel|ocsf|sarif|timesketch|l2tcsv|all
  agentdfir report <pkg> --format impact [--json] [--case <pkg2>]...   impact ledger: verified effects and unknown scope per resource
  agentdfir export <pkg> --proof-capsule --finding <id>... [--redact all|none|secrets,…] [--preview | --approve <digest>]
                       [--trust-keys f] [--sign <key>] [--out dir]   one claim plus the sealed lines behind it, signed
  agentdfir verify <capsule> [--pubkey hex] [--seal-pubkey hex] [--case <pkg>]   check a proof capsule offline
                                          (independent check: python3 tools/adfir-verify/adfir_verify.py <capsule>)
  agentdfir export --support <pkg>        redacted package for vendor support
  agentdfir rules list --packs rules      every detection with its MITRE ATT&CK / ATLAS mapping
  agentdfir rules export --sigma <dir>    detection rules as Sigma for your SIEM

ACCOUNTABILITY — who asked, who allowed, what happened (not legal advice)
  agentdfir report accountability [<pkg>] [--session id] [--finding rule] [--format md|json|html|all]
  agentdfir case authorize [<pkg>] --by <name> --basis <text>   record who authorized the acquisition
  agentdfir case log [<pkg>]              the sealed custody log + the post-seal activity log
  agentdfir export custody [<pkg>] --out <dir|zip> [--certify --name … --title … --org …]
  agentdfir selfcheck --offline           prove on this machine: nothing sent, executed, or written outside the case
  agentdfir benchmark [--json] [--out f]  SYNTHETIC accuracy benchmark: detection, evidence states, provenance, tamper detection

EDISCOVERY — derivative productions for legal review (structural RSMF validation; no admissibility claim)
  agentdfir report <pkg> --format rsmf [--session id] [--redact secrets,emails,paths,ips]   RSMF 2.0 per session
  agentdfir report <pkg> --format proof [--json] [--session id]   per-action evidence chain, coverage and collection health
  agentdfir export <pkg> --production [--out dir] [--examiner n] [--redact …] [--produced-at t]   production set + manifest

BEFORE AN INCIDENT
  agentdfir monitor --detect --alert <url|file>      live sensor: findings pushed as they happen
  agentdfir monitor --journal [--journal-anchor f]   hash-chain every transcript append; later edits become provable
  sudo agentdfir monitor --es [--es-events a,b]     macOS: also capture Endpoint Security events via Apple's eslogger (root + Full Disk Access)
  agentdfir journal verify [--anchor <head>]         check the journal, an off-host anchor and the recorder's captures
  agentdfir monitor --record [--auditd f] [--tail f]... [--retain 7d,2GB]
                                                     black-box recorder: journaled OS telemetry + MCP config changes
                                                     add --detect to run field rules on the tailed logs as lines arrive
  agentdfir monitor --freeze-on HIGH[,rule-id] [--freeze-pre 15m] [--freeze-post 5m] [--freeze-budget 512MiB] [--freeze-dir d]
                                                     incident AutoFreeze: a matching finding holds the recorder window
                                                     and seals it into a case (implies --record --detect)
  agentdfir monitor freeze --reason <text>             ask the running monitor to freeze now
  agentdfir monitor freeze status [--json] | monitor freeze release <incident-id> --reason <text>
  agentdfir monitor status [--json]                  recorder health: sources, gaps, retention, journal anchor
  agentdfir run --endpoint ~/.agentdfir/monitor      investigate a recording: correlate transcripts with it
  agentdfir mcp audit                                MCP servers on this machine: unpinned, plaintext, poisoned
  agentdfir extensions [--path <home>]               IDE extensions, agent plugins, skills: hidden loaders, remote hooks
  agentdfir baseline create|check · agentdfir diff <a> <b>     known-good configs and drift
  agentdfir simulate --scenario list                 synthetic incidents: keyv-hook, sandworm-mcp, s1ngularity, mcpoison-rugpull,
                                                     pocketos-wipe, swarm-antiforensics, toxic-chain, orphan-agent

TRUST & KEYS
  agentdfir keygen · sign --key <k> <pkg> · encrypt <pkg> · decrypt <file> · inspect <pkg>
  agentdfir packs list|add|validate|init             add a new AI agent product with one signed JSON file
  agentdfir rules validate <dir> · update-packs · version

Collect flags: --out <dir>  --case-id <id>  --operator <name>  --authorization <ticket>  --max-file-mb <n>  --sign <key>
Nothing is executed on the suspect host, no agent is touched, nothing is transmitted. Help for one command: agentdfir <command> --help
`

// Main dispatches and returns the process exit code.
func Main(args []string) int {
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	selfcheck.InstallIfRequested()
	activatePacks()
	switch args[0] {
	case "packs":
		return cmdPacks(args[1:])
	case "mcp":
		return cmdMCP(args[1:])
	case "extensions":
		return cmdExtensions(args[1:])
	case "correlate":
		return cmdCorrelate(args[1:])
	case "correlate-cases":
		return cmdCorrelateCases(args[1:])
	case "reconstruct":
		return cmdReconstruct(args[1:])
	case "gaps":
		return cmdGaps(args[1:])
	case "lineage":
		return cmdLineage(args[1:])
	case "supply-chain":
		return cmdSupplyChain(args[1:])
	case "provenance":
		return cmdProvenance(args[1:])
	case "serve":
		return cmdServe(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "detect":
		return cmdDetect()
	case "collect":
		return cmdCollect(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "normalize":
		return cmdNormalize(args[1:])
	case "timeline":
		return cmdTimeline(args[1:])
	case "analyze", "triage":
		return cmdAnalyze(args[1:])
	case "simulate":
		return cmdSimulate(args[1:])
	case "diff":
		return cmdDiff(args[1:])
	case "baseline":
		return cmdBaseline(args[1:])
	case "report":
		return cmdReport(args[1:])
	case "case":
		return cmdCase(args[1:])
	case "export":
		return cmdExport(args[1:])
	case "keygen":
		return cmdKeygen(args[1:])
	case "sign":
		return cmdSign(args[1:])
	case "inspect":
		return cmdInspect(args[1:])
	case "encrypt":
		return cmdEncrypt(args[1:])
	case "decrypt":
		return cmdDecrypt(args[1:])
	case "investigate":
		return cmdInvestigate(args[1:])
	case "replay":
		return cmdReplay(args[1:])
	case "monitor":
		return cmdMonitor(args[1:])
	case "explain":
		return cmdExplain(args[1:])
	case "update-packs":
		return cmdUpdatePacks(args[1:])
	case "store":
		return cmdStore(args[1:])
	case "compact":
		return cmdCompact(args[1:])
	case "rules":
		return cmdRules(args[1:])
	case "mitigate":
		return cmdMitigate(args[1:])
	case "guard":
		return cmdGuard(args[1:])
	case "open", "import":
		return cmdOpen(args[1:])
	case "hunt":
		return cmdHunt(args[1:])
	case "scan-repo":
		return cmdScanRepo(args[1:])
	case "decode":
		return cmdDecode(args[1:])
	case "selfcheck":
		return cmdSelfcheck(args[1:])
	case "benchmark":
		return cmdBenchmark(args[1:])
	case "journal":
		return cmdJournal(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("agentdfir %s (adfir format %s)\n", version.Version, version.ADFIRVersion)
		return 0
	case "help", "--help", "-h":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n%s", sanitize.Terminal(args[0]), usage)
		return 2
	}
}

func cmdDetect() int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	dets, err := products.DetectAll(home)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Println("Detected AI tooling")
	for _, d := range dets {
		status := "not detected"
		if d.Detected {
			status = "detected"
		}
		fmt.Printf("  %-16s %s\n", d.Product.Name, status)
		if d.Detected {
			for _, p := range d.ConfigPaths {
				fmt.Printf("    config:  %s\n", sanitize.Terminal(p))
			}
			if d.BinaryPath != "" {
				fmt.Printf("    binary:  %s\n", sanitize.Terminal(d.BinaryPath))
				fmt.Printf("    sha256:  %s\n", d.BinarySHA256)
				if d.InstallHint != "" {
					fmt.Printf("    install: %s\n", d.InstallHint)
				}
			}
		}
	}
	fmt.Println("\nNote: versions are not obtained by executing suspect binaries (by design).")
	return 0
}

func cmdCollect(args []string) int {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	product := fs.String("product", "claude", "product to collect (claude)")
	out := fs.String("out", "", "output package directory")
	caseID := fs.String("case-id", "", "case identifier")
	operator := fs.String("operator", "", "asserted operator name")
	offlineRoot := fs.String("path", "", "offline profile root")
	authz := fs.String("authorization", "", "authorization reference")
	maxFileMB := fs.Int64("max-file-mb", 0, "per-artifact size bound (MiB)")
	jobs := fs.Int("jobs", 0, "parallel acquisition workers (default: CPUs, max 8)")
	recollect := fs.Bool("recollect", false, "re-read every file, even one an earlier round already preserved")
	noShare := fs.Bool("no-share", false, "do not share identical blobs with other cases on this machine")
	fullPlugins := fs.Bool("full-plugins", false, "also collect node_modules/.git subtrees (large, third-party)")
	liveMode := fs.Bool("live", false, "collect volatile evidence first (RFC 3227 order)")
	signKey := fs.String("sign", "", "sign the sealed round with this ed25519 private key (default: this machine's key)")
	noSign := fs.Bool("no-sign", false, "do not sign the sealed round")
	verifyPrior := fs.String("verify-prior", "quick", "before adding a round, check earlier rounds: quick | full (re-hash every blob)")
	importTree := fs.String("import", "", "KAPE/Velociraptor/CyLR/image tree: collect every product for every user profile found")
	dockerRef := fs.String("docker", "", "container id/name (docker export, read-only) or a saved export .tar")
	archive := fs.String("archive", "", "zip / tar / tar.gz: GitHub Actions artifact, support bundle, vendor data export")
	aiExport := fs.String("ai-export", "", "AI-service account export (ChatGPT, Claude.ai, DeepSeek, Gemini Takeout) or Cellebrite UFDR: zip/tar or unpacked directory")
	suiteExport := fs.String("suite-export", "", "forensic-suite export: UFDR, AXIOM CSV export / Portable Case, Plaso psort timeline, Autopsy Files - Text report (file, zip/tar or directory)")
	includeBrowser := fs.Bool("include-browser", false, "also collect browser history databases (opt-in: AI-service visits are parsed, the rest is sealed unread)")
	includeMacHost := fs.Bool("include-macos-host", false, "also collect macOS host state: launchd plists, BTM, login items, TCC.db, keychain file listing (opt-in; keychains never opened)")
	image := fs.String("image", "", "forensic disk image (raw/dd, split .001/.aa, E01, VHD, VHDX, VMDK, QCOW2): read-only, agent evidence only")
	skipImageVerify := fs.Bool("skip-image-verify", false, "with --image: do not re-read an E01 to check its stored MD5/SHA-1")
	recoverDeleted := fs.Bool("recover-deleted", false, "with --image: also seal recoverable deleted NTFS file content (RECOVERED_UNVERIFIED); metadata is always listed")
	includeVSS := fs.Bool("include-vss", false, "with --image: also extract agent evidence from each NTFS Volume Shadow Copy (read-only)")
	var externalLogs, sourceNames multiFlag
	fs.Var(&externalLogs, "external-log", "log or alert file exported by another system (Wazuh alerts.json, SIEM/EDR export, receipts): sealed as received into a new round of --out; repeatable")
	fs.Var(&sourceNames, "source-name", "with --external-log: name of the system the file came from (once for all files, or once per file)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	base := importOpts{out: *out, caseID: *caseID, operator: *operator, authz: *authz, signKey: *signKey, noSign: *noSign, maxFileMB: *maxFileMB, args: args, includeBrowser: *includeBrowser}
	switch {
	case len(externalLogs) > 0:
		return collectExternalLogs(externalLogs, sourceNames, base, *verifyPrior, !*noShare)
	case *importTree != "":
		base.tree = *importTree
		return collectImport(base)
	case *dockerRef != "":
		return collectDocker(*dockerRef, base)
	case *archive != "":
		return collectArchive(*archive, base)
	case *aiExport != "":
		return collectAIExport(*aiExport, base)
	case *suiteExport != "":
		return collectSuiteExport(*suiteExport, base)
	case *image != "":
		return collectImage(*image, base, !*skipImageVerify, imageExtras{recoverDeleted: *recoverDeleted, includeVSS: *includeVSS})
	}

	productID := *product
	switch productID {
	case "claude":
		productID = "claude-code"
	case "codex":
		productID = "codex-cli"
	case "cowork":
		productID = "claude-cowork"
	case "cursor":
		productID = "cursor-cli"
	case "gemini":
		productID = "gemini-cli"
	case "copilot":
		productID = "copilot-cli"
	case "roo":
		productID = "roo-code"
	case "copilot-chat":
		productID = "copilot-chat-vscode"
	}
	man, err := products.Manifest(productID)
	if productID == macoshost.Product {
		// Named opt-in: every platform's entries (see collectMacOSHost).
		man, err = products.ManifestAllPlatforms(productID)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if man == nil {
		fmt.Fprintf(os.Stderr, "no collector implemented yet for product %q\n", sanitize.Terminal(productID))
		return 2
	}
	if override, packPath, oErr := products.LoadOverride(productID, seal.VerifyFileSig); oErr != nil {
		fmt.Fprintln(os.Stderr, "warning:", oErr, "- using embedded manifest")
	} else if override != nil {
		man = override
		fmt.Printf("Using signed knowledge-pack override: %s\n", packPath)
	}
	prodDef, err := products.ByID(productID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	packNotes := packProvenance(productID)

	// Resolve roots.
	var profileRoot, systemRoot string
	if *offlineRoot != "" {
		profileRoot = *offlineRoot
		systemRoot = *offlineRoot
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		profileRoot = home
		systemRoot = "/"
	}
	configRoot := profileRoot // a product found by marker files (artex) has no config dir
	if len(prodDef.ConfigDirs) > 0 {
		configRoot = filepath.Join(profileRoot, prodDef.ConfigDirs[0])
	}
	var envOverride string
	if *offlineRoot == "" {
		if v := prodDef.ConfigEnv.Lookup(); v != "" {
			configRoot = v
			envOverride = v
		}
	}

	id := *caseID
	if id == "" {
		id = generateCaseID()
	}
	dest := *out
	if dest == "" {
		dest = id + ".adfir"
	}

	osUser := ""
	if u, err := user.Current(); err == nil {
		osUser = u.Username
	}
	info := casepkg.CaseInfo{
		OperatorOSUser:   osUser,
		OperatorAsserted: *operator,
		Authorization:    *authz,
		CollectionArgs:   args,
		Notes:            map[string]string{},
	}
	for k, v := range packNotes {
		info.Notes[k] = v
	}
	if *includeBrowser || productID == browserProductID {
		info.Notes["browser_history"] = browserNote
	}
	if *includeMacHost || productID == macoshost.Product {
		info.Notes["macos_host"] = macHostNote
	}
	if *offlineRoot != "" {
		info.Notes["mode"] = "offline-path"
		info.Notes["offline_root"] = *offlineRoot
	} else {
		info.Notes["mode"] = "current-user"
		if envOverride != "" {
			info.Notes["config_dir_override"] = envOverride
		}
	}

	var prior integrity.Prior
	b, reopened, err := openPackage(dest, id, info, !*noShare, func() {
		prior = checkPrior(os.Stdout, dest, *verifyPrior)
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer b.Close()
	if reopened {
		prior.Apply(b)
		fmt.Printf("Adding round %d to the existing package %s\n", b.Round(), sanitize.Terminal(dest))
	}
	host, _ := os.Hostname()
	opts := collector.Options{
		ProfileRoot: profileRoot,
		ConfigRoot:  configRoot,
		SystemRoot:  systemRoot,
		Host:        host,
		User:        osUser,
		Product:     productID,
		Jobs:        *jobs,
		Recollect:   *recollect,
		FullContent: *fullPlugins,
	}
	if *maxFileMB > 0 {
		opts.MaxFileBytes = *maxFileMB << 20
	}

	start := time.Now()
	_ = b.Log("collection_run_started", map[string]any{
		"product": productID, "profile_root": profileRoot, "config_root": configRoot,
	})
	var liveStats *live.Stats
	var relocLines []string
	if *liveMode {
		// Volatile evidence first (RFC 3227): clock, users, processes,
		// network — before slower filesystem acquisition.
		liveStats, err = live.Collect(b, host, osUser)
		if err != nil {
			fmt.Fprintln(os.Stderr, "live acquisition error (continuing):", err)
		}
	}
	st, runErr := collector.Run(b, man, opts)
	_ = b.Log("collection_run_finished", map[string]any{
		"acquired": st.Acquired, "carried_forward": st.Carried, "symlinks": st.Symlinks, "skipped": st.Skipped,
		"failed": st.Failed, "bytes": st.TotalBytes,
		"duration_ms": time.Since(start).Milliseconds(),
	})
	if *includeBrowser && productID != browserProductID && runErr == nil {
		// Opt-in second pass over the same profile: browser history only.
		bst, bErr := collectBrowser(b, opts, false)
		addStats(st, bst)
		runErr = bErr
	}
	if runErr == nil && productID != browserProductID && hostpersist.Applies(systemRoot) {
		// Linux persistence state (systemd, cron, shell init, ld.so.preload,
		// authorized_keys): read-only, denied paths recorded with the reason.
		pst, pErr := hostpersist.Collect(b, opts)
		addStats(st, pst)
		if pErr != nil {
			fmt.Fprintln(os.Stderr, "linux persistence collection (continuing):", pErr)
		}
	}
	if runErr == nil {
		// Issue #79: the hint search of this home and its system files;
		// a plain /etc/environment path for this product is collected.
		relocRoot := systemRoot
		if *offlineRoot != "" {
			relocRoot = profileRoot
		}
		rst, lines, rErr := findRelocations(relocRoot, []string{profileRoot}).collect(b, opts, func(pid string) *products.CollectorManifest {
			if pid != productID {
				return nil
			}
			return man
		}, map[string]bool{configRoot: true})
		addStats(st, rst)
		relocLines, runErr = lines, rErr
	}
	if (*includeMacHost || productID == macoshost.Product) && runErr == nil {
		// Opt-in pass: macOS host state (or, for --product macos-host, the
		// keychain listing the manifest cannot express).
		mst, mErr := collectMacOSHost(b, opts, productID != macoshost.Product)
		addStats(st, mst)
		runErr = mErr
	}
	roundStats := b.Stats()
	signing := prepareSigning(b, *signKey, *noSign)
	if err := b.Seal(); err != nil {
		fmt.Fprintln(os.Stderr, "seal error:", err)
		return 1
	}
	sealed, err := finishSeal(os.Stdout, dest, signing, b.CaseID(), b.Round(), true)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sign error:", err)
		return 1
	}
	if runErr != nil {
		fmt.Fprintln(os.Stderr, "collection error (package sealed with partial evidence):", runErr)
	}

	fmt.Printf("Case:      %s\n", id)
	fmt.Printf("Package:   %s\n", dest)
	fmt.Printf("Round:     %d\n", b.Round())
	fmt.Printf("Acquired:  %d artifacts (%d bytes)\n", st.Acquired, st.TotalBytes)
	if st.Carried > 0 {
		fmt.Printf("Carried:   %d artifacts unchanged since an earlier round (not re-read, marked carried_forward)\n", st.Carried)
	}
	fmt.Printf("Stored:    %s added to disk this round\n", humanBytes(roundStats.StoredBytes))
	fmt.Printf("Symlinks:  %d recorded (never followed)\n", st.Symlinks)
	fmt.Printf("Skipped:   %d   Failed: %d\n", st.Skipped, st.Failed)
	for _, l := range relocLines {
		fmt.Println(l)
	}
	if liveStats != nil {
		fmt.Printf("Volatile:  %d collected, %d failed (live mode)\n", liveStats.Collected, liveStats.Failed)
	}
	if sealed.Signed {
		fmt.Println("Signed:    SEAL.sig written (ed25519).")
	}
	fmt.Println("Sealed:    SHA256SUMS written; run `agentdfir verify` to confirm integrity.")
	if runErr != nil {
		return 1
	}
	if prior.Status == integrity.Failed {
		return exitPriorFailed
	}
	return 0
}

func cmdVerify(args []string) int {
	if capsuleArg(args) {
		return cmdVerifyCapsule(args) // a proof capsule has its own flags
	}
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubkey := fs.String("pubkey", "", "expected signer public key (hex) to pin")
	reproduce := fs.Bool("reproduce", false, "re-run the recorded analysis from the sealed evidence and compare findings fingerprints")
	manifest := fs.String("manifest", "", "with --reproduce: the analysis manifest to reproduce (default <pkg>/detections/analysis-manifest.json)")
	honey := fs.String("honeytokens", "", "with --reproduce: the honeytoken file the analysis used")
	asJSON := fs.Bool("json", false, "with --reproduce: print the comparison as JSON")
	positional, err := parseInterleaved(fs, args)
	if err != nil || len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "usage: agentdfir verify <package-dir|production-dir> [--pubkey <hex>]\n       agentdfir verify --reproduce <package-dir> [--manifest file] [--honeytokens file] [--json]")
		return 2
	}
	pkgArg := positional[0]
	if *reproduce {
		return cmdVerifyReproduce(pkgArg, *manifest, *honey, *asJSON)
	}
	if export.IsProduction(pkgArg) {
		return cmdVerifyProduction(pkgArg, *pubkey)
	}
	chk, err := integrity.VerifyPackage(pkgArg, *pubkey)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	res := chk.Package
	fmt.Printf("Depth:              %s (every stored blob re-hashed)\n", res.Depth)
	fmt.Printf("Rounds:             %d\n", res.Rounds)
	fmt.Printf("Files checked:      %d\n", res.FilesChecked)
	fmt.Printf("Artifacts OK:       %d (not acquired: %d)\n", res.ArtifactsOK, res.ArtifactsFailed)
	if res.Carried > 0 {
		fmt.Printf("Carried forward:    %d (preserved by an earlier round, not re-read since)\n", res.Carried)
	}
	fmt.Printf("Collection records: %d (hash chain)\n", res.CollectionRecs)
	fmt.Printf("Custody records:    %d (hash chain)\n", res.CustodyRecs)
	// VerifyPackage already counted a bad or an expected-but-missing
	// signature among the problems.
	sigRes, sigErr := chk.Signature, chk.SigErr
	switch {
	case sigErr != nil:
		fmt.Printf("Signature:          error: %v\n", sigErr)
	case !sigRes.Present:
		fmt.Println("Signature:          none (package is unsigned)")
	case sigRes.Valid:
		fmt.Printf("Signature:          VALID (ed25519, key %.16s…)\n", sigRes.PublicKey)
	default:
		fmt.Printf("Signature:          INVALID — %s\n", sanitize.Terminal(sigRes.Reason))
	}
	overlayProblems := printOverlayCheck(pkgArg)
	if len(res.Problems) == 0 && overlayProblems == 0 {
		fmt.Println("Result:             VERIFIED — no modifications detected")
		return 0
	}
	if len(res.Problems) == 0 {
		fmt.Println("Result:             FAILED — the sealed evidence verifies, but the analysis files are inconsistent (listed above)")
		return 1
	}
	fmt.Printf("Result:             FAILED — %d problem(s):\n", len(res.Problems))
	for _, p := range res.Problems {
		fmt.Printf("  - %s\n", sanitize.Terminal(p))
	}
	return 1
}

func generateCaseID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "ADFIR-" + time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b[:])
}
