package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/analysis"
	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/extinv"
	"github.com/efij/AgentDFIR/v5/internal/ioc"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
	"github.com/efij/AgentDFIR/v5/internal/yarasub"
)

// cmdHunt answers "was this machine hit by X?" for the embedded incident
// packs and any STIX/MISP feed. Exit 1 when an incident's indicators are
// present, 0 otherwise.
func cmdHunt(args []string) int {
	fs := flag.NewFlagSet("hunt", flag.ContinueOnError)
	incident := fs.String("incident", "all", "incident id(s), comma-separated, or all")
	var iocs multiFlag
	fs.Var(&iocs, "iocs", "extra IOC feed: agentdfir incident pack, STIX 2.1 bundle or MISP event JSON (repeatable)")
	dir := fs.String("path", "", "also walk this directory for lockfiles, installed files and shell rc files (a project, or your home)")
	list := fs.Bool("list", false, "list the incidents and their sources")
	asJSON := fs.Bool("json", false, "machine-readable verdicts")
	noRaw := fs.Bool("no-transcripts", false, "skip the raw transcript byte scan (faster on very large cases)")
	var endpointLogs multiFlag
	fs.Var(&endpointLogs, "endpoint", "run the rule packs' field rules over this OS, network or cloud log, or alert export; no case or transcript needed; repeatable")
	rulesDir := fs.String("rules", "", "with --endpoint: directory of extra JSON rule packs")
	format := fs.String("format", "auto", "with --endpoint: log format (auto sniffs it; same names as correlate --format)")
	decoys := fs.String("decoys", "", "also search the log records for the decoys in this decoy_assets.csv (ThreatDefence decoy.py export); any hit is critical")
	var yaraRoots multiFlag
	fs.Var(&yaraRoots, "yara", "scan this directory or disk image with AgentDFIR's YARA subset scanner and the vendored ThreatDefence YARA rules (TD_YARA_* findings); no case needed; repeatable")
	homeNet := fs.String("home-net", "", "with --endpoint: comma-separated CIDRs for the rules' %home_net% (default 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16)")
	pkg, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if pkg == "" && fs.NArg() == 1 {
		pkg = fs.Arg(0)
	}
	var ph map[string][]string
	if *homeNet != "" {
		var nets []string
		for _, n := range strings.Split(*homeNet, ",") {
			n = strings.TrimSpace(n)
			if _, err := netip.ParsePrefix(n); err != nil {
				fmt.Fprintf(os.Stderr, "hunt: --home-net: invalid CIDR %q\n", n)
				return 2
			}
			nets = append(nets, n)
		}
		ph = map[string][]string{"home_net": nets}
	}
	ids := []string{}
	if *incident != "" && *incident != "all" {
		ids = strings.Split(*incident, ",")
	}
	if *list {
		return huntList(iocs)
	}
	// Log records are searched for indicators only when the user names
	// incidents or feeds; without them hunt behaves as it always has.
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		explicit = explicit || f.Name == "incident" || f.Name == "iocs" || f.Name == "decoys"
	})
	var decoyInc []ioc.Incident
	if *decoys != "" {
		inds, err := ioc.LoadDecoys(*decoys)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hunt: --decoys:", err)
			return 2
		}
		decoyInc = []ioc.Incident{{ID: "decoys", Title: "Decoy asset touched (" + *decoys + ")", Indicators: inds,
			Summary: "A decoy from decoy_assets.csv was used; nobody has a reason to touch one."}}
	}
	var ext *correlate.ExternalResult
	var recs []endpoint.Record
	if len(endpointLogs) > 0 || len(yaraRoots) > 0 {
		r, rs, err := huntEndpoint(endpointLogs, yaraRoots, *rulesDir, endpoint.Format(*format), ph)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		ext, recs = r, rs
		if pkg == "" && *dir == "" { // transcript-free: no case needed
			if !explicit {
				return printHuntEndpoint(ext, *asJSON)
			}
			return huntEndpointIOC(ext, recs, iocs, ids, decoyInc, *asJSON)
		}
	}
	if pkg == "" {
		pkg = defaultCase()
	}
	var verdicts []ioc.Verdict
	var notes []string
	if pkg == "" {
		if *dir == "" {
			fmt.Fprintln(os.Stderr, "usage: agentdfir hunt [<case.adfir>] [--incident id,…] [--iocs feed.json] [--path dir] [--json]   (no case on this machine yet: run agentdfir run, or pass --path)")
			return 2
		}
		incs, err := loadIncidents(iocs, ids)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		incs = append(incs, decoyInc...)
		in := ioc.Inputs{Path: *dir}
		if explicit {
			in.Records = recs
		}
		if analysis.WantsExtensions(incs) {
			in.Extensions = analysis.ExtRefs(extinv.ScanHome(*dir))
		}
		verdicts = ioc.Hunt(incs, in)
	} else {
		if _, err := analysis.Ensure(pkg, io.Discard); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		var err error
		verdicts, notes, err = analysis.HuntCase(pkg, nil, analysis.HuntOptions{Incidents: ids, IOCFiles: iocs, RawTranscripts: !*noRaw, Path: *dir, Records: recs, Logs: explicit, Decoys: decoyInc})
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	hit := false
	for _, v := range verdicts {
		hit = hit || v.Status == "HIT"
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		out := map[string]any{"case": pkg, "path": *dir, "verdicts": verdicts, "notes": notes}
		if ext != nil {
			out["endpoint"] = ext
		}
		_ = enc.Encode(out)
	} else {
		printHunt(pkg, verdicts, notes)
		if ext != nil {
			fmt.Println()
			printHuntEndpoint(ext, false)
		}
	}
	if ext != nil && len(ext.Findings) > 0 {
		hit = true
	}
	if hit {
		return 1
	}
	return 0
}

// huntEndpointIOC is the transcript-free hunt with --incident or --iocs:
// the field rules plus the incident indicators over the log records. Exit 1
// on a finding or a HIT.
func huntEndpointIOC(ext *correlate.ExternalResult, recs []endpoint.Record, iocs, ids []string, decoys []ioc.Incident, asJSON bool) int {
	incs, err := loadIncidents(iocs, ids)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	incs = append(incs, decoys...)
	verdicts := ioc.Hunt(incs, ioc.Inputs{Records: recs})
	rc := 0
	if len(ext.Findings) > 0 {
		rc = 1
	}
	for _, v := range verdicts {
		if v.Status == "HIT" {
			rc = 1
		}
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"endpoint": ext, "verdicts": verdicts})
		return rc
	}
	printHuntEndpoint(ext, false)
	fmt.Println()
	printHunt("", verdicts, nil)
	return rc
}

func loadIncidents(files []string, ids []string) ([]ioc.Incident, error) {
	var incs []ioc.Incident
	for _, f := range files {
		extra, _, err := ioc.LoadFile(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		stale := 0
		for _, i := range extra {
			stale += i.Stale
		}
		if stale > 0 {
			fmt.Fprintf(os.Stderr, "%s: %d indicator(s) past review_by skipped as stale\n", f, stale)
		}
		incs = append(incs, extra...)
	}
	return ioc.ForSelection(incs, ids)
}

func huntList(files []string) int {
	incs, err := loadIncidents(files, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	opt, err := ioc.EmbeddedOptIn()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	shown := map[string]bool{}
	for _, i := range incs {
		shown[i.ID] = true
	}
	for _, i := range opt {
		if !shown[i.ID] { // a --iocs file with the same id replaces it
			i.Title += " (opt-in: name it with --incident)"
			incs = append(incs, i)
		}
	}
	for _, i := range incs {
		fmt.Printf("%-18s %s  (%s..%s, %d indicators)\n", i.ID, sanitize.Terminal(i.Title), i.FirstSeen, i.LastSeen, len(i.Indicators))
		for _, s := range i.Sources {
			fmt.Printf("%-18s   %s\n", "", sanitize.Terminal(s))
		}
	}
	return 0
}

func printHunt(pkg string, vs []ioc.Verdict, notes []string) {
	win := ""
	if len(vs) > 0 && vs[0].Window != "" {
		win = " — agent activity in the evidence: " + vs[0].Window
	}
	switch {
	case pkg != "":
		fmt.Printf("Incident hunt: %s%s\n", sanitize.Terminal(pkg), win)
	case len(vs) > 0 && len(vs[0].Surfaces) == 1 && vs[0].Surfaces[0] == ioc.LogSurface:
		fmt.Println("Incident hunt (endpoint logs only)")
	case len(vs) > 0 && slices.Contains(vs[0].Surfaces, ioc.LogSurface):
		fmt.Println("Incident hunt (directory and endpoint logs)")
	default:
		fmt.Println("Incident hunt (directory only)")
	}
	if len(vs) > 0 {
		fmt.Println("Searched: " + strings.Join(vs[0].Surfaces, "; "))
	}
	fmt.Println()
	for _, v := range vs {
		label := strings.ReplaceAll(v.Status, "_", " ")
		fmt.Printf("  %-13s %-17s %s (%s..%s)\n", label, v.Incident.ID, sanitize.Terminal(v.Incident.Title), v.Incident.FirstSeen, v.Incident.LastSeen)
		if v.Status != "NO_EVIDENCE" && v.Reason != "" && len(v.Hits) == 0 {
			fmt.Printf("  %-13s %s\n", "", sanitize.Terminal(v.Reason))
		}
		for _, h := range v.Hits {
			when := ""
			if h.FirstSeen != "" {
				when = " first " + h.FirstSeen
				if h.TimeSrc != "" {
					when += " (" + h.TimeSrc + ")"
				}
			}
			fmt.Printf("  %-13s   %-8s %-14s %s ×%d%s\n", "", h.Indicator.Severity(h.Where), h.Where, sanitize.Terminal(h.Indicator.Label()), h.Count, when)
			fmt.Printf("  %-13s     %s\n", "", sanitize.Terminal(h.Evidence))
		}
		for _, h := range v.Context {
			fmt.Printf("  %-13s   context: %s seen (%s) — shared infrastructure, not evidence on its own\n", "", sanitize.Terminal(h.Indicator.Label()), sanitize.Terminal(h.Evidence))
		}
		if len(v.Mentions) > 0 {
			fmt.Printf("  %-13s   (%d mention(s) in conversation text — context, not evidence of compromise)\n", "", len(v.Mentions))
		}
	}
	seen := map[string]bool{}
	for _, v := range vs {
		for _, n := range v.Notes {
			if !seen[n] {
				seen[n] = true
				fmt.Println("note:", sanitize.Terminal(n))
			}
		}
	}
	for _, n := range notes {
		fmt.Println("note:", sanitize.Terminal(n))
	}
	fmt.Println("\nNO EVIDENCE covers only the surfaces searched. Add --path ~ to check lockfiles and installed files on disk.")
}

// huntEndpoint evaluates the embedded packs (plus --rules) over endpoint
// logs and the matches of a --yara scan of yaraRoots, with no case: the
// transcript-free path of hunt. f is the log format (auto sniffs each
// file); ph overrides the rules' placeholders. It also returns the loaded
// records.
func huntEndpoint(files, yaraRoots []string, rulesDir string, f endpoint.Format, ph map[string][]string) (*correlate.ExternalResult, []endpoint.Record, error) {
	files, err := expandEndpointDirs(files)
	if err != nil {
		return nil, nil, err
	}
	packs, err := rulepack.EmbeddedPacks()
	if err != nil {
		return nil, nil, err
	}
	if rulesDir != "" {
		extra, err := rulepack.LoadDir(rulesDir)
		if err != nil {
			return nil, nil, fmt.Errorf("rule packs: %w", err)
		}
		packs = append(packs, extra...)
	}
	packs, _ = rulepack.Dedupe(packs) // the shipped packs repeat one rule id on purpose; analyze notes it
	var recs []endpoint.Record
	for _, p := range files {
		lr, err := endpoint.Load(p, f)
		if err != nil {
			return nil, nil, fmt.Errorf("endpoint log %s: %w", p, err)
		}
		fmt.Fprintf(os.Stderr, "endpoint log %s: %s, %d record(s), %d skipped\n", sanitize.Terminal(p), lr.Format, len(lr.Records), lr.Skipped)
		recs = append(recs, lr.Records...)
	}
	if len(yaraRoots) > 0 {
		rs, err := yarasub.Upstream()
		if err != nil {
			return nil, nil, err
		}
		yr, err := huntYara(yaraRoots, rs)
		if err != nil {
			return nil, nil, err
		}
		recs = append(recs, yr...)
	}
	opts := correlate.ExternalOptions{Placeholders: ph}
	if len(yaraRoots) > 0 {
		opts.Scanned = []string{"yara-native"} // a clean scan still ran the TD_YARA rules
	}
	res := correlate.EvaluateExternal(recs, packs, opts)
	return &res, recs, nil
}

// printHuntEndpoint prints the transcript-free result; exit 1 on findings.
func printHuntEndpoint(r *correlate.ExternalResult, asJSON bool) int {
	rc := 0
	if len(r.Findings) > 0 {
		rc = 1
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"endpoint": r})
		return rc
	}
	fmt.Printf("Endpoint rule hunt: %d record(s), %d field rule(s), %d finding(s)\n", r.Records, r.Rules, len(r.Findings))
	for _, f := range r.Findings {
		fmt.Printf("  %-8s %-44s %s\n", f.Severity, f.RuleID, sanitize.Terminal(f.Title))
		fmt.Printf("           %s  evidence: %s  source: %s\n", f.Timestamp, sanitize.Terminal(strings.Join(f.EvidenceRefs, ", ")), f.SourceKind)
	}
	if r.SuppressedTotal > 0 {
		fmt.Printf("note: %d duplicate match(es) suppressed (same rule, same event)\n", r.SuppressedTotal)
	}
	if len(r.Coverage) > 0 {
		fmt.Printf("note: %d rule(s) not evaluated: no loaded source carries their logsource (--json lists them)\n", len(r.Coverage))
	}
	for _, n := range r.StatNotes {
		fmt.Printf("note: %s\n", sanitize.Terminal(n))
	}
	fmt.Println("Agent attribution is UNKNOWN: no transcript was loaded. A finding here is a lead about the host, not about an agent.")
	return rc
}
