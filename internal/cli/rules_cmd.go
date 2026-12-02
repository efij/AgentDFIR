package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/catalog"
	"github.com/efij/AgentDFIR/v5/internal/chain"
	"github.com/efij/AgentDFIR/v5/internal/export"
	"github.com/efij/AgentDFIR/v5/internal/mitre"
	"github.com/efij/AgentDFIR/v5/internal/mitre/coverage"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
)

const rulesUsage = `usage:
  agentdfir rules list [--packs <dir>] [--json]  every detection (built-in + packs) with MITRE ATT&CK / ATLAS mapping
  agentdfir rules validate <dir>                 validate declarative rule packs and *.chains.json attack chains
  agentdfir rules export --sigma <dir> [--out d] convert rule packs to Sigma YAML (one file per rule)
  agentdfir rules coverage [--json] [--format md] every MITRE ATLAS technique: observability class, priority, rules/chains, evidence, tests, OWASP
`

// listedRule is one row of `rules list`: built-in rules come from the
// catalog, pack rules from the loaded packs, in one shape.
type listedRule struct {
	ID          string `json:"id"`
	Source      string `json:"source"` // "builtin" or the pack name
	Surface     string `json:"surface"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	MitreATTACK string `json:"mitre_attack,omitempty"`
	MitreATLAS  string `json:"mitre_atlas,omitempty"`
	ATLASName   string `json:"mitre_atlas_name,omitempty"`
}

// packFreshness is the age of the upstream snapshot behind a generated pack.
type packFreshness struct {
	Pack         string `json:"pack"`
	Version      string `json:"version"`
	SnapshotDate string `json:"snapshot_date"`
	AgeDays      int    `json:"age_days"`
	Stale        bool   `json:"stale"`
}

func listRules(packDir string) ([]listedRule, []packFreshness, error) {
	var out []listedRule
	var fresh []packFreshness
	for _, r := range catalog.Builtin {
		out = append(out, listedRule{ID: r.ID, Source: "builtin", Surface: r.Surface, Severity: r.MaxSeverity,
			Title: r.Title, MitreATTACK: r.MitreATTACK, MitreATLAS: r.MitreATLAS, ATLASName: rulepack.ATLASName(r.MitreATLAS)})
	}
	// The packs shipped inside the binary are part of the rule set by
	// default, so what `rules list` reports is what an analysis runs.
	packs, _, err := rulepack.Embedded()
	if err != nil {
		return nil, nil, err
	}
	if packDir != "" {
		extra, err := rulepack.LoadDir(packDir)
		if err != nil {
			return nil, nil, err
		}
		packs = append(packs, extra...)
	}
	packs, _ = rulepack.Dedupe(packs)
	now := time.Now()
	for _, p := range packs {
		if age, ok := p.SnapshotAge(now); ok {
			fresh = append(fresh, packFreshness{Pack: p.Pack, Version: p.Version, SnapshotDate: p.Attribution.SnapshotDate,
				AgeDays: age, Stale: age > rulepack.StaleAfterDays})
		}
		for _, r := range p.Rules {
			out = append(out, listedRule{ID: r.ID, Source: p.Pack, Surface: r.Match.Type, Severity: r.Severity,
				Title: r.Title, MitreATTACK: r.MitreATTACK, MitreATLAS: r.MitreATLAS, ATLASName: rulepack.ATLASName(r.MitreATLAS)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source == "builtin" || (out[j].Source != "builtin" && out[i].Source < out[j].Source)
		}
		return out[i].ID < out[j].ID
	})
	return out, fresh, nil
}

// cmdRules validates declarative rule packs with the real loader — the
// same validation triage applies, so a pack that passes here will load —
// and converts them to Sigma for SIEM pipelines.
func cmdRules(args []string) int {
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, rulesUsage)
		return 2
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("rules list", flag.ContinueOnError)
		packs := fs.String("packs", "", "rule-pack directory to include (e.g. ./rules)")
		asJSON := fs.Bool("json", false, "machine-readable output")
		if err := fs.Parse(args[1:]); err != nil {
			fmt.Fprint(os.Stderr, rulesUsage)
			return 2
		}
		rows, fresh, err := listRules(*packs)
		if err != nil {
			fmt.Fprintln(os.Stderr, "INVALID:", err)
			return 1
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(map[string]any{"atlas_version": rulepack.ATLASVersion, "attack_version": mitre.ATTACKVersion, "rules": rows, "upstream_packs": fresh}); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				return 1
			}
			return 0
		}
		fmt.Printf("%-9s %-34s %-11s %-11s %-14s %s\n", "SEVERITY", "RULE", "SURFACE", "ATT&CK", "ATLAS", "SOURCE")
		mapped := 0
		for _, r := range rows {
			if r.MitreATTACK != "" || r.MitreATLAS != "" {
				mapped++
			}
			fmt.Printf("%-9s %-34s %-11s %-11s %-14s %s\n", r.Severity, r.ID, r.Surface, dash(r.MitreATTACK), dash(r.MitreATLAS), r.Source)
		}
		fmt.Printf("\n%d rules, %d with a MITRE ATT&CK or ATLAS mapping (ATLAS %s).\n", len(rows), mapped, rulepack.ATLASVersion)
		for _, f := range fresh {
			state := "current"
			if f.Stale {
				state = fmt.Sprintf("STALE, older than %d days: review upstream changes and regenerate (tools/sigma-import)", rulepack.StaleAfterDays)
			}
			fmt.Printf("Pack %s v%s: upstream snapshot %s, %d days old, %s.\n", f.Pack, f.Version, f.SnapshotDate, f.AgeDays, state)
		}
		return 0
	case "validate":
		if len(args) != 2 {
			fmt.Fprint(os.Stderr, rulesUsage)
			return 2
		}
		packs, err := rulepack.LoadDir(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "INVALID:", err)
			return 1
		}
		builtin := make([]string, 0, len(catalog.Builtin))
		for _, r := range catalog.Builtin {
			builtin = append(builtin, r.ID)
		}
		if err := rulepack.CheckIDCollisions(packs, builtin); err != nil {
			fmt.Fprintln(os.Stderr, "INVALID:", err)
			return 1
		}
		n := 0
		for _, p := range packs {
			n += len(p.Rules)
			fmt.Printf("OK  %s v%s (%d rules)\n", p.Pack, p.Version, len(p.Rules))
		}
		chains, err := chain.LoadDir(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		for _, c := range chains {
			fmt.Printf("OK  chain %s [%s] %d steps\n", c.ID, c.Severity, len(c.Steps))
		}
		fmt.Printf("Validated %d pack(s), %d rule(s), %d attack chain(s).\n", len(packs), n, len(chains))
		return 0
	case "export":
		fs := flag.NewFlagSet("rules export", flag.ContinueOnError)
		sigma := fs.String("sigma", "", "rule-pack directory to convert")
		out := fs.String("out", "sigma", "output directory")
		if err := fs.Parse(args[1:]); err != nil || *sigma == "" {
			fmt.Fprint(os.Stderr, rulesUsage)
			return 2
		}
		packs, err := rulepack.LoadDir(*sigma)
		if err != nil {
			fmt.Fprintln(os.Stderr, "INVALID:", err)
			return 1
		}
		written, skipped, err := export.WriteSigmaDir(packs, *out)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		fmt.Printf("Wrote %d Sigma rule(s) to %s\n", len(written), *out)
		if skipped > 0 {
			fmt.Printf("Skipped %d correlation rule(s): a Sigma correlation is a separate document over its base rule, not a selection.\n", skipped)
		}
		fmt.Println("Note: command rules target process_creation/CommandLine (portable to EDR telemetry); summary/config/transcript rules need the AgentDFIR OCSF or OTel feed. Built-in stateful rules are not expressible in Sigma.")
		return 0
	case "coverage":
		return cmdRulesCoverage(args[1:])
	default:
		fmt.Fprint(os.Stderr, rulesUsage)
		return 2
	}
}

// cmdRulesCoverage prints the ATLAS relevance inventory as a coverage
// report. It exits non-zero when the inventory does not validate against
// the shipped rules and chains, so a stale inventory cannot print a
// confident table.
func cmdRulesCoverage(args []string) int {
	fs := flag.NewFlagSet("rules coverage", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "machine-readable output")
	format := fs.String("format", "text", "text | md (the docs/atlas-coverage.md page)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (*format != "text" && *format != "md") {
		fmt.Fprint(os.Stderr, rulesUsage)
		return 2
	}
	if err := mitre.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	u, err := coverage.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if errs := coverage.Validate(u); len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintln(os.Stderr, "INVALID:", e)
		}
		return 1
	}
	r := coverage.Build()
	switch {
	case *asJSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
	case *format == "md":
		fmt.Print(r.Markdown())
	default:
		fmt.Print(r.Text())
	}
	return 0
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
