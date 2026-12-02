package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/efij/AgentDFIR/v5/internal/analysis"
	"github.com/efij/AgentDFIR/v5/internal/crosscase"
	"github.com/efij/AgentDFIR/v5/internal/proof"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
)

const reportImpactUsage = `usage: agentdfir report <package-dir> --format impact [--json] [--session ID] [--max N] [--max-rows N] [--case PKG ...] [--allow-unverified] [--out file]

The impact ledger (docs/impact-ledger.md): per resource a tool call's
evidence chain reaches, each effect as OBSERVED_EFFECT, ATTEMPT_RECORDED,
POSSIBLE_EXPOSURE, NO_EFFECT_SUPPORTED or UNKNOWN, with the evidence
references, attribution, telemetry coverage, limitations and the next
evidence source to read. --case adds another analyzed package: each case
keeps its own rows, and only strong cross-case resource joins (same file
content hash, same principal on the same cloud resource) are listed.
`

// impactSet is the multi-case document (--case).
type impactSet struct {
	Schema    string                `json:"schema"`
	Cases     []*proof.Impact       `json:"cases"`
	Links     []proof.CrossCaseLink `json:"cross_case_links"`
	NotJoined map[string]int        `json:"joins_not_used"`
	Notes     []string              `json:"notes"`
}

func cmdReportImpact(args []string) int {
	fs := flag.NewFlagSet("report impact", flag.ContinueOnError)
	fs.String("format", "impact", "impact")
	asJSON := fs.Bool("json", false, "print the ledger as JSON")
	session := fs.String("session", "", "only this session")
	max := fs.Int("max", proof.DefaultMaxActions, "at most this many tool calls")
	maxRows := fs.Int("max-rows", proof.DefaultMaxImpactRows, "at most this many ledger rows")
	allow := fs.Bool("allow-unverified", false, "with --case: include packages whose seal does not verify, marked")
	out := fs.String("out", "", "write to this file instead of standard output")
	var cases multiFlag
	fs.Var(&cases, "case", "another analyzed package (repeatable)")
	pkg, rest := splitPositional(args)
	if err := fs.Parse(rest); err != nil || (pkg == "" && fs.NArg() != 1) || (pkg != "" && fs.NArg() != 0) {
		fmt.Fprint(os.Stderr, reportImpactUsage)
		return 2
	}
	if pkg == "" {
		pkg = fs.Arg(0)
	}
	pkgs := append([]string{pkg}, cases...)
	set := &impactSet{Schema: "agentdfir.impact-set/1", Links: []proof.CrossCaseLink{}, NotJoined: map[string]int{}, Notes: []string{}}
	for _, p := range pkgs {
		if _, err := analysis.Ensure(p, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		l, err := proof.LoadImpact(p, proof.Options{SessionID: *session, MaxActions: *max}, proof.ImpactOptions{MaxRows: *maxRows})
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		set.Cases = append(set.Cases, l)
	}
	if len(cases) > 0 {
		rep, err := crosscase.Run(pkgs, crosscase.Options{AllowUnverified: *allow, Graph: true})
		if err != nil {
			var re *crosscase.RefusedError
			if errors.As(err, &re) {
				for _, p := range re.Problems {
					fmt.Fprintln(os.Stderr, "refused:", sanitize.Terminal(p))
				}
			} else {
				fmt.Fprintln(os.Stderr, "error:", err)
			}
			return 1
		}
		set.Links, set.NotJoined = proof.CrossCaseLinks(rep.Graph)
		set.Notes = append(set.Notes, "cases are C1, C2, ... in argument order; rows are never merged across cases",
			"only strong resource joins are listed: a shared file name, destination or principal alone never joins two cases")
	}
	var w io.Writer = os.Stdout
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		defer f.Close()
		w = f
	}
	if *asJSON {
		var v any = set.Cases[0]
		if len(cases) > 0 {
			v = set
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		return 0
	}
	for i, l := range set.Cases {
		if len(cases) > 0 {
			fmt.Fprintf(w, "\n<!-- C%d -->\n", i+1)
		}
		proof.WriteImpactText(w, l)
	}
	if len(cases) > 0 {
		fmt.Fprintf(w, "\n# Cross-case resource joins\n\n")
		if len(set.Links) == 0 {
			fmt.Fprintln(w, "None.")
		}
		for _, k := range set.Links {
			fmt.Fprintf(w, "- %s %s: %s to %s (%s)\n", k.JoinKey, sanitize.Terminal(k.JoinValue), sanitize.Terminal(k.From), sanitize.Terminal(k.To), k.Confidence)
		}
		keys := make([]string, 0, len(set.NotJoined))
		for k := range set.NotJoined {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "- not used: %d %s join(s)\n", set.NotJoined[k], k)
		}
	}
	return 0
}
