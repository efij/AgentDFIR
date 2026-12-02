package proof

import (
	"fmt"
	"io"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/sanitize"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

var classHeading = map[string]string{
	schema.ImpactObservedEffect:    "Confirmed observed effects",
	schema.ImpactAttemptRecorded:   "Recorded attempts",
	schema.ImpactPossibleExposure:  "Possible exposure",
	schema.ImpactNoEffectSupported: "Supported negative outcomes",
	schema.ImpactUnknown:           "Unknowns",
}

// WriteImpactText renders the ledger as Markdown, one section per class.
func WriteImpactText(w io.Writer, l *Impact) {
	t := func(s string) string { return strings.ReplaceAll(sanitize.Terminal(s), "|", `\|`) }
	fmt.Fprintf(w, "# Impact ledger: case %s\n\n", t(l.CaseID))
	s := l.Summary
	fmt.Fprintf(w, "%d resource(s), %d row(s), %d evidence record(s), %d tool call(s); %d resource(s) with only unknown effects.\n\n",
		s.Resources, s.Rows, s.EvidenceRecords, s.Actions, s.UnknownResources)
	fmt.Fprintln(w, "| Class | Rows | Resources |\n|---|---|---|")
	for _, c := range ImpactClasses {
		fmt.Fprintf(w, "| %s | %d | %d |\n", c, s.Classes[c].Rows, s.Classes[c].Resources)
	}
	if l.Truncated {
		fmt.Fprintln(w, "\nThe ledger is incomplete: a bound was reached (see notes).")
	}
	for _, c := range ImpactClasses {
		fmt.Fprintf(w, "\n## %s (%s)\n\n", classHeading[c], c)
		n := 0
		for _, r := range l.Rows {
			if r.Class != c {
				continue
			}
			n++
			attr := "unknown"
			if r.Attribution != nil && r.Attribution.Level != "" {
				attr = r.Attribution.Level
			}
			fmt.Fprintf(w, "- **%s** `%s`: %s\n", t(r.Effect), t(r.Resource.ID), t(r.Rationale))
			fmt.Fprintf(w, "  - cause: %s %s at %s (%s), attribution %s\n", t(r.Cause.Tool), t(r.Cause.EventID), t(r.Time), t(r.Cause.EvidenceState), t(attr))
			if r.Resource.Kind == ResCommandTarget {
				fmt.Fprintf(w, "  - target, as the command names it: `%s`\n", t(r.Resource.Label))
			}
			for _, e := range r.Evidence {
				ref := e.Telemetry
				if ref == "" {
					ref = fmt.Sprintf("%s:%d (artifact %s)", e.LogicalPath, e.Line, short(e.ArtifactID))
				}
				fmt.Fprintf(w, "  - %s evidence, %s: %s\n", e.Role, e.Resolution, t(ref))
			}
			if r.Completeness != "" {
				fmt.Fprintf(w, "  - telemetry coverage: %s\n", t(r.Completeness))
			}
			for _, lim := range r.Limitations {
				fmt.Fprintf(w, "  - limitation: %s\n", t(lim))
			}
			if r.NextEvidence != "" {
				fmt.Fprintf(w, "  - next evidence: %s\n", t(r.NextEvidence))
			}
		}
		if n == 0 {
			fmt.Fprintln(w, "None.")
		}
	}
	if len(l.FindingImpacts) > 0 {
		fmt.Fprintln(w, "\n## Impact stated by findings")
		for _, f := range l.FindingImpacts {
			fmt.Fprintf(w, "\n- %s %s: %s\n", t(f.RuleID), t(f.ImpactState), t(f.Title))
		}
	}
	if len(l.Notes) > 0 {
		fmt.Fprintln(w, "\n## Notes")
		for _, n := range l.Notes {
			fmt.Fprintf(w, "\n- %s\n", t(n))
		}
	}
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
