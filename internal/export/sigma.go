package export

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/rulepack"
)

// --- Sigma ---
//
// Declarative rule packs convert to Sigma YAML so detections travel to
// Splunk/Sentinel/Elastic/etc. through the converters SOCs already run.
//
//	match.type "command"   → logsource category process_creation, field CommandLine
//	                          (portable to EDR/Sysmon/auditd process telemetry)
//	match.type "summary"   → logsource product agentdfir / service transcript, field summary
//	match.type "config"    → logsource product agentdfir / service config, field content
//	match.type "transcript"→ logsource product agentdfir / service transcript, field content
//
//	match.type "fields"    → the upstream Sigma id, logsource and detection,
//	                          re-emitted from the pack (imported Sigma content)
//
// Built-in Go rules are stateful/multi-event and are not expressible as
// Sigma selections; only pack rules are exported (documented limitation).
// Fields rules with a correlation are skipped and counted: a Sigma
// correlation is a second document over a named base rule, not a
// selection, and the _rule extension has no Sigma form at all. A rule such
// a correlation references without generate is skipped too: it reports
// only through the correlation, so exported alone it would alert alone.

var sigmaTagRe = regexp.MustCompile(`^(T\d{4})(?:\.(\d{3}))?$`)

// WriteSigmaDir writes one YAML file per rule into dir and returns the
// written paths in pack/rule order, and how many rules had no Sigma form.
func WriteSigmaDir(packs []rulepack.Pack, dir string) ([]string, int, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, 0, err
	}
	var written []string
	skipped := 0
	for _, p := range packs {
		for _, r := range p.Rules {
			y := SigmaYAML(p, r)
			if y == "" {
				skipped++
				continue
			}
			// Pack-prefixed so two packs sharing a rule ID never overwrite each other.
			name := strings.ToLower(p.Pack+"--"+strings.ReplaceAll(r.ID, "_", "-")) + ".yml"
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
				return written, skipped, err
			}
			written = append(written, path)
		}
	}
	return written, skipped, nil
}

// SigmaYAML renders one rule as a Sigma document, or "" when the rule has
// no single-document Sigma form (a fields rule with a correlation).
func SigmaYAML(p rulepack.Pack, r rulepack.Rule) string {
	if r.Match.Type == "fields" && (r.Match.Correlation != nil || r.Match.Logsource == nil || len(r.Match.Selections) == 0 || quietIn(p, r.ID)) {
		return ""
	}
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	w("title: %s\n", yq(r.Title))
	id := deterministicUUID("sigma", p.Pack, r.ID)
	for _, ref := range r.References {
		if u, ok := strings.CutPrefix(ref, "sigma-id:"); ok && r.Match.Type == "fields" {
			id = u
		}
	}
	w("id: %s\n", id)
	w("name: %s\n", yq(r.ID))
	w("status: experimental\n")
	w("description: %s\n", yq(r.Description))
	if len(r.References) > 0 {
		w("references:\n")
		for _, ref := range r.References {
			w("  - %s\n", yq(ref))
		}
	}
	w("author: %s\n", yq("AgentDFIR rule pack "+p.Pack+" v"+p.Version))
	w("date: %s\n", time.Now().UTC().Format("2006-01-02"))
	tags := []string{"agentdfir." + strings.ToLower(r.Match.Type)}
	if m := sigmaTagRe.FindStringSubmatch(r.MitreATTACK); m != nil {
		tags = append(tags, "attack."+strings.ToLower(m[1]))
		if m[2] != "" {
			tags = append(tags, "attack."+strings.ToLower(m[1])+"."+m[2])
		}
	}
	if r.MitreATLAS != "" {
		tags = append(tags, "atlas."+strings.ToLower(strings.ReplaceAll(r.MitreATLAS, ".", "_")))
	}
	w("tags:\n")
	for _, t := range tags {
		w("  - %s\n", t)
	}

	w("logsource:\n")
	if r.Match.Type == "fields" {
		writeFieldsDetection(w, r.Match)
		writeSigmaTail(w, r)
		return b.String()
	}
	field := "content"
	switch r.Match.Type {
	case "command":
		w("  category: process_creation\n")
		w("  product: agentdfir\n")
		field = "CommandLine"
	case "summary":
		w("  product: agentdfir\n  service: transcript\n")
		field = "summary"
	case "config":
		w("  product: agentdfir\n  service: config\n")
	default:
		w("  product: agentdfir\n  service: transcript\n")
	}

	w("detection:\n  selection:\n")
	if len(r.Match.Contains) > 0 {
		w("    %s|contains:\n", field)
		for _, c := range r.Match.Contains {
			w("      - %s\n", yq(c))
		}
	}
	if r.Match.Regex != "" {
		w("    %s|re: %s\n", field, yq(r.Match.Regex))
	}
	w("  condition: selection\n")
	writeSigmaTail(w, r)
	return b.String()
}

func writeSigmaTail(w func(string, ...any), r rulepack.Rule) {
	if r.FalsePositive != "" {
		w("falsepositives:\n  - %s\n", yq(r.FalsePositive))
	} else {
		w("falsepositives:\n  - Unknown\n")
	}
	w("level: %s\n", sigmaLevel(r.Severity))
}

// writeFieldsDetection re-emits an imported rule's logsource and detection.
func writeFieldsDetection(w func(string, ...any), m rulepack.Match) {
	ls := m.Logsource
	for _, kv := range [][2]string{{"product", ls.Product}, {"category", ls.Category}, {"service", ls.Service}} {
		if kv[1] != "" {
			w("  %s: %s\n", kv[0], yq(kv[1]))
		}
	}
	w("detection:\n")
	names := make([]string, 0, len(m.Selections))
	for n := range m.Selections {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		maps := m.Selections[n]
		w("  %s:\n", n)
		for _, conds := range maps {
			for i, c := range conds {
				indent := "    "
				if len(maps) > 1 {
					indent = "      "
					if i == 0 {
						indent = "    - "
					}
				}
				key := c.Field
				num := false
				for _, mod := range c.Mods {
					if mod == "num" {
						num = true
						continue
					}
					key += "|" + mod
				}
				val := func(v string) string {
					if num {
						return v
					}
					return yq(v)
				}
				switch {
				case c.Null:
					w("%s%s: null\n", indent, yq(key))
				case len(c.Values) == 1:
					w("%s%s: %s\n", indent, yq(key), val(c.Values[0]))
				default:
					w("%s%s:\n", indent, yq(key))
					for _, v := range c.Values {
						w("%s    - %s\n", strings.Repeat(" ", len(indent)-2), val(v))
					}
				}
			}
		}
	}
	w("  condition: %s\n", yq(m.Condition))
}

// yq renders a YAML double-quoted scalar. JSON string encoding is a
// valid YAML double-quoted scalar, which keeps evidence-derived text
// (quotes, backslashes, control characters) from breaking the document.
func yq(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func sigmaLevel(sev string) string {
	switch sev {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "high"
	case "MEDIUM":
		return "medium"
	case "LOW":
		return "low"
	default:
		return "informational"
	}
}

// quietIn reports whether id is referenced by correlations of p and none of
// them sets generate (the engine's rule, correlate.ExternalEngine).
func quietIn(p rulepack.Pack, id string) bool {
	ref := false
	for _, r := range p.Rules {
		if c := r.Match.Correlation; c != nil && slices.Contains(c.Rules, id) {
			if c.Generate {
				return false
			}
			ref = true
		}
	}
	return ref
}
