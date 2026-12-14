package rulepack

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// The ThreatDefence differential: every vendored upstream fixture event
// whose rule is in the pack must get the verdict upstream expects, which
// is also the pySigma oracle's verdict (run_tests.py passes on these
// events at the pinned commit). TestThreatDefenceFixtures and the
// benchmark's upstream suite both run it.

// TDDiff is the outcome of DiffThreatDefence.
type TDDiff struct {
	Files     int // fixture files read
	NotInPack int // fixture files whose rule is not in the pack (retired upstream)
	Events    int
	Agree     int
	// Rules is events and agreements per pack rule ID that had fixtures.
	Rules map[string][2]int
	// Disagreements are "<file>:<line> <name>: expected X, got Y".
	Disagreements []string
	// Dump is one "<stem>\t<line>\t<verdict>" per event, for comparison
	// with the oracle's own dump.
	Dump []string
}

var nonID = regexp.MustCompile(`[^A-Z0-9]+`)

// TDRuleID is the pack rule ID of an upstream fixture file stem.
func TDRuleID(stem string) string {
	return "TD_" + strings.Trim(nonID.ReplaceAllString(strings.ToUpper(stem), "_"), "_")
}

// tdRecord is one adapter per logsource, used to route fixture events.
func tdRecord(ls *Logsource) endpoint.Record {
	switch {
	case ls.Product == "aws":
		return endpoint.Record{Kind: "cloud", Source: "cloudtrail"}
	case ls.Product == "azure":
		src := map[string]string{"keyvault": "azure-keyvault", "storage": "azure-storage-log"}[ls.Service]
		return endpoint.Record{Kind: "cloud", Source: cmp.Or(src, "azure-activity")}
	case ls.Product == "yara":
		return endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "yara"}
	case ls.Category == AlertCategory:
		return endpoint.Record{Kind: endpoint.KindExternalAlert, Source: "suricata"}
	case ls.Product == "okta":
		return endpoint.Record{Source: "okta"}
	case ls.Category == "webserver":
		return endpoint.Record{Kind: "network", Source: "webaccess"}
	case ls.Category == "proxy":
		return endpoint.Record{Kind: "network", Source: "proxy-json"}
	case ls.Category == "dns_query":
		return endpoint.Record{Kind: "dns", Source: "zeek-dns"}
	}
	src := map[string]string{"": "sysmon", "windows": "sysmon", "linux": "auditd", "macos": "eslogger"}[ls.Product]
	return endpoint.Record{Kind: categoryKinds[ls.Category], Source: src}
}

// pyStr renders a JSON value the way Python's str() does in the reference
// runner, so a fixture value reaches both evaluators as the same text.
func pyStr(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case bool:
		if x {
			return "True", nil
		}
		return "False", nil
	case json.Number:
		if _, err := strconv.ParseInt(string(x), 10, 64); err == nil {
			return string(x), nil
		}
	}
	return "", fmt.Errorf("value %v (%T) has no exact Python str() here", v, v)
}

// DiffThreatDefence runs the upstream fixtures in dir (*.jsonl, one
// {"name","expected","event"} per line) through p's fields evaluator. An
// error means a fixture could not be read or represented; a verdict that
// differs from upstream's is a disagreement, not an error.
func DiffThreatDefence(p Pack, dir string) (*TDDiff, error) {
	byID := map[string]Rule{}
	for _, r := range p.Rules {
		byID[r.ID] = r
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(files) == 0 {
		return nil, fmt.Errorf("no fixtures in %s: %v", dir, err)
	}
	sort.Strings(files)
	d := &TDDiff{Files: len(files), Rules: map[string][2]int{}}
	for _, f := range files {
		stem := strings.TrimSuffix(filepath.Base(f), ".jsonl")
		r, ok := byID[TDRuleID(stem)]
		if !ok {
			d.NotInPack++
			continue
		}
		if err := d.file(r, f, stem); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func (d *TDDiff) file(r Rule, f, stem string) error {
	fh, err := os.Open(f)
	if err != nil {
		return err
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var c struct {
			Name     string         `json:"name"`
			Expected bool           `json:"expected"`
			Event    map[string]any `json:"event"`
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&c); err != nil {
			return fmt.Errorf("%s:%d: %v", f, n, err)
		}
		rec := tdRecord(r.Match.Logsource)
		for k, v := range c.Event {
			vals := []any{v}
			if l, ok := v.([]any); ok {
				vals = l
			}
			for _, x := range vals {
				if x == nil {
					continue // JSON null is an absent value in the reference runner
				}
				s, err := pyStr(x)
				if err != nil {
					return fmt.Errorf("%s:%d: %v", f, n, err)
				}
				rec.SetRaw(k, s)
			}
		}
		if rec.RawTruncated > 0 {
			return fmt.Errorf("%s:%d: fixture exceeds Raw caps", f, n)
		}
		var got bool
		if r.Match.Correlation != nil {
			got, _ = r.matchBase(rec, nil)
		} else {
			got, _ = r.MatchRecord(rec)
		}
		d.Events++
		pr := d.Rules[r.ID]
		pr[0]++
		if got == c.Expected {
			d.Agree++
			pr[1]++
		} else {
			d.Disagreements = append(d.Disagreements, fmt.Sprintf("%s:%d %q: expected %v, got %v", filepath.Base(f), n, c.Name, c.Expected, got))
		}
		d.Rules[r.ID] = pr
		d.Dump = append(d.Dump, fmt.Sprintf("%s\t%d\t%v", stem, n, got))
	}
	return sc.Err()
}
