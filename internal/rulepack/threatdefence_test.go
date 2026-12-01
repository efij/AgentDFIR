package rulepack

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

const tdFixtures = "../../testdata/upstream/threatdefence/fixtures"

// tdSources is one adapter per logsource, used to route fixture events.
func tdRecord(ls *Logsource) endpoint.Record {
	switch {
	case ls.Product == "aws":
		return endpoint.Record{Kind: "cloud", Source: "cloudtrail"}
	case ls.Product == "azure":
		return endpoint.Record{Kind: "cloud", Source: "azure-activity"}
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

func loadTDPack(t *testing.T) Pack {
	t.Helper()
	p, err := LoadFile("../../rules/threatdefence-sigma.json")
	if err != nil {
		t.Fatal(err)
	}
	return *p
}

var nonID = regexp.MustCompile(`[^A-Z0-9]+`)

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

// TestThreatDefenceFixtures is the differential test: every upstream
// fixture event whose rule is in the pack must get the verdict upstream
// expects, which is also the pySigma oracle's verdict (run_tests.py passes
// on these events at the pinned commit). Set ADFIR_TD_DIFF to a file path
// to dump per-event verdicts for comparison with the oracle's own dump.
func TestThreatDefenceFixtures(t *testing.T) {
	pack := loadTDPack(t)
	byID := map[string]Rule{}
	for _, r := range pack.Rules {
		byID[r.ID] = r
	}
	files, err := filepath.Glob(filepath.Join(tdFixtures, "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	sort.Strings(files)
	var dump []string
	events, agree, notInPack := 0, 0, 0
	for _, f := range files {
		stem := strings.TrimSuffix(filepath.Base(f), ".jsonl")
		r, ok := byID["TD_"+strings.Trim(nonID.ReplaceAllString(strings.ToUpper(stem), "_"), "_")]
		if !ok {
			notInPack++ // retired upstream: not in the pack
			continue
		}
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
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
				t.Fatalf("%s:%d: %v", f, n, err)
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
						t.Fatalf("%s:%d: %v", f, n, err)
					}
					rec.SetRaw(k, s)
				}
			}
			if rec.RawTruncated > 0 {
				t.Fatalf("%s:%d: fixture exceeds Raw caps", f, n)
			}
			var got bool
			if r.Match.Correlation != nil {
				got, _ = r.matchBase(rec)
			} else {
				got, _ = r.MatchRecord(rec)
			}
			events++
			if got == c.Expected {
				agree++
			} else {
				t.Errorf("%s:%d %q: expected %v, got %v", filepath.Base(f), n, c.Name, c.Expected, got)
			}
			dump = append(dump, fmt.Sprintf("%s\t%d\t%v", stem, n, got))
		}
		fh.Close()
	}
	t.Logf("fixture files %d (not in pack %d), events %d, agreements %d", len(files), notInPack, events, agree)
	if out := os.Getenv("ADFIR_TD_DIFF"); out != "" {
		if err := os.WriteFile(out, []byte(strings.Join(dump, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestThreatDefencePackLogsources keeps the generator's logsource list and
// LogsourceMatches in step: every imported rule routes to an adapter.
func TestThreatDefencePackLogsources(t *testing.T) {
	for _, r := range loadTDPack(t).Rules {
		if !LogsourceMatches(r.Match.Logsource, tdRecord(r.Match.Logsource)) {
			t.Errorf("%s: logsource %+v routes to no adapter", r.ID, *r.Match.Logsource)
		}
	}
}

func TestSnapshotAge(t *testing.T) {
	p := loadTDPack(t)
	if p.Attribution == nil || p.Attribution.License != "MIT" || p.Attribution.Commit == "" {
		t.Fatalf("generated pack must carry its attribution: %+v", p.Attribution)
	}
	snap, _ := time.Parse("2006-01-02", p.Attribution.SnapshotDate)
	if d, ok := p.SnapshotAge(snap.Add(31 * 24 * time.Hour)); !ok || d != 31 || d <= StaleAfterDays {
		t.Fatalf("age %d ok %v", d, ok)
	}
	if _, ok := (Pack{Pack: "hand-written"}).SnapshotAge(time.Now()); ok {
		t.Fatal("hand-written pack has no snapshot")
	}
}
