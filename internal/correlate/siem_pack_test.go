package correlate

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
)

// TestSiemPackFixtures: every rule of the SIEM port pack fires on the
// fixtures that name it and stays quiet on its unit's other fixtures. The
// lines go through the real adapters and the hunt engine (EvaluateExternal),
// so routing, correlations, chaining and aliases are all in the proof.
// Referenced rules report nothing as shipped (Sigma's generate is not set):
// the fixtures' expectations are checked on a copy of the packs whose
// correlations set generate, and as shipped those rules must stay silent.
func TestSiemPackFixtures(t *testing.T) {
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	ids, helper := map[string]bool{}, map[string]bool{}
	loud := make([]rulepack.Pack, len(packs))
	for i, p := range packs {
		loud[i] = p
		loud[i].Rules = append([]rulepack.Rule(nil), p.Rules...)
		for j, r := range loud[i].Rules {
			if c := r.Match.Correlation; c != nil && len(c.Rules) > 0 {
				cc := *c
				cc.Generate = true
				loud[i].Rules[j].Match.Correlation = &cc
				for _, ref := range c.Rules {
					helper[ref] = helper[ref] || !c.Generate
				}
			}
		}
		if p.Pack == "threatdefence-siem" {
			for _, r := range p.Rules {
				ids[r.ID] = true
			}
		}
	}
	if len(ids) == 0 {
		t.Fatal("threatdefence-siem not embedded")
	}
	f, err := os.Open("../../testdata/upstream/threatdefence/siem/siem.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fired, quiet, kql := map[string]int{}, map[string]int{}, 0
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 4<<20)
	n := 0
	for sc.Scan() {
		n++
		var fx struct {
			Unit, Case        string
			Rules, Match, Any []string
			Expect            bool
			Lines             []struct {
				Fmt, File string
				Line      json.RawMessage
			}
		}
		if err := json.Unmarshal(sc.Bytes(), &fx); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		byFile, formats := map[string][]string{}, map[string]string{}
		for _, l := range fx.Lines {
			line := string(l.Line)
			var s string
			if json.Unmarshal(l.Line, &s) == nil { // a text line (access log, XML, auditd)
				line = s
			}
			byFile[l.File] = append(byFile[l.File], line)
			formats[l.File] = l.Fmt
		}
		var recs []endpoint.Record
		for name, lines := range byFile {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := endpoint.Load(p, endpoint.Format(formats[name]))
			if err != nil || len(res.Records) != len(lines) {
				t.Fatalf("fixture %d (%s): load %s: %v, %d records of %d, problems %v", n, fx.Unit, name, err, len(res.Records), len(lines), res.Problems)
			}
			recs = append(recs, res.Records...)
		}
		got := ruleCount(EvaluateExternal(recs, packs, ExternalOptions{}).Findings)
		for id := range helper {
			if got[id] > 0 {
				t.Errorf("fixture %d (%s): referenced rule %s reported on its own: %v", n, fx.Unit, id, got)
			}
		}
		if fx.Any != nil { // a case transcribed from an upstream KQL test
			fired := false
			for _, id := range fx.Any {
				fired = fired || got[id] > 0
			}
			if fired != fx.Expect {
				t.Errorf("%s (%s): fired=%v, want %v; findings %v", fx.Case, fx.Unit, fired, fx.Expect, got)
			}
			kql++
			continue
		}
		all := ruleCount(EvaluateExternal(recs, loud, ExternalOptions{}).Findings)
		for _, id := range fx.Rules {
			if !helper[id] && (all[id] > 0) != (got[id] > 0) {
				t.Errorf("fixture %d (%s): %s differs with generate set: %d vs %d", n, fx.Unit, id, all[id], got[id])
			}
			got := all
			if !ids[id] {
				t.Errorf("fixture %d (%s): %s is not in the pack", n, fx.Unit, id)
			}
			want := false
			for _, m := range fx.Match {
				want = want || m == id
			}
			if (got[id] > 0) != want {
				t.Errorf("fixture %d (%s): %s fired %d time(s), want fired=%v; findings %v", n, fx.Unit, id, got[id], want, got)
			}
			if want {
				fired[id]++
			} else {
				quiet[id]++
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if kql == 0 {
		t.Error("no case transcribed from the upstream KQL tests")
	}
	for id := range ids {
		if fired[id] == 0 || quiet[id] == 0 {
			t.Errorf("%s: %d fixture(s) where it fires and %d where it stays quiet, want at least one of each", id, fired[id], quiet[id])
		}
	}
}

// TestSiemPackBenignWebLog: ten minutes of a kube-probe health check every
// second and a browser that fetches one page twice every 30 seconds (#126
// review) give no SIEM finding: the per-request steps of U03, U04, U17, U38
// and U43 report only through their correlations.
func TestSiemPackBenignWebLog(t *testing.T) {
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var b strings.Builder
	for s := 0; s < 600; s++ {
		ts := t0.Add(time.Duration(s) * time.Second).Format("02/Jan/2006:15:04:05 -0700")
		fmt.Fprintf(&b, "10.0.0.5 - - [%s] \"GET /healthz HTTP/1.1\" 200 2 \"-\" \"kube-probe/1.29\"\n", ts)
		if s%30 == 0 {
			for i := 0; i < 2; i++ {
				fmt.Fprintf(&b, "198.51.100.7 - - [%s] \"GET /products/list HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\"\n", ts)
			}
		}
	}
	p := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := endpoint.Load(p, endpoint.FormatWebAccess)
	if err != nil || len(res.Records) != 640 {
		t.Fatalf("load: %v, %d records", err, len(res.Records))
	}
	if got := ruleCount(EvaluateExternal(res.Records, packs, ExternalOptions{}).Findings); len(got) != 0 {
		t.Fatalf("findings on a benign web log: %v", got)
	}
}
