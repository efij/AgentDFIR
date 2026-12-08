package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// sealedLogCase seals testdata/linux_proc.jsonl into a case the way
// `collect --external-log` does, and writes a one-incident IOC feed whose
// only indicator is in that log. It returns the case, the feed and the
// sealed artifact id.
func sealedLogCase(t *testing.T) (string, string, string) {
	t.Helper()
	src, err := filepath.Abs(filepath.Join("testdata", "linux_proc.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	format, err := endpoint.Sniff(src)
	if err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(t.TempDir(), "c.adfir")
	b, err := casepkg.New(pkg, "BB", casepkg.CaseInfo{OperatorOSUser: "t"})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	p, err := b.PrepareFile(src, casepkg.ArtifactRecord{SourcePath: src, LogicalPath: "external/" + string(format) + "/linux_proc.jsonl",
		Product: string(format), CollectorRule: ExternalLogRule(string(format)), ArtifactType: casepkg.TypeExternalLog, Sensitivity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	id := p.Record().ArtifactID
	if err := b.CommitPending(p); err != nil {
		t.Fatal(err)
	}
	if err := b.Seal(); err != nil {
		t.Fatal(err)
	}
	feed := filepath.Join(t.TempDir(), "f.json")
	if err := os.WriteFile(feed, []byte(`{"incidents":[{"id":"test-inc","title":"t","first_seen":"2026-12-01","indicators":[{"kind":"string","value":"artex-pace:artex-pace"}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return pkg, feed, id
}

func TestHuntCaseReadsSealedExternalLogs(t *testing.T) {
	pkg, feed, id := sealedLogCase(t)
	vs, _, err := HuntCase(pkg, nil, HuntOptions{IOCFiles: []string{feed}, Incidents: []string{"test-inc"}, Logs: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].Status != "HIT" || len(vs[0].Hits) != 1 || !strings.HasPrefix(vs[0].Hits[0].Evidence, id+":") {
		t.Fatalf("verdicts %+v", vs)
	}
}

// Without Logs (no --incident/--iocs on hunt) the hunt is the one main
// runs: sealed logs and Records are not searched.
func TestHuntCaseLogsOnlyWhenAsked(t *testing.T) {
	pkg, feed, _ := sealedLogCase(t)
	rec := endpoint.Record{Kind: "process", Cmdline: "curl -x http://artex-pace:artex-pace@127.0.0.1:8788 https://x/", Source: "sysmon", Ref: "p.jsonl:1"}
	vs, _, err := HuntCase(pkg, nil, HuntOptions{IOCFiles: []string{feed}, Incidents: []string{"test-inc"}, Records: []endpoint.Record{rec}})
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].Status != "NO_EVIDENCE" || len(vs[0].Hits) != 0 {
		t.Fatalf("verdicts %+v", vs)
	}
	for _, s := range vs[0].Surfaces {
		if s == "endpoint and external log records" {
			t.Fatalf("records searched without Logs: %v", vs[0].Surfaces)
		}
	}
}

// A sealed log the hunt cannot read is reported as a note, not dropped
// silently.
func TestHuntCaseNotesAnUnreadableSealedLog(t *testing.T) {
	pkg, feed, id := sealedLogCase(t)
	if err := os.RemoveAll(filepath.Join(pkg, "raw")); err != nil {
		t.Fatal(err)
	}
	_, notes, err := HuntCase(pkg, nil, HuntOptions{IOCFiles: []string{feed}, Incidents: []string{"test-inc"}, Logs: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "sealed external log "+id[:12]) || !strings.Contains(notes[0], "not read") {
		t.Fatalf("notes %q", notes)
	}
	if _, notes, _ = HuntCase(pkg, nil, HuntOptions{IOCFiles: []string{feed}, Incidents: []string{"test-inc"}}); len(notes) != 0 {
		t.Fatalf("notes without Logs: %q", notes)
	}
}
