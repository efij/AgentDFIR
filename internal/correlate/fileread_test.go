package correlate

import (
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
)

// A keyed read and a write from the same auditd source share a source
// class, but only the write is a file_event: the rule cache must not let
// whichever record comes first decide for the other (PR 112 review B1).
func TestFileReadDoesNotHideFileEventByOrder(t *testing.T) {
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	file := func(at time.Time, path, op, ref string) endpoint.Record {
		r := endpoint.Record{Time: at, Kind: "file", Source: "auditd", FilePath: path, FileOp: op, Exe: "/usr/bin/sh", Ref: ref}
		r.SetRaw("TargetFilename", path)
		r.SetRaw("Image", "/usr/bin/sh")
		return r
	}
	write := file(t0.Add(10*time.Second), "/usr/local/bin/kaligpt", "create", "audit.log:3")
	readW := file(t0, "/usr/local/bin/kaligpt", "read", "audit.log:1") // the same path read: must not fire
	for name, recs := range map[string][]endpoint.Record{
		"read then write": {readW, write},
		"write then read": {write, file(t0.Add(20*time.Second), "/usr/local/bin/kaligpt", "read", "audit.log:5")},
	} {
		var refs []string
		for _, f := range EvaluateExternal(recs, packs, ExternalOptions{}).Findings {
			if f.RuleID == "TD_FILE_EVENT_KALIGPT_INSTALL" {
				refs = append(refs, f.EvidenceRefs...)
			}
		}
		if len(refs) != 1 {
			t.Errorf("%s: TD_FILE_EVENT_KALIGPT_INSTALL evidence %v, want one finding (the write)", name, refs)
		}
	}
}

// Keyed reads cover only watched files and record no write or delete:
// with no other file record, AGENT_EVIDENCE_SOURCE_DELETED still says
// that no file telemetry was checked (PR 112 review SF3).
func TestFileReadsAreNotFileTelemetry(t *testing.T) {
	read := endpoint.Record{Time: ht(3), Kind: "file", FileOp: "read", PID: 4111, PPID: 4100, Exe: "/bin/cat", FilePath: "/etc/passwd", Source: "auditd", Ref: "a"}
	_, cov := hostRun(t, nil, append(macTree(), read)...)
	if c := cov["AGENT_EVIDENCE_SOURCE_DELETED"]; !c.Evaluated || !strings.HasPrefix(c.Partial, "no file telemetry") {
		t.Fatalf("reads only: %+v", c)
	}
	write := read
	write.FileOp, write.Ref = "modify", "b"
	if _, cov = hostRun(t, nil, append(macTree(), read, write)...); cov["AGENT_EVIDENCE_SOURCE_DELETED"].Partial != "" {
		t.Fatalf("with a write: %+v", cov["AGENT_EVIDENCE_SOURCE_DELETED"])
	}
}
