package correlate

import (
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// A pid the matched process held is reused by a later, unrelated process
// on the same host: that process's file write must not be related to the
// tool call (KF03: PID reuse never lends one process another's effects).
func TestRelatedSkipsReusedPID(t *testing.T) {
	t0 := time.Date(2026, 8, 30, 10, 0, 0, 0, time.UTC)
	ev := []schema.Event{{EventID: "e1", EventType: schema.EventToolCall, Tool: "Bash", Host: "h1",
		Command: "sh build.sh", Timestamp: t0.Format(time.RFC3339)}}
	recs := []endpoint.Record{
		{Kind: "process", Time: t0.Add(100 * time.Millisecond), PID: 700, PPID: 650, Exe: "/bin/sh", Cmdline: "sh build.sh", Host: "h1", Source: "auditd", Ref: "a:1"},
		{Kind: "file", Time: t0.Add(200 * time.Millisecond), PID: 700, FilePath: "/w/own.txt", FileOp: "create", Host: "h1", Source: "auditd", Ref: "a:2"},
		{Kind: "process", Time: t0.Add(2 * time.Second), PID: 700, PPID: 1, Exe: "/usr/bin/other", Cmdline: "other", Host: "h1", Source: "auditd", Ref: "a:3"},
		{Kind: "file", Time: t0.Add(3 * time.Second), PID: 700, FilePath: "/w/reused.txt", FileOp: "create", Host: "h1", Source: "auditd", Ref: "a:4"},
	}
	res, _ := Endpoint(ev, recs, EndpointOptions{})
	if len(res.Matches) != 1 {
		t.Fatalf("matches: %+v", res.Matches)
	}
	var paths []string
	for _, r := range res.Matches[0].Related {
		paths = append(paths, r.Record.FilePath)
	}
	if len(paths) != 1 || paths[0] != "/w/own.txt" {
		t.Fatalf("related across pid reuse: %v", paths)
	}
}

// The same pid on another host is another process: its file delete must
// not be related to the tool call's process on h1.
func TestRelatedSkipsSamePIDOtherHost(t *testing.T) {
	t0 := time.Date(2026, 8, 30, 10, 0, 0, 0, time.UTC)
	ev := []schema.Event{{EventID: "b1", EventType: schema.EventToolCall, Tool: "Bash", Host: "h1",
		Command: "sh build.sh", Timestamp: t0.Format(time.RFC3339)}}
	recs := []endpoint.Record{
		{Kind: "process", Time: t0.Add(100 * time.Millisecond), PID: 700, PPID: 650, Exe: "/bin/sh", Cmdline: "sh build.sh", Host: "h1", Source: "auditd", Ref: "a:1"},
		{Kind: "file", Time: t0.Add(200 * time.Millisecond), PID: 700, FilePath: "/w/own.txt", FileOp: "create", Host: "h1", Source: "auditd", Ref: "a:2"},
		{Kind: "file", Time: t0.Add(3 * time.Second), PID: 700, FilePath: "/srv/db/prod.sqlite", FileOp: "delete", Host: "h2", Source: "auditd", Ref: "b:1"},
		{Kind: "process", Time: t0.Add(3 * time.Second), PID: 800, PPID: 700, Exe: "/bin/rm", Host: "h2", Source: "auditd", Ref: "b:2"},
	}
	res, _ := Endpoint(ev, recs, EndpointOptions{})
	if len(res.Matches) != 1 {
		t.Fatalf("matches: %+v", res.Matches)
	}
	var refs []string
	for _, r := range res.Matches[0].Related {
		refs = append(refs, r.Record.Ref)
	}
	if len(refs) != 1 || refs[0] != "a:2" {
		t.Fatalf("related across hosts: %v", refs)
	}
}
