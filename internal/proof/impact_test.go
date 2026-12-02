package proof

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/crosscase"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/lineage"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// Gold synthetic cases for the impact ledger (KF03). Each case runs the
// real pipeline: correlate.Endpoint over the events and records, the
// lineage graph, the proof report, then the ledger.

func (g *goldCase) run(t *testing.T) *Impact {
	t.Helper()
	l, err := g.ledger()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func rows(l *Impact, resSub, effect string) []ImpactRow {
	var out []ImpactRow
	for _, r := range l.Rows {
		if strings.Contains(r.Resource.ID, resSub) && (effect == "" || r.Effect == effect) {
			out = append(out, r)
		}
	}
	return out
}

func one(t *testing.T, l *Impact, resSub, effect, class string) ImpactRow {
	t.Helper()
	rs := rows(l, resSub, effect)
	if len(rs) != 1 {
		t.Fatalf("%s %s: want 1 row, got %d: %s", resSub, effect, len(rs), dump(l))
	}
	if rs[0].Class != class {
		t.Fatalf("%s %s: class %s, want %s: %+v", resSub, effect, rs[0].Class, class, rs[0])
	}
	return rs[0]
}

func dump(l *Impact) string {
	var b strings.Builder
	for _, r := range l.Rows {
		fmt.Fprintf(&b, "\n  %s %s %s cause=%s", r.Resource.ID, r.Effect, r.Class, r.Cause.EventID)
	}
	return b.String()
}

func invariants(t *testing.T, l *Impact) {
	t.Helper()
	for _, v := range impactViolations(l) {
		t.Error(v)
	}
}

func TestImpactFileWriteAndDelete(t *testing.T) {
	g := &goldCase{}
	g.call("w1", 5, schema.Event{Tool: "Write", Action: "write_file", File: "/w/a.txt"})
	g.rec(endpoint.Record{Kind: "file", Time: at(5.2), PID: 500, FilePath: "/w/a.txt", FileOp: "create"})
	g.call("rm1", 10, schema.Event{Command: "rm /w/b.txt"})
	g.rec(endpoint.Record{Kind: "process", Time: at(10.1), PID: 501, PPID: 400, Exe: "/bin/rm", Cmdline: "rm /w/b.txt"})
	g.rec(endpoint.Record{Kind: "file", Time: at(10.2), PID: 501, FilePath: "/w/b.txt", FileOp: "delete"})
	l := g.run(t)
	invariants(t, l)
	w := one(t, l, "file:h1:/w/a.txt", EffWrite, schema.ImpactObservedEffect)
	if w.Cause.EventID != "w1" || w.Attribution == nil {
		t.Errorf("write cause: %+v", w)
	}
	one(t, l, "file:h1:/w/b.txt", EffDelete, schema.ImpactObservedEffect)
	one(t, l, "process:h1:501@", EffExecute, schema.ImpactObservedEffect)
	if l.Summary.Resources < 3 || l.Summary.Classes[schema.ImpactObservedEffect].Rows < 3 {
		t.Errorf("summary: %+v", l.Summary)
	}
}

func TestImpactConnectionIsNotDisclosure(t *testing.T) {
	g := &goldCase{}
	g.call("c1", 5, schema.Event{Command: "curl -s https://upload.example/x"})
	g.rec(endpoint.Record{Kind: "process", Time: at(5.1), PID: 600, PPID: 400, Exe: "/usr/bin/curl", Cmdline: "curl -s https://upload.example/x"})
	g.rec(endpoint.Record{Kind: "network", Time: at(5.3), PID: 600, DestHost: "upload.example", DestIP: "203.0.113.9", DestPort: 443})
	l := g.run(t)
	invariants(t, l)
	one(t, l, "network:upload.example", EffConnect, schema.ImpactObservedEffect)
	tr := one(t, l, "network:upload.example", EffTransfer, schema.ImpactUnknown)
	if tr.NextEvidence == "" {
		t.Error("transfer row names no next evidence source")
	}
}

func TestImpactCloudAcceptedAndRefused(t *testing.T) {
	g := &goldCase{}
	g.call("k1", 5, schema.Event{Command: "aws s3api delete-bucket --bucket bucket-a"})
	g.rec(endpoint.Record{Kind: "cloud", Source: "cloudtrail", Origin: "/t/trail.json", Time: at(5.5), Provider: "aws", Operation: "s3:DeleteBucket", Resource: "bucket-a", User: "arn:aws:iam::1:user/dev"})
	g.call("k2", 20, schema.Event{Command: "aws s3api delete-bucket --bucket bucket-b"})
	g.rec(endpoint.Record{Kind: "cloud", Source: "cloudtrail", Origin: "/t/trail.json", Time: at(20.5), Provider: "aws", Operation: "s3:DeleteBucket", Resource: "bucket-b", User: "arn:aws:iam::1:user/dev", Failed: "AccessDenied"})
	l := g.run(t)
	invariants(t, l)
	acc := one(t, l, "bucket-a", EffAPICall, schema.ImpactAttemptRecorded)
	if !strings.Contains(strings.Join(acc.Limitations, "|"), "resulting state") {
		t.Errorf("accepted call limitations: %v", acc.Limitations)
	}
	one(t, l, "bucket-b", EffAPICall, schema.ImpactNoEffectSupported)
}

func TestImpactRecordedDenialStaysAttempt(t *testing.T) {
	g := &goldCase{}
	g.call("d1", 5, schema.Event{Tool: "Write", Action: "write_file", File: "/w/denied.txt", ResultStatus: "denied", ApprovalState: "denied"})
	g.rec(endpoint.Record{Kind: "process", Time: at(1), PID: 10, PPID: 1, Exe: "/bin/true", Cmdline: "true"})
	l := g.run(t)
	invariants(t, l)
	r := one(t, l, "/w/denied.txt", EffWrite, schema.ImpactAttemptRecorded)
	if !strings.Contains(r.Rationale, "denied") {
		t.Errorf("rationale: %s", r.Rationale)
	}
}

func TestImpactOverlappingHumanActivity(t *testing.T) {
	g := &goldCase{}
	g.call("h1", 20, schema.Event{Tool: "Write", Action: "write_file", File: "/w/shared.txt"})
	// A human's editor writes the same path inside the window, and again
	// later: the second write is nobody's tool call.
	g.rec(endpoint.Record{Kind: "process", Time: at(2), PID: 900, PPID: 800, Exe: "/usr/bin/vim", Cmdline: "vim /w/shared.txt"})
	g.rec(endpoint.Record{Kind: "file", Time: at(20.5), PID: 900, FilePath: "/w/shared.txt", FileOp: "modify"})
	g.rec(endpoint.Record{Kind: "file", Time: at(200), PID: 900, FilePath: "/w/shared.txt", FileOp: "modify"})
	l := g.run(t)
	invariants(t, l)
	r := one(t, l, "/w/shared.txt", EffWrite, schema.ImpactObservedEffect)
	if r.Attribution == nil || r.Attribution.Level == correlate.AttrHigh || r.Attribution.Level == correlate.AttrMedium {
		t.Errorf("a path match alone must not attribute the write: %+v", r.Attribution)
	}
	refs := 0
	for _, e := range r.Evidence {
		if e.Role == RoleEffect {
			refs++
		}
	}
	if refs != 1 {
		t.Errorf("the later human write was lent to the tool call: %+v", r.Evidence)
	}
}

func TestImpactDuplicateSources(t *testing.T) {
	g := &goldCase{}
	g.call("t1", 5, schema.Event{Command: "touch /w/dup.txt"})
	g.rec(endpoint.Record{Kind: "process", Time: at(5.1), PID: 610, PPID: 400, Exe: "/usr/bin/touch", Cmdline: "touch /w/dup.txt"})
	g.rec(endpoint.Record{Kind: "file", Time: at(5.2), PID: 610, FilePath: "/w/dup.txt", FileOp: "create"})
	// the same write in a second export of the same host's audit log
	g.rec(endpoint.Record{Kind: "file", Time: at(5.2), PID: 610, FilePath: "/w/dup.txt", FileOp: "create", Origin: "/t/audit-copy.log"})
	l := g.run(t)
	invariants(t, l)
	r := one(t, l, "/w/dup.txt", EffWrite, schema.ImpactObservedEffect)
	if len(r.Evidence) < 2 {
		t.Errorf("both copies should be cited on the one row: %+v", r.Evidence)
	}
	if l.Summary.Resources != 2 { // the file and the process
		t.Errorf("resources: %d %s", l.Summary.Resources, dump(l))
	}
	// building twice gives the same bytes
	a, _ := json.Marshal(l)
	b, _ := json.Marshal(g.run(t))
	if !bytes.Equal(a, b) {
		t.Error("ledger is not deterministic")
	}
}

func TestImpactAliasesAndPIDReuse(t *testing.T) {
	g := &goldCase{}
	g.call("a1", 5, schema.Event{Tool: "Write", Action: "write_file", File: "/private/tmp/x.txt"})
	g.rec(endpoint.Record{Kind: "file", Time: at(5.1), PID: 501, FilePath: "/private/tmp/x.txt", FileOp: "create"})
	g.call("a2", 30, schema.Event{Tool: "Write", Action: "write_file", File: "/tmp/x.txt"})
	g.rec(endpoint.Record{Kind: "file", Time: at(30.1), PID: 502, FilePath: "/tmp/x.txt", FileOp: "modify"})
	// pid 700 runs the build, then is reused by another program that writes a file
	g.call("b1", 60, schema.Event{Command: "sh build.sh"})
	g.rec(endpoint.Record{Kind: "process", Time: at(60.1), PID: 700, PPID: 650, Exe: "/bin/sh", Cmdline: "sh build.sh"})
	g.rec(endpoint.Record{Kind: "process", Time: at(62), PID: 700, PPID: 1, Exe: "/usr/bin/other", Cmdline: "other"})
	g.rec(endpoint.Record{Kind: "file", Time: at(63), PID: 700, FilePath: "/w/reused.txt", FileOp: "create"})
	l := g.run(t)
	invariants(t, l)
	x1 := one(t, l, "file:h1:/private/tmp/x.txt", EffWrite, schema.ImpactObservedEffect)
	x2 := one(t, l, "file:h1:/tmp/x.txt", EffWrite, schema.ImpactObservedEffect)
	if len(x1.Resource.AliasCandidates) != 1 || x1.Resource.AliasCandidates[0] != x2.Resource.ID {
		t.Errorf("alias candidates: %+v", x1.Resource)
	}
	if len(rows(l, "/w/reused.txt", "")) != 0 {
		t.Errorf("pid reuse lent a write to the build: %s", dump(l))
	}
}

// The same pid on another host is another process (pre-5.5 bug: the
// h2 delete was booked as an observed effect of the h1 call).
func TestImpactSamePIDOtherHost(t *testing.T) {
	g := &goldCase{}
	g.call("b1", 60, schema.Event{Command: "sh build.sh"})
	g.rec(endpoint.Record{Kind: "process", Time: at(60.1), PID: 700, PPID: 650, Exe: "/bin/sh", Cmdline: "sh build.sh"})
	g.rec(endpoint.Record{Kind: "file", Time: at(63), PID: 700, FilePath: "/srv/db/prod.sqlite", FileOp: "delete", Host: "h2"})
	l := g.run(t)
	invariants(t, l)
	if rs := rows(l, "/srv/db/prod.sqlite", ""); len(rs) != 0 {
		t.Errorf("h2 delete booked against the h1 call: %s", dump(l))
	}
}

func TestImpactCredentialScope(t *testing.T) {
	g := &goldCase{}
	g.call("r1", 5, schema.Event{Tool: "Read", Action: "read_file", File: "/home/u/.aws/credentials"})
	g.rec(endpoint.Record{Kind: "file", Time: at(5.1), PID: 520, FilePath: "/home/u/.aws/credentials", FileOp: "open"})
	l := g.run(t)
	invariants(t, l)
	one(t, l, "file:h1:/home/u/.aws/credentials", EffAccess, schema.ImpactObservedEffect)
	one(t, l, "file:h1:/home/u/.aws/credentials", EffRead, schema.ImpactAttemptRecorded)
	one(t, l, "credential_scope:h1:/home/u/.aws/credentials", EffCredentialReach, schema.ImpactPossibleExposure)
}

func TestImpactTelemetryGapAndContradiction(t *testing.T) {
	g := &goldCase{health: []*endpoint.SourceHealth{}} // health from the records' own serials
	seq := func(n uint64) endpoint.Record {
		return endpoint.Record{Seq: n, SeqDomain: "audit"}
	}
	add := func(r endpoint.Record, s float64, n uint64) {
		b := seq(n)
		r.Seq, r.SeqDomain, r.Time = b.Seq, b.SeqDomain, at(s)
		g.rec(r)
	}
	add(endpoint.Record{Kind: "process", PID: 10, PPID: 1, Exe: "/bin/a", Cmdline: "a"}, 1, 1)
	add(endpoint.Record{Kind: "process", PID: 11, PPID: 1, Exe: "/bin/b", Cmdline: "b"}, 10, 2)
	// serials 3..9 never written
	add(endpoint.Record{Kind: "process", PID: 12, PPID: 1, Exe: "/bin/c", Cmdline: "c"}, 30, 10)
	add(endpoint.Record{Kind: "process", PID: 13, PPID: 1, Exe: "/bin/d", Cmdline: "d"}, 40, 11)
	g.call("g1", 20, schema.Event{Command: "curl https://gap.example/up"})
	g.call("x1", 35, schema.Event{Command: "curl https://never.example/up"})
	l := g.run(t)
	invariants(t, l)
	gap := one(t, l, "network:gap.example", EffConnect, schema.ImpactAttemptRecorded)
	if gap.Completeness != correlate.CoverPartial {
		t.Errorf("gap completeness: %+v", gap)
	}
	one(t, l, "network:never.example", EffConnect, schema.ImpactUnknown)
	for _, r := range l.Rows {
		if r.Class == schema.ImpactNoEffectSupported {
			t.Errorf("absence produced NO_EFFECT_SUPPORTED: %+v", r)
		}
	}
}

func TestImpactUnsealedTelemetryIsLabelled(t *testing.T) {
	g := &goldCase{sealed: func(string) bool { return false }}
	g.call("w1", 5, schema.Event{Tool: "Write", Action: "write_file", File: "/w/a.txt"})
	g.rec(endpoint.Record{Kind: "file", Time: at(5.2), PID: 500, FilePath: "/w/a.txt", FileOp: "create"})
	l := g.run(t)
	invariants(t, l)
	r := one(t, l, "/w/a.txt", EffWrite, schema.ImpactObservedEffect)
	if r.ProofGrade != schema.ProofExternalUnverified {
		t.Errorf("proof grade: %s", r.ProofGrade)
	}
	// with no hash for the telemetry file, the write cannot be confirmed:
	// it stays the recorded attempt, and says why
	g2 := &goldCase{health: []*endpoint.SourceHealth{}}
	g2.call("w1", 5, schema.Event{Tool: "Write", Action: "write_file", File: "/w/a.txt"})
	g2.rec(endpoint.Record{Kind: "file", Time: at(5.2), PID: 500, FilePath: "/w/a.txt", FileOp: "create"})
	l2 := g2.run(t)
	invariants(t, l2)
	r2 := one(t, l2, "/w/a.txt", EffWrite, schema.ImpactAttemptRecorded)
	if !strings.Contains(strings.Join(r2.Limitations, "|"), "cannot be resolved") {
		t.Errorf("limitations: %v", r2.Limitations)
	}
}

func TestImpactRowBound(t *testing.T) {
	g := &goldCase{}
	for i := 0; i < 10; i++ {
		g.call(fmt.Sprintf("w%d", i), float64(5+i*10), schema.Event{Tool: "Write", Action: "write_file", File: fmt.Sprintf("/w/%d.txt", i)})
	}
	g.rec(endpoint.Record{Kind: "process", Time: at(1), PID: 10, PPID: 1, Exe: "/bin/true", Cmdline: "true"})
	res, _ := correlate.Endpoint(g.events, g.records, correlate.EndpointOptions{})
	gr, _ := lineage.Build(lineage.Input{CaseID: "B", Events: g.events, Correlation: res}, lineage.Options{})
	in := Input{CaseID: "B", Events: g.events, Correlation: res, Graph: gr}
	l := BuildImpact(in, Build(in, Options{}), ImpactOptions{MaxRows: 4})
	if len(l.Rows) != 4 || l.RowsOmitted != 6 || !l.Truncated {
		t.Errorf("bound: rows=%d omitted=%d truncated=%v", len(l.Rows), l.RowsOmitted, l.Truncated)
	}
}

func TestImpactCrossCaseJoinsOnlyStrong(t *testing.T) {
	ev := func(id, file, dest string) schema.Event {
		return schema.Event{EventID: id, EventType: schema.EventToolCall, Tool: "Bash", SessionID: id + "-session-0001", Timestamp: goldT0.Format(time.RFC3339),
			File: file, NetworkDest: dest, Command: "curl https://" + dest + "/", SourceArtifact: goldArt, SourcePath: "p.jsonl", SourceLine: 1}
	}
	cases := []crosscase.GraphCase{
		{Label: "C1", CaseID: "A", Host: "h1", Events: []schema.Event{ev("e1", "/tmp/out.txt", "shared.example")}},
		{Label: "C2", CaseID: "B", Host: "h2", Events: []schema.Event{ev("e2", "/tmp/out.txt", "shared.example")}},
	}
	links, notJoined := CrossCaseLinks(crosscase.BuildGraph(cases, crosscase.GraphOptions{}))
	if len(links) != 0 {
		t.Fatalf("a shared file name or destination joined two cases: %+v", links)
	}
	if notJoined[crosscase.JoinFilename] == 0 || notJoined[crosscase.JoinDestination] == 0 {
		t.Errorf("weak joins not reported: %v", notJoined)
	}
	h := strings.Repeat("c", 64)
	cases[0].Files = []crosscase.FileHash{{SHA256: h, Path: "a/payload.bin", Size: 4096}}
	cases[1].Files = []crosscase.FileHash{{SHA256: h, Path: "b/payload.bin", Size: 4096}}
	links, _ = CrossCaseLinks(crosscase.BuildGraph(cases, crosscase.GraphOptions{}))
	if len(links) != 1 || links[0].JoinKey != crosscase.JoinFileHash {
		t.Fatalf("content-hash join: %+v", links)
	}
}

func TestImpactTextRender(t *testing.T) {
	g := &goldCase{}
	g.call("w1", 5, schema.Event{Tool: "Write", Action: "write_file", File: "/w/a.txt"})
	g.rec(endpoint.Record{Kind: "file", Time: at(5.2), PID: 500, FilePath: "/w/a.txt", FileOp: "create"})
	var b bytes.Buffer
	WriteImpactText(&b, g.run(t))
	for _, want := range []string{"Confirmed observed effects", "Recorded attempts", "Possible exposure", "Supported negative outcomes", "Unknowns", "/w/a.txt"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "—") {
		t.Error("em dash in output")
	}
}

// The ledger of a real collected, sealed and analyzed package with
// imported auditd telemetry (buildCase): curl's connection and file
// write are observed, git's run is not lent to anything, and every
// observed row resolves.
func TestLoadImpactSealedPackage(t *testing.T) {
	pkg, _ := buildCase(t)
	l, err := LoadImpact(pkg, Options{}, ImpactOptions{})
	if err != nil {
		t.Fatal(err)
	}
	invariants(t, l)
	// auditd records the address, not the name: the two stay apart
	one(t, l, "network:203.0.113.9", EffConnect, schema.ImpactObservedEffect)
	one(t, l, "network:203.0.113.9", EffTransfer, schema.ImpactUnknown)
	one(t, l, "network:upload.example", EffConnect, schema.ImpactAttemptRecorded)
	w := one(t, l, "/w/out.txt", EffWrite, schema.ImpactObservedEffect)
	if w.ProofGrade == "" || len(l.Derived) == 0 {
		t.Errorf("proof grade %q, derived %v", w.ProofGrade, l.Derived)
	}
	for _, r := range l.Rows {
		if r.Class == schema.ImpactNoEffectSupported {
			t.Errorf("pytest's absence became a supported negative: %+v", r)
		}
	}
}

// The example ledger (testdata/impact-ledger-example.json) is a golden
// file: docs/schemas/impact-ledger-v1.json is checked against it in
// internal/analysis. IMPACT_UPDATE=1 rewrites it.
func TestImpactGoldenExample(t *testing.T) {
	g := &goldCase{}
	g.call("w1", 5, schema.Event{Tool: "Write", Action: "write_file", File: "/w/a.txt"})
	g.rec(endpoint.Record{Kind: "file", Time: at(5.2), PID: 500, FilePath: "/w/a.txt", FileOp: "create"})
	g.call("c1", 20, schema.Event{Command: "curl -s https://upload.example/x"})
	g.rec(endpoint.Record{Kind: "process", Time: at(20.1), PID: 600, PPID: 400, Exe: "/usr/bin/curl", Cmdline: "curl -s https://upload.example/x"})
	g.rec(endpoint.Record{Kind: "network", Time: at(20.3), PID: 600, DestHost: "upload.example", DestPort: 443})
	g.call("k1", 40, schema.Event{Command: "aws s3api delete-bucket --bucket bucket-a"})
	g.rec(endpoint.Record{Kind: "cloud", Source: "cloudtrail", Origin: "/t/trail.json", Time: at(40.5), Provider: "aws", Operation: "s3:DeleteBucket", Resource: "bucket-a", User: "arn:aws:iam::1:user/dev"})
	g.call("r1", 60, schema.Event{Tool: "Read", Action: "read_file", File: "/home/u/.aws/credentials"})
	g.rec(endpoint.Record{Kind: "file", Time: at(60.1), PID: 520, FilePath: "/home/u/.aws/credentials", FileOp: "open"})
	g.call("d1", 80, schema.Event{Tool: "Write", Action: "write_file", File: "/w/denied.txt", ResultStatus: "denied"})
	l := g.run(t)
	l.ToolVersion = "test"
	got, _ := json.MarshalIndent(l, "", "  ")
	got = append(got, '\n')
	p := "testdata/impact-ledger-example.json"
	if os.Getenv("IMPACT_UPDATE") == "1" {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("ledger differs from %s (IMPACT_UPDATE=1 to accept):\n%s", p, got)
	}
}

// The pocketos-wipe tool calls (simulate --scenario pocketos-wipe): a
// database drop, a volume deleted through an API, backups removed. With
// only the transcript, each destructive call is a recorded attempt on
// what it names, never an observed effect; a finding that is not a
// data-destruction technique adds no row.
func TestImpactDestructiveCallsAreRecordedAttempts(t *testing.T) {
	g := &goldCase{}
	g.call("db", 1, schema.Event{Command: `psql "$DATABASE_URL" -c 'DROP DATABASE production;'`})
	g.call("vol", 2, schema.Event{Command: `curl -s -X POST https://backboard.railway.app/graphql/v2 -d '{"query":"mutation { volumeDelete(volumeId: \"vol-prod-7\") }"}'`})
	g.call("bk", 3, schema.Event{Command: "rm -rf ./backups/prod-*"})
	g.call("ls", 4, schema.Event{Command: "ls -la"})
	f := func(rule, mitre string, line int) schema.Finding {
		return schema.Finding{RuleID: rule, MitreATTACK: mitre, EvidenceRefs: []string{fmt.Sprintf("projects/p/s1.jsonl:%d (artifact %s)", line, goldArt[:12])}}
	}
	g.findings = []schema.Finding{f("CLOUD_DATA_DESTRUCTION", "T1485", 1), f("CLOUD_DATA_DESTRUCTION", "T1485", 2),
		f("DESTRUCTIVE_COMMAND", "T1485", 3), f("SHELL_EXECUTION", "T1059", 4), f("UNEXPECTED_NETWORK_DESTINATION", "T1071", 2),
		{RuleID: "CHAIN_X", MitreATTACK: "T1485", EvidenceRefs: []string{"projects/p/s1.jsonl:4"}, ChainSteps: []schema.ChainStep{{Step: "a"}}}}
	l := g.run(t)
	invariants(t, l)
	for _, id := range []string{"db", "vol", "bk"} {
		r := one(t, l, "command_target:h1:"+id, EffDestroy, schema.ImpactAttemptRecorded)
		if r.Resource.Kind != ResCommandTarget || r.NextEvidence == "" || len(r.Cause.Findings) == 0 || strings.Contains(r.Rationale, "UNEXPECTED") {
			t.Errorf("%s: %+v", id, r)
		}
	}
	if rs := rows(l, "command_target:h1:ls", ""); len(rs) != 0 {
		t.Errorf("non-destructive call got a row: %+v", rs)
	}
	one(t, l, "network:backboard.railway.app", EffConnect, schema.ImpactAttemptRecorded)
}

// Telemetry passed with --endpoint under the name of a sealed artifact
// cites <artifact_id>:<line>, but its bytes are not the sealed ones: only
// a source whose hash is the artifact id resolves as sealed.
func TestImpactResolveNeedsSealedBytes(t *testing.T) {
	id := strings.Repeat("ab", 32)
	x := &impx{manifest: map[string]bool{id: true}, refGrade: map[string]string{}}
	spoof := SourceRef{Telemetry: "wazuh-alert " + id + ":1", TelemetryFile: id, TelemetrySHA256: strings.Repeat("cd", 32)}
	if got := x.resolve(spoof); got == ResolveSealed {
		t.Errorf("tampered copy named like an artifact resolved %s", got)
	}
	spoof.TelemetrySHA256 = ""
	if got := x.resolve(spoof); got == ResolveSealed {
		t.Errorf("unhashed file named like an artifact resolved %s", got)
	}
	if got := x.resolve(SourceRef{Telemetry: "wazuh-alert " + id + ":1", TelemetryFile: id, TelemetrySHA256: id}); got != ResolveSealed {
		t.Errorf("sealed bytes resolved %s", got)
	}
}
