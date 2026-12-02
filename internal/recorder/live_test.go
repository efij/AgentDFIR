package recorder

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

func procLines(from, n int) string {
	var b strings.Builder
	for i := from; i < from+n; i++ {
		fmt.Fprintf(&b, `{"time":"2026-12-01T10:00:%02dZ","kind":"process","pid":%d,"CommandLine":"echo %d"}`+"\n", i%60, 100+i, i)
	}
	return b.String()
}

type liveRun struct {
	r    *Recorder
	src  *Source
	recs []endpoint.Record
}

func startLive(t *testing.T, out, in string) *liveRun {
	t.Helper()
	lr := &liveRun{r: New(out, nil)}
	lr.src = lr.r.AddTail(in, "tail", false)
	lr.r.DetectTails(func(recs []endpoint.Record, _ time.Time) int {
		lr.recs = append(lr.recs, recs...)
		return len(recs)
	})
	return lr
}

func (lr *liveRun) cmds() []string {
	var out []string
	for _, r := range lr.recs {
		out = append(out, r.Raw["CommandLine"][0])
	}
	return out
}

func TestLiveTapParsesLinesAndResumesFromCheckpoint(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "state")
	appendFile(t, in, procLines(0, 2)) // history: not evaluated
	a := startLive(t, out, in)
	a.r.Tick()
	appendFile(t, in, procLines(2, 2))
	appendFile(t, in, `{"time":"2026-12-01T10:00:09Z","kind":"process","Command`) // partial line
	a.r.Tick()
	if got := a.cmds(); strings.Join(got, ",") != "echo 2,echo 3" {
		t.Fatalf("first run %v", got)
	}
	if a.recs[0].Ref != "events.jsonl@"+fmt.Sprint(len(procLines(0, 2))) || a.recs[0].Origin != in {
		t.Fatalf("ref %q origin %q", a.recs[0].Ref, a.recs[0].Origin)
	}
	a.r.Stop()
	if d := a.src.Snapshot().Detect; d == nil || d.Records != 2 || d.Findings != 2 || d.Loss != "none known" {
		t.Fatalf("detect status %+v", d)
	}
	// Written while the monitor was down: the end of the partial line and two more.
	appendFile(t, in, `Line":"echo 9"}`+"\n"+procLines(10, 2))
	b := startLive(t, out, in)
	b.r.Tick()
	b.r.Stop()
	if got := b.cmds(); strings.Join(got, ",") != "echo 9,echo 10,echo 11" {
		t.Fatalf("after restart %v (nothing skipped, nothing read twice)", got)
	}
	if d := b.src.Snapshot().Detect; !strings.HasPrefix(d.Resume, "resumed at byte") {
		t.Fatalf("resume %+v", d)
	}
}

func TestLiveTapRestartOnReplacedOrTamperedInput(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "state")
	a := startLive(t, out, in)
	appendFile(t, in, "")
	a.r.Tick()
	appendFile(t, in, procLines(0, 3))
	a.r.Tick()
	a.r.Stop()
	// Rotated away while stopped; a new file with other content.
	if err := os.Rename(in, in+".1"); err != nil {
		t.Fatal(err)
	}
	appendFile(t, in, procLines(20, 4))
	b := startLive(t, out, in)
	b.r.Tick()
	b.r.Stop()
	d := b.src.Snapshot().Detect
	why := "replaced"
	if runtime.GOOS == "windows" {
		why = "line before the checkpoint changed" // no device:inode on Windows (journal/fileid_windows.go)
	}
	if len(b.recs) != 4 || !strings.HasPrefix(d.Loss, "UNKNOWN") || !strings.Contains(d.Resume, why) {
		t.Fatalf("replaced: %d records, %+v", len(b.recs), d)
	}
	// A garbage checkpoint is ignored: start as without one (from the end).
	if err := os.WriteFile(CheckpointPath(out, b.src.Name()), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := startLive(t, out, in)
	c.r.Tick()
	c.r.Stop()
	if d := c.src.Snapshot().Detect; len(c.recs) != 0 || !strings.Contains(d.Resume, "unreadable") {
		t.Fatalf("garbage checkpoint: %d records %+v", len(c.recs), d)
	}
	// Same file, but the line before the checkpoint was rewritten.
	data, _ := os.ReadFile(in)
	if err := os.WriteFile(in, []byte(strings.Replace(string(data), "echo 23", "echo 99", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	e := startLive(t, out, in)
	e.r.Tick()
	e.r.Stop()
	if d := e.src.Snapshot().Detect; !strings.Contains(d.Resume, "changed") || len(e.recs) != 4 {
		t.Fatalf("rewritten: %d records %+v", len(e.recs), d)
	}
}

func TestLiveTapHostileLinesAndTruncation(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "state")
	appendFile(t, in, "")
	a := startLive(t, out, in)
	a.r.Tick()
	appendFile(t, in, procLines(0, 1))
	a.r.Tick() // format sniffed as jsonl from the first line
	appendFile(t, in, strings.Repeat("A", maxLiveLine+10)+"\n"+"\xff\xfe not json\n"+procLines(1, 1))
	a.r.Tick()
	if err := os.Truncate(in, 0); err != nil {
		t.Fatal(err)
	}
	appendFile(t, in, procLines(5, 1))
	a.r.Tick()
	a.r.Stop()
	d := a.src.Snapshot().Detect
	if d.Overlong != 1 || d.ParseSkipped != 1 || d.Records != 3 || !strings.HasPrefix(d.Loss, "UNKNOWN: input truncated") {
		t.Fatalf("detect %+v (cmds %v)", d, a.cmds())
	}
}

// Two tailed sources share one callback: both are evaluated.
func TestLiveTapConcurrentSources(t *testing.T) {
	dir := t.TempDir()
	in1, in2, out := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "b.jsonl"), filepath.Join(dir, "state")
	appendFile(t, in1, "")
	appendFile(t, in2, "")
	r := New(out, nil)
	s1, s2 := r.AddTail(in1, "tail", false), r.AddTail(in2, "tail", false)
	n := 0
	r.DetectTails(func(recs []endpoint.Record, _ time.Time) int { n += len(recs); return 0 })
	r.Tick()
	appendFile(t, in1, procLines(0, 3))
	appendFile(t, in2, procLines(3, 2))
	r.Tick()
	r.Stop()
	if n != 5 || s1.Snapshot().Detect.Records != 3 || s2.Snapshot().Detect.Records != 2 {
		t.Fatalf("n=%d %+v %+v", n, s1.Snapshot().Detect, s2.Snapshot().Detect)
	}
	if _, err := os.Stat(CheckpointPath(out, s1.Name())); err != nil {
		t.Fatal(err)
	}
	if len(CaptureFiles(out)) != 2 {
		t.Fatalf("checkpoints must not look like captures: %v", CaptureFiles(out))
	}
}

func auditEvent(serial int, cmd string) (syscall, execve string) {
	return fmt.Sprintf(`type=SYSCALL msg=audit(1788084%03d.000:%d): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=%d auid=1000 uid=1000 comm="%s" exe="/usr/bin/%s"`+"\n", serial, serial, 4000+serial, cmd, cmd),
		fmt.Sprintf(`type=EXECVE msg=audit(1788084%03d.000:%d): argc=1 a0="%s"`+"\n", serial, serial, cmd)
}

// A monitor killed (no Stop) after a poll that held an auditd event's
// first line resumes at that line: nothing re-read from byte 0, nothing
// evaluated twice, no loss reported.
func TestLiveTapAuditdHeldLineSurvivesCrash(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "audit.log"), filepath.Join(dir, "state")
	s1, e1 := auditEvent(1, "history")
	appendFile(t, in, s1+e1)
	a := startLive(t, out, in)
	a.r.Tick()
	s2, e2 := auditEvent(2, "first")
	s3, e3 := auditEvent(3, "second")
	appendFile(t, in, s2+e2+s3) // event 3's SYSCALL is held for the next poll
	a.r.Tick()
	if len(a.recs) != 1 || a.recs[0].Cmdline != "first" {
		t.Fatalf("first run: %+v", a.recs)
	}
	// killed here: no Stop, no Close. Its files are released only when the
	// test ends, or Windows cannot delete the temp dir.
	defer a.r.Stop()
	s4, e4 := auditEvent(4, "third")
	appendFile(t, in, e3+s4+e4)
	b := startLive(t, out, in)
	b.r.Tick()
	b.r.Stop()
	var got []string
	for _, r := range b.recs {
		got = append(got, r.Cmdline)
	}
	d := b.src.Snapshot().Detect
	if strings.Join(got, ",") != "second,third" || !strings.HasPrefix(d.Resume, "resumed at byte") || d.Loss != "none known" {
		t.Fatalf("after crash: %v, %+v", got, d)
	}
}
