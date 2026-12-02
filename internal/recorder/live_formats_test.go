package recorder

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// Each fixture is appended one line per poll, so every line is parsed in
// a batch of its own, and the live record count must equal a batch load of
// the whole file. Formats whose events span lines or need a header from
// the start of the file are listed in docs/realtime-detection.md as not
// supported live.
func TestLiveTapFormatsLineByLine(t *testing.T) {
	ed := filepath.Join("..", "endpoint", "testdata")
	for _, fx := range []string{
		"external/eve.json", "external/proxy.jsonl", "external/wazuh-alerts.json", "external/webaccess.log",
		"external/yara-x.ndjson", "linuxtel/falco.jsonl", "linuxtel/tetragon.jsonl",
		"macos/eslogger_synthetic.jsonl", "auditd",
	} {
		t.Run(fx, func(t *testing.T) {
			var data []byte
			if fx == "auditd" {
				data = []byte(auditLines(1, 3))
			} else {
				var err error
				if data, err = os.ReadFile(filepath.Join(ed, fx)); err != nil {
					t.Fatal(err)
				}
			}
			dir := t.TempDir()
			whole := filepath.Join(dir, "whole"+filepath.Ext(fx))
			_ = os.WriteFile(whole, data, 0o600)
			want, err := endpoint.Load(whole, endpoint.FormatAuto)
			if err != nil {
				t.Fatal(err)
			}
			in := filepath.Join(dir, "live"+filepath.Ext(fx))
			lines := strings.SplitAfter(string(data), "\n")
			appendFile(t, in, lines[0]) // the first line names the format
			lr := startLive(t, filepath.Join(dir, "state"), in)
			lr.r.DetectTails(func(recs []endpoint.Record, _ time.Time) int { lr.recs = append(lr.recs, recs...); return 0 })
			for _, te := range lr.r.tails {
				te.t.FromStart = true
			}
			for _, l := range lines[1:] {
				lr.r.Tick()
				appendFile(t, in, l)
			}
			lr.r.Stop()
			if len(lr.recs) != len(want.Records) || len(want.Records) == 0 {
				t.Fatalf("live %d records, batch %d (%s); status %+v", len(lr.recs), len(want.Records), want.Format, lr.src.Snapshot().Detect)
			}
			// Same records, field for field; order and, for YARA (no
			// timestamps: the file time stands in), the time aside.
			sig := func(rs []endpoint.Record) []string {
				var out []string
				for _, r := range rs {
					ts := r.Time.UTC().String()
					if r.Source == "yara" {
						ts = ""
					}
					out = append(out, fmt.Sprintf("%s|%s|%s|%s|%s|%d|%d|%s|%d", ts, r.Kind, r.Exe, r.Cmdline, r.URL, r.PID, r.PPID, r.User, len(r.Raw)))
				}
				sort.Strings(out)
				return out
			}
			if a, b := sig(want.Records), sig(lr.recs); strings.Join(a, "\n") != strings.Join(b, "\n") {
				t.Fatalf("records differ:\nbatch %v\nlive  %v", a, b)
			}
		})
	}
}
