package rulepack

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// TestThreatDefenceEndToEnd runs real adapter output (endpoint.Load) through
// the embedded threatdefence-sigma pack. Trigger values come from the
// upstream fixtures web_cain_agent_xss_marker.jsonl and
// proc_creation_hackingbuddygpt_tmux_shell_markers.jsonl; each input has a
// benign twin that must not fire.
func TestThreatDefenceEndToEnd(t *testing.T) {
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	var td *Pack
	for i := range packs {
		if packs[i].Pack == "threatdefence-sigma" {
			td = &packs[i]
		}
	}
	if td == nil {
		t.Fatal("threatdefence-sigma not embedded")
	}

	const (
		webRule   = "TD_WEB_CAIN_AGENT_XSS_MARKER"
		linuxRule = "TD_PROC_CREATION_HACKINGBUDDYGPT_TMUX_SHELL_MARKERS"
		access    = `203.0.113.7 - - [01/Dec/2026:10:00:00 +0000] "GET /search?q=%s HTTP/1.1" 200 512 "-" "curl/8.5.0"` + "\n"
		sysmon    = `<Event><System><Provider Name="%s"/><EventID>1</EventID><TimeCreated SystemTime="2026-12-01T10:00:00.000Z"/><EventRecordID>1</EventRecordID><Channel>%s</Channel></System>` +
			`<EventData><Data Name="UtcTime">2026-12-01 10:00:00.000</Data><Data Name="ProcessId">42</Data><Data Name="Image">/usr/bin/tmux</Data>` +
			`<Data Name="CommandLine">%s</Data></EventData></Event>` + "\n"
		hit  = `tmux send-keys -t hacking_session echo 'CMDSTART1a2b3c4d' Enter`
		miss = `tmux send-keys -t hacking_session sudo -l Enter`
	)
	linux := []any{"Linux-Sysmon", "Linux-Sysmon/Operational"}
	cases := []struct {
		name   string
		format endpoint.Format
		body   string
		want   []string // rule IDs that must fire; nil means none at all
	}{
		{"web marker", endpoint.FormatWebAccess, fmt.Sprintf(access, "cainxss7f3a"), []string{webRule}},
		{"web benign", endpoint.FormatWebAccess, fmt.Sprintf(access, "cain+xss"), nil},
		{"linux sysmon marker", endpoint.FormatSysmon, fmt.Sprintf(sysmon, append(linux, hit)...), []string{linuxRule}},
		{"linux sysmon benign", endpoint.FormatSysmon, fmt.Sprintf(sysmon, append(linux, miss)...), nil},
		// Same event from Windows Sysmon: linux rules must not run on it.
		{"windows sysmon marker", endpoint.FormatSysmon, fmt.Sprintf(sysmon, "Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", hit), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "in.log")
			if err := os.WriteFile(p, []byte(c.body), 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := endpoint.Load(p, c.format)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Records) != 1 {
				t.Fatalf("want 1 record, got %d (problems %v)", len(res.Records), res.Problems)
			}
			var fired []string
			for _, r := range td.Rules {
				if r.Match.Correlation != nil {
					continue
				}
				if ok, _ := r.MatchRecord(res.Records[0]); ok {
					fired = append(fired, r.ID)
				}
			}
			for _, id := range c.want {
				if !slices.Contains(fired, id) {
					t.Errorf("%s did not fire; fired %v", id, fired)
				}
			}
			if c.want == nil && len(fired) > 0 {
				t.Errorf("benign input fired %v", fired)
			}
		})
	}
}
