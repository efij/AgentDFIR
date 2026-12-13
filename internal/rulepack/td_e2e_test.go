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

// TestThreatDefenceSyncedCorrelations gives each value_count correlation
// added by the 093444b sync a positive and a negative case through the
// embedded pack: three distinct values per caller fire, one value repeated
// three times does not.
func TestThreatDefenceSyncedCorrelations(t *testing.T) {
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]Rule{}
	for _, p := range packs {
		for _, r := range p.Rules {
			rules[r.ID] = r
		}
	}
	const role = "arn:aws:sts::111122223333:assumed-role/app/i-0abc12345def67890"
	cases := []struct {
		id, field string
		base      []string // key/value pairs that satisfy the selections
	}{
		{"TD_AWS_ASSUME_ROLE_SPRAY", "errorMessage", []string{"eventSource", "sts.amazonaws.com", "eventName", "AssumeRole", "errorCode", "AccessDenied"}},
		{"TD_AWS_EC2_USER_DATA_HARVEST", "requestParameters.instanceId", []string{"eventSource", "ec2.amazonaws.com", "eventName", "DescribeInstanceAttribute",
			"requestParameters.attribute", "userData", "userIdentity.type", "IAMUser"}},
		{"TD_AWS_SECRETSMANAGER_HARVEST", "requestParameters.secretId", []string{"eventSource", "secretsmanager.amazonaws.com", "eventName", "GetSecretValue",
			"userIdentity.principalId", "AROAEXAMPLE:i-0abc12345def67890"}},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			r, ok := rules[c.id]
			if !ok || r.Match.Correlation == nil {
				t.Fatalf("%s missing or not a correlation", c.id)
			}
			run := func(vals ...string) bool {
				cor, fired := NewCorrelator(10), false
				for i, v := range vals {
					ok, _ := cor.Observe(r, ct(i, append([]string{"userIdentity.arn", role, c.field, v}, c.base...)...))
					fired = fired || ok
				}
				return fired
			}
			if !run("v1", "v2", "v3") {
				t.Error("three distinct values did not fire")
			}
			if run("v1", "v1", "v1") {
				t.Error("one repeated value fired")
			}
		})
	}
}
