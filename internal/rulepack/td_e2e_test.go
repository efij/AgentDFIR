package rulepack

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		kv        = `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/SUBSCRIPTIONS/S/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV1","operationName":"SecretGet","category":"AuditEvent","resultSignature":"OK","callerIpAddress":"203.0.113.20","identity":{"claim":{"appid":"11111111-2222-3333-4444-555555555555","idtyp":"%s"}},"properties":{"clientInfo":"azsdk-python-keyvault-secrets/4.8.0","requestUri":"https://kv1.vault.azure.net/secrets/db/1?api-version=7.4"}}]}`
		blob      = `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/account-01/blobServices/default","category":"StorageRead","operationName":"GetBlob","callerIpAddress":"203.0.113.20:51734","properties":{"objectKey":"/account-01/state-01/env/prod.tfstate","userAgentHeader":"%s"}}]}`
		appgw     = `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/SUBSCRIPTIONS/S/PROVIDERS/MICROSOFT.NETWORK/APPLICATIONGATEWAYS/GW1","operationName":"ApplicationGatewayAccess","category":"ApplicationGatewayAccessLog","properties":{"clientIP":"203.0.113.7","httpMethod":"GET","requestUri":"/search","originalRequestUriWithArgs":"/search?q=%s","userAgent":"curl/8.5.0","httpStatus":200,"host":"shop.example.com"}}]}`
		frontdoor = `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/SUBSCRIPTIONS/S/PROVIDERS/MICROSOFT.CDN/PROFILES/FD1","operationName":"Microsoft.Cdn/Profiles/AccessLog/Write","category":"FrontDoorAccessLog","properties":{"clientIp":"203.0.113.7","httpMethod":"GET","requestUri":"https://shop.example.com:443/search?q=%s","hostName":"shop.example.com","userAgent":"curl/8.5.0","httpStatusCode":"200"}}]}`
		hit       = `tmux send-keys -t hacking_session echo 'CMDSTART1a2b3c4d' Enter`
		miss      = `tmux send-keys -t hacking_session sudo -l Enter`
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
		// Azure resource logs (diagnostic settings), values from the upstream
		// fixtures azure_keyvault_secret_read_by_app.jsonl and
		// azure_storage_terraform_state_read_by_other_client.jsonl.
		{"key vault secret read by app", endpoint.FormatCloud, fmt.Sprintf(kv, "app"), []string{"TD_AZURE_KEYVAULT_SECRET_READ_BY_APP"}},
		{"key vault secret read by user", endpoint.FormatCloud, fmt.Sprintf(kv, "user"), nil},
		{"terraform state read by python", endpoint.FormatCloud, fmt.Sprintf(blob, "python-requests/2.31.0"), []string{"TD_AZURE_STORAGE_TERRAFORM_STATE_READ_BY_OTHER_CLIENT"}},
		{"terraform state read by terraform", endpoint.FormatCloud, fmt.Sprintf(blob, "HashiCorp Terraform/1.9.5"), nil},
		// App Gateway and Front Door access logs reach the web rules (U34).
		{"app gateway web marker", endpoint.FormatCloud, fmt.Sprintf(appgw, "cainxss7f3a"), []string{webRule}},
		{"app gateway benign", endpoint.FormatCloud, fmt.Sprintf(appgw, "cain+xss"), nil},
		{"front door web marker", endpoint.FormatCloud, fmt.Sprintf(frontdoor, "cainxss7f3a"), []string{webRule}},
		{"front door benign", endpoint.FormatCloud, fmt.Sprintf(frontdoor, "cain+xss"), nil},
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
		{"TD_AZURE_KEYVAULT_DENIED_ACROSS_VAULTS", "resourceId", []string{"resultSignature", "Forbidden", "identity.claim.idtyp", "app"}},
		{"TD_AZURE_KEYVAULT_SECRET_HARVEST", "properties.requestUri", []string{"operationName", "SecretGet", "identity.claim.idtyp", "app"}},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			r, ok := rules[c.id]
			if !ok || r.Match.Correlation == nil {
				t.Fatalf("%s missing or not a correlation", c.id)
			}
			// The record comes from the source the rule routes to; the
			// group key is the rule's own group_by field.
			src := tdRecord(r.Match.Logsource).Source
			run := func(distinct bool) bool {
				cor, fired := NewCorrelator(10), false
				for i := 0; i < r.Match.Correlation.GTE; i++ {
					v := "v0"
					if distinct {
						v = fmt.Sprintf("v%d", i)
					}
					rec := ct(i, append([]string{r.Match.Correlation.GroupBy[0], role, c.field, v}, c.base...)...)
					rec.Source = src
					ok, _ := cor.Observe(r, rec)
					fired = fired || ok
				}
				return fired
			}
			if !run(true) {
				t.Errorf("%d distinct values did not fire", r.Match.Correlation.GTE)
			}
			if run(false) {
				t.Error("one repeated value fired")
			}
		})
	}
	// TD_AWS_SSM_PARAMETER_HARVEST (PR 3, once booleans convert) is an
	// event_count: GTE decrypted reads by one caller fire, one fewer does not.
	t.Run("TD_AWS_SSM_PARAMETER_HARVEST", func(t *testing.T) {
		r := rules["TD_AWS_SSM_PARAMETER_HARVEST"]
		if r.Match.Correlation == nil || r.Match.Correlation.Type != "event_count" {
			t.Fatal("missing or not an event_count correlation")
		}
		run := func(n int, withDecryption string) bool {
			cor, fired := NewCorrelator(10), false
			for i := 0; i < n; i++ {
				rec := ct(i, r.Match.Correlation.GroupBy[0], role, "eventSource", "ssm.amazonaws.com", "eventName", "GetParameter",
					"requestParameters.withDecryption", withDecryption, "userIdentity.type", "IAMUser")
				rec.Source = tdRecord(r.Match.Logsource).Source
				ok, _ := cor.Observe(r, rec)
				fired = fired || ok
			}
			return fired
		}
		gte := r.Match.Correlation.GTE
		if !run(gte, "true") {
			t.Errorf("%d decrypted reads did not fire", gte)
		}
		if run(gte-1, "true") || run(gte, "false") {
			t.Error("fewer reads, or reads without decryption, fired")
		}
	})
}

// TestAzureSprayFromDiagnosticSignIns: Entra sign-ins exported through
// diagnostic settings name the account properties.userPrincipalName and
// the address callerIpAddress. The cloud adapter's Log Analytics aliases
// let TD_AZURE_PASSWORD_SPRAY_ONE_SOURCE (20 accounts, one address, 30m)
// count them.
func TestAzureSprayFromDiagnosticSignIns(t *testing.T) {
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	var spray Rule
	for _, p := range packs {
		for _, r := range p.Rules {
			if r.ID == "TD_AZURE_PASSWORD_SPRAY_ONE_SOURCE" {
				spray = r
			}
		}
	}
	if spray.Match.Correlation == nil {
		t.Fatal("TD_AZURE_PASSWORD_SPRAY_ONE_SOURCE missing")
	}
	run := func(accounts int) bool {
		var b strings.Builder
		for i := 0; i < 20; i++ {
			fmt.Fprintf(&b, `{"time":"2026-12-11T10:00:%02dZ","resourceId":"/tenants/t/providers/Microsoft.aadiam","operationName":"Sign-in activity","category":"SignInLogs","resultType":"50126","callerIpAddress":"203.0.113.9","properties":{"userPrincipalName":"user%d@contoso.com"}}`+"\n", i, i%accounts)
		}
		p := filepath.Join(t.TempDir(), "signin.json")
		if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := endpoint.Load(p, endpoint.FormatCloud)
		if err != nil || len(res.Records) != 20 {
			t.Fatalf("load: %v, %d records, problems %v", err, len(res.Records), res.Problems)
		}
		cor, fired := NewCorrelator(10), false
		for _, rec := range res.Records {
			ok, _ := cor.Observe(spray, rec)
			fired = fired || ok
		}
		return fired
	}
	if !run(20) {
		t.Error("20 accounts from one address did not fire")
	}
	if run(19) {
		t.Error("19 accounts fired")
	}
}

// TestIISRecordsRunWebserverRules (U35): an IIS W3C record, loaded
// through the adapter, runs the existing webserver rules the same way as
// an Apache or Nginx access-log line.
func TestIISRecordsRunWebserverRules(t *testing.T) {
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	var rule Rule
	for _, p := range packs {
		for _, r := range p.Rules {
			if r.ID == "TD_WEB_CAIN_AGENT_XSS_MARKER" {
				rule = r
			}
		}
	}
	log := "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status\n" +
		"2026-12-01 10:00:01 GET /search q=cainxss7f3a 203.0.113.7 curl/8.5.0 200\n" +
		"2026-12-01 10:00:02 GET /search q=cain+xss 203.0.113.7 curl/8.5.0 200\n"
	p := filepath.Join(t.TempDir(), "u_ex261201.log")
	if err := os.WriteFile(p, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := endpoint.Load(p, endpoint.FormatAuto)
	if err != nil || len(res.Records) != 2 || rule.ID == "" {
		t.Fatalf("load: %v, %+v, rule %q", err, res, rule.ID)
	}
	if ok, _ := rule.MatchRecord(res.Records[0]); !ok {
		t.Error("the marker did not fire on the IIS record")
	}
	if ok, _ := rule.MatchRecord(res.Records[1]); ok {
		t.Error("the near miss fired")
	}
}
