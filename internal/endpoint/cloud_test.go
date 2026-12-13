package endpoint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCloudAuditFormatsSniffAndParse(t *testing.T) {
	cases := []struct {
		name, body          string
		provider, op, user  string
		resourceHas, failed string
	}{
		{"cloudtrail.json", `{"Records":[{"eventTime":"2026-06-10T10:00:01Z","eventSource":"s3.amazonaws.com","eventName":"DeleteBucket","userIdentity":{"arn":"arn:aws:iam::1:user/dev"},"sourceIPAddress":"198.51.100.7","requestParameters":{"bucketName":"prod-logs"}}]}`,
			"aws", "s3:DeleteBucket", "arn:aws:iam::1:user/dev", "prod-logs", ""},
		{"trail.jsonl", `{"eventTime":"2026-06-10T10:00:02Z","eventSource":"rds.amazonaws.com","eventName":"DeleteDBInstance","errorCode":"AccessDenied","userIdentity":{"principalId":"AID1"},"requestParameters":{"dBInstanceIdentifier":"db1"}}` + "\n",
			"aws", "rds:DeleteDBInstance", "AID1", "db1", "AccessDenied"},
		{"activity.json", `[{"eventTimestamp":"2026-06-10T10:00:03Z","operationName":{"value":"Microsoft.Storage/storageAccounts/delete"},"status":{"value":"Succeeded"},"caller":"sp-app","resourceId":"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct1","httpRequest":{"clientIpAddress":"203.0.113.9"}}]`,
			"azure", "microsoft.storage/storageaccounts/delete", "sp-app", "acct1", ""},
		{"diag.json", `{"records":[{"time":"2026-06-10T10:00:04Z","operationName":"MICROSOFT.KEYVAULT/VAULTS/DELETE","resultType":"Failed","resourceId":"/SUBSCRIPTIONS/S/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV1","callerIpAddress":"203.0.113.9"}]}`,
			"azure", "microsoft.keyvault/vaults/delete", "", "KV1", "Failed"},
		{"gcp.json", `[{"timestamp":"2026-06-10T10:00:05Z","protoPayload":{"serviceName":"cloudsql.googleapis.com","methodName":"cloudsql.instances.delete","resourceName":"projects/p/instances/db1","authenticationInfo":{"principalEmail":"dev@example.com"},"requestMetadata":{"callerIp":"192.0.2.4"}}}]`,
			"gcp", "cloudsql.googleapis.com cloudsql.instances.delete", "dev@example.com", "instances/db1", ""},
	}
	for _, tc := range cases {
		p := writeFile(t, tc.name, tc.body)
		f, err := Sniff(p)
		if err != nil || f != FormatCloud {
			t.Fatalf("%s: sniffed %q %v", tc.name, f, err)
		}
		lr, err := Load(p, FormatAuto)
		if err != nil || len(lr.Records) != 1 {
			t.Fatalf("%s: %v records=%d problems=%v", tc.name, err, len(lr.Records), lr.Problems)
		}
		r := lr.Records[0]
		if r.Kind != "cloud" || r.Provider != tc.provider || r.Operation != tc.op || r.User != tc.user || r.Failed != tc.failed ||
			!strings.Contains(r.Resource, tc.resourceHas) || r.Ref == "" || r.Time.IsZero() {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}
	// A generic process export must still be read as JSONL, not cloud.
	p := writeFile(t, "proc.jsonl", `{"time":"2026-06-10T10:00:00Z","kind":"process","cmdline":"ls"}`+"\n")
	if f, _ := Sniff(p); f != FormatJSONL {
		t.Fatalf("generic export sniffed as %q", f)
	}
}

func loadOne(t *testing.T, body string) Record {
	t.Helper()
	lr, err := Load(writeFile(t, "diag.json", body), FormatAuto)
	if err != nil || len(lr.Records) != 1 {
		t.Fatalf("%v records=%v problems=%v", err, lr, lr.Problems)
	}
	return lr.Records[0]
}

// Record shapes: Azure diagnostic settings {"records":[…]} with the field
// names of the Microsoft resource-log schemas; Key Vault and Storage as in
// the upstream decoys/tests/siem_events.py builders.
func TestAzureResourceLogSources(t *testing.T) {
	cases := []struct{ category, op, want string }{
		{"StorageRead", "GetBlob", "azure-storage-log"},
		{"StorageWrite", "PutBlob", "azure-storage-log"},
		{"StorageDelete", "DeleteBlob", "azure-storage-log"},
		{"ApplicationGatewayAccessLog", "ApplicationGatewayAccess", "azure-appgw"},
		{"FrontDoorAccessLog", "Microsoft.Cdn/Profiles/AccessLog/Write", "azure-frontdoor"},
		{"FrontdoorAccessLog", "Microsoft.Network/FrontDoor/AccessLog/Write", "azure-frontdoor"},
		{"SignInLogs", "Sign-in activity", "azure-activity"},
		{"Administrative", "MICROSOFT.KEYVAULT/VAULTS/DELETE", "azure-activity"},
		{"SQLSecurityAuditEvents", "AuditEvent", "azure-activity"},
		{"", "Microsoft.Storage/storageAccounts/delete", "azure-activity"},
	}
	for _, c := range cases {
		r := loadOne(t, `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/SUBSCRIPTIONS/S/X","category":"`+c.category+`","operationName":"`+c.op+`"}]}`)
		if r.Source != c.want || r.Provider != "azure" || r.Kind != "cloud" {
			t.Errorf("%s: source %q provider %q kind %q, want %s", c.category, r.Source, r.Provider, r.Kind, c.want)
		}
	}
}

// Managed HSM logs category AuditEvent too; only a vault's record is the
// keyvault service.
func TestKeyVaultSourceNeedsVaultResource(t *testing.T) {
	cases := []struct{ resourceID, want string }{
		{"/SUBSCRIPTIONS/S/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV1", "azure-keyvault"},
		{"/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv1", "azure-keyvault"},
		{"/SUBSCRIPTIONS/S/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/MANAGEDHSMS/HSM1", "azure-activity"},
		{"/X", "azure-activity"},
	}
	for _, c := range cases {
		r := loadOne(t, `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"`+c.resourceID+`","category":"AuditEvent","operationName":"SecretGet"}]}`)
		if r.Source != c.want {
			t.Errorf("%s: source %q, want %s", c.resourceID, r.Source, c.want)
		}
	}
}

func TestEntraDiagnosticAliases(t *testing.T) {
	diag := `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/tenants/t/providers/Microsoft.aadiam","operationName":"Sign-in activity","category":"SignInLogs","resultType":"50126","callerIpAddress":"203.0.113.9","identity":"alice","properties":{"userPrincipalName":"alice@contoso.com","ipAddress":"203.0.113.9","userAgent":"python-requests/2.32.3"}}]}`
	r := loadOne(t, diag)
	for k, want := range map[string]string{"UserPrincipalName": "alice@contoso.com", "IPAddress": "203.0.113.9", "ResultType": "50126", "userAgent": "python-requests/2.32.3"} {
		if got := r.Raw[k]; len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want [%s]", k, got, want)
		}
	}
	// No properties.ipAddress: the caller address stands in.
	r = loadOne(t, strings.Replace(diag, `"ipAddress":"203.0.113.9",`, "", 1))
	if got := r.Raw["IPAddress"]; len(got) != 1 || got[0] != "203.0.113.9" {
		t.Errorf("IPAddress from callerIpAddress = %q", got)
	}
	// Log Analytics shape: the names are already top level, so no alias doubles them.
	la := `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/tenants/t","operationName":"Sign-in activity","category":"SignInLogs","UserPrincipalName":"bob@contoso.com","IPAddress":"198.51.100.4","ResultType":"0"}]}`
	r = loadOne(t, la)
	for k, want := range map[string]string{"UserPrincipalName": "bob@contoso.com", "IPAddress": "198.51.100.4"} {
		if got := r.Raw[k]; len(got) != 1 || got[0] != want {
			t.Errorf("LA %s = %q, want [%s]", k, got, want)
		}
	}
	// Both shapes in one record: the top-level value is kept, once.
	both := `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/tenants/t","operationName":"Sign-in activity","category":"SignInLogs","UserPrincipalName":"bob@contoso.com","IPAddress":"198.51.100.4","callerIpAddress":"198.51.100.4","properties":{"userPrincipalName":"bob@contoso.com","ipAddress":"198.51.100.4"}}]}`
	r = loadOne(t, both)
	for k, want := range map[string]string{"UserPrincipalName": "bob@contoso.com", "IPAddress": "198.51.100.4"} {
		if got := r.Raw[k]; len(got) != 1 || got[0] != want {
			t.Errorf("both shapes %s = %q, want [%s]", k, got, want)
		}
	}
}

func TestAppGatewayWebAliases(t *testing.T) {
	cases := []struct {
		name, body string
		want       map[string]string
	}{
		{"app gateway v2", `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/SUBSCRIPTIONS/S/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.NETWORK/APPLICATIONGATEWAYS/GW1","operationName":"ApplicationGatewayAccess","category":"ApplicationGatewayAccessLog","properties":{"instanceId":"appgw_1","clientIP":"203.0.113.7","clientPort":50123,"httpMethod":"GET","requestUri":"/search","originalRequestUriWithArgs":"/search?q=cainxss7f3a","userAgent":"curl/8.5.0","httpStatus":200,"host":"shop.example.com"}}]}`,
			map[string]string{"cs-uri-stem": "/search", "cs-uri-query": "q=cainxss7f3a", "c-useragent": "curl/8.5.0", "cs-user-agent": "curl/8.5.0", "c-ip": "203.0.113.7", "sc-status": "200", "cs-method": "GET", "cs-host": "shop.example.com"}},
		{"front door", `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/SUBSCRIPTIONS/S/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.CDN/PROFILES/FD1","operationName":"Microsoft.Cdn/Profiles/AccessLog/Write","category":"FrontDoorAccessLog","properties":{"httpMethod":"POST","requestUri":"https://shop.example.com:443/api/login?next=%2Fhome","hostName":"shop.example.com","userAgent":"python-requests/2.32.3","clientIp":"198.51.100.4","httpStatusCode":"401"}}]}`,
			map[string]string{"cs-uri-stem": "/api/login", "cs-uri-query": "next=%2Fhome", "c-useragent": "python-requests/2.32.3", "c-ip": "198.51.100.4", "sc-status": "401", "cs-method": "POST", "cs-host": "shop.example.com"}},
		// The URI is kept as logged: no // read as an authority, no re-escaping.
		{"app gateway double slash", `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/GW1","operationName":"ApplicationGatewayAccess","category":"ApplicationGatewayAccessLog","properties":{"httpMethod":"GET","requestUri":"//etc/passwd","originalRequestUriWithArgs":"//etc/passwd?a=b c","host":"shop.example.com"}}]}`,
			map[string]string{"cs-uri-stem": "//etc/passwd", "cs-uri-query": "a=b c", "cs-uri": "//etc/passwd?a=b c", "cs-host": "shop.example.com"}},
		{"front door raw path", `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/FD1","operationName":"Microsoft.Cdn/Profiles/AccessLog/Write","category":"FrontDoorAccessLog","properties":{"httpMethod":"GET","requestUri":"https://[2001:db8::1]:8443/a b/<script>numasec-xss</script>?q=1"}}]}`,
			map[string]string{"cs-uri-stem": "/a b/<script>numasec-xss</script>", "cs-uri-query": "q=1", "cs-host": "2001:db8::1"}},
		{"app gateway url in query", `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/GW1","operationName":"ApplicationGatewayAccess","category":"ApplicationGatewayAccessLog","properties":{"httpMethod":"GET","originalRequestUriWithArgs":"/r?u=https://evil.example/x","host":"shop.example.com"}}]}`,
			map[string]string{"cs-uri-stem": "/r", "cs-uri-query": "u=https://evil.example/x", "cs-host": "shop.example.com"}},
		{"front door unparsable url", `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/FD1","operationName":"Microsoft.Cdn/Profiles/AccessLog/Write","category":"FrontDoorAccessLog","properties":{"httpMethod":"GET","requestUri":"https://h\\etc\\passwd","hostName":"shop.example.com"}}]}`,
			map[string]string{"cs-uri-stem": `https://h\etc\passwd`, "cs-host": "shop.example.com"}},
		{"front door no path", `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/FD1","operationName":"Microsoft.Cdn/Profiles/AccessLog/Write","category":"FrontDoorAccessLog","properties":{"httpMethod":"GET","requestUri":"https://shop.example.com?q=1","hostName":"shop.example.com"}}]}`,
			map[string]string{"cs-uri-stem": "/", "cs-uri-query": "q=1", "cs-host": "shop.example.com"}},
	}
	for _, c := range cases {
		r := loadOne(t, c.body)
		for k, want := range c.want {
			if got := r.Raw[k]; len(got) != 1 || got[0] != want {
				t.Errorf("%s: %s = %q, want [%s]", c.name, k, got, want)
			}
		}
	}
	// A Key Vault record gets no web names.
	r := loadOne(t, `{"records":[{"time":"2026-12-11T10:00:00Z","resourceId":"/X","operationName":"SecretGet","category":"AuditEvent","properties":{"requestUri":"https://kv1.vault.azure.net/secrets/a","clientInfo":"curl/8.5.0"}}]}`)
	if _, ok := r.Raw["cs-uri-stem"]; ok {
		t.Errorf("key vault record got web aliases: %v", r.Raw)
	}
}
