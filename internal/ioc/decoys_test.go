package ioc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// Transcribed from upstream decoys/tests/siem_events.py (decoys() rows and
// cases()) at the pinned commit, with now = 2026-12-13T12:00:00Z: "old"
// decoys were planted 3 h before, "new" ones 10 min before, and every
// record is 5 min before now.
const (
	decoyPlanter = "planter@contoso.com"
	decoySub     = "/subscriptions/3f041b6d-0000-4000-8000-00000000bbbb/resourceGroups/"
	decoyOld     = "2026-12-13T09:00:00Z"
	decoyNew     = "2026-12-13T11:50:00Z"
	decoyAt      = "2026-12-13T11:55:00.000000Z"
)

var decoyRows = [][]string{
	{"dana.whitlock@contoso.com", "entra_user", "DC-user", "Dana Whitlock", decoyOld},
	{"6a1f0c2e-1111-4111-8111-000000000001", "entra_object", "DC-user", "Dana Whitlock", decoyOld},
	{"lee.marsh@contoso.com", "entra_user", "DC-user2", "Lee Marsh", decoyNew},
	{"6a1f0c2e-1111-4111-8111-000000000002", "entra_object", "DC-user2", "Lee Marsh", decoyNew},
	{"c0ffee00-2222-4222-8222-000000000003", "entra_app", "DC-app", "Backup Sync", decoyOld},
	{"c0ffee00-2222-4222-8222-000000000004", "entra_object", "DC-app", "Backup Sync", decoyOld},
	{"q3 access review.xlsx", "m365_document", "DC-doc", "Q3 Access Review.xlsx", decoyOld},
	{"akiaqx3example7decoy1", "aws_access_key", "DC-aws", "svc-backup-sync", decoyOld},
	{"svc-backup-sync", "aws_iam_user", "DC-aws", "svc-backup-sync", decoyOld},
	{strings.ToLower(decoySub + "rg-shared-kv/providers/Microsoft.KeyVault/vaults/kv-shared-ops"), "azure_keyvault", "DC-vault", "kv-shared-ops", decoyOld},
	{strings.ToLower(decoySub + "rg-app-kv/providers/Microsoft.KeyVault/vaults/kv-app-cfg"), "azure_keyvault", "DC-vault2", "kv-app-cfg", decoyNew},
	{"https://kv-prod-apps.vault.azure.net/secrets/sql-admin-password", "azure_keyvault_secret", "DC-canary", "kv-prod-apps/sql-admin-password", decoyNew},
	{strings.ToLower(decoySub + "rg-crm-data/providers/Microsoft.Sql/servers/sql-crm-reporting"), "azure_sql", "DC-sql", "sql-crm-reporting", decoyOld},
	{"svc_reporting", "sql_login", "DC-sql", "sql-crm-reporting", decoyOld},
	{strings.ToLower(decoySub + "rg-tfstate/providers/Microsoft.Storage/storageAccounts/sttfstateops01"), "azure_storage", "DC-storage", "sttfstateops01", decoyNew},
	{"cred-0badf11e", "decoy_file_audit_key", "DC-file", ".env.production", decoyOld},
	{"cred-5eed1e55", "decoy_file_audit_key", "DC-file2", ".env", decoyOld},
	{`c:\inetpub\billing\.env`, "decoy_file_path", "DC-file2", ".env", decoyOld},
}

func writeDecoys(t *testing.T, header string, rows [][]string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(header + "\n")
	for _, r := range rows {
		b.WriteString(`"` + strings.Join([]string{r[0], r[1], r[2], "chain-test", r[3], r[4], decoyPlanter}, `","`) + "\"\n")
	}
	p := filepath.Join(t.TempDir(), "decoy_assets.csv")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const decoyHeader = "Key,Kind,DecoyId,ChainId,DisplayName,PlantedOn,PlantedBy"

func TestDecoysCSVHeaderStrict(t *testing.T) {
	for _, h := range []string{decoyHeader, "decoy_key,decoy_kind,decoy_id,chain_id,decoy_name,planted_on,planted_by"} {
		inds, err := LoadDecoys(writeDecoys(t, h, decoyRows[:1]))
		if err != nil || len(inds) != 1 || inds[0].Severity(WhereObserved) != "CRITICAL" {
			t.Errorf("header %s: %v %+v", h, err, inds)
		}
	}
	for _, h := range []string{
		"Kind,Key,DecoyId,ChainId,DisplayName,PlantedOn,PlantedBy", // reordered
		"key,kind,decoyid,chainid,displayname,plantedon,plantedby", // other spelling
		"Key,Kind,DecoyId,ChainId,DisplayName,PlantedOn,PlantedBy,Extra",
		"",
	} {
		if _, err := LoadDecoys(writeDecoys(t, h, decoyRows[:1])); err == nil {
			t.Errorf("header %q accepted", h)
		}
	}
}

func TestDecoysUnknownKindIsError(t *testing.T) {
	_, err := LoadDecoys(writeDecoys(t, decoyHeader, [][]string{{"x", "gcp_bucket", "DC-x", "x", decoyOld}}))
	if err == nil || !strings.Contains(err.Error(), `unknown decoy Kind "gcp_bucket"`) {
		t.Errorf("err %v", err)
	}
}

// cloudDecoyRecords are the cases() records the cloud adapter on main
// reads: Entra sign-in and audit logs, Key Vault, Storage, activity and
// SQL audit diagnostic records, and CloudTrail.
func cloudDecoyRecords(t *testing.T) []endpoint.Record {
	t.Helper()
	azure := func(kw map[string]any) map[string]any {
		kw["time"], kw["correlationId"] = decoyAt, "c"
		return kw
	}
	tenant := "/tenants/8d0f3c1e-0000-4000-8000-00000000aaaa/providers/Microsoft.aadiam"
	signin := func(upn string) map[string]any {
		return azure(map[string]any{"resourceId": tenant, "operationName": "Sign-in activity", "category": "SignInLogs",
			"resultType": "50057", "callerIpAddress": "203.0.113.50",
			"properties": map[string]any{"userPrincipalName": upn, "ipAddress": "203.0.113.50", "userAgent": "python-requests/2.32.3"}})
	}
	spSignin := func(app string) map[string]any {
		return azure(map[string]any{"resourceId": tenant, "operationName": "Sign-in activity", "category": "ServicePrincipalSignInLogs",
			"resultType": "0", "callerIpAddress": "203.0.113.50", "properties": map[string]any{"appId": app, "servicePrincipalName": "Backup Sync"}})
	}
	audit := func(op, target, actor string) map[string]any {
		return azure(map[string]any{"resourceId": tenant, "operationName": op, "category": "AuditLogs", "properties": map[string]any{
			"activityDisplayName": op, "initiatedBy": map[string]any{"user": map[string]any{"userPrincipalName": actor}},
			"targetResources": []any{map[string]any{"id": target, "type": "User"}}}})
	}
	kv := func(res, op, item, upn, app string, status int) map[string]any {
		claim := map[string]any{"http://schemas.microsoft.com/identity/claims/objectidentifier": "o"}
		if upn != "" {
			claim["upn"] = upn
		}
		if app != "" {
			claim["appid"] = app
		}
		if item == "" {
			item = "https://vault.azure.net/"
		}
		return azure(map[string]any{"resourceId": strings.ToUpper(res), "operationName": op, "category": "AuditEvent",
			"resultType": "Success", "callerIpAddress": "203.0.113.50", "identity": map[string]any{"claim": claim},
			"properties": map[string]any{"id": item, "httpStatusCode": status, "requestUri": item + "?api-version=7.4"}})
	}
	blob := func(res, op, key, upn string) map[string]any {
		id := map[string]any{"type": "AccountKey"}
		if upn != "" {
			id = map[string]any{"type": "OAuth", "requester": map[string]any{"upn": upn}}
		}
		return azure(map[string]any{"resourceId": res + "/blobServices/default", "category": "StorageRead", "operationName": op,
			"callerIpAddress": "203.0.113.50:51734", "identity": id, "properties": map[string]any{"objectKey": key}})
	}
	activity := func(res, upn string) map[string]any {
		return azure(map[string]any{"resourceId": strings.ToUpper(res), "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION",
			"category": "Administrative", "resultType": "Success", "callerIpAddress": "203.0.113.50",
			"identity": map[string]any{"claims": map[string]any{"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": upn}}})
	}
	sql := func(server, login, action string) map[string]any {
		return azure(map[string]any{"resourceId": strings.ToUpper(server + "/databases/master"), "category": "SQLSecurityAuditEvents",
			"operationName": "AuditEvent", "properties": map[string]any{"action_id": action + " ", "server_principal_name": login,
				"client_ip": "203.0.113.50", "succeeded": "false"}})
	}
	trail := func(key, source, name, user string, params map[string]any) map[string]any {
		return map[string]any{"eventVersion": "1.09", "eventTime": "2026-12-13T11:55:00Z", "eventSource": source, "eventName": name,
			"sourceIPAddress": "203.0.113.50", "requestParameters": params,
			"userIdentity": map[string]any{"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/" + user, "accessKeyId": key, "userName": user}}
	}
	vault, vault2 := decoySub+"rg-shared-kv/providers/Microsoft.KeyVault/vaults/kv-shared-ops", decoySub+"rg-app-kv/providers/Microsoft.KeyVault/vaults/kv-app-cfg"
	realVault := decoySub + "rg-prod/providers/Microsoft.KeyVault/vaults/kv-prod-apps"
	canary := "https://kv-prod-apps.vault.azure.net/secrets/sql-admin-password"
	storage := decoySub + "rg-tfstate/providers/Microsoft.Storage/storageAccounts/sttfstateops01"
	server := decoySub + "rg-crm-data/providers/Microsoft.Sql/servers/sql-crm-reporting"
	other := strings.Replace(server, "sql-crm-reporting", "sql-erp-prod", 1)
	docs := []map[string]any{
		signin("DANA.WHITLOCK@CONTOSO.COM"), signin("real.person@contoso.com"),
		spSignin("c0ffee00-2222-4222-8222-000000000003"), spSignin("11111111-9999-4999-8999-000000000000"),
		audit("Reset user password", "6a1f0c2e-1111-4111-8111-000000000001", "intruder@contoso.com"),
		audit("Update user", "6a1f0c2e-1111-4111-8111-000000000002", decoyPlanter), // planting run
		audit("Update user", "aaaaaaaa-0000-4000-8000-000000000000", "intruder@contoso.com"),
		trail("AKIAQX3EXAMPLE7DECOY1", "sts.amazonaws.com", "GetCallerIdentity", "svc-backup-sync", nil),
		trail("AKIAOTHEREXAMPLE0001", "s3.amazonaws.com", "ListBuckets", "ci-deploy", nil),
		trail("ASIAOTHEREXAMPLE0002", "iam.amazonaws.com", "CreateAccessKey", "intruder", map[string]any{"userName": "svc-backup-sync"}),
		trail("ASIAOTHEREXAMPLE0002", "iam.amazonaws.com", "GetUser", "intruder", map[string]any{"userName": "svc-backup-sync"}),
		trail("ASIAOTHEREXAMPLE0002", "iam.amazonaws.com", "CreateAccessKey", "intruder", map[string]any{"userName": "ci-deploy"}),
		kv(vault, "SecretGet", "https://kv-shared-ops.vault.azure.net/secrets/sql-sa-password/0a1b2c3d", "", "c0ffee00-2222-4222-8222-000000000003", 200),
		kv(vault, "VaultGet", "", "admin@contoso.com", "", 200),
		kv(vault, "Authentication", "", "", "", 401),
		kv(vault2, "SecretSet", "https://kv-app-cfg.vault.azure.net/secrets/x/1", decoyPlanter, "", 200), // planter, first hour
		kv(vault2, "SecretList", "https://kv-app-cfg.vault.azure.net/secrets", "mallory@contoso.com", "", 403),
		kv(realVault, "SecretGet", "https://kv-prod-apps.vault.azure.net/secrets/app-key/9f9f", "", "app-real", 200),
		kv(realVault, "SecretGet", canary+"/77aa88bb", "mallory@contoso.com", "", 200),
		kv(realVault, "SecretSet", canary+"/77aa88bb", decoyPlanter, "", 200), // planter, first hour
		blob(storage, "GetBlob", "/sttfstateops01/tfstate/prod.tfstate", ""),
		blob(storage, "PutBlob", "/sttfstateops01/tfstate/prod.tfstate", decoyPlanter), // planter, first hour
		blob(strings.Replace(storage, "sttfstateops01", "stappdata01", 1), "GetBlob", "/stappdata01/data/a.json", ""),
		activity(storage, "mallory@contoso.com"),
		activity(storage, decoyPlanter), // planter, first hour
		sql(server, "sa", "DBAF"),
		sql(other, "SVC_REPORTING", "DBAF"),
		sql(other, "app_erp", "DBAS"),
		sql(server, "sa", "SCH"),
	}
	var b strings.Builder
	for _, d := range docs {
		j, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(j, '\n'))
	}
	p := filepath.Join(t.TempDir(), "cloud.jsonl")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	lr, err := endpoint.Load(p, endpoint.FormatCloud)
	if err != nil || len(lr.Records) != len(docs) {
		t.Fatalf("cloud adapter: %v, %d of %d records, problems %v", err, len(lr.Records), len(docs), lr.Problems)
	}
	return lr.Records
}

// hostDecoyRecords stand in for adapters not on main yet: Microsoft 365
// audit (Raw = the record's own keys), Windows Security 4663 (Raw = the
// EventData names) and keyed auditd reads (Raw key).
func hostDecoyRecords() []endpoint.Record {
	at := time.Date(2026, 12, 13, 11, 55, 0, 0, time.UTC)
	o365 := func(op, file, user string) endpoint.Record {
		return endpoint.Record{Time: at, Kind: "cloud", Provider: "m365", Source: "m365", Ref: "o365:" + op + ":" + file, Operation: op, User: user,
			Raw: map[string][]string{"Operation": {op}, "SourceFileName": {file}, "UserId": {user}, "Workload": {"SharePoint"}}}
	}
	win := func(path, proc string) endpoint.Record {
		return endpoint.Record{Time: at, Kind: "file", FileOp: "read", FilePath: path, Exe: proc, Source: "evtx", Ref: "sec:" + proc,
			Raw: map[string][]string{"EventID": {"4663"}, "ObjectName": {path}, "ProcessName": {proc}}}
	}
	aud := func(key, exe string) endpoint.Record {
		return endpoint.Record{Time: at, Kind: "file", FileOp: "read", Exe: exe, Source: "auditd", Ref: "audit:" + key + exe,
			Raw: map[string][]string{"key": {key}, "exe": {exe}}}
	}
	return []endpoint.Record{
		o365("FileDownloaded", "Q3 Access Review.xlsx", "mallory@contoso.com"),
		o365("FileUploaded", "Q3 Access Review.xlsx", decoyPlanter),
		o365("FileDownloaded", "Budget 2027.xlsx", "mallory@contoso.com"),
		aud("cred-0badf11e", "/usr/bin/cat"),
		aud("cred-0badf11e", "/opt/microsoft/mdatp/sbin/wdavdaemon"),
		aud("sshd_config", "/usr/bin/cat"),
		win(`C:\INETPUB\BILLING\.ENV`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`),
		win(`C:\inetpub\billing\.env`, `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25010.11-0\MsMpEng.exe`),
		win(`C:\inetpub\billing\web.config`, `C:\Windows\System32\inetsrv\w3wp.exe`),
	}
}

func TestDecoysEveryKind(t *testing.T) {
	inds, err := LoadDecoys(writeDecoys(t, decoyHeader, decoyRows))
	if err != nil {
		t.Fatal(err)
	}
	inc := Incident{ID: "decoys", Title: "Decoy asset touched", Indicators: inds}
	v := Hunt([]Incident{inc}, Inputs{Records: append(cloudDecoyRecords(t), hostDecoyRecords()...)})[0]
	if v.Status != "HIT" {
		t.Fatalf("status %s", v.Status)
	}
	got := map[string][]string{} // decoy kind -> evidence refs
	kinds := map[string]bool{}
	for _, h := range v.Hits {
		if h.Indicator.Severity(h.Where) != "CRITICAL" {
			t.Errorf("hit %s is %s", h.Indicator.Label(), h.Indicator.Severity(h.Where))
		}
		k := strings.TrimSuffix(strings.Fields(h.Indicator.Note[strings.Index(h.Indicator.Note, "(")+1:])[0], ",")
		kinds[k] = true
		got[h.Indicator.Value] = append(got[h.Indicator.Value], h.Evidence)
		n := 1
		if h.Indicator.Value == decoyRows[14][0] {
			n = 2 // storage: the blob read and the key listing, not the planter's two
		}
		if h.Count != n {
			t.Errorf("%s: %d records, want %d", h.Indicator.Label(), h.Count, n)
		}
	}
	for k := range decoyKinds {
		if !kinds[k] {
			t.Errorf("kind %s: no hit", k)
		}
	}
	// Exactly these decoys were touched (upstream "expected"); the planter's
	// own writes in the first hour, Vault*/Authentication calls, IAM reads,
	// the document upload, non-login SQL events and the scanners are not hits.
	want := []string{"dana.whitlock@contoso.com", "6a1f0c2e-1111-4111-8111-000000000001", "c0ffee00-2222-4222-8222-000000000003",
		"q3 access review.xlsx", "akiaqx3example7decoy1", "svc-backup-sync", decoyRows[9][0], decoyRows[10][0],
		"https://kv-prod-apps.vault.azure.net/secrets/sql-admin-password", decoyRows[12][0], "svc_reporting", decoyRows[14][0],
		"cred-0badf11e", `c:\inetpub\billing\.env`}
	var gotKeys []string
	for k := range got {
		gotKeys = append(gotKeys, k)
	}
	slices.Sort(gotKeys)
	slices.Sort(want)
	if !slices.Equal(gotKeys, want) {
		t.Errorf("hit decoys\n got %v\nwant %v", gotKeys, want)
	}
}

// decoyHits hunts one record against one decoy row.
func decoyHits(t *testing.T, row []string, r endpoint.Record) int {
	t.Helper()
	inds, err := LoadDecoys(writeDecoys(t, decoyHeader, [][]string{row}))
	if err != nil {
		t.Fatal(err)
	}
	return len(Hunt([]Incident{{ID: "d", Indicators: inds}}, Inputs{Records: []endpoint.Record{r}})[0].Hits)
}

// TestDecoysAfterPlanting: aws_iam_user and entra_object drop every
// change until an hour after PlantedOn, whoever made it (upstream
// decoys_after_planting, macros.conf:71-73: hit only when _time >
// planted_on+3600). PlantedOn is decoyOld, 09:00.
func TestDecoysAfterPlanting(t *testing.T) {
	trail := func(at string) endpoint.Record {
		ts, _ := time.Parse(time.RFC3339, at)
		return endpoint.Record{Time: ts, Kind: "cloud", Source: "aws-cloudtrail", Ref: "ct", Raw: map[string][]string{
			"eventSource": {"iam.amazonaws.com"}, "eventName": {"CreateAccessKey"}, "requestParameters.userName": {"svc-backup-sync"},
			"userIdentity.arn": {"arn:aws:iam::111122223333:user/intruder"}}}
	}
	entra := func(at, op string) endpoint.Record {
		ts, _ := time.Parse(time.RFC3339, at)
		return endpoint.Record{Time: ts, Kind: "cloud", Source: "azure-activity", Ref: "aad", Raw: map[string][]string{
			"operationName": {op}, "properties.targetResources.id": {decoyRows[1][0]},
			"properties.initiatedBy.app.displayName": {"Provisioning SP"}}}
	}
	for _, c := range []struct {
		at   string
		want int
	}{{"2026-12-13T09:05:00Z", 0}, {"2026-12-13T10:00:00Z", 0}, {"2026-12-13T10:00:01Z", 1}, {"2026-12-13T10:01:00Z", 1}} {
		if n := decoyHits(t, decoyRows[8], trail(c.at)); n != c.want {
			t.Errorf("aws_iam_user CreateAccessKey by a non-planter at %s: %d hits, want %d", c.at, n, c.want)
		}
		if n := decoyHits(t, decoyRows[1], entra(c.at, "Update service principal")); n != c.want {
			t.Errorf("entra_object change by a service principal at %s: %d hits, want %d", c.at, n, c.want)
		}
	}
	// upstream honey-directory-object-changed.spl:3 drops _Get and _List operations
	for _, op := range []string{"Microsoft.Graph_GetUser", "Directory_ListMembers"} {
		if n := decoyHits(t, decoyRows[1], entra("2026-12-13T12:00:00Z", op)); n != 0 {
			t.Errorf("entra_object %s: %d hits, want 0", op, n)
		}
	}
	// A Graph activity record names the object inside its request URI.
	g := endpoint.Record{Time: time.Date(2026, 12, 13, 13, 0, 0, 0, time.UTC), Kind: "cloud", Source: "azure-activity", Ref: "g",
		Raw: map[string][]string{"RequestUri": {"https://graph.microsoft.com/v1.0/users/" + decoyRows[3][0] + "?$select=id"}}}
	if n := decoyHits(t, decoyRows[3], g); n != 1 {
		t.Errorf("graph RequestUri: %d hits", n)
	}
}

// TestDecoysNotPlanter: only the Key Vault, canary secret and storage
// kinds skip the planter's own actions in the first hour (upstream
// decoys_not_planter, macros.conf:75-77, used by
// honey-key-vault-accessed.spl:7, honey-canary-secret-read.spl:5,
// honey-storage-accessed.spl:17). No other kind skips the planter.
func TestDecoysNotPlanter(t *testing.T) {
	vault := endpoint.Record{Kind: "cloud", Source: "azure-keyvault", Ref: "kv", Raw: map[string][]string{
		"operationName": {"SecretGet"}, "resourceId": {decoyRows[10][0]}, "identity.claim.upn": {decoyPlanter}}}
	for at, want := range map[string]int{"2026-12-13T11:55:00Z": 0, "2026-12-13T12:49:59Z": 0, "2026-12-13T12:50:00Z": 1} {
		vault.Time, _ = time.Parse(time.RFC3339, at)
		if n := decoyHits(t, decoyRows[10], vault); n != want {
			t.Errorf("vault by the planter at %s: %d hits, want %d", at, n, want)
		}
	}
	vault.Time = time.Date(2026, 12, 13, 11, 55, 0, 0, time.UTC)
	vault.Raw["identity.claim.upn"] = []string{"mallory@contoso.com"}
	if n := decoyHits(t, decoyRows[10], vault); n != 1 {
		t.Errorf("vault by another caller in the first hour: %d hits, want 1", n)
	}
	// entra_user has no planter skip upstream: the planter's own sign-in is a hit.
	signin := endpoint.Record{Time: time.Date(2026, 12, 13, 9, 5, 0, 0, time.UTC), Kind: "cloud", Source: "azure-signin", Ref: "s",
		User: decoyPlanter, Raw: map[string][]string{"properties.userPrincipalName": {decoyRows[0][0]}}}
	if n := decoyHits(t, decoyRows[0], signin); n != 1 {
		t.Errorf("entra_user sign-in by the planter: %d hits, want 1", n)
	}
}

// TestDecoysStorageActivityOps: on the activity log, a storage decoy
// matches only the key and SAS operations (upstream
// honey-storage-accessed.spl:2-5; honey-storage-accessed.yaml:46-47).
func TestDecoysStorageActivityOps(t *testing.T) {
	r := endpoint.Record{Time: time.Date(2026, 12, 13, 13, 0, 0, 0, time.UTC), Kind: "cloud", Source: "azure-activity", Ref: "act",
		Raw: map[string][]string{"resourceId": {strings.ToUpper(decoyRows[14][0])}}}
	for op, want := range map[string]int{
		"MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION":       1,
		"Microsoft.Storage/storageAccounts/regenerateKey/action":  1,
		"MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTACCOUNTSAS/ACTION": 1,
		"MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTSERVICESAS/ACTION": 1,
		"MICROSOFT.STORAGE/STORAGEACCOUNTS/WRITE":                 0,
		"MICROSOFT.STORAGE/STORAGEACCOUNTS/READ":                  0,
	} {
		r.Operation = strings.ToLower(op)
		if n := decoyHits(t, decoyRows[14], r); n != want {
			t.Errorf("activity %s: %d hits, want %d", op, n, want)
		}
	}
	r.Source, r.Operation = "azure-storage-log", "getblob"
	if n := decoyHits(t, decoyRows[14], r); n != 1 {
		t.Errorf("storage log GetBlob: %d hits, want 1", n)
	}
}

// TestDecoysSizeLimit: a file over MaxFileBytes is refused.
func TestDecoysSizeLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "decoy_assets.csv")
	if err := os.WriteFile(p, []byte(decoyHeader+"\n"+strings.Repeat("x", MaxFileBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDecoys(p); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("err %v", err)
	}
}
