package ioc

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
)

// Decoy assets (hunt --decoys): the decoy_assets.csv list of honey users,
// applications, keys, vaults, documents and files that ThreatDefence's
// decoy.py plants. Nobody has a reason to touch a decoy, so any hit is
// critical. The matching follows upstream's decoy searches
// (decoys/splunk/searches/*.spl at the pinned commit).

// decoyHeaders are the two headers upstream writes for the same columns:
// the Sentinel watchlist (decoy.py COLUMNS) and `export --splunk
// decoy_assets.csv` (decoy.py LOOKUP_FIELDS).
var decoyHeaders = [][]string{
	{"Key", "Kind", "DecoyId", "ChainId", "DisplayName", "PlantedOn", "PlantedBy"},
	{"decoy_key", "decoy_kind", "decoy_id", "chain_id", "decoy_name", "planted_on", "planted_by"},
}

type decoyKind struct {
	fields   []string
	children bool // the key is a parent: resource id, secret URI
	skip     func(endpoint.Record) bool
	// The planting run's own records, by upstream macro (macros.conf:71-77):
	// afterPlanting drops every record until an hour after PlantedOn
	// (decoys_after_planting); notPlanter only the planter's (decoys_not_planter).
	afterPlanting, notPlanter bool
}

// raw is the first Raw value of a source field.
func raw(r endpoint.Record, k string) string {
	if v := r.Raw[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// scanner: antivirus and the search indexer open every file.
func scanner(r endpoint.Record) bool {
	for _, p := range []string{r.Exe, raw(r, "ProcessName")} {
		switch path.Base(strings.ToLower(strings.ReplaceAll(p, `\`, "/"))) {
		case "msmpeng.exe", "searchprotocolhost.exe", "searchfilterhost.exe", "wdavdaemon":
			return true
		}
	}
	return false
}

// sqlLogin: database authentication failed (DBAF) or succeeded (DBAS).
func sqlLogin(r endpoint.Record) bool {
	a := strings.TrimSpace(raw(r, "properties.action_id"))
	return a != "DBAF" && a != "DBAS"
}

// storageOps: on the activity log only key listing, key rotation and SAS
// creation touch a storage decoy (honey-storage-accessed.spl:2-5).
func storageOps(r endpoint.Record) bool {
	if r.Source == "azure-storage-log" {
		return false
	}
	for _, op := range []string{"storageaccounts/listkeys", "storageaccounts/regeneratekey", "storageaccounts/listaccountsas", "storageaccounts/listservicesas"} {
		if strings.Contains(r.Operation, op) {
			return false
		}
	}
	return true
}

var decoyKinds = map[string]decoyKind{
	"entra_user": {fields: []string{"UserPrincipalName", "properties.userPrincipalName", "UserId"}},
	"entra_app":  {fields: []string{"AppId", "properties.appId"}},
	// Reads are not changes (honey-directory-object-changed.spl:2-3).
	"entra_object": {fields: []string{"targetResources.id", "properties.targetResources.id", "Target.ID", "RequestUri"}, afterPlanting: true,
		skip: func(r endpoint.Record) bool {
			op := cmp.Or(raw(r, "operationName"), raw(r, "activityDisplayName"), raw(r, "properties.activityDisplayName"))
			return strings.Contains(op, "_Get") || strings.Contains(op, "_List")
		}},
	"aws_access_key": {fields: []string{"userIdentity.accessKeyId"}},
	// IAM changes to the user; its reads are not.
	"aws_iam_user": {fields: []string{"requestParameters.userName"}, afterPlanting: true, skip: func(r endpoint.Record) bool {
		n := raw(r, "eventName")
		return strings.HasPrefix(n, "Get") || strings.HasPrefix(n, "List")
	}},
	// Vault* calls come from Azure itself; Authentication is the 401 challenge every client gets first.
	"azure_keyvault": {fields: []string{"resourceId"}, children: true, notPlanter: true, skip: func(r endpoint.Record) bool {
		op := raw(r, "operationName")
		return strings.HasPrefix(op, "Vault") || op == "Authentication"
	}},
	"azure_keyvault_secret": {fields: []string{"properties.requestUri", "properties.id"}, children: true, notPlanter: true},
	"azure_sql":             {fields: []string{"resourceId"}, children: true, skip: sqlLogin},
	"sql_login":             {fields: []string{"properties.server_principal_name"}, skip: sqlLogin},
	"azure_storage":         {fields: []string{"resourceId"}, children: true, notPlanter: true, skip: storageOps},
	// The upload is the planting.
	"m365_document": {fields: []string{"SourceFileName"}, skip: func(r endpoint.Record) bool {
		return raw(r, "Operation") == "FileUploaded"
	}},
	// Security 4663 ObjectName is the read; Sysmon TargetFilename a write.
	"decoy_file_path":      {fields: []string{"ObjectName", "TargetFilename"}, skip: scanner},
	"decoy_file_audit_key": {fields: []string{"key"}, skip: scanner},
}

// planterFields name who acted, for the planter exclusion.
var planterFields = []string{"identity.claim.upn", "identity.claim.appid", "identity.requester.upn",
	"identity.claims.http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
	"properties.initiatedBy.user.userPrincipalName", "UserId", "caller"}

// inPlanting: the planting run writes the secrets, uploads the blobs and
// changes the objects. afterPlanting kinds drop every record until an hour
// after PlantedOn, inclusive; notPlanter kinds (planter set) drop the
// planter's own records before then.
func (ind Indicator) inPlanting(r endpoint.Record) bool {
	if ind.plantedAt.IsZero() || r.Time.IsZero() {
		return false
	}
	end := ind.plantedAt.Add(time.Hour)
	if ind.afterPlanting {
		return !r.Time.After(end)
	}
	if ind.planter == "" || !r.Time.Before(end) {
		return false
	}
	actors := []string{r.User, r.SubjectUser}
	for _, f := range planterFields {
		actors = append(actors, r.Raw[f]...)
	}
	return slices.ContainsFunc(actors, func(a string) bool { return strings.EqualFold(a, ind.planter) })
}

// LoadDecoys reads decoy_assets.csv into field indicators, one per row.
// The header must be one upstream writes; an unknown Kind is an error.
func LoadDecoys(p string) ([]Indicator, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if fi.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%s: %d bytes exceeds the %d-byte limit", p, fi.Size(), MaxFileBytes)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1)) // a FIFO has no size to stat
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFileBytes {
		return nil, fmt.Errorf("%s: exceeds the %d-byte limit", p, MaxFileBytes)
	}
	cr := csv.NewReader(bytes.NewReader(b))
	cr.FieldsPerRecord = len(decoyHeaders[0])
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if len(rows) == 0 || !slices.ContainsFunc(decoyHeaders, func(h []string) bool { return slices.Equal(h, rows[0]) }) {
		return nil, fmt.Errorf("%s: header must be %s (or %s)", p, strings.Join(decoyHeaders[0], ","), strings.Join(decoyHeaders[1], ","))
	}
	if len(rows)-1 > MaxIndicators {
		return nil, fmt.Errorf("%s: more than %d decoys", p, MaxIndicators)
	}
	var out []Indicator
	for i, row := range rows[1:] {
		key, kind, id, chain, name, on, by := row[0], row[1], row[2], row[3], row[4], row[5], row[6]
		k, ok := decoyKinds[kind]
		if !ok {
			return nil, fmt.Errorf("%s: line %d: unknown decoy Kind %q", p, i+2, kind)
		}
		ind := Indicator{Kind: KindField, Value: key, Fields: k.fields, Confidence: "high",
			Note:   sanitize.Terminal(fmt.Sprintf("decoy %s %q (%s, chain %s); nobody has a reason to touch it", id, name, kind, chain)),
			Source: "decoy_assets.csv", children: k.children, skip: k.skip, afterPlanting: k.afterPlanting}
		if k.notPlanter {
			ind.planter = strings.TrimSpace(by)
		}
		if on != "" {
			if ind.plantedAt, err = time.Parse(time.RFC3339, on); err != nil {
				return nil, fmt.Errorf("%s: line %d: PlantedOn %q is not RFC 3339", p, i+2, on)
			}
		}
		if ok, err := ind.validate(); err != nil || !ok {
			return nil, fmt.Errorf("%s: line %d: decoy without a Key", p, i+2)
		}
		out = append(out, ind)
	}
	return out, nil
}
