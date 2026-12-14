package endpoint

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// auditd read-open and TTY, IIS W3C, Microsoft 365 audit and osquery
// results. The auditd read line and the Microsoft 365 record are
// transcribed from ThreatDefence decoys/tests/siem_events.py (093444b,
// auditd_line and o365), read as data; the random ids there are fixed.

func TestAuditdReadOpenWithKey(t *testing.T) {
	log := `type=SYSCALL msg=audit(1797152100.000:4242): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=55d0c3a1f2a0 a2=0 a3=0 items=1 ppid=2210 pid=2245 auid=1001 uid=1001 gid=1001 euid=1001 suid=1001 fsuid=1001 egid=1001 sgid=1001 fsgid=1001 tty=pts0 ses=4 comm="cat" exe="/usr/bin/cat" subj=unconfined key="cred-0badf11e"
type=SYSCALL msg=audit(1797152101.000:4243): arch=c000003e syscall=openat success=yes exit=3 a0=ffffff9c a1=55d0c3a1f2a0 a2=0 a3=0 items=1 ppid=2210 pid=2246 auid=1001 uid=1001 comm="python3" exe="/usr/bin/python3" key="decoy-env"
type=CWD msg=audit(1797152101.000:4243): cwd="/srv/app"
type=PATH msg=audit(1797152101.000:4243): item=0 name=".env.production" inode=1 nametype=NORMAL
type=SYSCALL msg=audit(1797152102.000:4244): arch=c000003e syscall=257 success=yes exit=3 a2=0 ppid=2210 pid=2247 auid=1001 uid=1001 comm="cat" exe="/usr/bin/cat" key=(null)
type=PATH msg=audit(1797152102.000:4244): item=0 name="/etc/hosts" nametype=NORMAL
type=SYSCALL msg=audit(1797152103.000:4245): arch=c000003e syscall=257 success=yes exit=3 a2=241 ppid=2210 pid=2248 auid=1001 uid=1001 comm="sh" exe="/usr/bin/sh" key="decoy-env"
type=PATH msg=audit(1797152103.000:4245): item=0 name="/srv/app/.env.production" nametype=NORMAL
type=SYSCALL msg=audit(1797152104.000:4246): arch=c000003e syscall=59 success=yes exit=0 ppid=2210 pid=2249 auid=1001 uid=1001 comm="cat" exe="/usr/bin/cat" key="exec"
`
	res, err := Load(write(t, "audit.log", log), FormatAuto)
	if err != nil {
		t.Fatal(err)
	}
	reads := byOp(res, "read")
	if len(reads) != 2 || len(res.Records) != 3 {
		t.Fatalf("records %+v", res.Records)
	}
	// SYSCALL only (PATH records filtered out by an audit exclude rule, as in the upstream fixture): the key names the watch.
	if r := reads[0]; r.Kind != "file" || r.FilePath != "" || r.PID != 2245 || r.Exe != "/usr/bin/cat" || r.User != "1001" {
		t.Fatalf("syscall-only read: %+v", r)
	}
	rawIsOne(t, reads[0], "key", "cred-0badf11e")
	if r := reads[1]; r.FilePath != "/srv/app/.env.production" || r.PID != 2246 {
		t.Fatalf("read with PATH: %+v", r)
	}
	rawIsOne(t, reads[1], "key", "decoy-env")
	rawIsOne(t, reads[1], "TargetFilename", "/srv/app/.env.production")
	// Without a key the read stays unmapped; a write open stays "modify", as before.
	if w := byOp(res, "modify"); len(w) != 1 || w[0].PID != 2248 || len(w[0].Raw["key"]) != 0 {
		t.Fatalf("write: %+v", w)
	}
}

func TestAuditdTTYHexDecoded(t *testing.T) {
	log := `type=TTY msg=audit(1797152200.000:5001): tty pid=3101 uid=1001 auid=1001 ses=4 major=136 minor=0 comm="bash" data=1B5B3230307E69640D1B5B3230317E
type=USER_TTY msg=audit(1797152201.000:5002): pid=3102 uid=0 auid=1001 ses=4 data="whoami"
type=TTY msg=audit(1797152202.000:5003): tty pid=3103 uid=1001 auid=1001 ses=4 major=136 minor=0 comm="bash" data=7A7
`
	res, err := Load(write(t, "audit.log", log), FormatAuditd)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Records) != 3 {
		t.Fatalf("records %+v", res.Records)
	}
	r := res.Records[0]
	if r.Kind != "tty" || r.PID != 3101 || r.User != "1001" || r.Source != "auditd" || !strings.Contains(r.Ref, "serial 5001") {
		t.Fatalf("tty: %+v", r)
	}
	rawIsOne(t, r, "data", "\x1b[200~id\r\x1b[201~")
	rawIsOne(t, r, "TTY.comm", "bash")
	rawIsOne(t, res.Records[1], "data", "whoami")
	rawIsOne(t, res.Records[1], "USER_TTY.pid", "3102")
	rawIsOne(t, res.Records[2], "data", "7A7") // not valid hex: kept as logged
}

const iisLog = `#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-12-13 09:55:00
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
2026-12-13 09:55:01 10.0.0.4 GET /billing/web.config - 443 - 203.0.113.50 Mozilla/5.0+(X11;+Linux+x86_64) - 404 0 2 15
2026-12-13 09:55:02 10.0.0.4 POST /upload.aspx cmd=whoami 443 CONTOSO\svc 203.0.113.50 curl/8.7.1 https://intranet.example/ 200 0 0 31
#Software: Microsoft Internet Information Services 10.0
#Fields: date time cs-method cs-uri-stem cs-host sc-status
2026-12-13 09:56:00 GET /a www.example.test 200
2026-12-13 09:56:01 GET too-few
`

func TestIISW3C(t *testing.T) {
	res, err := Load(write(t, "u_ex261213.log", iisLog), FormatAuto)
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != FormatIIS || len(res.Records) != 3 || res.Skipped != 1 || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "u_ex261213.log:10") {
		t.Fatalf("format %s records %d skipped %d problems %v", res.Format, len(res.Records), res.Skipped, res.Problems)
	}
	a, b, c := res.Records[0], res.Records[1], res.Records[2]
	if a.Kind != "network" || a.Source != "iis-w3c" || a.SourceIP != "203.0.113.50" || a.Operation != "GET" || a.URL != "/billing/web.config" ||
		a.Failed != "HTTP 404" || a.User != "" || a.DestPort != 443 || a.Ref != "u_ex261213.log:5" {
		t.Fatalf("a: %+v", a)
	}
	rawIsOne(t, a, "cs-user-agent", "Mozilla/5.0 (X11; Linux x86_64)")
	rawIsOne(t, a, "cs(User-Agent)", "Mozilla/5.0+(X11;+Linux+x86_64)")
	rawIsOne(t, a, "cs-uri-stem", "/billing/web.config")
	rawIsOne(t, a, "cs-uri", "/billing/web.config")
	rawIsOne(t, a, "sc-status", "404")
	if len(a.Raw["cs-uri-query"]) != 0 || len(a.Raw["cs-referer"]) != 0 {
		t.Fatalf("a: a '-' value is no value: %v", a.Raw)
	}
	if b.User != `CONTOSO\svc` || b.URL != "/upload.aspx?cmd=whoami" || b.Failed != "" {
		t.Fatalf("b: %+v", b)
	}
	rawIsOne(t, b, "cs-uri-query", "cmd=whoami")
	rawIsOne(t, b, "cs-referer", "https://intranet.example/")
	if c.DestHost != "www.example.test" || c.URL != "/a" {
		t.Fatalf("c (second #Fields): %+v", c)
	}
	rawIsOne(t, c, "cs-host", "www.example.test")
	if !IsSighting(a) {
		t.Fatal("IIS records are sightings, like webaccess")
	}
}

// W3C extended log times are UTC by definition; the host's zone is not
// applied.
func TestIISTimesAreUTC(t *testing.T) {
	old := time.Local
	time.Local = time.FixedZone("UTC+5", 5*3600)
	defer func() { time.Local = old }()
	res, err := Load(write(t, "u_ex.log", iisLog), FormatIIS)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 13, 9, 55, 1, 0, time.UTC); !res.Records[0].Time.Equal(want) || res.Records[0].Time.Location() != time.UTC {
		t.Fatalf("time %v, want %v", res.Records[0].Time, want)
	}
}

const m365Rec = `{"CreationTime": "2026-12-13T09:55:00", "Id": "2b9e6c4a-5d1f-4e8b-9a37-0c6f1d2e3a4b", "Operation": "FileAccessed", "OrganizationId": "8d0f3c1e-0000-4000-8000-00000000aaaa", "RecordType": 6, "UserKey": "i:0h.f|membership|1003", "UserType": 0, "Version": 1, "Workload": "SharePoint", "ClientIP": "203.0.113.50", "ObjectId": "https://contoso.sharepoint.com/sites/IT-Ops/Shared Documents/Q3 Access Review.xlsx", "UserId": "mallory@contoso.com", "CorrelationId": "7f3d2a1b-0c4e-4d5f-8a6b-9c0d1e2f3a4b", "EventSource": "SharePoint", "ItemType": "File", "ListItemUniqueId": "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d", "Site": "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f", "WebId": "4d5e6f7a-8b9c-4d0e-9f1a-2b3c4d5e6f7a", "SiteUrl": "https://contoso.sharepoint.com/sites/IT-Ops/", "SourceFileExtension": "xlsx", "SourceFileName": "Q3 Access Review.xlsx", "SourceRelativeUrl": "Shared Documents", "UserAgent": "Mozilla/5.0 (X11; Linux x86_64)"}`

func TestM365SharePointFileAccessed(t *testing.T) {
	failed := `{"CreationTime":"2026-12-13T09:56:00","Id":"x","Operation":"UserLoginFailed","RecordType":15,"ResultStatus":"Failed","Workload":"AzureActiveDirectory","UserId":"NINA.OKAFOR@CONTOSO.COM","ClientIP":"203.0.113.50","ObjectId":"00000003-0000-0000-c000-000000000000"}`
	for _, body := range []string{m365Rec + "\n" + failed + "\n", "[" + m365Rec + "," + failed + "]"} {
		res, err := Load(write(t, "ual.json", body), FormatAuto)
		if err != nil {
			t.Fatal(err)
		}
		if res.Format != FormatM365 || len(res.Records) != 2 || res.Skipped != 0 {
			t.Fatalf("format %s records %+v problems %v", res.Format, res.Records, res.Problems)
		}
		r := res.Records[0]
		if r.Kind != "cloud" || r.Provider != "m365" || r.Source != "m365" || r.Operation != "FileAccessed" || r.User != "mallory@contoso.com" ||
			r.SourceIP != "203.0.113.50" || r.Resource != "https://contoso.sharepoint.com/sites/IT-Ops/Shared Documents/Q3 Access Review.xlsx" ||
			!r.Time.Equal(time.Date(2026, 12, 13, 9, 55, 0, 0, time.UTC)) || r.Failed != "" {
			t.Fatalf("record %+v", r)
		}
		rawIsOne(t, r, "SourceFileName", "Q3 Access Review.xlsx")
		rawIsOne(t, r, "Workload", "SharePoint")
		if !IsWitnessCloud(r) {
			t.Fatal("Microsoft 365 records corroborate only, like the other SaaS audit logs")
		}
		if f := res.Records[1]; f.Failed != "Failed" {
			t.Fatalf("failed: %+v", f)
		}
	}
}

func TestOsqueryDifferentialAndSnapshot(t *testing.T) {
	log := `{"name":"pack_artex_probe_files","hostIdentifier":"app01","calendarTime":"Sun Dec 13 09:55:00 2026 UTC","unixTime":1797155700,"epoch":0,"counter":1,"numerics":false,"columns":{"path":"/tmp/.artex/probe","uid":"1001"},"action":"added"}
{"snapshot":[{"pid":"4242","name":"artex","port":"8443","address":"0.0.0.0"},{"pid":"1","name":"systemd","port":"22","address":"0.0.0.0"}],"action":"snapshot","name":"listening","hostIdentifier":"app01","calendarTime":"Sun Dec 13 09:56:00 2026 UTC","unixTime":"1797155760","epoch":0,"counter":0,"numerics":false}
{"name":"no_time","hostIdentifier":"app01","columns":{"path":"/x"},"action":"added"}
`
	res, err := Load(write(t, "osqueryd.results.log", log), FormatAuto)
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != FormatJSONL || len(res.Records) != 3 || res.Skipped != 1 {
		t.Fatalf("format %s records %+v problems %v", res.Format, res.Records, res.Problems)
	}
	d, s := res.Records[0], res.Records[1]
	if d.Kind != "osquery" || d.Source != "osquery" || d.Host != "app01" || d.Operation != "added" || d.Resource != "pack_artex_probe_files" ||
		!d.Time.Equal(time.Unix(1797155700, 0)) || !strings.HasPrefix(d.Ref, "osqueryd.results.log:1") {
		t.Fatalf("differential: %+v", d)
	}
	rawIsOne(t, d, "path", "/tmp/.artex/probe")
	rawIsOne(t, d, "osquery.query", "pack_artex_probe_files")
	rawIsOne(t, s, "port", "8443")
	rawIsOne(t, s, "osquery.query", "listening")
	if s.Operation != "snapshot" || res.Records[2].Raw["name"][0] != "systemd" || !strings.Contains(res.Records[2].Ref, "row 2") {
		t.Fatalf("snapshot: %+v %+v", s, res.Records[2])
	}
	if len(d.Raw["hostIdentifier"]) != 0 {
		t.Fatal("Raw holds the columns, not the envelope")
	}
	if !IsSighting(d) {
		t.Fatal("osquery results are sightings: a scheduled query is not exhaustive telemetry")
	}
}

// TestNewFormatsDoNotClaimFixtures: no committed test fixture is sniffed
// as one of the v6 formats, so auto-detection of existing evidence is
// unchanged.
func TestNewFormatsDoNotClaimFixtures(t *testing.T) {
	n := 0
	err := filepath.WalkDir(filepath.Join("..", ".."), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.Contains(filepath.ToSlash(p), "/testdata/") {
			return nil
		}
		if fi, err := d.Info(); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			return nil
		}
		n++
		if f, _ := Sniff(p); f == FormatIIS || f == FormatM365 {
			t.Errorf("%s sniffed as %s", p, f)
		}
		return nil
	})
	if err != nil || n < 100 {
		t.Fatalf("walked %d fixtures: %v", n, err)
	}
	if _, err := os.Stat(filepath.Join("..", "..", "go.mod")); err != nil {
		t.Fatal("not at the module root")
	}
}

// Many TTY lines under one serial (a flood, or a crafted log): each
// record carries only its own line, so loading stays linear (PR 112 SF1).
func TestAuditdTTYManyLinesOneSerial(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 2000; i++ {
		b.WriteString("type=TTY msg=audit(1797152200.000:7000): tty pid=3101 uid=1001 auid=1001 ses=4 major=136 minor=0 comm=\"bash\" data=6C730D\n")
	}
	start := time.Now()
	res, err := Load(write(t, "audit.log", b.String()), FormatAuditd)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*time.Second { // room for -race on slow CI runners; quadratic took 8 s here without -race
		t.Fatalf("2000 TTY lines took %v", d)
	}
	if len(res.Records) != 2000 {
		t.Fatalf("records %d", len(res.Records))
	}
	for _, r := range res.Records {
		if len(r.Raw["data"]) != 1 || len(r.Raw["TTY.pid"]) != 1 {
			t.Fatalf("record carries other lines' fields: %d data values", len(r.Raw["data"]))
		}
	}
}

// A denied open read nothing. Like Security 4663, which Windows logs only
// for granted access (a denial is 4656), it gives no read record (SF2).
func TestAuditdDeniedOpenIsNoRead(t *testing.T) {
	log := `type=SYSCALL msg=audit(1797152100.000:4300): arch=c000003e syscall=257 success=no exit=-13 a2=0 ppid=1 pid=2301 auid=1001 uid=1001 comm="cat" exe="/usr/bin/cat" key="decoy-env"
type=PATH msg=audit(1797152100.000:4300): item=0 name="/srv/app/.env.production" nametype=NORMAL
type=SYSCALL msg=audit(1797152101.000:4301): arch=c000003e syscall=257 success=no exit=-13 a2=0 ppid=1 pid=2302 auid=1001 uid=1001 comm="cat" exe="/usr/bin/cat" key="decoy-env"
`
	res, err := Load(write(t, "audit.log", log), FormatAuditd)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Records) != 0 {
		t.Fatalf("denied opens gave records %+v", res.Records)
	}
}
