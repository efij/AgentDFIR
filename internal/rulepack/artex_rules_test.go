package rulepack

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

func communityRule(t *testing.T, id string) Rule {
	t.Helper()
	p, err := LoadFile("../../rules/community-pack.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Rules {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("rule %s missing", id)
	return Rule{}
}

// TestArtexAndScannerRules runs each community field rule over real adapter
// output (endpoint.Load) with one or more hit bodies and benign twins.
// Hit values come from the ARTEX source at 1d8dcefc and the 2026-12-06 audit
// evidence; the rest are synthetic.
func TestArtexAndScannerRules(t *testing.T) {
	const (
		access = `203.0.113.10 - - [06/Dec/2026:10:00:02 +0000] "%s HTTP/1.1" 200 512 "-" "%s"` + "\n"
		proxy  = `{"timestamp":"2026-12-06T10:01:02Z","url":"%s","method":"%s","user_agent":"%s","client_ip":"10.0.0.50","status":200}` + "\n"
		trail  = `{"Records":[{"eventVersion":"1.08","eventTime":"2026-12-06T10:06:02Z","eventSource":"s3.amazonaws.com","eventName":"ListBuckets","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.10","userAgent":"%s","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/ci"}}]}` + "\n"
		proc   = `{"UtcTime":"2026-12-06 10:03:04.000","EventID":1,"Image":"%s","CommandLine":"%s","User":"10001"}` + "\n"
		file   = `{"UtcTime":"2026-12-06 10:04:00.000","EventID":11,"Image":"%s","TargetFilename":"%s"}` + "\n"
		sqlmap = "sqlmap/1.8.11#stable (https://sqlmap.org)"
		sqlDoc = "Mozilla/5.0 (compatible; sqlmapper-docs/1.0)"
		uiURL  = "http://10.0.0.50:8787"
	)
	type body struct {
		f    endpoint.Format
		body string
	}
	web := func(req, ua string) body { return body{endpoint.FormatWebAccess, fmt.Sprintf(access, req, ua)} }
	prx := func(url, method, ua string) body {
		return body{endpoint.FormatProxyJSON, fmt.Sprintf(proxy, url, method, ua)}
	}
	ct := func(ua string) body { return body{endpoint.FormatCloud, fmt.Sprintf(trail, ua)} }
	pc := func(img, cmd string) body { return body{endpoint.FormatJSONL, fmt.Sprintf(proc, img, cmd)} }
	fe := func(img, name string) body { return body{endpoint.FormatJSONL, fmt.Sprintf(file, img, name)} }
	cases := []struct {
		id        string
		sev       string // checked when set
		hit, miss []body
	}{
		{"ARTEX_SOURCE_USER_AGENT_WEB", "", []body{web("GET /login", "ARTEX-Assessment/1.0 (engagement=FS-17)"), web("GET /", "artex-knowledge-build/1")},
			[]body{web("GET /login", "Mozilla/5.0 (assessment-portal)")}},
		{"ARTEX_SOURCE_USER_AGENT_PROXY", "", []body{prx("https://api.github.com/repos/BaaRai/ARTEX/releases/latest", "GET", "artex-update-check")},
			[]body{prx("https://api.github.com/repos/golang/go/releases/latest", "GET", "Go-http-client/2.0")}},
		{"ARTEX_ASSESSMENT_USER_AGENT_CLOUDTRAIL", "", []body{ct("ARTEX-Assessment/1.0")}, []body{ct("aws-cli/2.15.0")}},
		{"ARTEX_COMPONENT_PROCESS", "", []body{
			pc("/app/artex", "/app/artex __artex-exec-drop 10001 10001 -- npx -y x"),
			pc("/usr/bin/curl", "curl -x http://artex-pace:artex-pace@127.0.0.1:8788 https://x/"),
			pc("/usr/bin/docker", "docker run -d tomicdd/artex:latest"),
		}, []body{pc("/usr/bin/artexport", "/usr/bin/artexport --help")}},
		{"ARTEX_DATA_FILE_EVENT", "", []body{
			fe("/app/artex", "/app/data/transcripts/0f8c.jsonl"),
			fe("/app/artex", "/tmp/norma/0f8c/tasks/bg-1.out"),
			fe(`C:\\Program Files\\ARTEX\\artex.exe`, `C:\\Users\\a\\AppData\\Local\\Temp\\norma\\s1\\tasks\\x`),
			fe("/usr/local/bin/artex", "/var/folders/ab/cd/T/norma/s1/tasks/x"),
			fe("/usr/local/bin/artex-egress-proxy", "/app/data/tasks/7/egress.jsonl"),
		}, []body{
			fe("/usr/bin/bash", "/srv/app/data/report.pdf"),
			fe("/usr/bin/bash", "/tmp/normal/tasks/x"),
			fe("/usr/bin/vim", "/home/norma/work/tasks/todo.md"), // a user named norma
			fe("/usr/bin/vim", "/Users/norma/Desktop/tasks/list.txt"),
			fe("/usr/local/bin/node", "/app/keys/jwt.key"), // unrelated service, same layout
		}},
		{"ARTEX_CONSOLE_API_PROXY", "", []body{
			prx(uiURL+"/api/exploration/activity", "GET", "Mozilla/5.0"),
			prx(uiURL+"/api/traffic/ingest", "POST", "Mozilla/5.0"),
		}, []body{prx(uiURL+"/api/activity", "GET", "Mozilla/5.0"), prx(uiURL+"/api/traffic/ingest", "GET", "Mozilla/5.0")}},
		{"ARTEX_CONSOLE_API_WEB", "", []body{web("GET /api/asset-intercept/rules", "Mozilla/5.0"), web("POST /api/traffic/ingest", "Mozilla/5.0")},
			[]body{web("GET /api/assets", "Mozilla/5.0"), web("GET /api/traffic/ingest", "Mozilla/5.0")}},
		{"SQLMAP_USER_AGENT_WEB", "", []body{web("GET /item?id=1%27", sqlmap)}, []body{web("GET /item?id=1", sqlDoc)}},
		{"SQLMAP_USER_AGENT_PROXY", "", []body{prx("https://shop.example.test/item?id=1", "GET", sqlmap)},
			[]body{prx("https://shop.example.test/item?id=1", "GET", sqlDoc)}},
		{"OFFENSIVE_SCANNER_PROCESS", "LOW", []body{
			pc("/usr/bin/nmap", "nmap -sV 10.0.0.5"),
			pc("/usr/bin/python3", "python3 /opt/sqlmap/sqlmap.py -u http://x/?id=1"),
			pc(`C:\\Tools\\nmap.exe`, `nmap.exe -sV 10.0.0.5`), // escaped backslash in the pack value
		}, []body{pc("/usr/bin/nmap-helper", "nmap-helper --version")}},
		{"BRUTE_FORCE_TOOL_PROCESS", "LOW", []body{pc("/usr/bin/hydra", "hydra -l root -P pw.txt ssh://10.0.0.5"), pc(`C:\\Tools\\hashcat.exe`, "hashcat -m 1000 h.txt")},
			[]body{pc("/usr/local/bin/hydrate", "hydrate --check")}},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			r := communityRule(t, c.id)
			if c.sev != "" && r.Severity != c.sev {
				t.Errorf("severity %s, want %s", r.Severity, c.sev)
			}
			for i, b := range append(c.hit, c.miss...) {
				p := filepath.Join(t.TempDir(), "in.log")
				if err := os.WriteFile(p, []byte(b.body), 0o600); err != nil {
					t.Fatal(err)
				}
				res, err := endpoint.Load(p, b.f)
				if err != nil {
					t.Fatal(err)
				}
				if len(res.Records) != 1 {
					t.Fatalf("body %d: want 1 record, got %d (problems %v)", i, len(res.Records), res.Problems)
				}
				ok, _ := r.MatchRecord(res.Records[0])
				if want := i < len(c.hit); ok != want {
					t.Errorf("body %d (%s %q): fired %v, want %v", i, b.f, b.body, ok, want)
				}
			}
		})
	}
}

// TestRule5NormaPathIsBounded: the Norma task-dir regex stays small, sits
// under a temp directory (os.TempDir()/norma/<session>/tasks, Norma
// tool/task.go) and needs exactly one session segment.
func TestRule5NormaPathIsBounded(t *testing.T) {
	r := communityRule(t, "ARTEX_DATA_FILE_EVENT")
	sel := r.Match.Selections["selection_norma"]
	if len(sel) != 1 || len(sel[0]) != 1 || len(sel[0][0].Values) != 1 {
		t.Fatalf("selection_norma shape %v", sel)
	}
	v := sel[0][0].Values[0]
	if len(v) > maxRegexLen {
		t.Fatalf("regex %d bytes > %d", len(v), maxRegexLen)
	}
	re := regexp.MustCompile(v)
	for s, want := range map[string]bool{
		"/tmp/norma/0f8c/tasks/bg-1.out":                     true,
		`C:\Users\u\AppData\Local\Temp\norma\s1\tasks\b.out`: true,
		"/home/u/norma/notes/readme.md":                      false,
		"/var/folders/ab/cd/T/norma/s1/tasks/x":              true,
		"/home/norma/work/tasks/todo.md":                     false,
		"/Users/norma/Desktop/tasks/list.txt":                false,
		"/home/norma/webserver/tasks/main.yml":               false,
		"/tmp/norma/a/b/tasks/x":                             false,
		"/tmp/norma/tasks/x":                                 false,
	} {
		if re.MatchString(s) != want {
			t.Errorf("%q: match %v, want %v", s, !want, want)
		}
	}
}
