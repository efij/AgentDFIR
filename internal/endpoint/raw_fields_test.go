package endpoint

import (
	"reflect"
	"testing"
	"time"

	w "github.com/efij/AgentDFIR/v5/internal/endpoint/evtx/evtxtest"
)

type rawWant map[string][]string

// recordAt loads path and returns the record whose Ref is ref.
func recordAt(t *testing.T, path string, f Format, ref string) Record {
	t.Helper()
	res, err := Load(path, f)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Records {
		if r.Ref == ref {
			return r
		}
	}
	var refs []string
	for _, r := range res.Records {
		refs = append(refs, r.Ref)
	}
	t.Fatalf("%s: no record %q (have %q, problems %q)", path, ref, refs, res.Problems)
	return Record{}
}

// exactRaw is the field-mapping table assertion: the whole Raw map.
func exactRaw(t *testing.T, r Record, want rawWant) {
	t.Helper()
	if !reflect.DeepEqual(map[string][]string(want), r.Raw) {
		t.Fatalf("%s Raw\n got  %q\n want %q", r.Ref, r.Raw, want)
	}
}

// subsetRaw checks the listed keys only (for sources whose full message
// is large, eslogger and Tetragon), and that absent keys are absent.
func subsetRaw(t *testing.T, r Record, want rawWant, absent ...string) {
	t.Helper()
	for k, v := range want {
		if !reflect.DeepEqual(r.Raw[k], v) {
			t.Errorf("%s Raw[%s] = %q, want %q", r.Ref, k, r.Raw[k], v)
		}
	}
	for _, k := range absent {
		if _, ok := r.Raw[k]; ok {
			t.Errorf("%s Raw[%s] = %q, want absent (the source has no such value)", r.Ref, k, r.Raw[k])
		}
	}
}

func TestRawSysmonXML(t *testing.T) {
	doc := `<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><TimeCreated SystemTime="2026-08-30T10:00:07.123Z"/><EventRecordID>77</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>DESK-01</Computer></System>
<EventData><Data Name="UtcTime">2026-08-30 10:00:07.123</Data><Data Name="ProcessId">4411</Data><Data Name="Image">C:\Windows\System32\cmd.exe</Data><Data Name="OriginalFileName">Cmd.Exe</Data><Data Name="CommandLine">cmd.exe /c whoami</Data><Data Name="CurrentDirectory">C:\work\</Data><Data Name="User">DESK\dev</Data><Data Name="ParentImage">C:\agent\agent.exe</Data><Data Name="ParentCommandLine">agent.exe run</Data></EventData></Event>
<Event><System><EventID>22</EventID><TimeCreated SystemTime="2026-08-30T10:00:08Z"/><EventRecordID>78</EventRecordID></System><EventData><Data Name="ProcessId">4411</Data><Data Name="QueryName">x.oast.example</Data><Data Name="Image">C:\Windows\System32\cmd.exe</Data></EventData></Event></Events>`
	p := write(t, "sysmon.xml", doc)
	exactRaw(t, recordAt(t, p, FormatSysmon, "sysmon:1 (record 77)"), rawWant{
		"EventID": {"1"}, "Channel": {"Microsoft-Windows-Sysmon/Operational"}, "Provider_Name": {"Microsoft-Windows-Sysmon"}, "Computer": {"DESK-01"},
		"UtcTime": {"2026-08-30 10:00:07.123"}, "ProcessId": {"4411"}, "Image": {`C:\Windows\System32\cmd.exe`}, "OriginalFileName": {"Cmd.Exe"},
		"CommandLine": {"cmd.exe /c whoami"}, "CurrentDirectory": {`C:\work\`}, "User": {`DESK\dev`}, "ParentImage": {`C:\agent\agent.exe`},
		"ParentCommandLine": {"agent.exe run"},
	})
	// No Provider in the export: the adapter reads it as Sysmon, but
	// Provider_Name stays absent rather than invented.
	exactRaw(t, recordAt(t, p, FormatSysmon, "sysmon:22 (record 78, dns)"), rawWant{
		"EventID": {"22"}, "ProcessId": {"4411"}, "QueryName": {"x.oast.example"}, "Image": {`C:\Windows\System32\cmd.exe`},
	})
}

func TestRawEVTX4688Aliases(t *testing.T) {
	ev := w.Event{Provider: "Microsoft-Windows-Security-Auditing", EventID: 4688, Qualifiers: -1, Time: at0, RecordID: 5, Channel: "Security", Computer: "DESK-01",
		Data: []w.KV{w.F("NewProcessId", w.Hex64(0x15)), w.F("NewProcessName", w.String(`C:\Windows\System32\whoami.exe`)), w.F("ProcessId", w.Hex64(0x4)),
			w.F("CommandLine", w.String("whoami /all")), w.F("ParentProcessName", w.String(`C:\agent\agent.exe`))}}
	p := writeBytes(t, "Security.evtx", w.Build(w.Events([]w.Event{ev}), w.Options{}))
	res, err := Load(p, FormatAuto)
	if err != nil || len(res.Records) != 1 {
		t.Fatalf("%v %+v", err, res)
	}
	exactRaw(t, res.Records[0], rawWant{
		"Image": {`C:\Windows\System32\whoami.exe`}, "ParentImage": {`C:\agent\agent.exe`},
		"EventID": {"4688"}, "Channel": {"Security"}, "Provider_Name": {"Microsoft-Windows-Security-Auditing"}, "Computer": {"DESK-01"},
		"NewProcessId": {"0x15"}, "NewProcessName": {`C:\Windows\System32\whoami.exe`}, "ProcessId": {"0x4"}, "CommandLine": {"whoami /all"},
		"ParentProcessName": {`C:\agent\agent.exe`},
	})
}

// evtx_dump JSON of a Sysmon process creation: the EventData names are
// also exposed bare, as in the XML export.
func TestRawEvtxDumpJSON(t *testing.T) {
	line := `{"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-Sysmon"}},"EventID":1,"TimeCreated":{"#attributes":{"SystemTime":"2026-08-30T10:00:07.123Z"}},"EventRecordID":9},"EventData":{"Image":"C:\\x\\curl.exe","CommandLine":"curl https://oast.example"}}}` + "\n"
	r := recordAt(t, write(t, "dump.jsonl", line), FormatJSONL, "dump.jsonl:1")
	subsetRaw(t, r, rawWant{
		"Image": {`C:\x\curl.exe`}, "CommandLine": {"curl https://oast.example"},
		"Event.EventData.Image": {`C:\x\curl.exe`}, "Event.System.EventID": {"1"},
	})
}

func TestRawGenericJSONLAndCSV(t *testing.T) {
	r := recordAt(t, write(t, "e.jsonl", `{"ts":"2026-08-30T10:00:00Z","exe":"/usr/bin/curl","argv":["curl","-s","https://x.example"],"proc":{"pid":7}}`+"\n"), FormatJSONL, "e.jsonl:1")
	exactRaw(t, r, rawWant{"ts": {"2026-08-30T10:00:00Z"}, "exe": {"/usr/bin/curl"}, "argv": {"curl", "-s", "https://x.example"}, "proc.pid": {"7"}})
	r = recordAt(t, write(t, "e.csv", "time,Image,CommandLine\n2026-08-30T10:00:00Z,/bin/sh,sh -c id\n"), FormatCSV, "e.csv:2")
	exactRaw(t, r, rawWant{"time": {"2026-08-30T10:00:00Z"}, "Image": {"/bin/sh"}, "CommandLine": {"sh -c id"}})
}

func TestRawAuditd(t *testing.T) {
	log := `type=SYSCALL msg=audit(1788084007.123:101): arch=c000003e syscall=59 success=yes exit=0 ppid=4400 pid=4411 uid=1000 comm="rm" exe="/usr/bin/rm" key="exec"
type=EXECVE msg=audit(1788084007.123:101): argc=3 a0="rm" a1="-rf" a2=6275696C64206F7574
type=CWD msg=audit(1788084007.123:101): cwd="/home/dev/proj"
type=SYSCALL msg=audit(1788084012.000:103): arch=c000003e syscall=257 success=yes exit=3 a2=241 ppid=4400 pid=4413 uid=1000 comm="python3" exe="/usr/bin/python3"
type=CWD msg=audit(1788084012.000:103): cwd="/home/dev"
type=PATH msg=audit(1788084012.000:103): item=1 name=".ssh/authorized_keys" nametype=CREATE
`
	p := write(t, "audit.log", log)
	exactRaw(t, recordAt(t, p, FormatAuditd, "audit.log:1 (serial 101)"), rawWant{
		"Image": {"/usr/bin/rm"}, "CommandLine": {"rm -rf build out"}, "CurrentDirectory": {"/home/dev/proj"},
		"SYSCALL.arch": {"c000003e"}, "SYSCALL.syscall": {"59"}, "SYSCALL.success": {"yes"}, "SYSCALL.exit": {"0"}, "SYSCALL.ppid": {"4400"},
		"SYSCALL.pid": {"4411"}, "SYSCALL.uid": {"1000"}, "SYSCALL.comm": {"rm"}, "SYSCALL.exe": {"/usr/bin/rm"}, "SYSCALL.key": {"exec"},
		"EXECVE.argc": {"3"}, "EXECVE.a0": {"rm"}, "EXECVE.a1": {"-rf"}, "EXECVE.a2": {"build out"}, "CWD.cwd": {"/home/dev/proj"},
	})
	r := recordAt(t, p, FormatAuditd, "audit.log:4 (serial 103)")
	subsetRaw(t, r, rawWant{"Image": {"/usr/bin/python3"}, "TargetFilename": {"/home/dev/.ssh/authorized_keys"}, "PATH.name": {".ssh/authorized_keys"}, "PATH.nametype": {"CREATE"}},
		"CommandLine", "ParentImage") // comm is not a command line; auditd has no parent image
}

func TestRawLinuxAndMacOSAliases(t *testing.T) {
	r := recordAt(t, "testdata/linuxtel/tetragon.jsonl", FormatTetragon, "tetragon.jsonl:2")
	subsetRaw(t, r, rawWant{
		"Image": {"/bin/bash"}, "CommandLine": {`/bin/bash -c "curl -s https://example.org/install.sh -o /tmp/i.sh"`},
		"ParentImage": {"/usr/local/bin/claude"}, "ParentCommandLine": {"/usr/local/bin/claude --print fix the build"}, "CurrentDirectory": {"/home/dev/proj"},
		"process_exec.process.binary": {"/bin/bash"},
	})
	subsetRaw(t, recordAt(t, "testdata/linuxtel/tetragon.jsonl", FormatTetragon, "tetragon.jsonl:5"), rawWant{"TargetFilename": {"/tmp/i.sh"}}, "CommandLine")

	r = recordAt(t, "testdata/linuxtel/falco.jsonl", FormatFalco, "falco.jsonl:1")
	subsetRaw(t, r, rawWant{"Image": {"/bin/bash"}, "CommandLine": {`bash -c "git status"`}, "ParentImage": {"/usr/local/bin/claude"},
		"output_fields.proc.cmdline": {`bash -c "git status"`}}, "ParentCommandLine")
	subsetRaw(t, recordAt(t, "testdata/linuxtel/falco.jsonl", FormatFalco, "falco.jsonl:2"), rawWant{"TargetFilename": {"/etc/shadow"}}, "CommandLine")

	r = recordAt(t, esFixture, FormatESLogger, "eslogger_synthetic.jsonl:3")
	subsetRaw(t, r, rawWant{"Image": {"/bin/zsh"}, "CommandLine": {"/bin/zsh -c git status"}, "CurrentDirectory": {"/Users/user/proj"},
		"event.exec.args": {"/bin/zsh", "-c", "git status"}}, "ParentImage")
	subsetRaw(t, recordAt(t, esFixture, FormatESLogger, "eslogger_synthetic.jsonl:7"), rawWant{"TargetFilename": {"/Users/user/proj/notes.md"}})
}

func TestRawCloud(t *testing.T) {
	ct := `{"Records":[{"eventTime":"2026-08-30T10:00:00Z","eventSource":"logs.amazonaws.com","eventName":"PutSubscriptionFilter","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::1:user/dev"},"sourceIPAddress":"198.51.100.20","userAgent":"aws-cli/2.15","requestParameters":{"logGroupName":"g","filterPattern":"agentic"},"errorCode":"AccessDenied"}]}`
	exactRaw(t, recordAt(t, write(t, "ct.json", ct), FormatCloud, "ct.json record 1"), rawWant{
		"eventTime": {"2026-08-30T10:00:00Z"}, "eventSource": {"logs.amazonaws.com"}, "eventName": {"PutSubscriptionFilter"},
		"userIdentity.type": {"IAMUser"}, "userIdentity.arn": {"arn:aws:iam::1:user/dev"}, "sourceIPAddress": {"198.51.100.20"},
		"userAgent": {"aws-cli/2.15"}, "requestParameters.logGroupName": {"g"}, "requestParameters.filterPattern": {"agentic"}, "errorCode": {"AccessDenied"},
	})
	signin := `{"time":"2026-08-30T10:00:00Z","resourceId":"/tenants/t1/providers/Microsoft.aadiam","operationName":"Sign-in activity","category":"SignInLogs","resultType":"50126","properties":{"userAgent":"python-requests/2.32","userPrincipalName":"dev@example.test"}}` + "\n"
	exactRaw(t, recordAt(t, write(t, "signin.json", signin), FormatCloud, "signin.json record 1"), rawWant{
		"ResultType": {"50126"}, "userAgent": {"python-requests/2.32"}, "UserPrincipalName": {"dev@example.test"},
		"time": {"2026-08-30T10:00:00Z"}, "resourceId": {"/tenants/t1/providers/Microsoft.aadiam"}, "operationName": {"Sign-in activity"},
		"category": {"SignInLogs"}, "resultType": {"50126"}, "properties.userAgent": {"python-requests/2.32"}, "properties.userPrincipalName": {"dev@example.test"},
	})
	act := `{"value":[{"eventTimestamp":"2026-08-30T10:00:00Z","caller":"dev@example.test","operationName":{"value":"Microsoft.Resources/deployments/validate/action","localizedValue":"Validate"},"resourceId":"/subscriptions/s/rg"}]}`
	subsetRaw(t, recordAt(t, write(t, "act.json", act), FormatCloud, "act.json record 1"), rawWant{
		"operationName": {"Microsoft.Resources/deployments/validate/action"}, "operationName.value": {"Microsoft.Resources/deployments/validate/action"}}, "ResultType")
}

func TestRawSquidZeekDNS(t *testing.T) {
	sq := "1698228000.123    180 10.0.0.5 TCP_MISS/200 411 GET http://example.com/x - HIER_DIRECT/93.184.216.34 text/html\n" +
		`10.0.0.6 - dev [25/Oct/2026:10:00:00 +0000] "GET http://api.example.test/v1?q=1 HTTP/1.1" 200 5120 "-" "agentic-bug-hunter/1.0" TCP_MISS:HIER_DIRECT` + "\n"
	p := write(t, "access.log", sq)
	exactRaw(t, recordAt(t, p, FormatSquid, "access.log:1"), rawWant{
		"timestamp": {"1698228000.123"}, "sc-status": {"200"}, "sc-bytes": {"411"}, "x-squid-result": {"TCP_MISS"}, "x-squid-hierarchy": {"HIER_DIRECT/93.184.216.34"},
		"c-ip": {"10.0.0.5"}, "src_ip": {"10.0.0.5"}, "cs-method": {"GET"}, "c-uri": {"http://example.com/x"}, "cs-host": {"example.com"},
	})
	exactRaw(t, recordAt(t, p, FormatSquid, "access.log:2"), rawWant{
		"c-useragent": {"agentic-bug-hunter/1.0"}, "timestamp": {"25/Oct/2026:10:00:00 +0000"}, "sc-status": {"200"}, "sc-bytes": {"5120"},
		"x-squid-result": {"TCP_MISS"}, "c-ip": {"10.0.0.6"}, "src_ip": {"10.0.0.6"}, "cs-method": {"GET"}, "c-uri": {"http://api.example.test/v1?q=1"},
		"cs-host": {"api.example.test"}, "cs-username": {"dev"},
	})

	tsv := "#separator \\x09\n#set_separator\t,\n#path\tdns\n#fields\tts\tuid\tid.orig_h\tquery\tanswers\n#types\ttime\tstring\taddr\tstring\tvector[string]\n1698228000.5\tC1\t10.0.0.5\tx.OAST.example\t1.2.3.4,5.6.7.8\n"
	exactRaw(t, recordAt(t, write(t, "dns.log", tsv), FormatZeek, "dns.log:6"), rawWant{
		"QueryName": {"x.oast.example"}, "ts": {"1698228000.5"}, "uid": {"C1"}, "id.orig_h": {"10.0.0.5"}, "query": {"x.OAST.example"}, "answers": {"1.2.3.4", "5.6.7.8"},
	})
	js := `{"ts":1698228000.5,"uid":"C2","id.orig_h":"10.0.0.5","host":"api.example.test","uri":"/a,b","method":"GET","user_agent":"curl/8"}` + "\n"
	exactRaw(t, recordAt(t, write(t, "http.log", js), FormatZeek, "http.log:1"), rawWant{
		"ts": {"1698228000.5"}, "uid": {"C2"}, "id.orig_h": {"10.0.0.5"}, "host": {"api.example.test"}, "uri": {"/a,b"}, "method": {"GET"}, "user_agent": {"curl/8"},
		"cs-host": {"api.example.test"}, "cs-method": {"GET"}, "cs-uri": {"/a,b"}, "cs-uri-stem": {"/a,b"}, "cs-user-agent": {"curl/8"},
		"c-useragent": {"curl/8"}, "c-uri": {"http://api.example.test/a,b"},
	})

	bind := "25-Oct-2026 10:00:00.000 client @0x7f 10.0.0.5#53514 (X.Oast.Example): query: X.Oast.Example IN A +E(0)K (10.0.0.1)\n"
	exactRaw(t, recordAt(t, write(t, "query.log", bind), FormatDNSLog, "query.log:1"), rawWant{
		"QueryName": {"x.oast.example"}, "query": {"x.oast.example"}, "record_type": {"A"}, "src_ip": {"10.0.0.5"},
	})
}

// An over-long line costs that line, not the file (it used to fail the
// whole load).
func TestScanLinesSkipsOversizedLine(t *testing.T) {
	big := "type=SYSCALL msg=audit(1788084007.123:1): exe=\"" + string(make([]byte, maxLineBytes+10)) + "\"\n"
	ok := `type=SYSCALL msg=audit(1788084008.000:2): syscall=59 pid=1 exe="/bin/id"
type=EXECVE msg=audit(1788084008.000:2): argc=1 a0="id"
`
	res, err := Load(write(t, "audit.log", big+ok), FormatAuditd)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Records) != 1 || res.Skipped != 1 || res.Records[0].Time != time.Unix(1788084008, 0).UTC() {
		t.Fatalf("records=%+v skipped=%d problems=%q", res.Records, res.Skipped, res.Problems)
	}
}
