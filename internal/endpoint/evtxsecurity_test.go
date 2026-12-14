package endpoint

import (
	"strings"
	"testing"
	"time"

	w "github.com/efij/AgentDFIR/v5/internal/endpoint/evtx/evtxtest"
)

// Security 4624, 4662, 4663, 4768, 4769 and 4771. Field layouts follow the
// Security-Auditing manifest; the 4663 values are transcribed from the
// decoy test builder win_4663 in ThreatDefence decoys/tests/siem_events.py
// (093444b), read as data.

func loadSecurity(t *testing.T, evs ...w.Event) *LoadResult {
	t.Helper()
	res, err := Load(writeBytes(t, "Security.evtx", w.Build(w.Events(evs), w.Options{})), FormatAuto)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func sec4624(rec uint64, at time.Time, logonType uint32, ip string) w.Event {
	return host.Security(rec, 4624, at,
		w.F("SubjectUserSid", w.SID("S-1-5-18")), w.F("SubjectUserName", w.String("DC01$")), w.F("SubjectDomainName", w.String("CORP")), w.F("SubjectLogonId", w.Hex64(0x3e7)),
		w.F("TargetUserSid", w.SID("S-1-5-21-1-2-3-1104")), w.F("TargetUserName", w.String("svc_backup")), w.F("TargetDomainName", w.String("CORP")), w.F("TargetLogonId", w.Hex64(0x8d2f1)),
		w.F("LogonType", w.Uint32(logonType)), w.F("LogonProcessName", w.String("NtLmSsp ")), w.F("AuthenticationPackageName", w.String("NTLM")),
		w.F("WorkstationName", w.String("WS-7")), w.F("LogonGuid", w.GUID("{00000000-0000-0000-0000-000000000000}")), w.F("TransmittedServices", w.String("-")),
		w.F("LmPackageName", w.String("NTLM V2")), w.F("KeyLength", w.Uint32(128)), w.F("ProcessId", w.Hex64(0)), w.F("ProcessName", w.String("-")),
		w.F("IpAddress", w.String(ip)), w.F("IpPort", w.String("49812")))
}

func sec4663(rec uint64, at time.Time, objectType, path, process string, mask uint32) w.Event {
	return host.Security(rec, 4663, at,
		w.F("SubjectUserSid", w.SID("S-1-5-21-1004336348-1177238915-682003330-1105")), w.F("SubjectUserName", w.String("svc-billing")),
		w.F("SubjectDomainName", w.String("CONTOSO")), w.F("SubjectLogonId", w.Hex64(0x5e2b1f)), w.F("ObjectServer", w.String("Security")),
		w.F("ObjectType", w.String(objectType)), w.F("ObjectName", w.String(path)), w.F("HandleId", w.Hex64(0x1a4)),
		w.F("AccessList", w.String("%%4416")), w.F("AccessMask", w.Hex32(mask)), w.F("ProcessId", w.Hex64(0x1f40)),
		w.F("ProcessName", w.String(process)), w.F("ResourceAttributes", w.String("S:AI")))
}

func byOp(res *LoadResult, op string) []Record {
	var out []Record
	for _, r := range res.Records {
		if r.Operation == op || r.FileOp == op {
			out = append(out, r)
		}
	}
	return out
}

func rawIsOne(t *testing.T, r Record, key, want string) {
	t.Helper()
	if got := r.Raw[key]; len(got) != 1 || got[0] != want {
		t.Errorf("Raw[%s] = %q, want %q (%s)", key, got, want, r.Ref)
	}
}

func TestSecurity4624OnlyNetworkLogons(t *testing.T) {
	res := loadSecurity(t, sec4624(1, at0, 2, "-"), sec4624(2, at0.Add(time.Second), 3, "10.0.0.9"), sec4624(3, at0.Add(2*time.Second), 10, "10.0.0.10"))
	logons := byOp(res, "logon")
	if len(res.Records) != 2 || len(logons) != 2 {
		t.Fatalf("records %+v", res.Records)
	}
	r := logons[0]
	if r.Kind != KindAuth || r.Source != "security" || r.User != `CORP\svc_backup` || r.SubjectUser != `CORP\DC01$` || r.LogonType != "3" || r.SourceIP != "10.0.0.9" ||
		!strings.HasPrefix(r.Ref, "security:4624 (record 2") {
		t.Fatalf("type 3: %+v", r)
	}
	rawIsOne(t, r, "TargetUserName", "svc_backup")
	rawIsOne(t, r, "IpAddress", "10.0.0.9")
	rawIsOne(t, r, "AuthenticationPackageName", "NTLM")
	rawIsOne(t, r, "LogonType", "3")
	if logons[1].LogonType != "10" {
		t.Fatalf("type 10: %+v", logons[1])
	}
	// The interactive logon is left unmapped, exactly as before.
	if !strings.Contains(strings.Join(res.Problems, "\n"), "1 event(s) of 1 unused provider/event id(s) not mapped (most common: Microsoft-Windows-Security-Auditing 4624") {
		t.Fatalf("type 2 must stay unmapped: %v", res.Problems)
	}
}

func TestSecurity4624Bounded(t *testing.T) {
	old := maxContextPerKind
	maxContextPerKind = 2
	defer func() { maxContextPerKind = old }()
	var evs []w.Event
	for i := 0; i < 5; i++ {
		evs = append(evs, sec4624(uint64(i+1), at0.Add(time.Duration(i)*time.Second), 3, "10.0.0.9"))
	}
	res := loadSecurity(t, evs...)
	if len(res.Records) != 2 || res.ContextDropped["auth/logon"] != 3 || res.ContextDropped["auth"] != 0 ||
		!strings.Contains(strings.Join(res.Problems, "\n"), "more than 2 auth/logon record(s) in one file") {
		t.Fatalf("records=%d dropped=%v problems=%v", len(res.Records), res.ContextDropped, res.Problems)
	}
	// The health report names the record kind, so auth coverage reads as partial.
	var found bool
	for _, d := range res.Health.Drops {
		if d.Signal == "context-bound" {
			found = len(d.Kinds) == 1 && d.Kinds[0] == KindAuth && d.Count == 3 && strings.Contains(d.Detail, "auth/logon")
		}
	}
	if !found {
		t.Fatalf("health drops %+v", res.Health.Drops)
	}
}

// A busy domain controller logs far more 4624 than 4625: the logons have
// their own bucket and cannot push out the failures the v5 rules read.
func TestSecurity4624DoesNotCrowdOut4625(t *testing.T) {
	old := maxContextPerKind
	maxContextPerKind = 100
	defer func() { maxContextPerKind = old }()
	var evs []w.Event
	for i := 0; i < 150; i++ {
		evs = append(evs, sec4624(uint64(i+1), at0.Add(time.Duration(i)*time.Millisecond), 3, "10.0.0.9"))
	}
	for i := 0; i < 10; i++ {
		evs = append(evs, host.Security4625(uint64(200+i), at0.Add(time.Second), "admin", "CORP", 3, "10.0.0.9", "ATTACKER", 0, "-"))
	}
	res := loadSecurity(t, evs...)
	if n := len(byOp(res, "logon-failed")); n != 10 || res.ContextDropped["auth"] != 0 || res.ContextDropped["auth/logon"] != 50 || len(byOp(res, "logon")) != 100 {
		t.Fatalf("4625 kept %d, dropped %v", n, res.ContextDropped)
	}
}

func TestSecurityKerberosEvents(t *testing.T) {
	zero := w.F("TargetSid", w.SID("S-1-5-21-1-2-3-1104"))
	res := loadSecurity(t,
		host.Security(1, 4768, at0, w.F("TargetUserName", w.String("alice")), w.F("TargetDomainName", w.String("CORP.EXAMPLE")), zero,
			w.F("ServiceName", w.String("krbtgt")), w.F("ServiceSid", w.SID("S-1-5-21-1-2-3-502")), w.F("TicketOptions", w.Hex32(0x40810010)),
			w.F("Status", w.Hex32(0x6)), w.F("TicketEncryptionType", w.Hex32(0xffffffff)), w.F("PreAuthType", w.String("-")),
			w.F("IpAddress", w.String("::ffff:10.0.0.9")), w.F("IpPort", w.String("50113"))),
		host.Security(2, 4771, at0.Add(time.Second), w.F("TargetUserName", w.String("bob")), zero, w.F("ServiceName", w.String("krbtgt/CORP.EXAMPLE")),
			w.F("TicketOptions", w.Hex32(0x40810010)), w.F("Status", w.Hex32(0x18)), w.F("PreAuthType", w.String("2")),
			w.F("IpAddress", w.String("::ffff:10.0.0.9")), w.F("IpPort", w.String("50114"))),
		host.Security(3, 4769, at0.Add(2*time.Second), w.F("TargetUserName", w.String("alice@CORP.EXAMPLE")), w.F("TargetDomainName", w.String("CORP.EXAMPLE")),
			w.F("ServiceName", w.String("MSSQLSvc")), w.F("ServiceSid", w.SID("S-1-5-21-1-2-3-1301")), w.F("TicketOptions", w.Hex32(0x40810000)),
			w.F("TicketEncryptionType", w.Hex32(0x17)), w.F("IpAddress", w.String("::ffff:10.0.0.9")), w.F("IpPort", w.String("50115")),
			w.F("Status", w.Hex32(0)), w.F("LogonGuid", w.GUID("{00000000-0000-0000-0000-000000000000}")), w.F("TransmittedServices", w.String("-"))),
		host.Security(4, 4662, at0.Add(3*time.Second), w.F("SubjectUserSid", w.SID("S-1-5-21-1-2-3-1104")), w.F("SubjectUserName", w.String("alice")),
			w.F("SubjectDomainName", w.String("CORP")), w.F("SubjectLogonId", w.Hex64(0x8d2f1)), w.F("ObjectServer", w.String("DS")),
			w.F("ObjectType", w.String("%{19195a5b-6da0-11d0-afd3-00c04fd930c9}")), w.F("ObjectName", w.String("%{6a0fb5ed-2f8b-4fb8-a2e4-1f4e6b1d3c11}")),
			w.F("OperationType", w.String("Object Access")), w.F("HandleId", w.Hex64(0)), w.F("AccessList", w.String("%%7688")), w.F("AccessMask", w.Hex32(0x100)),
			w.F("Properties", w.String("%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} {19195a5b-6da0-11d0-afd3-00c04fd930c9}")),
			w.F("AdditionalInfo", w.String("-")), w.F("AdditionalInfo2", w.String(""))),
	)
	if len(res.Records) != 4 || res.Skipped != 0 {
		t.Fatalf("records %d skipped %d %v", len(res.Records), res.Skipped, res.Problems)
	}
	tgt, pre, st, ds := byOp(res, "kerberos-tgt"), byOp(res, "kerberos-preauth-failed"), byOp(res, "kerberos-service-ticket"), byOp(res, "directory-access")
	if len(tgt) != 1 || tgt[0].Kind != KindAuth || tgt[0].User != `CORP.EXAMPLE\alice` || tgt[0].Failed != "0x6" || tgt[0].Resource != "krbtgt" || tgt[0].SourceIP != "::ffff:10.0.0.9" {
		t.Fatalf("4768: %+v", tgt)
	}
	rawIsOne(t, tgt[0], "Status", "0x6")
	if len(pre) != 1 || pre[0].Failed != "0x18" || pre[0].User != "bob" {
		t.Fatalf("4771: %+v", pre)
	}
	if len(st) != 1 || st[0].Failed != "" || st[0].Resource != "MSSQLSvc" {
		t.Fatalf("4769: %+v", st)
	}
	rawIsOne(t, st[0], "TicketEncryptionType", "0x17")
	rawIsOne(t, st[0], "ServiceName", "MSSQLSvc")
	if len(ds) != 1 || ds[0].User != `CORP\alice` || ds[0].Resource != "%{6a0fb5ed-2f8b-4fb8-a2e4-1f4e6b1d3c11}" || !strings.Contains(ds[0].Details, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") {
		t.Fatalf("4662: %+v", ds)
	}
	rawIsOne(t, ds[0], "SubjectUserName", "alice")
}

func TestSecurity4663FileRead(t *testing.T) {
	const ps = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	res := loadSecurity(t,
		sec4663(1, at0, "File", `C:\INETPUB\BILLING\.ENV`, ps, 0x1),
		sec4663(2, at0, "File", `C:\inetpub\billing\web.config`, `C:\Windows\System32\inetsrv\w3wp.exe`, 0x2), // a write: not mapped
		sec4663(3, at0, "Key", `\REGISTRY\MACHINE\SOFTWARE\X`, ps, 0x1),                                       // a registry key: not mapped
	)
	if len(res.Records) != 1 {
		t.Fatalf("records %+v", res.Records)
	}
	r := res.Records[0]
	if r.Kind != "file" || r.FileOp != "read" || r.FilePath != `C:\INETPUB\BILLING\.ENV` || r.Exe != ps || r.PID != 0x1f40 || r.User != `CONTOSO\svc-billing` || r.Source != "security" {
		t.Fatalf("4663: %+v", r)
	}
	rawIsOne(t, r, "TargetFilename", `C:\INETPUB\BILLING\.ENV`)
	rawIsOne(t, r, "Image", ps)
	rawIsOne(t, r, "ObjectName", `C:\INETPUB\BILLING\.ENV`)
}
