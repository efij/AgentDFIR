package correlate

import (
	"os"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/receipt"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

const sealedID = "f9e56388ebd5d287759062a5854caf91f5bce1048843e345877b0cb4d9e9dc0f"

func wazuhAlert(ref, sha, lineage string) endpoint.Record {
	r := endpoint.Record{Time: ts("2026-10-25T10:00:00Z"), Kind: endpoint.KindExternalAlert, Source: "wazuh-alert", Ref: ref, Host: "web-01",
		AlertSHA256: sha, Lineage: lineage}
	r.SetRaw("rule.id", "5715")
	r.SetRaw("rule.level", "12")
	r.SetRaw("rule.description", "sshd: authentication success.")
	return r
}

// Review Focus 3: the same alert delivered twice is one finding; an alert
// whose source line is sealed and cited by an AgentDFIR finding is a lead
// for that finding, never a second witness; an unsealed alert says so.
func TestExternalAlertsIdempotentLeadAndUnsealed(t *testing.T) {
	line := endpoint.LineageOf("Oct 25 10:00:00 web-01 sshd[4242]: Accepted password for deploy")
	native := endpoint.Record{Time: ts("2026-10-25T10:00:00Z"), Kind: "auth", Source: "authlog", Ref: sealedID + ":1", Lineage: line}
	recs := []endpoint.Record{
		wazuhAlert("c84c:1", "aa", line), wazuhAlert("alerts.json:1", "aa", line), // same alert, sealed and from --endpoint
		wazuhAlert("alerts.json:2", "bb", endpoint.LineageOf("some other line")),
		native,
	}
	sealed := func(ref string) bool { return strings.HasPrefix(ref, "c84c:") || strings.HasPrefix(ref, sealedID+":") }
	nf := []schema.Finding{{RuleID: "SOME_NATIVE_RULE", EvidenceRefs: []string{sealedID + ":1"}}}
	out := ExternalAlerts(recs, nf, AlertContext{Sealed: sealed})
	if len(out) != 2 {
		t.Fatalf("want 2 findings (one per alert digest), got %d: %+v", len(out), out)
	}
	a, b := out[0], out[1]
	if a.RuleID != "EXTERNAL_ALERT" || a.SourceKind != "external_alert" || a.ProofGrade != schema.ProofExternalUnverified ||
		a.External == nil || a.External.Engine != "wazuh" || a.External.RuleID != "5715" || a.External.AlertSHA256 != "aa" || a.Severity != "HIGH" {
		t.Fatalf("alert finding %+v", a)
	}
	if len(a.EvidenceRefs) != 1 || a.EvidenceRefs[0] != "c84c:1" {
		t.Errorf("refs %v: the alert cites only itself", a.EvidenceRefs)
	}
	if len(a.Related) != 1 || !strings.Contains(a.Related[0], "lead for AgentDFIR finding SOME_NATIVE_RULE") || !strings.Contains(a.Related[0], "not a second witness") {
		t.Errorf("lead link %v", a.Related)
	}
	if !strings.Contains(b.Description, "not sealed in the case (external, unsealed)") || !strings.Contains(b.Description, "line it fired on is not sealed") {
		t.Errorf("unsealed label: %s", b.Description)
	}
	// Without the native finding the sealed line is named, nothing more.
	out = ExternalAlerts(recs[:1:1], nil, AlertContext{Sealed: sealed, Sources: map[string]string{line: sealedID + ":1"}})
	if len(out) != 1 || len(out[0].Related) != 1 || !strings.Contains(out[0].Related[0], "no AgentDFIR finding cites it") {
		t.Fatalf("%+v", out)
	}
}

// Review Focus 3: one event delivered twice (the log line and a copy of
// it in another export) is one record: two identical tool calls cannot
// both be corroborated by it. An alert quoting the line never corroborates.
func TestEndpointLineageCountsOnce(t *testing.T) {
	line := endpoint.LineageOf("type=EXECVE msg=audit(1:2): argc=2 a0=nmap a1=-sV")
	events := []schema.Event{tc("e1", "2026-10-25T10:00:00Z", "Bash", "nmap -sV"), tc("e2", "2026-10-25T10:00:01Z", "Bash", "nmap -sV")}
	rec := endpoint.Record{Time: ts("2026-10-25T10:00:00Z"), Kind: "process", PID: 10, Exe: "/usr/bin/nmap", Cmdline: "nmap -sV", Source: "auditd", Ref: "audit.log:1", Lineage: line, Origin: "/a/audit.log"}
	cp := rec
	cp.Ref, cp.Origin = "copy.log:7", "/b/copy.log"
	same := rec // a second record parsed from the same line stays
	same.Kind, same.Cmdline = "file", ""
	alert := endpoint.Record{Time: rec.Time, Kind: endpoint.KindExternalAlert, Cmdline: "nmap -sV", Source: "wazuh-alert", Ref: "alerts.json:1", Lineage: line, Origin: "/c/alerts.json"}
	res, _ := Endpoint(events, []endpoint.Record{rec, same, cp, alert}, EndpointOptions{})
	if res.Corroborated != 1 || res.DuplicateRecords != 1 {
		t.Fatalf("one underlying record corroborated %d tool calls (%d duplicates dropped)", res.Corroborated, res.DuplicateRecords)
	}
	if !strings.Contains(events[0].Summary, "audit.log:1") {
		t.Errorf("witness: %q", events[0].Summary)
	}
}

func TestReceiptFindings(t *testing.T) {
	data, err := os.ReadFile("../receipt/testdata/pipelock-v1/action-receipt-v1-chain.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := receipt.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	ref := func(l int) string { return sealedID + ":" + string(rune('0'+l)) }
	out := Receipts(receipt.Verify(rs, nil), ref)
	if len(out) != 1 || out[0].RuleID != "RECEIPT_REPORT" || out[0].SourceKind != "receipt" || out[0].ProofGrade != schema.ProofNone ||
		!strings.Contains(out[0].Description, receipt.Proves) || !strings.Contains(out[0].Description, "valid_unknown_issuer=") {
		t.Fatalf("clean chain: %+v", out)
	}
	// Drop the middle receipt: a chain gap is a verification failure.
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	gap, _ := receipt.Parse([]byte(lines[0] + "\n" + lines[2] + "\n"))
	out = Receipts(receipt.Verify(gap, nil), ref)
	if len(out) != 2 || out[1].RuleID != "RECEIPT_VERIFICATION_FAILED" || out[1].ProofGrade != schema.ProofNone ||
		!strings.Contains(out[1].Description, "says nothing either way about what the action did") {
		t.Fatalf("gap: %+v", out)
	}
}
