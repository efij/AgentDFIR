package rulepack

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/mitre"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

func signin(t time.Time, ip, ua, user, result string) endpoint.Record {
	return rec(endpoint.Record{Time: t, Kind: "cloud", Provider: "azure", Source: "azure-activity"},
		"category", "SignInLogs", "ResultType", result, "IPAddress", ip, "userAgent", ua, "UserPrincipalName", user)
}

// behaviors/sentinel/hunting/05-password-spray-at-a-fixed-rhythm.kql has no
// upstream fixture; the cases follow its :20 thresholds.
func TestStatSpray(t *testing.T) {
	var recs []endpoint.Record
	for k := 0; k < 240; k++ {
		at := statT0.Add(time.Duration(k) * 1500 * time.Millisecond)
		recs = append(recs, signin(at, "203.0.113.9", "python-requests/2.31", fmt.Sprintf("u%d@example.test", k%30), "50126"))
		recs = append(recs, signin(at, "203.0.113.10", "python-requests/2.31", fmt.Sprintf("u%d@example.test", k%10), "50126"))                       // 10 users
		recs = append(recs, signin(at.Add(time.Duration(k)*2*time.Second), "203.0.113.11", "curl/8", fmt.Sprintf("u%d@example.test", k%30), "50126")) // gaps 3.5 s
		recs = append(recs, signin(at, "203.0.113.12", "python-requests/2.31", fmt.Sprintf("u%d@example.test", k%30), "0"))                           // successes
	}
	for k := 0; k < 150; k++ { // 150 attempts
		recs = append(recs, signin(statT0.Add(time.Duration(k)*time.Second), "203.0.113.13", "x", fmt.Sprintf("u%d", k), "50126"))
	}
	hits, _, _ := runStats(recs)
	if got := hits["TD_AZURE_SPRAY_FAST"]; len(got) != 1 || !hitFor(got, "203.0.113.9") {
		t.Fatalf("spray hits %+v", got)
	}
}

// datetime_diff('second', b, a) counts second boundaries crossed: 0.9 s to
// 1.1 s past a whole second is 1, and 0.1 s to 0.9 s is 0.
func TestStatSprayGapIsDatetimeDiff(t *testing.T) {
	base := statT0.Add(10 * time.Second)
	s := observe([]endpoint.Record{
		signin(base.Add(900*time.Millisecond), "203.0.113.9", "a", "u1", "50126"),
		signin(base.Add(1100*time.Millisecond), "203.0.113.9", "a", "u2", "50126"),
		signin(base.Add(1900*time.Millisecond), "203.0.113.9", "a", "u3", "50126"),
	})
	p := s.keys["TD_AZURE_SPRAY_FAST\x00203.0.113.9\x00a"].Value.(*statEntry).state.(*sprayState)
	if !slices.Equal(p.gaps, []float64{1, 0}) {
		t.Fatalf("gaps %v, want [1 0]", p.gaps)
	}
}

func TestStatSprayBounded(t *testing.T) {
	var recs []endpoint.Record
	for k := 0; k < 3000; k++ {
		recs = append(recs, signin(statT0.Add(time.Duration(k)*time.Second), "203.0.113.9", "a", fmt.Sprintf("u%d", k), "50126"))
	}
	hits, _, s := runStats(recs)
	if len(hits["TD_AZURE_SPRAY_FAST"]) != 1 || s.values > sprayMaxGaps+smallSetMax {
		t.Fatalf("hits %+v values %d", hits, s.values)
	}
}

// The first-seen hunts with a 30 and a 90 day lookback (see
// TestStatFirstSeenNeedsLookback for the rule).
func TestStatAzureFirstSeenNeedsLookback(t *testing.T) {
	day := 24 * time.Hour
	sp := func(at time.Time, res string) endpoint.Record {
		return rec(endpoint.Record{Time: at, Kind: "cloud", Provider: "azure", Source: "azure-activity"}, "category", "ServicePrincipalSignInLogs", "ResultType", "0",
			"properties.servicePrincipalId", "sp-1", "properties.servicePrincipalName", "deployer", "properties.resourceDisplayName", res)
	}
	app := func(at time.Time, addr string) endpoint.Record {
		return rec(endpoint.Record{Time: at, Kind: "cloud", Provider: "azure", Source: "azure-activity", Resource: "/SUBSCRIPTIONS/S/RESOURCEGROUPS/R/PROVIDERS/MICROSOFT.WEB/SITES/APP1"},
			"category", "AppServiceAuditLogs", "properties.UserAddress", addr, "properties.Protocol", "FTP", "properties.User", "$app1")
	}
	spBurst := func(at time.Time) []endpoint.Record {
		return []endpoint.Record{sp(at, "Microsoft Graph"), sp(at.Add(time.Minute), "Azure Key Vault"), sp(at.Add(2*time.Minute), "Azure Storage")}
	}
	for _, c := range []struct {
		name, id string
		recs     []endpoint.Record
		fire     bool
		note     string
	}{
		{"sp, 20 days", "TD_AZURE_SP_NEW_RESOURCES", append([]endpoint.Record{sp(statT0, "Microsoft Graph")}, spBurst(statT0.Add(20*day))...), false,
			"TD_AZURE_SP_NEW_RESOURCES: 1 event(s) in the first 30 days of evidence were not judged (the hunt needs 30 days before an event)"},
		{"sp, 31 days", "TD_AZURE_SP_NEW_RESOURCES", append([]endpoint.Record{sp(statT0, "Microsoft Graph")}, spBurst(statT0.Add(31*day))...), true, ""},
		{"sp, 31 days, burst 10 days before", "TD_AZURE_SP_NEW_RESOURCES", append(append([]endpoint.Record{sp(statT0, "Microsoft Graph")}, spBurst(statT0.Add(21*day))...), spBurst(statT0.Add(31*day))...), false, ""},
		{"sp, two resources", "TD_AZURE_SP_NEW_RESOURCES", append([]endpoint.Record{sp(statT0, "Microsoft Graph")}, spBurst(statT0.Add(31 * day))[:2]...), false, ""},
		{"app service, 30 days", "TD_APPSERVICE_PUBLISH_NEW_ADDRESS", []endpoint.Record{app(statT0, "203.0.113.1"), app(statT0.Add(30*day), "203.0.113.2")}, false,
			"TD_APPSERVICE_PUBLISH_NEW_ADDRESS: 2 event(s) in the first 90 days of evidence were not judged (the hunt needs 90 days before an event)"},
		{"app service, 91 days", "TD_APPSERVICE_PUBLISH_NEW_ADDRESS", []endpoint.Record{app(statT0, "203.0.113.1"), app(statT0.Add(91*day), "203.0.113.2")}, true, ""},
		{"app service, known address", "TD_APPSERVICE_PUBLISH_NEW_ADDRESS", []endpoint.Record{app(statT0, "203.0.113.1"), app(statT0.Add(50*day), "203.0.113.2"), app(statT0.Add(91*day), "203.0.113.2")}, false, ""},
	} {
		hits, notes, _ := runStats(c.recs)
		if got := len(hits[c.id]) > 0; got != c.fire {
			t.Errorf("%s: fired %v, want %v", c.name, got, c.fire)
		}
		if c.note != "" && !slices.Contains(notes, c.note) {
			t.Errorf("%s: notes %q, want %q", c.name, notes, c.note)
		}
	}
}

// A first-seen hunt never claims "new" after it dropped a key (two keys at
// most here): the site's known address, and the service principal's
// earlier burst, are evicted before the event that would look new.
func TestStatAzureNotNewAfterEviction(t *testing.T) {
	day := func(d int) time.Time { return statT0.Add(time.Duration(d) * 24 * time.Hour) }
	app := func(at time.Time, site, addr string) endpoint.Record {
		return rec(endpoint.Record{Time: at, Kind: "cloud", Provider: "azure", Resource: site}, "category", "AppServiceAuditLogs", "properties.UserAddress", addr)
	}
	sp := func(at time.Time, id, res string) endpoint.Record {
		return rec(endpoint.Record{Time: at, Kind: "cloud", Provider: "azure"}, "category", "ServicePrincipalSignInLogs", "ResultType", "0",
			"properties.servicePrincipalId", id, "properties.resourceDisplayName", res)
	}
	for _, c := range []struct {
		name string
		h    int
		recs []endpoint.Record
	}{
		{"app service", hAppSvc, []endpoint.Record{app(day(0), "a", "203.0.113.1"), app(day(50), "a", "203.0.113.1"),
			app(day(60), "b", "203.0.113.2"), app(day(61), "c", "203.0.113.3"), app(day(100), "a", "203.0.113.1")}},
		{"service principal", hSPNew, []endpoint.Record{sp(day(0), "sp-0", "Graph"),
			sp(day(31), "sp-1", "Graph"), sp(day(31).Add(time.Minute), "sp-1", "Key Vault"), sp(day(31).Add(2*time.Minute), "sp-1", "Storage"),
			sp(day(32), "sp-2", "Graph"), sp(day(33), "sp-3", "Graph"),
			sp(day(40), "sp-1", "Graph"), sp(day(40).Add(time.Minute), "sp-1", "Key Vault"), sp(day(40).Add(2*time.Minute), "sp-1", "Storage")}},
	} {
		s := NewStats(2, nil)
		for _, r := range c.recs {
			s.Observe(r)
		}
		hits, _ := s.Finish()
		if s.evicted[c.h] == 0 || len(hits) != 0 {
			t.Errorf("%s: evicted %d hits %+v", c.name, s.evicted[c.h], hits)
		}
	}
}

func TestStatFirstSeenBounded(t *testing.T) {
	var recs []endpoint.Record
	for i := 0; i < addrSetMax+10; i++ {
		recs = append(recs, rec(endpoint.Record{Time: statT0.Add(time.Duration(i) * time.Second), Kind: "cloud", Provider: "azure", Resource: "site"},
			"category", "AppServiceAuditLogs", "properties.UserAddress", fmt.Sprintf("a%d", i)))
	}
	_, _, s := runStats(recs)
	if s.trunc[hAppSvc] != 10 || s.values != addrSetMax {
		t.Fatalf("trunc %d values %d", s.trunc[hAppSvc], s.values)
	}
}

// behaviors/sentinel/analytics/three-attack-tactics-on-one-entity-in-15-minutes.yaml
// with the cases of tests/kql/fixtures/behaviors/analytics/three-attack-tactics-on-one-entity-in-15-minutes.jsonl
// transcribed: an alert becomes a finding whose one ATT&CK technique has
// the alert's tactic (an AgentDFIR finding has one technique, so
// "InitialAccess, Execution" is T1190, initial access only). Not
// transcribed: the hourly summary (a finding is one point in time) and
// "already reported" (Sentinel's run schedule).
func TestStatMultiTactic(t *testing.T) {
	tech := map[string]string{"InitialAccess": "T1190", "Execution": "T1059", "CredentialAccess": "T1110", "CommandAndControl": "T1572",
		"Discovery": "T1046", "Collection": "T1005", "PrivilegeEscalation, Persistence": "T1098", "": "", "Unknown": ""}
	for k, v := range tech {
		if v != "" && len(mitre.ATTACKTactics(v)) == 0 {
			t.Fatalf("%s %s has no tactic", k, v)
		}
	}
	type al struct {
		rule, tactic string
		minsAgo      int
		host, user   string
	}
	now := statT0.Add(3 * time.Hour)
	for _, c := range []struct {
		name string
		want bool
		al   []al
	}{
		{"three rules and three tactics on one host inside ten minutes", true, []al{{"A", "InitialAccess", 40, "h", ""}, {"B", "CredentialAccess", 36, "h", ""}, {"C", "CommandAndControl", 32, "h", ""}}},
		{"an account named by three rules of three tactics", true, []al{{"A", "CredentialAccess", 50, "", "u"}, {"B", "PrivilegeEscalation, Persistence", 44, "", "u"}, {"C", "Collection", 41, "", "u"}}},
		{"the same three alerts spread over two hours", false, []al{{"A", "Execution", 150, "h", ""}, {"B", "CredentialAccess", 90, "h", ""}, {"C", "CommandAndControl", 30, "h", ""}}},
		{"three rules of the same tactic", false, []al{{"A", "Discovery", 40, "h", ""}, {"B", "Discovery", 38, "h", ""}, {"C", "Discovery", 35, "h", ""}}},
		{"three tactics from two rules only", false, []al{{"A", "InitialAccess", 40, "h", ""}, {"A", "Execution", 39, "h", ""}, {"B", "CredentialAccess", 36, "h", ""}}},
		{"three rules and three tactics on three different hosts", false, []al{{"A", "Execution", 40, "h-a", ""}, {"B", "CredentialAccess", 36, "h-b", ""}, {"C", "CommandAndControl", 32, "h-c", ""}}},
		{"alerts with no tactics", false, []al{{"A", "", 40, "h", ""}, {"B", "Unknown", 36, "h", ""}, {"C", "Execution", 32, "h", ""}}},
		{"the rule's own alert does not count", false, []al{{"TD_MULTI_TACTIC_ENTITY", "Execution", 40, "h", ""}, {"B", "CredentialAccess", 36, "h", ""}, {"C", "CommandAndControl", 32, "h", ""}}},
	} {
		var fs [][2]any
		for _, a := range c.al {
			fs = append(fs, [2]any{tdFinding(a.rule, tech[a.tactic]), rec(endpoint.Record{Time: now.Add(-time.Duration(a.minsAgo) * time.Minute), Kind: "process", Source: "sysmon", Host: a.host, User: a.user})})
		}
		hits, _, _ := runStats(nil, fs...)
		if got := len(hits["TD_MULTI_TACTIC_ENTITY"]) > 0; got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// Each of the three rules must bring a tactic of its own: one rule whose
// technique spans four tactics (T1078.004) and two Execution rules give a
// matching of two, not three.
func TestStatMultiTacticNeedsOneTacticPerRule(t *testing.T) {
	at := func(m int) endpoint.Record {
		return rec(endpoint.Record{Time: statT0.Add(time.Duration(m) * time.Minute), Kind: "process", Source: "sysmon", Host: "h1"})
	}
	run := func(third string) int {
		hits, _, _ := runStats(nil, [2]any{tdFinding("A", "T1078.004"), at(1)}, [2]any{tdFinding("B", "T1059"), at(2)}, [2]any{tdFinding("C", third), at(3)})
		return len(hits["TD_MULTI_TACTIC_ENTITY"])
	}
	if n := run("T1059"); n != 0 {
		t.Fatalf("one rule supplied two of the three tactics: %d hits", n)
	}
	if n := run("T1110"); n != 1 {
		t.Fatalf("three rules with a tactic each: %d hits", n)
	}
}

// Well-known local accounts are keyed by host: root on three hosts is three
// accounts, not one.
func TestStatMultiTacticLocalAccountsPerHost(t *testing.T) {
	f := func(rule, tech, host, user string, m int) [2]any {
		return [2]any{tdFinding(rule, tech), rec(endpoint.Record{Time: statT0.Add(time.Duration(m) * time.Minute), Kind: "process", Source: "sysmon", Host: host, User: user})}
	}
	for _, user := range []string{"root", "0", `NT AUTHORITY\SYSTEM`, "Administrator", "LocalSystem"} {
		hits, _, _ := runStats(nil, f("A", "T1190", "web1", user, 1), f("B", "T1110", "web2", user, 2), f("C", "T1572", "web3", user, 3))
		if len(hits["TD_MULTI_TACTIC_ENTITY"]) != 0 {
			t.Fatalf("%s joined across hosts: %+v", user, hits["TD_MULTI_TACTIC_ENTITY"])
		}
		hits, _, _ = runStats(nil, f("A", "T1190", "web1", user, 1), f("B", "T1110", "web1", user, 2), f("C", "T1572", "web1", user, 3))
		if len(hits["TD_MULTI_TACTIC_ENTITY"]) != 2 { // the host and the host's account
			t.Fatalf("%s on one host: %+v", user, hits["TD_MULTI_TACTIC_ENTITY"])
		}
	}
	hits, _, _ := runStats(nil, f("A", "T1190", "web1", "alice", 1), f("B", "T1110", "web2", "alice", 2), f("C", "T1572", "web3", "alice", 3))
	if !hitFor(hits["TD_MULTI_TACTIC_ENTITY"], "account alice") {
		t.Fatalf("a named account is one entity across hosts: %+v", hits)
	}
}

func TestStatMultiTacticBounded(t *testing.T) {
	var fs [][2]any
	for i := 0; i < 1000; i++ {
		fs = append(fs, [2]any{schema.Finding{RuleID: fmt.Sprintf("R%d", i), MitreATTACK: "T1059"}, rec(endpoint.Record{Time: statT0.Add(time.Duration(i) * time.Second), Kind: "process", Host: "h"})})
	}
	_, _, s := runStats(nil, fs...)
	if s.values != alertsMax || s.trunc[hMulti] != 1000-alertsMax {
		t.Fatalf("values %d trunc %d", s.values, s.trunc[hMulti])
	}
}
