package rulepack

import (
	"slices"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

func TestDerivedFields(t *testing.T) {
	rec := func(src, k, v string) endpoint.Record {
		r := endpoint.Record{Source: src}
		r.SetRaw(k, v)
		return r
	}
	cases := []struct {
		field string
		rec   endpoint.Record
		want  []string
	}{
		{"TargetDirectory", rec("auditd", "TargetFilename", "/var/www/a/1.php"), []string{"/var/www/a"}},
		{"TargetDirectory", rec("eslogger", "TargetFilename", "/x"), []string{"/"}},
		{"TargetDirectory", rec("sysmon", "TargetFilename", `C:\inetpub\wwwroot\a.aspx`), []string{`C:\inetpub\wwwroot`}},
		{"TargetDirectory", rec("sysmon", "TargetFilename", `C:\a.txt`), []string{`C:\`}},
		{"TargetDirectory", rec("sysmon", "TargetFilename", `\a.txt`), []string{`\`}},
		{"TargetDirectory", rec("export", "TargetFilename", `D:\x\y.dll`), []string{`D:\x`}},
		{"TargetDirectory", rec("auditd", "TargetFilename", `/tmp/a\b`), []string{"/tmp"}},
		{"TargetDirectory", rec("auditd", "TargetFilename", "relative"), nil},
		{"ImageDirectory", rec("auditd", "Image", "/usr/bin/curl"), []string{"/usr/bin"}},
		{"QueryParent", rec("zeek-dns", "QueryName", "a.b.Example.COM."), []string{"example.com"}},
		{"QueryParent", rec("zeek-dns", "QueryName", "example.com"), nil},
		{"QueryParent", rec("zeek-dns", "QueryName", "localhost"), nil},
		{"IpAddressPlain", rec("security", "IpAddress", "::ffff:10.0.0.9"), []string{"10.0.0.9"}},
		{"IpAddressPlain", rec("security", "IpAddress", "10.0.0.9"), []string{"10.0.0.9"}},
		{"TargetDirectory", endpoint.Record{Source: "auditd"}, nil},
		{"FileOp", endpoint.Record{Source: "auditd", FileOp: "delete"}, []string{"delete"}},
		{"FileOp", endpoint.Record{Source: "auditd"}, nil},
	}
	for _, c := range cases {
		if got := derivedFields[c.field](c.rec); !slices.Equal(got, c.want) {
			t.Errorf("%s of %v = %q, want %q", c.field, c.rec.Raw, got, c.want)
		}
	}

	// Through a rule: a missing source field gives no value and no match.
	r := procRule(t, map[string][][]FieldCond{"s": sel(fc("ImageDirectory", nil, "/tmp"))}, "s")
	if ok, _ := r.MatchRecord(proc("Image", "/tmp/x")); !ok {
		t.Error("ImageDirectory /tmp did not match /tmp/x")
	}
	if ok, _ := r.MatchRecord(proc("CommandLine", "/tmp/x")); ok {
		t.Error("matched without an Image")
	}
	// A value the record holds under the same name wins over the derived one.
	if ok, _ := r.MatchRecord(proc("Image", "/tmp/x", "ImageDirectory", "/opt")); ok {
		t.Error("derived value used although Raw holds ImageDirectory")
	}
}

// TestDerivedFieldsOnlyWhenNamed: the hot path consults a derived field
// only for a rule that names it and only when Raw lacks the field.
func TestDerivedFieldsOnlyWhenNamed(t *testing.T) {
	calls := 0
	orig := derivedFields["ImageDirectory"]
	derivedFields["ImageDirectory"] = func(r endpoint.Record) []string { calls++; return orig(r) }
	defer func() { derivedFields["ImageDirectory"] = orig }()

	plain := procRule(t, map[string][][]FieldCond{"s": sel(fc("Image", []string{"endswith"}, "/curl"))}, "s")
	named := procRule(t, map[string][][]FieldCond{"s": sel(fc("ImageDirectory", nil, "/usr/bin"))}, "s")
	plain.MatchRecord(proc("Image", "/usr/bin/curl"))
	if calls != 0 {
		t.Fatalf("rule without a derived field consulted it %d times", calls)
	}
	named.MatchRecord(proc("Image", "/usr/bin/curl", "ImageDirectory", "/usr/bin"))
	if calls != 0 {
		t.Fatalf("derived field consulted although Raw holds it (%d)", calls)
	}
	if ok, _ := named.MatchRecord(proc("Image", "/usr/bin/curl")); !ok || calls != 1 {
		t.Fatalf("derived field: match %v after %d calls, want true after 1", ok, calls)
	}
}

// TestMatchRecordDoesNotAllocate guards the hot path: evaluating every
// embedded rule on a record that matches none must not allocate. A record
// that escapes to the heap (for example through a derived-field call that
// takes it by pointer) costs one allocation per rule.
func TestMatchRecordDoesNotAllocate(t *testing.T) {
	if raceEnabled {
		t.Skip("allocation counts need a build without -race (ci.yml runs this test separately)")
	}
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	rec := endpoint.Record{Kind: "network", Source: "webaccess"}
	rec.SetRaw("cs-method", "GET")
	rec.SetRaw("cs-uri-stem", "/index.html")
	rec.SetRaw("cs-user-agent", "Mozilla/5.0")
	n := 0
	allocs := testing.AllocsPerRun(20, func() {
		for _, p := range packs {
			for _, r := range p.Rules {
				if ok, _ := r.MatchRecord(rec); ok {
					n++
				}
			}
		}
	})
	if n != 0 {
		t.Fatalf("benign record matched %d times", n)
	}
	if allocs != 0 {
		t.Fatalf("MatchRecord over the embedded packs: %v allocs per run, want 0", allocs)
	}
}
