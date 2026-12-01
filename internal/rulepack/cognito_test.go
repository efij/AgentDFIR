package rulepack

import (
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// V2-COGNITO-ARRAY: the ThreatDefence rule matches userAttributes, a list
// of {name, value} objects, with contains; record 1 sets custom:isAdmin,
// record 2 (the near miss) sets only other attributes.
func TestCognitoSignUpUserAttributes(t *testing.T) {
	var rule Rule
	for _, r := range loadTDPack(t).Rules {
		if r.ID == "TD_AWS_COGNITO_SIGNUP_ARTEX_ARTIFACTS" {
			rule = r
		}
	}
	if rule.ID == "" {
		t.Fatal("rule not in pack")
	}
	res, err := endpoint.Load("testdata/cloudtrail-cognito-signup.json", endpoint.FormatCloud)
	if err != nil || len(res.Records) != 2 {
		t.Fatalf("load: %v %d records %v", err, len(res.Records), res.Problems)
	}
	for i, want := range []bool{true, false} {
		if got, _ := rule.MatchRecord(res.Records[i]); got != want {
			t.Errorf("record %d: match %v, want %v (Raw %q)", i+1, got, want, res.Records[i].Raw)
		}
	}
}
