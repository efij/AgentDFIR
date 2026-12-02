package endpoint

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestSetRawKeyCap(t *testing.T) {
	var r Record
	for i := 0; i < MaxRawKeys+3; i++ {
		r.SetRaw(fmt.Sprintf("k%d", i), "v")
	}
	if len(r.Raw) != MaxRawKeys || r.RawTruncated != 3 {
		t.Fatalf("keys=%d truncated=%d, want %d and 3", len(r.Raw), r.RawTruncated, MaxRawKeys)
	}
	// An existing key still takes values while under the byte cap.
	r.SetRaw("k0", "w")
	if got := r.Raw["k0"]; len(got) != 2 || got[1] != "w" {
		t.Fatalf("k0 = %v", got)
	}
}

func TestSetRawByteCap(t *testing.T) {
	var r Record
	big := strings.Repeat("x", MaxRawBytes/2)
	r.SetRaw("a", big)
	r.SetRaw("b", big) // "a"+big + "b"+big is two bytes over the cap
	if _, ok := r.Raw["b"]; ok || r.RawTruncated != 1 {
		t.Fatalf("raw keys=%v truncated=%d, want only a and 1 drop", len(r.Raw), r.RawTruncated)
	}
	r.SetRaw("c", "fits")
	if r.Raw["c"][0] != "fits" {
		t.Fatalf("small value after an overflow should still fit")
	}
}

func TestRawNeverSerialized(t *testing.T) {
	r := Record{Kind: "process"}
	r.SetRaw("CommandLine", "secret-arg")
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "secret-arg") || strings.Contains(string(b), "CommandLine") {
		t.Fatalf("raw leaked into JSON: %s", b)
	}
}

// pyRepr must print what Python's str() prints for the decoded element,
// the text the ThreatDefence reference runner (tests/sigma/run_tests.py,
// value_matches: str(actual)) compares. Expected strings are python3 output.
func TestPyRepr(t *testing.T) {
	for in, want := range map[string]string{
		`{"value":"true","name":"custom:isAdmin"}`:                    `{'name': 'custom:isAdmin', 'value': 'true'}`,
		`{"a":[1,2.5,true,null,"it's","q\"","x\\y\né\u0001"],"b":{}}`: `{'a': [1, 2.5, True, None, "it's", 'q"', 'x\\y\né\x01'], 'b': {}}`,
		`[1e16,1e-5,123456789012.5,0.1,-3]`:                           `[1e+16, 1e-05, 123456789012.5, 0.1, -3]`,
	} {
		var v any
		if err := json.Unmarshal([]byte(in), &v); err != nil {
			t.Fatal(err)
		}
		if got := pyRepr(v); got != want {
			t.Errorf("pyRepr(%s)\n got  %s\n want %s", in, got, want)
		}
	}
}

// An array of objects keeps its per-subkey values and also carries each
// element's Python str() under the array's own key (V2-COGNITO-ARRAY).
func TestRawArrayOfObjects(t *testing.T) {
	ct := `{"Records":[{"eventTime":"2026-08-30T10:00:00Z","eventSource":"cognito-idp.amazonaws.com","eventName":"SignUp","requestParameters":{"userAttributes":[{"name":"custom:isAdmin","value":"true"},{"name":"email","value":"a@example.test"}],"tags":["x","y"]}}]}`
	r := recordAt(t, write(t, "ct.json", ct), FormatCloud, "ct.json record 1")
	subsetRaw(t, r, rawWant{
		"requestParameters.userAttributes":       {`{'name': 'custom:isAdmin', 'value': 'true'}`, `{'name': 'email', 'value': 'a@example.test'}`},
		"requestParameters.userAttributes.name":  {"custom:isAdmin", "email"},
		"requestParameters.userAttributes.value": {"true", "a@example.test"},
		"requestParameters.tags":                 {"x", "y"},
	})
}
