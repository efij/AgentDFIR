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
