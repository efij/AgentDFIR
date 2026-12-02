package proof

import (
	"encoding/json"
	"math"
	"os"
	"testing"
)

// Held-out evaluation of the ledger on generated synthetic cases
// (EvalImpact in impact_eval.go).

// evaluate runs EvalImpact and fails t on an error or a broken invariant.
func evaluate(t *testing.T, from, to int64) ImpactEval {
	t.Helper()
	r, err := EvalImpact(from, to)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range r.Notes {
		t.Log(n)
	}
	for _, v := range r.Violations {
		t.Error(v)
	}
	return r
}

func TestWilson(t *testing.T) {
	lo, hi := wilson(95, 100)
	if math.Abs(lo-0.8883) > 0.001 || math.Abs(hi-0.9785) > 0.001 {
		t.Fatalf("wilson(95,100) = %.4f, %.4f", lo, hi)
	}
}

func TestImpactEvalDev(t *testing.T) {
	r := evaluate(t, 1, 20)
	if r.FalseObserved != 0 || r.FalseNoEffect != 0 || r.UnexpectedRow != 0 {
		t.Fatalf("dev split: %+v", r)
	}
}

// TestImpactEvalHeldOut runs the held-out split (seeds 1000-1199). Set
// IMPACT_EVAL_OUT to write the metrics as JSON.
func TestImpactEvalHeldOut(t *testing.T) {
	r := evaluate(t, 1000, 1199)
	if p := os.Getenv("IMPACT_EVAL_OUT"); p != "" {
		b, _ := json.MarshalIndent(r, "", "  ")
		if err := os.WriteFile(p, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if r.FalseObserved != 0 || r.FalseNoEffect != 0 || r.UnexpectedRow != 0 {
		t.Errorf("held-out: false OBSERVED %d, false NO_EFFECT %d, rows that must not exist %d", r.FalseObserved, r.FalseNoEffect, r.UnexpectedRow)
	}
	if r.Precision < 0.95 || r.Recall < 0.95 {
		t.Errorf("held-out precision %.3f [%.3f, %.3f], recall %.3f [%.3f, %.3f]", r.Precision, r.PrecisionLo, r.PrecisionHi, r.Recall, r.RecallLo, r.RecallHi)
	}
}
