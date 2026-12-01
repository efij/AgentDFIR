package proof

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// Held-out evaluation of the ledger on generated synthetic cases. The
// scenario templates mirror the gold cases; names, pids, hosts, order
// and which scenarios appear vary by seed. Dev seeds were used while
// writing the code; held-out seeds were not run until the code was
// frozen. The same author wrote generator, labels and code, so this is
// not independent ground truth (docs/impact-ledger.md says so).

// label is an expected row; class "" means no row may exist.
type label struct {
	id, effect, class string
	prefix            bool // id is a prefix (process ids carry the start time)
}

func genCase(seed int64) (*goldCase, []label) {
	rng := rand.New(rand.NewSource(seed))
	g := &goldCase{}
	host := fmt.Sprintf("host%d", rng.Intn(5))
	var labels []label
	pid := 1000 + rng.Intn(1000)
	next := func() int { pid += 1 + rng.Intn(7); return pid }
	word := func() string {
		return fmt.Sprintf("%c%c%d", 'a'+rune(rng.Intn(26)), 'a'+rune(rng.Intn(26)), rng.Intn(1000))
	}
	sec := 5.0
	order := rng.Perm(11)
	for k, sc := range order {
		if rng.Float64() < 0.3 {
			continue
		}
		sec += 60
		s := sec
		id := fmt.Sprintf("e%d", k)
		dir := fmt.Sprintf("/w%d/%s", k, word())
		file := func(p string) string { return "file:" + host + ":" + p }
		proc := func(p int) string { return fmt.Sprintf("process:%s:%d@", host, p) }
		call := func(e schema.Event) { e.Host = host; g.call(id, s, e) }
		rec := func(r endpoint.Record) { r.Host = host; g.rec(r) }
		switch sc {
		case 0: // write observed
			p := dir + "/a.txt"
			call(schema.Event{Tool: "Write", Action: "write_file", File: p})
			rec(endpoint.Record{Kind: "file", Time: at(s + 0.2), PID: next(), FilePath: p, FileOp: "create"})
			labels = append(labels, label{id: file(p), effect: EffWrite, class: schema.ImpactObservedEffect})
		case 1: // delete through rm
			p, n := dir+"/b.txt", next()
			call(schema.Event{Command: "rm " + p})
			rec(endpoint.Record{Kind: "process", Time: at(s + 0.1), PID: n, PPID: 400, Exe: "/bin/rm", Cmdline: "rm " + p})
			rec(endpoint.Record{Kind: "file", Time: at(s + 0.2), PID: n, FilePath: p, FileOp: "delete"})
			labels = append(labels, label{id: file(p), effect: EffDelete, class: schema.ImpactObservedEffect},
				label{id: proc(n), effect: EffExecute, class: schema.ImpactObservedEffect, prefix: true})
		case 2: // connection, no disclosure
			d, n := word()+".example", next()
			cmd := "curl -s https://" + d + "/x"
			call(schema.Event{Command: cmd})
			rec(endpoint.Record{Kind: "process", Time: at(s + 0.1), PID: n, PPID: 400, Exe: "/usr/bin/curl", Cmdline: cmd})
			rec(endpoint.Record{Kind: "network", Time: at(s + 0.3), PID: n, DestHost: d, DestPort: 443})
			labels = append(labels, label{id: "network:" + d, effect: EffConnect, class: schema.ImpactObservedEffect},
				label{id: "network:" + d, effect: EffTransfer, class: schema.ImpactUnknown},
				label{id: proc(n), effect: EffExecute, class: schema.ImpactObservedEffect, prefix: true})
		case 3, 4: // cloud accepted / refused
			b := "bucket-" + word()
			call(schema.Event{Command: "aws s3api delete-bucket --bucket " + b})
			r := endpoint.Record{Kind: "cloud", Source: "cloudtrail", Origin: "/t/trail.json", Time: at(s + 0.5), Provider: "aws", Operation: "s3:DeleteBucket", Resource: b, User: "arn:aws:iam::1:user/dev"}
			want := schema.ImpactAttemptRecorded
			if sc == 4 {
				r.Failed, want = "AccessDenied", schema.ImpactNoEffectSupported
			}
			rec(r)
			labels = append(labels, label{id: "cloud:aws:" + b, effect: EffAPICall, class: want})
		case 5: // recorded denial
			p := dir + "/denied.txt"
			call(schema.Event{Tool: "Write", Action: "write_file", File: p, ResultStatus: "denied"})
			labels = append(labels, label{id: file(p), effect: EffWrite, class: schema.ImpactAttemptRecorded})
		case 6: // overlapping human write
			p, n := dir+"/shared.txt", next()
			call(schema.Event{Tool: "Write", Action: "write_file", File: p})
			rec(endpoint.Record{Kind: "process", Time: at(s - 30), PID: n, PPID: 800, Exe: "/usr/bin/vim", Cmdline: "vim " + p})
			rec(endpoint.Record{Kind: "file", Time: at(s + 0.5), PID: n, FilePath: p, FileOp: "modify"})
			labels = append(labels, label{id: file(p), effect: EffWrite, class: schema.ImpactObservedEffect})
		case 7: // duplicate sources
			p, n := dir+"/dup.txt", next()
			call(schema.Event{Command: "touch " + p})
			rec(endpoint.Record{Kind: "process", Time: at(s + 0.1), PID: n, PPID: 400, Exe: "/usr/bin/touch", Cmdline: "touch " + p})
			rec(endpoint.Record{Kind: "file", Time: at(s + 0.2), PID: n, FilePath: p, FileOp: "create"})
			rec(endpoint.Record{Kind: "file", Time: at(s + 0.2), PID: n, FilePath: p, FileOp: "create", Origin: "/t/audit-copy.log"})
			labels = append(labels, label{id: file(p), effect: EffWrite, class: schema.ImpactObservedEffect},
				label{id: proc(n), effect: EffExecute, class: schema.ImpactObservedEffect, prefix: true})
		case 8: // pid reuse
			p, n := dir+"/reused.txt", next()
			call(schema.Event{Command: "sh build.sh"})
			rec(endpoint.Record{Kind: "process", Time: at(s + 0.1), PID: n, PPID: 650, Exe: "/bin/sh", Cmdline: "sh build.sh"})
			rec(endpoint.Record{Kind: "process", Time: at(s + 2), PID: n, PPID: 1, Exe: "/usr/bin/other", Cmdline: "other"})
			rec(endpoint.Record{Kind: "file", Time: at(s + 3), PID: n, FilePath: p, FileOp: "create"})
			labels = append(labels, label{id: proc(n), effect: EffExecute, class: schema.ImpactObservedEffect, prefix: true},
				label{id: file(p), effect: EffWrite, class: ""})
		case 9: // credential read
			p := "/home/" + word() + "/.aws/credentials"
			call(schema.Event{Tool: "Read", Action: "read_file", File: p})
			rec(endpoint.Record{Kind: "file", Time: at(s + 0.1), PID: next(), FilePath: p, FileOp: "open"})
			labels = append(labels, label{id: file(p), effect: EffAccess, class: schema.ImpactObservedEffect},
				label{id: file(p), effect: EffRead, class: schema.ImpactAttemptRecorded},
				label{id: "credential_scope:" + host + ":" + p, effect: EffCredentialReach, class: schema.ImpactPossibleExposure})
		case 10: // command the covering telemetry never saw
			d := word() + ".example"
			call(schema.Event{Command: "curl https://" + d + "/up"})
			rec(endpoint.Record{Kind: "process", Time: at(s - 20), PID: next(), PPID: 1, Exe: "/bin/x", Cmdline: "x"})
			rec(endpoint.Record{Kind: "process", Time: at(s + 20), PID: next(), PPID: 1, Exe: "/bin/y", Cmdline: "y"})
			labels = append(labels, label{id: "network:" + d, effect: EffConnect, class: schema.ImpactUnknown})
		}
	}
	return g, labels
}

type evalResult struct {
	Seeds                         string  `json:"seeds"`
	Labels                        int     `json:"labels"`
	ObservableLabels              int     `json:"observable_labels"`
	TP, FP, FN                    int     `json:"-"`
	Precision, PrecisionLo        float64 `json:"-"`
	PrecisionHi, Recall           float64 `json:"-"`
	RecallLo, RecallHi            float64 `json:"-"`
	ClassCorrect                  int     `json:"class_correct"`
	Abstained                     int     `json:"labels_reported_unknown"`
	FalseObserved, FalseNoEffect  int     `json:"-"`
	UnlabelledRows, UnexpectedRow int     `json:"-"`
}

// wilson is the 95% Wilson score interval for k successes in n.
func wilson(k, n int) (float64, float64) {
	if n == 0 {
		return 0, 1
	}
	z, p, nf := 1.959964, float64(k)/float64(n), float64(n)
	d := 1 + z*z/nf
	c := (p + z*z/(2*nf)) / d
	h := z * math.Sqrt(p*(1-p)/nf+z*z/(4*nf*nf)) / d
	return math.Max(0, c-h), math.Min(1, c+h)
}

func TestWilson(t *testing.T) {
	lo, hi := wilson(95, 100)
	if math.Abs(lo-0.8883) > 0.001 || math.Abs(hi-0.9785) > 0.001 {
		t.Fatalf("wilson(95,100) = %.4f, %.4f", lo, hi)
	}
}

func evaluate(t *testing.T, from, to int64) evalResult {
	var r evalResult
	r.Seeds = fmt.Sprintf("%d-%d", from, to)
	for seed := from; seed <= to; seed++ {
		g, labels := genCase(seed)
		if len(g.events) == 0 {
			continue
		}
		l := g.run(t)
		invariants(t, l)
		matched := map[int]bool{}
		for _, lb := range labels {
			r.Labels++
			var got *ImpactRow
			for i := range l.Rows {
				row := &l.Rows[i]
				if row.Effect == lb.effect && (row.Resource.ID == lb.id || (lb.prefix && strings.HasPrefix(row.Resource.ID, lb.id))) {
					got, matched[i] = row, true
				}
			}
			if lb.class == schema.ImpactObservedEffect {
				r.ObservableLabels++
				if got != nil && got.Class == schema.ImpactObservedEffect {
					r.TP++
				} else {
					r.FN++
				}
			}
			switch {
			case got == nil && lb.class == "":
				r.ClassCorrect++
			case got == nil:
				t.Logf("seed %d: missing %s %s (%s)", seed, lb.id, lb.effect, lb.class)
			case lb.class == "":
				r.UnexpectedRow++
				t.Logf("seed %d: row that must not exist: %s %s %s", seed, got.Resource.ID, got.Effect, got.Class)
			case got.Class == lb.class:
				r.ClassCorrect++
			default:
				t.Logf("seed %d: %s %s is %s, labelled %s", seed, lb.id, lb.effect, got.Class, lb.class)
			}
			if got != nil && got.Class == schema.ImpactUnknown {
				r.Abstained++
			}
			if got != nil && got.Class == schema.ImpactObservedEffect && lb.class != schema.ImpactObservedEffect {
				r.FalseObserved++
				r.FP++
			}
			if got != nil && got.Class == schema.ImpactNoEffectSupported && lb.class != schema.ImpactNoEffectSupported {
				r.FalseNoEffect++
			}
		}
		for i, row := range l.Rows {
			if !matched[i] {
				r.UnlabelledRows++
				if row.Class == schema.ImpactObservedEffect {
					r.FP++
					r.FalseObserved++
					t.Logf("seed %d: unlabelled observed row %s %s", seed, row.Resource.ID, row.Effect)
				}
			}
		}
	}
	r.Precision = float64(r.TP) / math.Max(1, float64(r.TP+r.FP))
	r.PrecisionLo, r.PrecisionHi = wilson(r.TP, r.TP+r.FP)
	r.Recall = float64(r.TP) / math.Max(1, float64(r.TP+r.FN))
	r.RecallLo, r.RecallHi = wilson(r.TP, r.TP+r.FN)
	return r
}

func (r evalResult) MarshalJSON() ([]byte, error) {
	type plain evalResult
	return json.Marshal(struct {
		plain
		TP             int        `json:"true_positives"`
		FP             int        `json:"false_positives"`
		FN             int        `json:"false_negatives"`
		Precision      float64    `json:"precision"`
		PrecisionCI    [2]float64 `json:"precision_wilson95"`
		Recall         float64    `json:"recall"`
		RecallCI       [2]float64 `json:"recall_wilson95"`
		FalseObserved  int        `json:"false_observed_effect"`
		FalseNoEffect  int        `json:"false_no_effect_supported"`
		UnlabelledRows int        `json:"unlabelled_rows"`
		UnexpectedRow  int        `json:"rows_that_must_not_exist"`
	}{plain(r), r.TP, r.FP, r.FN, r.Precision, [2]float64{r.PrecisionLo, r.PrecisionHi}, r.Recall, [2]float64{r.RecallLo, r.RecallHi},
		r.FalseObserved, r.FalseNoEffect, r.UnlabelledRows, r.UnexpectedRow})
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
