package proof

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/lineage"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// Gold synthetic cases for the impact ledger (KF03) and the held-out
// evaluation over generated ones. Each case runs the real pipeline:
// correlate.Endpoint over the events and records, the lineage graph, the
// proof report, then the ledger. The unit tests and the benchmark's kf
// suite share them.
//
// The scenario templates mirror the gold cases; names, pids, hosts, order
// and which scenarios appear vary by seed. Dev seeds were used while
// writing the code; held-out seeds were not run until the code was
// frozen. The same author wrote generator, labels and code, so this is
// not independent ground truth (docs/impact-ledger.md says so).

const goldArt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

var goldT0 = time.Date(2026, 8, 30, 10, 0, 0, 0, time.UTC)

type goldCase struct {
	events   []schema.Event
	records  []endpoint.Record
	health   []*endpoint.SourceHealth
	sealed   func(ref string) bool
	findings []schema.Finding
}

func at(s float64) time.Time { return goldT0.Add(time.Duration(s * float64(time.Second))) }

func (g *goldCase) call(id string, sec float64, e schema.Event) {
	e.EventID, e.EventType, e.Timestamp = id, schema.EventToolCall, at(sec).Format(time.RFC3339Nano)
	if e.Host == "" {
		e.Host = "h1"
	}
	e.SessionID, e.SourceArtifact, e.SourcePath, e.SourceLine = "s1", goldArt, "projects/p/s1.jsonl", len(g.events)+1
	if e.Tool == "" {
		e.Tool = "Bash"
	}
	if e.Corroboration == "" {
		e.Corroboration = schema.StateObserved
	}
	g.events = append(g.events, e)
}

func (g *goldCase) rec(r endpoint.Record) {
	if r.Host == "" {
		r.Host = "h1"
	}
	if r.Origin == "" {
		r.Origin = "/t/audit.log"
	}
	if r.Source == "" {
		r.Source = "auditd"
	}
	r.Ref = fmt.Sprintf("%s:%d", strings.TrimPrefix(r.Origin, "/t/"), len(g.records)+1)
	g.records = append(g.records, r)
}

// ledger runs the real pipeline over the case and builds its ledger.
func (g *goldCase) ledger() (*Impact, error) {
	if g.health == nil {
		seen := map[string]bool{}
		for _, r := range g.records {
			if !seen[r.Origin] {
				seen[r.Origin] = true
				g.health = append(g.health, &endpoint.SourceHealth{Origin: r.Origin, File: strings.TrimPrefix(r.Origin, "/t/"), SHA256: strings.Repeat("b", 64), Verdict: endpoint.HealthUnknown})
			}
		}
	}
	res, _ := correlate.Endpoint(g.events, g.records, correlate.EndpointOptions{Health: g.health, Sealed: g.sealed})
	gr, err := lineage.Build(lineage.Input{CaseID: "GOLD", Events: g.events, Correlation: res}, lineage.Options{})
	if err != nil {
		return nil, err
	}
	man := &casepkg.Manifest{CaseID: "GOLD", Artifacts: []casepkg.ArtifactRecord{{ArtifactID: goldArt, LogicalPath: "projects/p/s1.jsonl", Size: 10}}}
	in := Input{CaseID: "GOLD", Events: g.events, Correlation: res, Graph: gr, Manifest: man, Findings: g.findings}
	return BuildImpact(in, Build(in, Options{}), ImpactOptions{}), nil
}

// impactViolations lists what breaks the invariants that hold for every
// ledger: no OBSERVED_EFFECT without a resolvable effect reference, no
// NO_EFFECT_SUPPORTED without an affirmative record, no secret value in
// the output.
func impactViolations(l *Impact) []string {
	var out []string
	for _, r := range l.Rows {
		switch r.Class {
		case schema.ImpactObservedEffect:
			ok := false
			for _, e := range r.Evidence {
				ok = ok || (e.Role == RoleEffect && (e.Resolution == ResolveSealed || e.Resolution == ResolveExternal))
			}
			if !ok {
				out = append(out, fmt.Sprintf("OBSERVED_EFFECT without a resolvable effect record: %+v", r))
			}
			if r.Resource.Kind == ResCredentialScope {
				out = append(out, fmt.Sprintf("credential scope observed: %+v", r))
			}
		case schema.ImpactNoEffectSupported:
			if !strings.Contains(r.Rationale, "refused") {
				out = append(out, fmt.Sprintf("NO_EFFECT_SUPPORTED without an affirmative refusal: %+v", r))
			}
		}
	}
	js, _ := json.Marshal(l)
	if bytes.Contains(js, []byte("AKIAIOSFODNN7EXAMPLE")) {
		out = append(out, "secret value in the ledger")
	}
	return out
}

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

// ImpactEval is the ledger measured against the labels of generated
// synthetic cases (EvalImpact).
type ImpactEval struct {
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
	// Violations break the ledger invariants (impactViolations); Notes
	// explain each miss.
	Violations []string `json:"invariant_violations,omitempty"`
	Notes      []string `json:"-"`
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

// EvalImpact runs the generated cases of seeds from..to through the real
// pipeline and scores the ledger against their labels.
func EvalImpact(from, to int64) (ImpactEval, error) {
	var r ImpactEval
	r.Seeds = fmt.Sprintf("%d-%d", from, to)
	for seed := from; seed <= to; seed++ {
		g, labels := genCase(seed)
		if len(g.events) == 0 {
			continue
		}
		l, err := g.ledger()
		if err != nil {
			return r, fmt.Errorf("seed %d: %w", seed, err)
		}
		r.Violations = append(r.Violations, impactViolations(l)...)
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
				r.note("seed %d: missing %s %s (%s)", seed, lb.id, lb.effect, lb.class)
			case lb.class == "":
				r.UnexpectedRow++
				r.note("seed %d: row that must not exist: %s %s %s", seed, got.Resource.ID, got.Effect, got.Class)
			case got.Class == lb.class:
				r.ClassCorrect++
			default:
				r.note("seed %d: %s %s is %s, labelled %s", seed, lb.id, lb.effect, got.Class, lb.class)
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
					r.note("seed %d: unlabelled observed row %s %s", seed, row.Resource.ID, row.Effect)
				}
			}
		}
	}
	r.Precision = float64(r.TP) / math.Max(1, float64(r.TP+r.FP))
	r.PrecisionLo, r.PrecisionHi = wilson(r.TP, r.TP+r.FP)
	r.Recall = float64(r.TP) / math.Max(1, float64(r.TP+r.FN))
	r.RecallLo, r.RecallHi = wilson(r.TP, r.TP+r.FN)
	return r, nil
}

func (r *ImpactEval) note(format string, a ...any) {
	r.Notes = append(r.Notes, fmt.Sprintf(format, a...))
}

func (r ImpactEval) MarshalJSON() ([]byte, error) {
	type plain ImpactEval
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
