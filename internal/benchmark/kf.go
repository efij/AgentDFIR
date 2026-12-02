package benchmark

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/analysis"
	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/export"
	"github.com/efij/AgentDFIR/v5/internal/journal"
	"github.com/efij/AgentDFIR/v5/internal/proof"
	"github.com/efij/AgentDFIR/v5/internal/recorder"
	"github.com/efij/AgentDFIR/v5/internal/redact"
	"github.com/efij/AgentDFIR/v5/internal/report"
	"github.com/efij/AgentDFIR/v5/internal/seal"
	"github.com/efij/AgentDFIR/v5/internal/simulate"
)

// The kf suite: the three incident features of v5.5, each on synthetic
// input through its real code. AutoFreeze: retention racing an incident
// hold never deletes a held segment. Proof capsule: every mutation class
// is caught by the Go verifier (and the Python one when it is asked
// for). Impact ledger: the generated held-out cases.

const kfName = "kf"

// kfFalseComplete names where the never-false-complete property is
// gated: building the frozen case needs the monitor command, which this
// package cannot run.
const kfFalseComplete = "false-complete on loss (budget, vanished, truncated segment, disk reserve, unwritable directory, crash mid-copy) is gated by TestFreezeBuildNeverClaimsCompleteOnLoss and TestGateFreezeCrashMidCopy in internal/cli, not run here"

func kfSuite(r *Report, o Options, work string) {
	add := func(c Check, ok bool) {
		r.record(kfName, &c, ok)
		r.V55.KF = append(r.V55.KF, c)
	}
	var parts []string
	parts = append(parts, kfAutoFreeze(filepath.Join(work, "autofreeze"), add))
	parts = append(parts, kfCapsule(r, o, filepath.Join(work, "capsule"), add))
	parts = append(parts, kfImpact(r, add))
	r.Suites = append(r.Suites, verdict(kfName, strings.Join(parts, "; "), r.V55.KF, false))
}

// ---------------------------------------------------------------- AutoFreeze

// kfAutoFreeze builds a journaled capture directory, then races
// retention against an incident hold over every segment (as
// TestPruneVersusHoldRace does): a held segment must survive, and what
// was not held must be pruned. One more run holds a single segment and
// prunes the rest sequentially.
func kfAutoFreeze(work string, add func(Check, bool)) string {
	const iters = 25
	held, heldGone, unheldLeft, pruned := 0, 0, 0, 0
	var errs []string
	for i := 0; i <= iters; i++ {
		dir := filepath.Join(work, fmt.Sprint(i))
		h, segs, err := afCaptures(dir, 6)
		if err != nil {
			errs = append(errs, err.Error())
			break
		}
		jn, err := journal.Open(filepath.Join(dir, "journal.jsonl"))
		if err != nil {
			errs = append(errs, err.Error())
			break
		}
		kn, err := journal.JournaledPaths(filepath.Join(dir, "journal.jsonl"))
		if err != nil {
			jn.Close()
			errs = append(errs, err.Error())
			break
		}
		ret := recorder.Retention{MaxAge: time.Hour, Held: h}
		var inc recorder.Incident
		var placeErr error
		var got []recorder.Pruned
		if i == 0 { // sequential: hold the second segment only
			created, _ := recorder.CaptureStamp(filepath.Base(segs[1]))
			inc, placeErr = h.Place(recorder.Incident{ID: "bench-0", Host: "bench"}, created.Add(-time.Second), created.Add(time.Second), time.Now())
			got, _ = ret.Prune(dir, kn, nil, jn, time.Now())
		} else {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); got, _ = ret.Prune(dir, kn, nil, jn, time.Now()) }()
			go func() {
				defer wg.Done()
				inc, placeErr = h.Place(recorder.Incident{ID: fmt.Sprintf("bench-%d", i), Host: "bench"}, time.Now().Add(-40*24*time.Hour), time.Now(), time.Now())
			}()
			wg.Wait()
		}
		jn.Close()
		if placeErr != nil {
			errs = append(errs, placeErr.Error())
			break
		}
		isHeld := map[string]bool{}
		for _, s := range inc.Segments {
			isHeld[s.Path] = true
			held++
			if _, err := os.Stat(s.Path); err != nil {
				heldGone++
			}
		}
		for _, p := range segs {
			if _, err := os.Stat(p); err == nil && !isHeld[p] {
				unheldLeft++
			}
		}
		pruned += len(got)
	}
	runs := iters + 1
	c := Check{Name: "AutoFreeze: retention never deletes a held segment", Want: "0 held segments deleted",
		Got: fmt.Sprintf("%d runs (1 sequential, %d racing): %d segments held, %d deleted", runs, iters, held, heldGone)}
	if len(errs) > 0 {
		c.Got = strings.Join(errs, "; ")
	}
	add(c, len(errs) == 0 && held > 0 && heldGone == 0)
	c = Check{Name: "AutoFreeze: what is not held is pruned", Want: "0 unheld segments past retention left",
		Got: fmt.Sprintf("%d pruned, %d unheld left", pruned, unheldLeft)}
	add(c, len(errs) == 0 && pruned > 0 && unheldLeft == 0)
	return fmt.Sprintf("AutoFreeze: %d held segments, %d deleted, %d pruned (false-complete: unit gates in internal/cli)", held, heldGone, pruned)
}

// afCaptures writes n journaled capture segments, one a day starting 30
// days ago, and opens the holds registry of dir.
func afCaptures(dir string, n int) (*recorder.Holds, []string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	jn, err := journal.Open(filepath.Join(dir, "journal.jsonl"))
	if err != nil {
		return nil, nil, err
	}
	c := recorder.NewCapture(dir, "auditd", ".log", jn, nil)
	c.RollBytes = 1
	var cur time.Time
	c.SetClock(func() time.Time { return cur })
	base := time.Now().UTC().Add(-30*24*time.Hour + 12*time.Hour).Truncate(time.Second)
	for i := 0; i < n; i++ {
		cur = base.Add(time.Duration(i) * 24 * time.Hour)
		s := 100 + i
		_, _ = fmt.Fprintf(c, "type=SYSCALL msg=audit(1788084005.000:%d): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=%d uid=1000 comm=\"sh\" exe=\"/bin/sh\"\n", s, 4000+s)
	}
	_ = c.Close()
	_ = jn.Close()
	segs := c.Paths()
	if len(segs) != n {
		return nil, nil, fmt.Errorf("autofreeze: %d capture segments, want %d", len(segs), n)
	}
	for i, p := range segs {
		mt := base.Add(time.Duration(i)*24*time.Hour + time.Minute)
		_ = os.Chtimes(p, mt, mt)
	}
	h, err := recorder.OpenHolds(dir)
	return h, segs, err
}

// ---------------------------------------------------------------- proof capsule

type capsuleMutation struct {
	name, base, want string
	issuer, sealKey  string // verifier inputs; issuer "" means the real issuer
	mutate           func(d string) error
}

// kfCapsule exports a redacted and an exact-source capsule from a sealed,
// signed, analyzed case (the toxic-chain scenario), checks both verify,
// then applies each mutation class to a fresh copy and requires the Go
// verifier, and the Python verifier when it runs, to return that class.
func kfCapsule(r *Report, o Options, work string, add func(Check, bool)) string {
	fail := func(what string, err error) string {
		add(Check{Name: "proof capsule: " + what, Want: "no error", Got: err.Error()}, false)
		return "proof capsule: " + what + " failed"
	}
	if err := os.MkdirAll(work, 0o700); err != nil {
		return fail("work directory", err)
	}
	issuer, other := filepath.Join(work, "issuer.key"), filepath.Join(work, "other.key")
	var pubs []string
	for _, k := range []string{issuer, other} {
		if err := seal.GenerateKey(k, strings.TrimSuffix(k, ".key")+".pub"); err != nil {
			return fail("keys", err)
		}
		p, err := seal.PublicKeyHex(k)
		if err != nil {
			return fail("keys", err)
		}
		pubs = append(pubs, p)
	}
	issuerPub, otherPub := pubs[0], pubs[1]
	sc, _ := simulate.ByID("toxic-chain")
	profile := filepath.Join(work, "profile")
	if err := sc.Run(profile); err != nil {
		return fail("scenario", err)
	}
	a, err := collectAndAnalyze(work, "capsule-case", profile, []string{"claude-code"}, analysis.Options{})
	if err != nil {
		return fail("case", err)
	}
	if err := seal.Sign(a.pkg, issuer); err != nil {
		return fail("sign case", err)
	}
	c, err := capsuleCase(a.pkg)
	if err != nil {
		return fail("load case", err)
	}
	red, err := writeCapsule(a.pkg, c, filepath.Join(work, "red.capsule"), issuer, "all", nil)
	if err != nil {
		return fail("redacted export", err)
	}
	if len(red.Excerpts) == 0 {
		return fail("redacted export", fmt.Errorf("no excerpt"))
	}
	art := red.Excerpts[0].ArtifactID
	if _, err := writeCapsule(a.pkg, c, filepath.Join(work, "exact.capsule"), issuer, "", []string{art}); err != nil {
		return fail("exact export", err)
	}
	redDir, exactDir := filepath.Join(work, "red.capsule"), filepath.Join(work, "exact.capsule")
	py, script, pySkip := pythonVerifier(o)

	verify := func(dir, issuerKey, sealKey string) (string, string) {
		g := "ERROR"
		if res, err := export.VerifyCapsule(dir, export.CapsuleVerifyOptions{IssuerKey: issuerKey, SealKey: sealKey}); err == nil {
			g = res.Status
		}
		if pySkip != "" {
			return g, ""
		}
		return g, pyCapsule(py, script, dir, issuerKey, sealKey)
	}
	both := func(name, want, g, p string) bool {
		c := Check{Name: "proof capsule: " + name, Want: want, Got: "go " + g}
		if pySkip == "" {
			c.Got += ", python " + p
		}
		ok := g == want && (pySkip != "" || p == want)
		add(c, ok)
		return ok
	}
	g, p := verify(redDir, issuerPub, "")
	both("redacted capsule", export.CapsuleDerivative, g, p)
	g, p = verify(exactDir, issuerPub, issuerPub)
	both("exact-source capsule bound to the case", export.CapsuleOriginalBound, g, p)

	resign := func(d string, edit func(m *export.Capsule)) error { return resignCapsule(d, issuer, edit) }
	edit := func(rel string, fn func([]byte) []byte) func(string) error {
		return func(d string) error {
			p := filepath.Join(d, filepath.FromSlash(rel))
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(p, fn(b), 0o600)
		}
	}
	muts := []capsuleMutation{
		{"missing artifact", exactDir, export.FailArtifactMissing, "", "", func(d string) error { return os.Remove(filepath.Join(d, "artifacts", art)) }},
		{"missing excerpt", redDir, export.FailArtifactMissing, "", "", func(d string) error { return os.Remove(filepath.Join(d, "excerpts", "e1.txt")) }},
		{"altered excerpt", redDir, export.FailExcerptAltered, "", "", edit("excerpts/e1.txt", func(b []byte) []byte { return append(b, '!') })},
		{"wrong issuer key", redDir, export.FailSignerNotPinned, otherPub, "", func(string) error { return nil }},
		{"substituted manifest", redDir, export.FailManifestSubstituted, "", "", edit(export.CapsuleManifest, func(b []byte) []byte {
			return []byte(strings.Replace(string(b), `"produced_at": "`, `"produced_at": "1`, 1))
		})},
		{"unsupported schema", redDir, export.FailUnsupportedSchema, "", "", func(d string) error {
			return resign(d, func(m *export.Capsule) { m.Schema = "agentdfir.proof-capsule/2" })
		}},
		{"invalid signature", redDir, export.FailSignatureInvalid, "", "", edit(export.CapsuleSignature, func(b []byte) []byte {
			s := string(b)
			i := strings.Index(s, "signature: ") + len("signature: ")
			c := byte('0')
			if s[i] == '0' {
				c = '1'
			}
			return []byte(s[:i] + string(c) + s[i+1:])
		})},
		{"misleading assertion", redDir, export.FailAssertion, "", "", func(d string) error {
			return resign(d, func(m *export.Capsule) {
				cl := &m.Claims[0]
				ref := regexp.MustCompile(`:(\d+) \(`).ReplaceAllString(cl.Finding.EvidenceRefs[0], ":99 (")
				cl.Finding.EvidenceRefs[0], cl.Evidence[0].Ref = ref, ref
			})
		}},
		{"grade without evidence", redDir, export.FailAssertion, "", "", func(d string) error {
			return resign(d, func(m *export.Capsule) {
				cl := &m.Claims[0]
				cl.Finding.ProofGrade = "verified"
				for i := range cl.Evidence {
					cl.Evidence[i].Excerpt, cl.Evidence[i].Withheld = "", "not disclosed"
				}
			})
		}},
		{"altered disclosed artifact", exactDir, export.FailArtifactAltered, "", "", edit("artifacts/"+art, func(b []byte) []byte {
			b[len(b)/2] ^= 1
			return b
		})},
		{"seal key not the case's", exactDir, export.FailBinding, "", otherPub, func(string) error { return nil }},
		{"symlinked directory", exactDir, export.FailPathUnsafe, "", "", func(d string) error {
			moved := d + "-seal-elsewhere"
			if err := os.Rename(filepath.Join(d, "seal"), moved); err != nil {
				return err
			}
			return os.Symlink(moved, filepath.Join(d, "seal"))
		}},
		{"unlisted file", redDir, export.FailUnlistedFile, "", "", func(d string) error {
			return os.WriteFile(filepath.Join(d, "excerpts", "extra.txt"), []byte("x"), 0o600)
		}},
		{"excerpt not of the disclosed original", exactDir, export.FailExcerptAltered, "", issuerPub, func(d string) error {
			p := filepath.Join(d, "excerpts", "e1.txt")
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			b[0] ^= 0x20
			if err := os.WriteFile(p, b, 0o600); err != nil {
				return err
			}
			return resign(d, func(m *export.Capsule) { m.Excerpts[0].SourceSHA256 = sha256Hex(b) })
		}},
	}
	caught := 0
	for i, mu := range muts {
		d := filepath.Join(work, fmt.Sprintf("mut%02d", i))
		if err := copyTree(mu.base, d); err != nil {
			fail(mu.name, err)
			continue
		}
		if err := mu.mutate(d); err != nil {
			fail(mu.name, err)
			continue
		}
		key := mu.issuer
		if key == "" {
			key = issuerPub
		}
		g, p := verify(d, key, mu.sealKey)
		if both("mutation: "+mu.name, mu.want, g, p) {
			caught++
		}
	}
	by := "Go and Python verifiers"
	if pySkip != "" {
		by = "Go verifier (Python verifier: SKIP, " + pySkip + ")"
	}
	return fmt.Sprintf("proof capsule: %d/%d mutation classes caught by the %s; forged receipt is gated by TestProofCapsule in internal/cli", caught, len(muts), by)
}

// capsuleCase loads an analyzed package as the capsule exporter does
// (loadReportCase in internal/cli).
func capsuleCase(pkg string) (*report.Case, error) {
	man, err := report.ReadManifest(pkg)
	if err != nil {
		return nil, err
	}
	ci, _ := report.ReadCaseInfo(pkg)
	vres, err := casepkg.Verify(pkg)
	if err != nil {
		return nil, err
	}
	return &report.Case{Manifest: man, CaseInfo: ci, Verify: vres, Events: analysis.LoadEvents(pkg),
		Entities: analysis.LoadEntities(pkg), Findings: analysis.LoadFindings(pkg)}, nil
}

// writeCapsule exports SHELL_EXECUTION and LOG_DELETION; redactSpec ""
// means exact excerpts.
func writeCapsule(pkg string, c *report.Case, out, key, redactSpec string, arts []string) (*export.Capsule, error) {
	var rd *redact.Redactor
	if redactSpec != "" {
		var err error
		if rd, err = redact.Parse(redactSpec); err != nil {
			return nil, err
		}
	}
	plan, err := export.PlanCapsule(pkg, c, export.CapsuleOptions{Findings: []string{"SHELL_EXECUTION", "LOG_DELETION"},
		Redactor: rd, Artifacts: arts, ProducedAt: "2026-12-01T10:00:00Z"})
	if err != nil {
		return nil, err
	}
	if _, _, err := plan.Write(pkg, out, key); err != nil {
		return nil, err
	}
	return plan.Manifest, nil
}

// resignCapsule rewrites capsule.json through edit, refreshes the listed
// hashes and signs it with key: an exporter, or a forger, holding a key.
func resignCapsule(dir, key string, edit func(m *export.Capsule)) error {
	mp := filepath.Join(dir, export.CapsuleManifest)
	b, err := os.ReadFile(mp)
	if err != nil {
		return err
	}
	var m export.Capsule
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	edit(&m)
	for i, f := range m.Files {
		if data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path))); err == nil {
			m.Files[i].SHA256, m.Files[i].Size = sha256Hex(data), int64(len(data))
		}
	}
	out, _ := json.MarshalIndent(&m, "", "  ")
	if err := os.WriteFile(mp, out, 0o600); err != nil {
		return err
	}
	return seal.SignFile(mp, key, filepath.Join(dir, export.CapsuleSignature))
}

func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// pyCapsule runs the Python verifier on a capsule and returns its status.
func pyCapsule(py, script, dir, issuerKey, sealKey string) string {
	args := []string{"-I", script, dir, "--json"}
	if issuerKey != "" {
		args = append(args, "--pubkey", issuerKey)
	}
	if sealKey != "" {
		args = append(args, "--seal-pubkey", sealKey)
	}
	out, _ := exec.Command(py, args...).Output()
	var res struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(out, &res); err != nil || res.Status == "" {
		return "ERROR"
	}
	return res.Status
}

// ---------------------------------------------------------------- impact ledger

// kfImpact scores the impact ledger on the held-out generated cases
// (seeds 1000-1199, the split TestImpactEvalHeldOut gates).
func kfImpact(r *Report, add func(Check, bool)) string {
	ev, err := proof.EvalImpact(1000, 1199)
	if err != nil {
		add(Check{Name: "impact ledger", Want: "no error", Got: err.Error()}, false)
		return "impact ledger: failed"
	}
	r.V55.ImpactEval = &ev
	add(Check{Name: "impact: no false OBSERVED_EFFECT", Want: "0", Got: fmt.Sprint(ev.FalseObserved)}, ev.FalseObserved == 0)
	add(Check{Name: "impact: no absence-only NO_EFFECT_SUPPORTED", Want: "0 ledger invariant violations (NO_EFFECT_SUPPORTED needs an affirmative refusal), 0 against the label",
		Got: fmt.Sprintf("%d invariant violation(s), %d against the label", len(ev.Violations), ev.FalseNoEffect)}, ev.FalseNoEffect == 0 && len(ev.Violations) == 0)
	add(Check{Name: "impact: rows that must not exist", Want: "0", Got: fmt.Sprint(ev.UnexpectedRow)}, ev.UnexpectedRow == 0)
	add(Check{Name: "impact: precision and recall of OBSERVED_EFFECT", Want: ">= 95% each",
		Got: fmt.Sprintf("P %.1f%% [%.1f, %.1f], R %.1f%% [%.1f, %.1f] (Wilson 95%%), %d TP, %d FP, %d FN", 100*ev.Precision, 100*ev.PrecisionLo, 100*ev.PrecisionHi,
			100*ev.Recall, 100*ev.RecallLo, 100*ev.RecallHi, ev.TP, ev.FP, ev.FN)}, ev.Precision >= 0.95 && ev.Recall >= 0.95)
	return fmt.Sprintf("impact ledger on held-out seeds %s: %d labels, P %.1f%% R %.1f%%, %d false OBSERVED_EFFECT, %d false NO_EFFECT_SUPPORTED",
		ev.Seeds, ev.Labels, 100*ev.Precision, 100*ev.Recall, ev.FalseObserved, ev.FalseNoEffect)
}
