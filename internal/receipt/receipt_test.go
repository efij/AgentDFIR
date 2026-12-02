package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const frozenKey = "4655a7e605c12ebb00a46037881c33c5bca5eb74b45a02e8e7261a7ff5a21678"

func trustFor(t *testing.T, keys ...TrustedKey) *Trust {
	t.Helper()
	b, _ := json.Marshal(Trust{Keys: keys})
	tr, err := ParseTrust(b)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestFrozenSingle(t *testing.T) {
	rs, err := ParseFile("testdata/pipelock-v1/action-receipt-v1-single.json")
	if err != nil || len(rs) != 1 {
		t.Fatalf("parse: %v %d", err, len(rs))
	}
	// The canonical re-encoding equals the producer's own bytes.
	var top struct {
		AR json.RawMessage `json:"action_record"`
	}
	json.Unmarshal(rs[0].Raw, &top)
	var compact bytes.Buffer
	json.Compact(&compact, top.AR)
	if c, _ := canonical(rs[0].Record); !bytes.Equal(c, compact.Bytes()) {
		t.Fatalf("canonical bytes differ:\n%s\n%s", c, compact.Bytes())
	}
	rep := Verify(rs, trustFor(t, TrustedKey{PublicKey: frozenKey, Issuer: "conformance"}))
	r := rep.Results[0]
	if r.Status != StatusTrusted || r.Issuer != "conformance" || r.Verdict != "allow" || r.ActionID != "conformance-00000" ||
		r.ChainSeq != 0 || r.ChainPrevHash != "genesis" || r.Proves != Proves || r.KeyFingerprint == "" || rep.ChainStatus != ChainNotApplicable {
		t.Fatalf("unexpected %+v / %s", r, rep.ChainStatus)
	}
}

func TestFrozenChain(t *testing.T) {
	rs, err := ParseFile("testdata/pipelock-v1/action-receipt-v1-chain.jsonl")
	if err != nil || len(rs) != 5 {
		t.Fatalf("parse: %v %d", err, len(rs))
	}
	rep := Verify(rs, trustFor(t, TrustedKey{PublicKey: frozenKey, Issuer: "conformance"}))
	if rep.ChainStatus != ChainOK || len(rep.Chain) != 0 || len(rep.Conflicts) != 0 {
		t.Fatalf("chain: %s %+v %+v", rep.ChainStatus, rep.Chain, rep.Conflicts)
	}
	for _, r := range rep.Results {
		if r.Status != StatusTrusted || r.ChainStatus != ChainOK {
			t.Fatalf("line %d: %s %s %s", r.Line, r.Status, r.ChainStatus, r.Detail)
		}
	}
	// One edited field in the frozen chain breaks that receipt and the next link.
	data := bytes.Join([][]byte{rs[0].Raw, rs[1].Raw, rs[2].Raw}, []byte("\n"))
	data = bytes.Replace(data, []byte(`"action_id":"conformance-00001"`), []byte(`"action_id":"conformance-00009"`), 1)
	trs, _ := Parse(data)
	trep := Verify(trs, nil)
	if trep.Results[1].Status != StatusInvalidSignature || trep.Results[2].ChainStatus != ChainPrevHashMismatch {
		t.Fatalf("frozen tamper: %s %s", trep.Results[1].Status, trep.Results[2].ChainStatus)
	}
	// Without a trust policy the same chain is valid but not trusted.
	for _, r := range Verify(rs, nil).Results {
		if r.Status != StatusValidUnknownIssuer {
			t.Fatalf("no trust: %s", r.Status)
		}
	}
}

// --- synthetic chains -------------------------------------------------

type signer struct {
	pub  string
	priv ed25519.PrivateKey
}

func newSigner(seed byte) signer {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	return signer{hex.EncodeToString(priv.Public().(ed25519.PublicKey)), priv}
}

func record(seq uint64, prev, verdict string) ActionRecord {
	return ActionRecord{
		Version: 1, ActionID: fmt.Sprintf("act-%d", seq), ActionType: "write",
		Timestamp: time.Date(2026, 4, 15, 12, 0, int(seq), 0, time.UTC),
		Principal: "org:test", Actor: "agent:test", DelegationChain: []string{"p"},
		Target: "https://api.example.com/x", SideEffectClass: "external_write", Reversibility: "unknown",
		PolicyHash: "sha256:00", Verdict: verdict, Transport: "https", Method: "POST",
		ChainPrevHash: prev, ChainSeq: seq, RunNonce: "run-1",
	}
}

func sign(s signer, ar ActionRecord) (envelope, []byte) {
	msg, _ := canonical(ar)
	d := sha256.Sum256(msg)
	e := envelope{Version: 1, ActionRecord: ar, Signature: "ed25519:" + hex.EncodeToString(ed25519.Sign(s.priv, d[:])), SignerKey: s.pub}
	line, _ := json.Marshal(e)
	return e, line
}

func envHash(e envelope) string {
	b, _ := canonical(e)
	return sha256Hex(b)
}

// buildChain signs n receipts with s, starting at genesis.
func buildChain(s signer, n int, verdicts ...string) [][]byte {
	var lines [][]byte
	prev := "genesis"
	for i := 0; i < n; i++ {
		v := "allow"
		if i < len(verdicts) {
			v = verdicts[i]
		}
		e, l := sign(s, record(uint64(i), prev, v))
		prev = envHash(e)
		lines = append(lines, l)
	}
	return lines
}

func run(t *testing.T, tr *Trust, lines ...[]byte) Report {
	t.Helper()
	rs, err := Parse(bytes.Join(lines, []byte("\n")))
	if err != nil {
		t.Fatal(err)
	}
	return Verify(rs, tr)
}

func chainStatuses(rep Report) string {
	var s []string
	for _, c := range rep.Chain {
		s = append(s, fmt.Sprintf("%d:%s", c.Seq, c.Status))
	}
	return strings.Join(s, ",")
}

func TestKeyRotationTwoKeys(t *testing.T) {
	a, b := newSigner(1), newSigner(2)
	lines := buildChain(a, 2)
	var tail envelope
	json.Unmarshal(lines[1], &tail)
	ar := record(0, envHash(tail), "allow")
	ar.ActionID = "act-rot"
	ar.KeyTransition = &KeyTransition{PriorSignerKey: a.pub, PriorChainSeq: 1, PriorChainHash: envHash(tail)}
	e, l := sign(b, ar)
	ar2 := record(1, envHash(e), "allow")
	ar2.ActionID = "act-rot2"
	_, l2 := sign(b, ar2)
	both := trustFor(t, TrustedKey{PublicKey: a.pub, Issuer: "old"}, TrustedKey{PublicKey: b.pub, Issuer: "new"})
	rep := run(t, both, lines[0], lines[1], l, l2)
	if rep.ChainStatus != ChainOK {
		t.Fatalf("rotation chain: %s", chainStatuses(rep))
	}
	for _, r := range rep.Results {
		if r.Status != StatusTrusted {
			t.Fatalf("rotation line %d: %s", r.Line, r.Status)
		}
	}
	// Only the old key pinned: the new segment is valid but unknown.
	rep = run(t, trustFor(t, TrustedKey{PublicKey: a.pub}), lines[0], lines[1], l, l2)
	if rep.Results[2].Status != StatusValidUnknownIssuer || rep.Results[3].Status != StatusValidUnknownIssuer {
		t.Fatalf("new key must not be trusted: %s %s", rep.Results[2].Status, rep.Results[3].Status)
	}
	// Key switch without a marker is flagged.
	ar3 := record(2, envHash(tail), "allow")
	_, l3 := sign(b, ar3)
	rep = run(t, both, lines[0], lines[1], l3)
	if rep.ChainStatus != ChainKeyChangeUnmarked {
		t.Fatalf("unmarked switch: %s", chainStatuses(rep))
	}
}

func TestWrongKeyAndTamper(t *testing.T) {
	a, b := newSigner(1), newSigner(2)
	lines := buildChain(a, 3)
	// Signed by a, envelope claims b.
	var e envelope
	json.Unmarshal(lines[0], &e)
	e.SignerKey = b.pub
	wrong, _ := json.Marshal(e)
	rep := run(t, trustFor(t, TrustedKey{PublicKey: b.pub}), wrong)
	if rep.Results[0].Status != StatusInvalidSignature {
		t.Fatalf("wrong key: %s", rep.Results[0].Status)
	}
	// Validly signed by a key the policy does not pin.
	rep = run(t, trustFor(t, TrustedKey{PublicKey: b.pub}), lines[0])
	if rep.Results[0].Status != StatusValidUnknownIssuer {
		t.Fatalf("unpinned key: %s", rep.Results[0].Status)
	}
	// Flip a block to allow in the middle receipt.
	tampered := bytes.Replace(lines[1], []byte(`"verdict":"allow"`), []byte(`"verdict":"block"`), 1)
	rep = run(t, trustFor(t, TrustedKey{PublicKey: a.pub}), lines[0], tampered, lines[2])
	if rep.Results[1].Status != StatusInvalidSignature {
		t.Fatalf("tamper: %s", rep.Results[1].Status)
	}
	if rep.Results[2].ChainStatus != ChainPrevHashMismatch {
		t.Fatalf("tamper must break the next link: %s", chainStatuses(rep))
	}
}

func TestChainDefects(t *testing.T) {
	a := newSigner(1)
	tr := trustFor(t, TrustedKey{PublicKey: a.pub})
	l := buildChain(a, 5)
	cases := []struct {
		name  string
		lines [][]byte
		want  string
	}{
		{"reordered", [][]byte{l[0], l[2], l[1], l[3], l[4]}, "2:reorder,1:reorder,3:reorder"},
		{"duplicated", [][]byte{l[0], l[1], l[1], l[2]}, "1:duplicate"},
		{"missing middle", [][]byte{l[0], l[1], l[3], l[4]}, "3:gap"},
		{"missing genesis", [][]byte{l[1], l[2]}, "1:missing_genesis"},
	}
	for _, c := range cases {
		rep := run(t, tr, c.lines...)
		if got := chainStatuses(rep); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
		for _, r := range rep.Results {
			if r.Status != StatusTrusted {
				t.Errorf("%s: signatures stay valid, got %s", c.name, r.Status)
			}
		}
	}
	// A new run_nonce without a session_open.
	e1, l1 := sign(a, record(0, "genesis", "allow"))
	ar := record(1, envHash(e1), "allow")
	ar.RunNonce = "run-2"
	_, l2 := sign(a, ar)
	if got := chainStatuses(run(t, tr, l1, l2)); got != "1:run_nonce_change" {
		t.Fatalf("run nonce: %q", got)
	}
}

func TestBlockedAndPermittedAreDecisionsOnly(t *testing.T) {
	a := newSigner(1)
	l := buildChain(a, 2, "block", "allow")
	rep := run(t, trustFor(t, TrustedKey{PublicKey: a.pub}), l...)
	if rep.Results[0].Verdict != "block" || rep.Results[1].Verdict != "allow" {
		t.Fatalf("verdicts: %s %s", rep.Results[0].Verdict, rep.Results[1].Verdict)
	}
	// Permitted-but-not-executed: nothing in the output claims an outcome.
	out, _ := json.Marshal(rep)
	for _, w := range []string{"execut", "outcome\":", "impact"} {
		if bytes.Contains(bytes.ToLower(out), []byte(w)) {
			t.Fatalf("report must not carry outcome field %q: %s", w, out)
		}
	}
	for _, r := range rep.Results {
		if r.Proves != Proves {
			t.Fatal("proves string missing")
		}
	}
}

func TestConflict(t *testing.T) {
	a := newSigner(1)
	e0, l0 := sign(a, record(0, "genesis", "allow"))
	ar := record(1, envHash(e0), "block")
	ar.ActionID = "act-0"
	_, l1 := sign(a, ar)
	rep := run(t, nil, l0, l1)
	if len(rep.Conflicts) != 1 || rep.Conflicts[0].ActionID != "act-0" || len(rep.Conflicts[0].Verdicts) != 2 {
		t.Fatalf("conflict: %+v", rep.Conflicts)
	}
}

func TestRevokedAndExpired(t *testing.T) {
	a := newSigner(1)
	l := buildChain(a, 1)
	rep := run(t, trustFor(t, TrustedKey{PublicKey: a.pub, Revoked: true}), l...)
	if rep.Results[0].Status != StatusKeyRevoked {
		t.Fatalf("revoked: %s", rep.Results[0].Status)
	}
	end := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rep = run(t, trustFor(t, TrustedKey{PublicKey: a.pub, NotAfter: &end}), l...)
	if rep.Results[0].Status != StatusKeyExpired {
		t.Fatalf("expired: %s", rep.Results[0].Status)
	}
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	rep = run(t, trustFor(t, TrustedKey{PublicKey: a.pub, NotBefore: &start}), l...)
	if rep.Results[0].Status != StatusKeyExpired {
		t.Fatalf("not yet valid: %s", rep.Results[0].Status)
	}
}

func TestMalformed(t *testing.T) {
	a := newSigner(1)
	l := buildChain(a, 1)[0]
	cases := map[string][]byte{
		"duplicate key":  bytes.Replace(l, []byte(`"verdict":"allow"`), []byte(`"verdict":"allow","verdict":"block"`), 1),
		"case alias":     bytes.Replace(l, []byte(`"verdict":"allow"`), []byte(`"verdict":"allow","Verdict":"block"`), 1),
		"unknown field":  bytes.Replace(l, []byte(`"verdict":"allow"`), []byte(`"verdict":"allow","outcome":"done"`), 1),
		"missing target": bytes.Replace(l, []byte(`"target":"https://api.example.com/x"`), []byte(`"target":""`), 1),
		"bad action":     bytes.Replace(l, []byte(`"action_type":"write"`), []byte(`"action_type":"fly"`), 1),
		"not json":       []byte(`{"action_record": nope`),
		"deep":           []byte(strings.Repeat("[", 100) + strings.Repeat("]", 100)),
	}
	for name, in := range cases {
		rs, err := Parse(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rep := Verify(rs, nil); len(rep.Results) != 1 || rep.Results[0].Status != StatusMalformed {
			t.Errorf("%s: %+v", name, rep.Results)
		}
	}
	// The ext bag is unsigned and tolerated.
	withExt := bytes.Replace(l, []byte(`"signer_key"`), []byte(`"ext":{"Any":1},"signer_key"`), 1)
	if rep := run(t, nil, withExt); rep.Results[0].Status != StatusValidUnknownIssuer {
		t.Fatalf("ext: %s %s", rep.Results[0].Status, rep.Results[0].Detail)
	}
}

func TestHugeInput(t *testing.T) {
	if _, err := Parse(make([]byte, MaxInputBytes+1)); err == nil {
		t.Fatal("over-cap input must fail")
	}
	a := newSigner(1)
	l := buildChain(a, 1)[0]
	long := append(append([]byte{}, l...), '\n')
	long = append(long, bytes.Repeat([]byte("x"), MaxReceiptBytes+10)...)
	rs, err := Parse(long)
	if err != nil || len(rs) != 2 || rs[1].Err == "" {
		t.Fatalf("long line: %v %+v", err, len(rs))
	}
}

func TestRecorderEntries(t *testing.T) {
	a := newSigner(1)
	l := buildChain(a, 2)
	wrap := func(seq int, detail []byte) []byte {
		return []byte(fmt.Sprintf(`{"v":1,"seq":%d,"type":"action_receipt","detail":%s}`, seq, detail))
	}
	other := []byte(`{"v":1,"seq":1,"type":"session_start","detail":{"x":1}}`)
	rep := run(t, nil, wrap(0, l[0]), other, wrap(2, l[1]))
	if len(rep.Results) != 2 || rep.ChainStatus != ChainOK {
		t.Fatalf("recorder: %d %s", len(rep.Results), chainStatuses(rep))
	}
}

func TestTrustFileValidation(t *testing.T) {
	for _, bad := range []string{
		`{"keys":[{"public_key":"zz"}]}`,
		`{"keys":[{"public_key":"` + frozenKey + `"},{"public_key":"` + strings.ToUpper(frozenKey) + `"}]}`,
		`{"keys":[],"extra":1}`,
		`{"keys":[{"public_key":"` + frozenKey + `","not_before":"2027-01-01T00:00:00Z","not_after":"2026-01-01T00:00:00Z"}]}`,
	} {
		if _, err := ParseTrust([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	tr, err := ParseTrust([]byte(`{"keys":[{"public_key":"` + frozenKey + `","issuer":"x"}]}`))
	if err != nil || tr.SHA256 == "" {
		t.Fatal(err)
	}
}
