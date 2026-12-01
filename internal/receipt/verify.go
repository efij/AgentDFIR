package receipt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/seal"
)

// Status is a per-receipt verification result.
type Status string

// Per-receipt statuses. Only StatusTrusted means a pinned, live key signed it.
const (
	StatusTrusted            Status = "trusted"
	StatusValidUnknownIssuer Status = "valid_unknown_issuer"
	StatusKeyRevoked         Status = "key_revoked"
	StatusKeyExpired         Status = "key_expired"
	StatusInvalidSignature   Status = "invalid_signature"
	StatusMalformed          Status = "malformed"
)

// Chain statuses, per receipt and for the whole input.
const (
	ChainOK                = "ok"
	ChainNotApplicable     = "not_applicable"
	ChainGap               = "gap"
	ChainReorder           = "reorder"
	ChainDuplicate         = "duplicate"
	ChainPrevHashMismatch  = "prev_hash_mismatch"
	ChainMissingGenesis    = "missing_genesis"
	ChainRunNonceChange    = "run_nonce_change"
	ChainKeyChangeUnmarked = "key_change_unmarked"
)

// TrustedKey pins one issuer key. Times bound the receipt timestamp.
type TrustedKey struct {
	PublicKey string     `json:"public_key"`
	Issuer    string     `json:"issuer"`
	NotBefore *time.Time `json:"not_before,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	Revoked   bool       `json:"revoked,omitempty"`
}

// Trust is an independent trust policy. SHA256 is the digest of the file
// it was loaded from, for repro.Manifest.
type Trust struct {
	Keys   []TrustedKey `json:"keys"`
	SHA256 string       `json:"-"`
}

const maxTrustBytes = 1 << 20

// LoadTrust reads a trust policy file.
func LoadTrust(path string) (*Trust, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTrustBytes+1))
	if err != nil {
		return nil, err
	}
	return ParseTrust(data)
}

// ParseTrust parses and validates a trust policy.
func ParseTrust(data []byte) (*Trust, error) {
	if len(data) > maxTrustBytes {
		return nil, errors.New("trust file over 1 MiB")
	}
	var t Trust
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("trust file: %w", err)
	}
	seen := map[string]bool{}
	for i, k := range t.Keys {
		k.PublicKey = strings.ToLower(strings.TrimSpace(k.PublicKey))
		if b, err := hex.DecodeString(k.PublicKey); err != nil || len(b) != 32 {
			return nil, fmt.Errorf("trust file: keys[%d].public_key is not a 32-byte hex ed25519 key", i)
		}
		if seen[k.PublicKey] {
			return nil, fmt.Errorf("trust file: keys[%d] repeats a key", i)
		}
		if k.NotBefore != nil && k.NotAfter != nil && k.NotAfter.Before(*k.NotBefore) {
			return nil, fmt.Errorf("trust file: keys[%d] not_after is before not_before", i)
		}
		seen[k.PublicKey] = true
		t.Keys[i] = k
	}
	t.SHA256 = sha256Hex(data)
	return &t, nil
}

func (t *Trust) lookup(pubHex string) *TrustedKey {
	if t == nil {
		return nil
	}
	for i := range t.Keys {
		if t.Keys[i].PublicKey == strings.ToLower(pubHex) {
			return &t.Keys[i]
		}
	}
	return nil
}

// Result is one receipt's verification outcome. It carries the decision
// (Verdict) and never an execution outcome: allow is not "executed" and
// deny is not "not executed".
type Result struct {
	Line           int       `json:"line"`
	Status         Status    `json:"status"`
	ChainStatus    string    `json:"chain_status,omitempty"`
	Detail         string    `json:"detail,omitempty"`
	Issuer         string    `json:"issuer,omitempty"`
	SignerKey      string    `json:"signer_key,omitempty"`
	KeyFingerprint string    `json:"key_fingerprint,omitempty"`
	Algorithm      string    `json:"algorithm"`
	Verdict        string    `json:"verdict,omitempty"`
	DecisionPhase  string    `json:"decision_phase,omitempty"`
	PolicyHash     string    `json:"policy_hash,omitempty"`
	ActionID       string    `json:"action_id,omitempty"`
	ActionType     string    `json:"action_type,omitempty"`
	Target         string    `json:"target,omitempty"`
	Timestamp      time.Time `json:"timestamp,omitzero"`
	ChainSeq       uint64    `json:"chain_seq"`
	ChainPrevHash  string    `json:"chain_prev_hash,omitempty"`
	RunNonce       string    `json:"run_nonce,omitempty"`
	ReceiptHash    string    `json:"receipt_hash,omitempty"`
	Proves         string    `json:"proves"`
}

// ChainIssue is one chain defect, at the receipt on Line.
type ChainIssue struct {
	Line   int    `json:"line"`
	Seq    uint64 `json:"chain_seq"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Conflict is one action reported with different verdicts in the same
// decision phase.
type Conflict struct {
	ActionID      string   `json:"action_id"`
	DecisionPhase string   `json:"decision_phase,omitempty"`
	Verdicts      []string `json:"verdicts"`
	Lines         []int    `json:"lines"`
}

// Report is the outcome for one input. ChainStatus is "ok", "not_applicable"
// (fewer than two parsed receipts) or the status of the first chain issue.
type Report struct {
	ParserVersion string       `json:"parser_version"`
	Algorithm     string       `json:"algorithm"`
	TrustSHA256   string       `json:"trust_policy_sha256,omitempty"`
	Results       []Result     `json:"results"`
	ChainStatus   string       `json:"chain_status"`
	Chain         []ChainIssue `json:"chain_issues,omitempty"`
	Conflicts     []Conflict   `json:"conflicts,omitempty"`
}

// Verify checks every receipt's signature and issuer against trust (nil
// trust: no issuer is known), then the chain order and conflicts. It uses
// no network.
func Verify(rs []Receipt, trust *Trust) Report {
	rep := Report{ParserVersion: ParserVersion, Algorithm: Algorithm, ChainStatus: ChainNotApplicable}
	if trust != nil {
		rep.TrustSHA256 = trust.SHA256
	}
	for _, r := range rs {
		rep.Results = append(rep.Results, verifyOne(r, trust))
	}
	issues := checkChain(rs)
	if len(parsed(rs)) > 1 {
		rep.ChainStatus = ChainOK
		for i := range rep.Results {
			if rs[i].Err == "" {
				rep.Results[i].ChainStatus = ChainOK
			}
		}
	}
	byLine := make(map[int]int, len(rep.Results))
	for i, r := range rep.Results {
		byLine[r.Line] = i
	}
	for _, is := range issues {
		if rep.ChainStatus == ChainOK {
			rep.ChainStatus = is.Status
		}
		if i, ok := byLine[is.Line]; ok && rep.Results[i].ChainStatus == ChainOK {
			rep.Results[i].ChainStatus = is.Status
		}
	}
	rep.Chain = issues
	rep.Conflicts = conflicts(rs)
	return rep
}

func verifyOne(r Receipt, trust *Trust) Result {
	res := Result{Line: r.Line, Algorithm: Algorithm, Proves: Proves}
	if r.Err != "" {
		res.Status, res.Detail = StatusMalformed, r.Err
		return res
	}
	ar := r.Record
	res.SignerKey = strings.ToLower(r.SignerKey())
	res.KeyFingerprint = seal.Fingerprint(res.SignerKey)
	res.Verdict, res.DecisionPhase, res.PolicyHash = ar.Verdict, ar.DecisionPhase, ar.PolicyHash
	res.ActionID, res.ActionType, res.Target, res.Timestamp = ar.ActionID, ar.ActionType, ar.Target, ar.Timestamp
	res.ChainSeq, res.ChainPrevHash, res.RunNonce, res.ReceiptHash = ar.ChainSeq, ar.ChainPrevHash, ar.RunNonce, r.hash
	if !r.signatureValid() {
		res.Status, res.Detail = StatusInvalidSignature, "signature does not match the action record under the embedded signer key"
		return res
	}
	k := trust.lookup(res.SignerKey)
	switch {
	case k == nil:
		res.Status, res.Detail = StatusValidUnknownIssuer, "signature is valid, but the signer key is not in the trust policy"
	case k.Revoked:
		res.Status, res.Issuer, res.Detail = StatusKeyRevoked, k.Issuer, "the trust policy marks this key revoked"
	case k.NotBefore != nil && ar.Timestamp.Before(*k.NotBefore), k.NotAfter != nil && ar.Timestamp.After(*k.NotAfter):
		res.Status, res.Issuer, res.Detail = StatusKeyExpired, k.Issuer, "receipt timestamp (signer-asserted) is outside the key's validity window"
	default:
		res.Status, res.Issuer = StatusTrusted, k.Issuer
	}
	return res
}

func parsed(rs []Receipt) []Receipt {
	var out []Receipt
	for _, r := range rs {
		if r.Err == "" {
			out = append(out, r)
		}
	}
	return out
}

// checkChain walks parsed receipts in input order. Malformed records are
// already reported per receipt and do not take part.
func checkChain(all []Receipt) []ChainIssue {
	rs := parsed(all)
	if len(rs) < 2 {
		return nil
	}
	var issues []ChainIssue
	add := func(r Receipt, status, detail string) {
		issues = append(issues, ChainIssue{Line: r.Line, Seq: r.Record.ChainSeq, Status: status, Detail: detail})
	}
	type segSeq struct {
		seg int
		seq uint64
	}
	seen := map[segSeq]string{}
	type pendingGap struct {
		issue      int
		seg        int
		from, upto uint64
	}
	var gaps []pendingGap
	seg := 0

	first := rs[0].Record
	switch {
	case first.KeyTransition != nil:
		add(rs[0], ChainMissingGenesis, "chain starts at a key_transition segment without the prior segment")
	case first.ChainPrevHash == genesisHash:
	case strings.HasPrefix(first.ChainPrevHash, "g1:"):
		if sc := first.SessionControl; sc == nil || sc.Open == nil || sessionOpenGenesis(*sc.Open) != first.ChainPrevHash {
			add(rs[0], ChainPrevHashMismatch, "g1 genesis hash does not match the signed session_open")
		}
	default:
		add(rs[0], ChainMissingGenesis, "first receipt does not start at genesis")
	}
	seen[segSeq{seg, first.ChainSeq}] = rs[0].hash
	prev := rs[0]

	for _, r := range rs[1:] {
		ar, pr := r.Record, prev.Record
		if kt := ar.KeyTransition; kt != nil {
			if ar.ChainSeq != 0 || kt.PriorChainHash != prev.hash || ar.ChainPrevHash != prev.hash ||
				!strings.EqualFold(kt.PriorSignerKey, prev.SignerKey()) || kt.PriorChainSeq != pr.ChainSeq ||
				strings.EqualFold(r.SignerKey(), prev.SignerKey()) {
				add(r, ChainPrevHashMismatch, "key_transition does not bind to the actual prior tail")
			}
			seg++
			seen[segSeq{seg, ar.ChainSeq}] = r.hash
			prev = r
			continue
		}
		if !strings.EqualFold(r.SignerKey(), prev.SignerKey()) {
			add(r, ChainKeyChangeUnmarked, "signer key changed without a key_transition marker")
		}
		if ar.RunNonce != pr.RunNonce && (ar.SessionControl == nil || ar.SessionControl.Open == nil) {
			add(r, ChainRunNonceChange, "run_nonce changed without a session_open")
		}
		k := segSeq{seg, ar.ChainSeq}
		if h, dup := seen[k]; dup {
			d := "a different receipt reuses this chain_seq"
			if h == r.hash {
				d = "exact copy of an earlier receipt"
			}
			add(r, ChainDuplicate, d)
			continue
		}
		seen[k] = r.hash
		switch {
		case ar.ChainSeq == pr.ChainSeq+1:
			if ar.ChainPrevHash != prev.hash {
				add(r, ChainPrevHashMismatch, "chain_prev_hash is not the hash of the previous receipt")
			}
		case ar.ChainSeq < pr.ChainSeq:
			add(r, ChainReorder, fmt.Sprintf("chain_seq %d follows %d", ar.ChainSeq, pr.ChainSeq))
		default:
			add(r, ChainGap, fmt.Sprintf("chain_seq %d follows %d", ar.ChainSeq, pr.ChainSeq))
			gaps = append(gaps, pendingGap{len(issues) - 1, seg, pr.ChainSeq + 1, ar.ChainSeq})
		}
		prev = r
	}
	// A "gap" whose missing seqs show up elsewhere in the input is an
	// ordering problem, not a loss. Bounded probe of the missing range.
	for _, g := range gaps {
		for s, n := g.from, 0; s < g.upto && n < 1000; s, n = s+1, n+1 {
			if _, ok := seen[segSeq{g.seg, s}]; ok {
				issues[g.issue].Status = ChainReorder
				break
			}
		}
	}
	return issues
}

func conflicts(rs []Receipt) []Conflict {
	type key struct{ id, phase string }
	idx := map[key]int{}
	var out []Conflict
	for _, r := range rs {
		if r.Err != "" {
			continue
		}
		k := key{r.Record.ActionID, r.Record.DecisionPhase}
		i, ok := idx[k]
		if !ok {
			idx[k] = len(out)
			out = append(out, Conflict{ActionID: k.id, DecisionPhase: k.phase})
			i = len(out) - 1
		}
		c := &out[i]
		c.Lines = append(c.Lines, r.Line)
		if !slices.Contains(c.Verdicts, r.Record.Verdict) {
			c.Verdicts = append(c.Verdicts, r.Record.Verdict)
		}
	}
	var conf []Conflict
	for _, c := range out {
		if len(c.Verdicts) > 1 {
			conf = append(conf, c)
		}
	}
	return conf
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
