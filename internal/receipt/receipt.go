// Package receipt verifies Pipelock ActionReceipt v1 decision receipts
// offline: a single receipt, a raw receipt JSONL chain, or the
// action_receipt lines of a Pipelock flight-recorder evidence file.
//
// A receipt proves what a mediator decided inside the channel it mediates.
// It never proves that an allowed action ran or that a denied one did not.
package receipt

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/seal"
)

const (
	// ParserVersion names this parser for repro.Manifest.
	ParserVersion = "agentdfir-receipt/1 (pipelock action_receipt v1)"
	// Algorithm is the proof algorithm a v1 receipt signature uses.
	Algorithm = "ed25519(sha256(json.Marshal(action_record)))"
	// Proves is what any receipt result can stand for.
	Proves = "the mediator's decision within its scoped channel; not the action's outcome"

	// MaxInputBytes caps a receipt file.
	MaxInputBytes = 64 << 20
	// MaxReceiptBytes caps one receipt or JSONL line.
	MaxReceiptBytes = 1 << 20
	// MaxReceipts caps receipts parsed from one input.
	MaxReceipts = 100000
	maxDepth    = 64

	genesisHash = "genesis"
)

// Receipt is one parsed input record. Raw holds the receipt's original
// bytes verbatim; Err is set when the record is malformed.
type Receipt struct {
	Line   int    // 1-based line in the input (1 for a single JSON file)
	Raw    []byte // original receipt bytes, unmodified
	Err    string // non-empty: malformed, the rest may be zero
	Record ActionRecord
	env    envelope
	hash   string // hex sha256 of the canonical envelope (chain link value)
}

// Parse reads a single JSON receipt, a JSONL file of receipts, or a
// Pipelock recorder JSONL whose entries of type "action_receipt" carry a
// receipt in detail. Malformed records come back with Err set; only an
// input that breaks a size cap is an error.
func Parse(data []byte) ([]Receipt, error) {
	if len(data) > MaxInputBytes {
		return nil, fmt.Errorf("receipt input is %d bytes, over the %d byte cap", len(data), MaxInputBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("receipt input is empty")
	}
	// A whole-file JSON value is a single (possibly pretty-printed) receipt.
	if json.Valid(trimmed) {
		if r, ok := parseLine(1, trimmed); ok {
			return []Receipt{r}, nil
		}
		return nil, nil
	}
	var out []Receipt
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), MaxReceiptBytes+1)
	line := 0
	for sc.Scan() {
		line++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		if len(out) >= MaxReceipts {
			return nil, fmt.Errorf("more than %d receipts in one input", MaxReceipts)
		}
		r, ok := parseLine(line, raw)
		if ok {
			out = append(out, r)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			out = append(out, Receipt{Line: line + 1, Err: fmt.Sprintf("line over the %d byte cap", MaxReceiptBytes)})
			return out, nil
		}
		return nil, err
	}
	return out, nil
}

// ParseFile is Parse over a file, read with the size cap enforced.
func ParseFile(path string) ([]Receipt, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxInputBytes+1))
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// parseLine handles one JSONL line: a recorder entry or a bare receipt.
// ok is false for recorder entries that are not action receipts.
func parseLine(line int, raw []byte) (Receipt, bool) {
	var probe struct {
		Type         string          `json:"type"`
		Detail       json.RawMessage `json:"detail"`
		ActionRecord json.RawMessage `json:"action_record"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return Receipt{Line: line, Raw: raw, Err: "not JSON: " + err.Error()}, true
	}
	if probe.ActionRecord == nil && probe.Type != "" {
		if probe.Type != "action_receipt" {
			return Receipt{}, false
		}
		return parseOne(line, bytes.TrimSpace(probe.Detail)), true
	}
	return parseOne(line, raw), true
}

func parseOne(line int, raw []byte) Receipt {
	r := Receipt{Line: line, Raw: append([]byte(nil), raw...)}
	if len(raw) > MaxReceiptBytes {
		r.Err = fmt.Sprintf("receipt over the %d byte cap", MaxReceiptBytes)
		return r
	}
	if err := checkKeys(raw); err != nil {
		r.Err = err.Error()
		return r
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r.env); err != nil {
		r.Err = "decode: " + err.Error()
		return r
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		r.Err = "trailing data after receipt"
		return r
	}
	r.Record = r.env.ActionRecord
	if err := validate(r.env); err != nil {
		r.Err = err.Error()
		return r
	}
	b, err := canonical(r.env)
	if err != nil {
		r.Err = "canonical encoding: " + err.Error()
		return r
	}
	r.hash = sha256Hex(b)
	return r
}

// validate mirrors Pipelock's Receipt and ActionRecord required fields.
func validate(e envelope) error {
	ar := e.ActionRecord
	switch {
	case e.Version != 1:
		return fmt.Errorf("unsupported receipt version %d", e.Version)
	case ar.Version != 1:
		return fmt.Errorf("unsupported action record version %d", ar.Version)
	case ar.ActionID == "":
		return errors.New("action_id is required")
	case !validActionTypes[ar.ActionType]:
		return fmt.Errorf("invalid action_type %q", ar.ActionType)
	case ar.Timestamp.IsZero():
		return errors.New("timestamp is required")
	case ar.Target == "":
		return errors.New("target is required")
	case ar.Verdict == "":
		return errors.New("verdict is required")
	case ar.Transport == "":
		return errors.New("transport is required")
	case !strings.HasPrefix(e.Signature, "ed25519:"):
		return errors.New("signature lacks the ed25519: prefix")
	}
	if k, err := hex.DecodeString(e.SignerKey); err != nil || len(k) != 32 {
		return errors.New("signer_key is not a 32-byte hex key")
	}
	if s, err := hex.DecodeString(strings.TrimPrefix(e.Signature, "ed25519:")); err != nil || len(s) != 64 {
		return errors.New("signature is not 64 bytes of hex")
	}
	return nil
}

// checkKeys rejects duplicate keys (case-folded, as encoding/json matches
// field names case-insensitively), non-lowercase keys on signed objects,
// and nesting past maxDepth. These are the parser-differential surfaces
// Pipelock's strict v1 Unmarshal closes. The unsigned ext bag and the
// by_class map keep their own keys.
func checkKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return walkKeys(dec, 0, false)
}

func walkKeys(dec *json.Decoder, depth int, free bool) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= maxDepth {
		return errors.New("receipt nests too deep")
	}
	if d == '[' {
		for dec.More() {
			if err := walkKeys(dec, depth+1, free); err != nil {
				return err
			}
		}
	} else {
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, _ := kt.(string)
			fold := k
			if !free {
				fold = strings.ToLower(k)
				if fold != k {
					return fmt.Errorf("key %q is not in canonical lower case", k)
				}
			}
			if seen[fold] {
				return fmt.Errorf("duplicate key %q", k)
			}
			seen[fold] = true
			childFree := free || (depth == 0 && k == "ext") || k == "by_class"
			if err := walkKeys(dec, depth+1, childFree); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token()
	return err
}

// signatureValid checks the receipt's signature against its embedded
// signer key through the shared seal ed25519 path.
func (r Receipt) signatureValid() bool {
	pub, _ := hex.DecodeString(r.env.SignerKey)
	sig, _ := hex.DecodeString(strings.TrimPrefix(r.env.Signature, "ed25519:"))
	msg, err := canonical(r.env.ActionRecord)
	return err == nil && seal.VerifyDigest(pub, msg, sig)
}

// SignedPayload is the canonical action-record bytes the signature covers
// (sha256 of them is what was signed), for verifiers that cannot rebuild
// Go's canonical form.
func (r Receipt) SignedPayload() ([]byte, error) { return canonical(r.env.ActionRecord) }

// SignerKey is the hex public key the receipt names.
func (r Receipt) SignerKey() string { return r.env.SignerKey }
