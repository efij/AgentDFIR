# Signed decision receipts

AgentDFIR can verify Pipelock ActionReceipt v1 receipts offline, with no
network access. The verifier lives in `internal/receipt`.

## What a receipt proves

A valid receipt proves **the mediator's decision within its scoped channel;
not the action's outcome**. Every verification result carries that sentence in
its `proves` field.

- `verdict: allow` means the mediator let the request through its channel. It
  does not show the action ran, finished or had an effect.
- `verdict: block` means the mediator refused it on that channel. It does not
  show the action never happened by another path.
- The result has no executed or not-executed field, on purpose. Outcome needs an
  independent witness: an OS, service or resource record.
- The receipt timestamp is asserted by the signer. Key validity windows are
  checked against it, so a signer that controls its clock controls that check.
- A chain in a single file on the same host is tamper-evident against edits by
  someone without the signing key. It does not stop a same-user or root attacker
  who holds the key.

## Accepted input

| Input | How it is read |
|---|---|
| Single receipt JSON (pretty or compact) | one receipt |
| Receipt JSONL | one receipt per line |
| Pipelock recorder `evidence-*.jsonl` | lines with `"type":"action_receipt"`; the receipt is `detail`. Other entry types are skipped. |

Limits: 64 MiB per input, 1 MiB per receipt or line, 100000 receipts, JSON
nesting depth 64. An input over the total cap is rejected; an over-long line is
reported as one malformed record. The original bytes of every receipt are kept
verbatim (`Receipt.Raw`).

## Format and algorithm

ActionReceipt v1 is a flat envelope:

```json
{"version":1,"action_record":{...},"signature":"ed25519:<128 hex>","signer_key":"<64 hex>"}
```

The signature is Ed25519 over `SHA-256(json.Marshal(action_record))`, where the
record is Pipelock's `ActionRecord` struct in declaration order (Go escaping,
with `�` written as the raw rune). AgentDFIR decodes the record into the
same struct layout and re-encodes it, exactly as Pipelock's own verifier does,
then checks the signature through `seal.VerifyDigest`, the same ed25519 path
that verifies AgentDFIR seals. The test suite checks that this re-encoding
equals the producer's bytes for the frozen fixtures.

The chain link value is `SHA-256` of the whole re-encoded envelope. Each
receipt's `chain_prev_hash` must equal the previous receipt's link value; the
first must be `genesis` or a `g1:` hash that matches its signed `session_open`.
A key rotation starts a new segment at `chain_seq` 0 with a `key_transition`
marker bound to the prior tail.

Parsing is strict, as in Pipelock: duplicate keys, keys that differ only in
case, unknown fields on signed objects and trailing data are malformed. The
unsigned top-level `ext` bag is tolerated and never used.

Exported for the analysis manifest: `receipt.ParserVersion`,
`receipt.Algorithm` and `Trust.SHA256` (digest of the trust file).

## Trust policy file

Keys are pinned in a separate file. Nothing in a receipt makes its own key
trusted.

```json
{
  "keys": [
    {
      "public_key": "4655a7e605c12ebb00a46037881c33c5bca5eb74b45a02e8e7261a7ff5a21678",
      "issuer": "pipelock-prod",
      "not_before": "2026-01-01T00:00:00Z",
      "not_after": "2027-01-01T00:00:00Z",
      "revoked": false
    }
  ]
}
```

`public_key` is the 32-byte ed25519 key in hex. `not_before`, `not_after` and
`revoked` are optional. Unknown fields, bad keys, repeated keys and inverted
windows are rejected. The file is capped at 1 MiB.

## Statuses

Per receipt (`status`):

| Status | Meaning |
|---|---|
| `trusted` | signature valid, key pinned, not revoked, timestamp inside its window |
| `valid_unknown_issuer` | signature valid under the embedded key, which the policy does not pin |
| `key_revoked` | signature valid, policy marks the key revoked |
| `key_expired` | signature valid, timestamp outside the key's window |
| `invalid_signature` | signature does not match the record under the embedded key |
| `malformed` | could not be parsed or fails a required field |

Chain (`chain_status` per receipt and for the input; the input value is the
first issue found, `ok`, or `not_applicable` for fewer than two receipts):

| Status | Meaning |
|---|---|
| `ok` | links and sequence are intact |
| `gap` | sequence skips numbers that never appear in the input |
| `reorder` | receipts are present but out of order |
| `duplicate` | a `chain_seq` repeats (copy or different receipt) |
| `prev_hash_mismatch` | `chain_prev_hash` or a `key_transition` does not bind to the previous receipt |
| `missing_genesis` | the first receipt does not start a chain |
| `run_nonce_change` | the producer run changed without a `session_open` |
| `key_change_unmarked` | signer key changed without a `key_transition` marker |

A report also lists `conflicts`: the same `action_id` and `decision_phase` with
different verdicts.

## Not supported

- **Pipelock receipt v3 (DSSE).** At the pinned upstream commit `170610f`, v3 is
  still opt-in and listed only under `[Unreleased]` in Pipelock's CHANGELOG; the
  latest release is `v3.8.0` (2026-11-09), which does not include it. AgentDFIR
  will not verify a format with no release. v3 input is reported `malformed`.
- **EvidenceReceipt v2** (contract lifecycle, JCS canonicalization) and AARP
  envelopes are not verified.
- **Legacy receipts with `detected_patterns`**, which Pipelock strips before
  verifying, are reported `malformed`.
- **The recorder's outer hash chain** (`prev_hash`/`hash` on each recorder line)
  is not checked; only the receipt chain inside it is.
- **Rotation endorsements** are not checked. Each key, old or new, must be pinned
  in the trust file to be `trusted`.

## Source and license

The record layout and signing projection follow Pipelock
(https://github.com/pipelab-org/pipelock, Apache-2.0, Copyright 2026 Joshua
Waldrep) at commit `d14af975f34f83f00b27d4bf7f21ed39c5f3debd`. The frozen v1
fixtures in `internal/receipt/testdata/pipelock-v1/` are unmodified copies. See
`THIRD_PARTY_NOTICES`.

Re-checked on 2026-12-02 against `170610f6f1f40b68a4cbb0985c740a748ed0fc33`
(Pipelock main): no change under `internal/receipt`, `sdk/conformance`,
`sdk/verifiers`, `docs/specs`, `LICENSE` or `NOTICE` since `d14af97`, and the
frozen v1 fixtures there have the same SHA-256 as the vendored copies.
