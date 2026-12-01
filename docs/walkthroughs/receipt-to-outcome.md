# Walkthrough: signed receipts into a case, and what they do not prove

Pipelock writes signed ActionReceipt v1 receipts for the decisions its mediator makes. This walkthrough seals a receipt file into a case, verifies it at analysis time against a trust policy, reproduces the analysis, and then seals a copy with one receipt missing.

A receipt proves the mediator's decision within its scoped channel, not the action's outcome. Outcome needs an independent witness (an OS, service or resource record), which is why every receipt finding carries `proof_grade: none`.

Run with the 5.45 branch build in a fresh temporary `HOME`, on the frozen Pipelock conformance chain (`internal/receipt/testdata/pipelock-v1/action-receipt-v1-chain.jsonl`, Apache-2.0, see its NOTICE). Paths are shortened to `/tmp/demo`; the analyze lines for stages with nothing to report are left out.

`trust.json` pins the conformance key:

```json
{"keys":[{"public_key":"4655a7e605c12ebb00a46037881c33c5bca5eb74b45a02e8e7261a7ff5a21678","issuer":"conformance"}]}
```

## Commands and output

```
$ agentdfir collect --out case.adfir --external-log receipts.jsonl --source-name pipelock
  sealed f17357e9e3ed6ce7  pipelock  receipts.jsonl (5716 bytes, pipelock-receipt)
  Seal 285ae0f800c407e7 · round 1 · signed 66ba26e6c229c2b3 · anchored
Case:      ADFIR-20261201-220551-6e235269
Package:   case.adfir
Round:     1
Sealed:    SHA256SUMS written; run `agentdfir verify` to confirm integrity, then `agentdfir analyze` to read the sealed logs.

$ agentdfir analyze case.adfir --trust-keys trust.json
Normalized: 0 events, 0 entities, 0 relationships (0 artifact(s) parsed, 0 reused from the overlay)
Sealed receipts f17357e9e3ed (pipelock): 5 receipt(s), chain ok
Endpoint correlation: 0 checked — 0 CORROBORATED, 0 CONTRADICTED, 0 outside coverage; 0 unlogged agent records

1 finding(s):

INFO — Signed decision receipts verified [RECEIPT_REPORT]
  Finding: 5 receipt(s) checked with agentdfir-receipt/1 (pipelock action_receipt v1) (ed25519(sha256(json.Marshal(action_record)))): trusted=5; chain ok. A receipt proves the mediator's decision within its scoped channel; not the action's outcome.
  Evidence: f17357e9e3ed6ce7926ae4579c184404bbe7f92444e89465c1af323730d4b8e2:1
  Evidence: CLAIMED    Second witness: CLAIMED

Results: case.adfir/detections   (open them: agentdfir serve case.adfir)

$ python3 -c "...print options and rule_set.digest from detections/analysis-manifest.json"
{
 "trust_keys": {
  "path": "trust.json",
  "sha256": "f56e55fe3aa5acfb7f488e2ee48fa5b531afd5e09d5c2e9e45fe4b3b76f1b6ce",
  "size": 116
 },
 "receipt_parser_version": "agentdfir-receipt/1 (pipelock action_receipt v1)",
 "receipt_algorithm": "ed25519(sha256(json.Marshal(action_record)))"
}
rule_set.digest sha256:905443eede0bbfc833cdca63b8fa547be845d4d2aa5f3d2aa6bc52a17c5d5ebc

$ agentdfir verify --reproduce case.adfir
Reproducing the analysis recorded 2026-12-01T22:05:52Z by agentdfir 5.1.0, from the sealed evidence only…
Recorded fingerprint:   sha256:67e0773d6d5e7144ed80301aab6e9bc19b3f1d481c9a35d62fa6c94fca96c495 (1 finding(s))
Reproduced fingerprint: sha256:67e0773d6d5e7144ed80301aab6e9bc19b3f1d481c9a35d62fa6c94fca96c495 (1 finding(s))
Result:             REPRODUCED — the same findings from the same sealed evidence

$ # receipts with the third one removed, sealed as a second round
$ agentdfir collect --out case.adfir --external-log gap.jsonl --source-name pipelock
  Earlier rounds verified (signature valid, matches the anchor, quick check)
Adding round 2 to the existing package case.adfir
  sealed 85477e34013ab037  pipelock  gap.jsonl (3384 bytes, pipelock-receipt)
  Seal 42187ae43f5faa27 · round 2 · signed 66ba26e6c229c2b3 · anchored
Round:     2

$ agentdfir analyze case.adfir --trust-keys trust.json
3 finding(s):

HIGH — Decision Receipts Fail Verification [RECEIPT_VERIFICATION_FAILED]
  Finding: Receipts in this file fail signature, trust, chain or consistency checks: line 3: chain gap. The record of what the mediator decided is not intact; it says nothing either way about what the action did.
  Evidence: 85477e34013ab03726507d6f2efa81d99777ece4d8ab18c2230e25c1b1e071a5:3
  Evidence: CLAIMED    Second witness: CLAIMED
  MITRE: T1565.001 

INFO — Signed decision receipts verified [RECEIPT_REPORT]
  Finding: 5 receipt(s) checked with agentdfir-receipt/1 (pipelock action_receipt v1) (ed25519(sha256(json.Marshal(action_record)))): trusted=5; chain ok. A receipt proves the mediator's decision within its scoped channel; not the action's outcome.
  Evidence: f17357e9e3ed6ce7926ae4579c184404bbe7f92444e89465c1af323730d4b8e2:1
  Evidence: CLAIMED    Second witness: CLAIMED

INFO — Signed decision receipts verified [RECEIPT_REPORT]
  Finding: 3 receipt(s) checked with agentdfir-receipt/1 (pipelock action_receipt v1) (ed25519(sha256(json.Marshal(action_record)))): trusted=3; chain gap. A receipt proves the mediator's decision within its scoped channel; not the action's outcome.
  Evidence: 85477e34013ab03726507d6f2efa81d99777ece4d8ab18c2230e25c1b1e071a5:1
  Evidence: CLAIMED    Second witness: CLAIMED

Results: case.adfir/detections   (open them: agentdfir serve case.adfir)
```

## What to read in the output

- `collect` recognizes the file as receipts (`pipelock-receipt`) and seals it like any external log. Nothing is verified at collection.
- `analyze --trust-keys` verifies each sealed receipt with the existing ed25519 path and the pinned key: 5 `trusted`, chain `ok`, reported as one `RECEIPT_REPORT`.
- The analysis manifest records the trust policy by SHA-256, the receipt parser and the proof algorithm, so `verify --reproduce` re-runs the same check and gets the same fingerprint.
- The second round holds a copy with the third receipt removed. Its chain has a gap at line 3, so `RECEIPT_VERIFICATION_FAILED` is raised against that sealed line. The finding says what it does not show: whether the actions ran.
