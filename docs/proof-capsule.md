# Proof capsules

A proof capsule is a small signed directory cut from a verified case. It carries the findings you select, the sealed line each of their evidence references points to, and enough metadata for someone else to check the result offline, with `agentdfir verify` or with the standard-library Python verifier. Use it to hand one finding to a SOC analyst, a partner or a customer without sending the whole case or the full transcripts.

A capsule is a static file set, not an access-control mechanism. Whoever receives it can copy what it discloses. It cannot be revoked after it is sent.

## Export

```
agentdfir export <case.adfir> --proof-capsule --finding <id> [--finding <id> ...]
                 [--out dir] [--redact secrets,emails,paths,ips[,custom:<file>] | --redact none]
                 [--include-artifact <artifact_id> ...] [--trust-keys file]
                 [--preview] [--approve <digest>] [--produced-at RFC3339] [--sign <key>]
```

| Flag | Meaning |
|---|---|
| `--finding` | Required, repeatable. A finding index (as in `analyze --json`), a finding key (`finding:<rule>\|<first ref>`) or a rule id (every finding of that rule). Same selector as `lineage --finding`. |
| `--out` | Output directory. Default `<case>.capsule`. Must not exist or must be empty, and must be outside the case. |
| `--redact` | Default `all` (secrets, emails, paths, IPs). `custom:<file>` adds your patterns. `none` writes exact excerpts and needs `--approve`. |
| `--include-artifact` | Repeatable. Discloses that sealed artifact verbatim, plus the case's `SHA256SUMS`, `SEAL.sig` and `manifest.jsonl`. Needs `--approve`. |
| `--trust-keys` | Receipt trust policy ([receipts.md](receipts.md)) used for `status_at_export` of cited receipts. |
| `--preview` | Prints `capsule.json` and every excerpt exactly as they would be written, then the disclosure digest. Writes nothing. |
| `--approve` | The digest `--preview` printed. Required whenever the capsule discloses unredacted bytes. A digest from a different selection or policy is refused. |
| `--produced-at` | Fixes `produced_at` (or set `SOURCE_DATE_EPOCH`). It is the only time-dependent field. |
| `--sign` | ed25519 private key. Default: this machine's key. A capsule is always signed. |

The export refuses a case that does not verify (`casepkg.Verify`) or whose `SEAL.sig` is present and invalid. It records a `proof_capsule_generated` line in the case's activity log. Nothing is sent over the network.

Each evidence reference is resolved to one line of a sealed artifact:

| Reference form | Resolved to |
|---|---|
| `path:line (artifact <id12>, offset N)` | that line of the artifact |
| `path (artifact <id12>, byte offset N)` | the line holding byte N |
| `<artifact_id>:<line>` (sealed external logs, receipts) | that line |

A reference is withheld, with the reason in the manifest, when it names no sealed artifact, names a whole artifact without a line or offset, points into a binary artifact, a line longer than 64 KiB or a line that is not UTF-8. Use `--include-artifact` for those when the recipient needs the bytes.

## Layout

```
capsule.json            signed manifest (schema: docs/schemas/proof-capsule-v1.json)
capsule.json.sig        ed25519, `agentdfir sign --file` format
excerpts/e1.txt ...     one disclosed line each
artifacts/<sha256>      verbatim artifacts (only with --include-artifact)
seal/SHA256SUMS         the case seal (only with --include-artifact)
seal/SEAL.sig           the case seal signature, when the case is signed
seal/manifest.jsonl     the case manifest
```

File names carry no case content: excerpts are numbered and artifacts are named by their SHA-256. `capsule.json` lists every other member with its SHA-256 and size. No other file may be present.

Each excerpt records `artifact_id` (SHA-256 of the artifact's plaintext), `line`, `offset`, `length` and `source_sha256` (SHA-256 of the original line bytes, without the newline). A redacted excerpt's text is the redaction of that line with control characters replaced by U+FFFD. An exact excerpt's text is the line itself.

Each claim carries the finding as the case's analysis recorded it (redacted), and one `evidence` entry per `evidence_refs` element: the excerpt that discloses it, or `withheld` with a reason.

## Verify

```
agentdfir verify <capsule> [--pubkey <exporter hex>] [--seal-pubkey <case seal hex>] [--case <case.adfir>] [--trust-keys file] [--json]
python3 -I tools/adfir-verify/adfir_verify.py <capsule> [--pubkey hex] [--seal-pubkey hex] [--json]
```

`agentdfir verify` detects a capsule by its `capsule.json`. Both verifiers run these checks, in this order:

1. `capsule.json.sig` names the SHA-256 of `capsule.json` and is a valid ed25519 signature over it. With `--pubkey`, the signer must be that key.
2. `schema` is `agentdfir.proof-capsule/1`.
3. Every listed member has an allowed path, is a regular file (symlinks are refused), and matches its SHA-256 and size. No unlisted file or directory exists.
4. Every excerpt's `disclosure` is `exact_excerpt` or `redacted_excerpt`; any other value is `ASSERTION_UNSUPPORTED`. An exact excerpt hashes to its `source_sha256`.
5. For each disclosed artifact: its bytes hash to its id; `seal/SHA256SUMS` is the case seal the manifest names; `SHA256SUMS` covers `seal/manifest.jsonl`; `seal/SEAL.sig` verifies with the key given by `--seal-pubkey`; the sealed manifest lists the artifact with that size. Every excerpt of that artifact must be the bytes at its coordinates.
6. A receipt in an exact excerpt is re-verified. `agentdfir verify` parses it with the receipt verifier and the `--trust-keys` policy. The Python verifier checks the ed25519 signature over `signed_payload` and that the excerpt's `action_record` carries the same values.
7. Every claim: one evidence entry per reference, in order; each entry either names an excerpt the capsule carries or is withheld with a reason; the reference names the excerpt's artifact and line (or an offset inside it); a claim graded `verified` or `corroborated`, or with `execution_state` `observed` or `impact_state` `OBSERVED_EFFECT`, discloses at least one excerpt.

`agentdfir verify` with `--case` also checks the capsule against the original case: the case verifies (and its seal verifies with `--seal-pubkey`, when given), its seal digest is the one the capsule names, every excerpt is the line at its coordinates, every redacted excerpt is the redaction of that line under the recorded policy, and every claim equals the finding the case's analysis recorded. The Python verifier does not take a case and does not run detectors.

### Statuses

The result has separate axes and one overall status.

| Axis | Values |
|---|---|
| integrity | `INTACT`, `FAILED` |
| issuer | `ISSUER_PINNED` (signer is the `--pubkey` key), `SIGNATURE_VALID_ISSUER_UNTRUSTED` (no key pinned: a valid signature by an unknown or self-supplied key is not trusted evidence) |
| binding | `ORIGINAL_BOUND_VERIFIED` (every evidence entry is disclosed and bound to the original seal or to the case), `PARTIALLY_BOUND`, `ORIGINAL_BINDING_NOT_VERIFIED`. An excerpt counts as bound only when its text was checked against the original line: an exact excerpt by hash, a redacted excerpt by reproducing its redaction. A redacted excerpt whose redaction is not reproduced (a custom pattern file, or the Python verifier, which never reproduces redaction) is at most `PARTIALLY_BOUND`. |
| reproducibility | `AGREES_WITH_CASE_ANALYSIS` (`--case`, claims equal the case's recorded findings), `REPRODUCTION_NOT_POSSIBLE` (no case; the note says what is missing) |

Overall status when no check fails:

| Status | Meaning |
|---|---|
| `ORIGINAL_BOUND_VERIFIED` | Every claim's evidence is bytes of the original case, bound by a pinned seal key or by the case itself. The claims are still the exporter's assertions about those bytes. |
| `DERIVATIVE_AUTHENTIC` | The capsule is intact and signed. Its excerpts are the exporter's signed derivative; they are not shown to be original bytes (`ORIGINAL_BINDING_NOT_VERIFIED`). |

Failures (exit status 1). When several apply, the first in this list is the overall status and all are listed:

| Status | Cause |
|---|---|
| `UNSUPPORTED_SCHEMA` | `schema` is not `agentdfir.proof-capsule/1` |
| `MANIFEST_SUBSTITUTED` | `capsule.json` is not the file its signature covers |
| `SIGNATURE_INVALID` | signature missing, malformed or not valid |
| `SIGNER_NOT_PINNED_KEY` | valid signature by a key other than `--pubkey` |
| `PATH_UNSAFE` | a listed path outside the allowed set, listed twice, or not a regular file |
| `UNLISTED_FILE` | a file or directory the manifest does not list |
| `ARTIFACT_MISSING` | a listed excerpt, artifact or seal file is missing |
| `ARTIFACT_ALTERED` | a listed artifact or seal file does not match its hash |
| `EXCERPT_ALTERED` | an excerpt does not match its hash, its source hash, the disclosed artifact or the case |
| `ORIGINAL_BINDING_FAILED` | a disclosed artifact or the `--case` does not bind to the seal the capsule names |
| `RECEIPT_FORGED` | a receipt in an exact excerpt fails its own signature, or differs from the capsule's record of it |
| `ASSERTION_UNSUPPORTED` | a claim is not supported by the evidence the capsule carries (or, with `--case`, differs from the case's finding) |

Receipt statuses keep the names of [receipts.md](receipts.md): `trusted`, `valid_unknown_issuer`, `key_revoked`, `key_expired`, `invalid_signature`, `malformed`. `valid_unknown_issuer` is the receipt-level form of `SIGNATURE_VALID_ISSUER_UNTRUSTED`. `invalid_signature` and `malformed` on a re-checked receipt are `RECEIPT_FORGED`. A receipt in a redacted excerpt cannot be re-checked and is shown as `not_rechecked_redacted` with the exporter's `status_at_export`. The Python verifier does not evaluate issuer trust policies; it reports `signature_valid`.

## What a capsule proves, and what it does not

- A valid signature proves the capsule was not changed since the key holder signed it. Who the key holder is comes from `--pubkey`, which the recipient must obtain independently. There is no trust on first use.
- A redacted excerpt proves only what the exporter signed. Without the case or a disclosed artifact it cannot be shown to come from the original evidence, and a fragment of a file cannot be proved to belong to that file without the whole file. No Merkle or zero-knowledge inclusion proof is attempted.
- An exact excerpt of a disclosed artifact, with the case seal verified by a pinned key, is original bytes. The finding about those bytes is still an assertion: the capsule does not carry the rule inputs, so the claim's predicate is not re-run. `--case` compares claims with the case's recorded analysis; `agentdfir verify --reproduce <case>` re-derives that analysis.
- Proof grade, attribution, execution and impact fields are copied from the case's analysis. A capsule never raises them.
- A claim whose finding has no `proof_grade` (transcript findings, which predate grades: [action-proof.md](action-proof.md#proof-grades), Compatibility) has none in the capsule either: `verify` prints `grade not set`, and both verifiers leave `proof_grade_asserted` out of their JSON. No grade is not the grade `none`.
- Nothing here is a claim of legal admissibility or of absolute truth.

## Privacy

- Excerpts are redacted by default with every category (`secret`, `email`, `path`, `ip`). A mask is `[REDACTED:<category>:<8 hex>]`; the hex prefix lets someone holding a candidate value confirm it, as in [ediscovery.md](ediscovery.md). The same holds for `source_sha256`: with the rest of a redacted line visible, a reader with a guess for the masked value can test it.
- Raw disclosure (`--redact none`, `--include-artifact`) requires `--preview` and the matching `--approve` digest. `seal/manifest.jsonl` lists every artifact path of the case, and its hash and file names can identify a machine or a user; include it only when the recipient needs original binding.
- Evidence references, claim ids and findings are redacted with the same policy as excerpts. Case id, seal digest and the seal signer key are always present.
- The capsule carries no private key, no credential file and no model reasoning beyond the finding's recorded confidence reasons. Output files are created mode 0600 in directories mode 0700.

## Measured size

`go test ./internal/cli -run TestProofCapsuleSize -v` builds every simulated scenario, exports one redacted capsule with every finding and one with finding 0, and logs the sizes and withheld counts. Results are recorded in `release-evidence.json` (gate P0.12). Size reduction is reported per scenario together with the number of withheld references; a capsule that withholds evidence is not counted as a compression success.

## Examples

```
agentdfir export case.adfir --proof-capsule --finding SHELL_EXECUTION --sign issuer.key
agentdfir verify case.adfir.capsule --pubkey <issuer hex>
# status: DERIVATIVE_AUTHENTIC, binding ORIGINAL_BINDING_NOT_VERIFIED

agentdfir export case.adfir --proof-capsule --finding SHELL_EXECUTION --include-artifact <id> --preview
agentdfir export case.adfir --proof-capsule --finding SHELL_EXECUTION --include-artifact <id> --approve <digest> --out exact.capsule
python3 -I tools/adfir-verify/adfir_verify.py exact.capsule --pubkey <issuer hex> --seal-pubkey <case seal hex>
# status: ORIGINAL_BOUND_VERIFIED
```

Negative examples, one per failure status, are built and checked by both verifiers in `TestProofCapsule` (`internal/cli/capsule_cmd_test.go`).

## Limits

- A whole-artifact reference (no line or offset) is withheld even when the artifact is disclosed with `--include-artifact`; the artifact's bytes are then in the capsule but the claim's binding axis stays below `ORIGINAL_BOUND_VERIFIED`.
- Disclosed artifacts are capped at 256 MiB each; an excerpt at 64 KiB; a capsule at 256 findings.
- Redaction of a redacted excerpt is reproduced only by `agentdfir verify` (both with a disclosed artifact and with `--case`), and not when a custom pattern file was used. Where it is not reproduced, the excerpt is not counted as bound, so the same redacted capsule with a disclosed artifact is `ORIGINAL_BOUND_VERIFIED` under `agentdfir verify` and `DERIVATIVE_AUTHENTIC` under the Python verifier.
