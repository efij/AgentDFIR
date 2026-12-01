# v5.45 detection ledger

Tracks every work package for v5.45.0: detection of agentic threats in external
telemetry, alert-to-sealed-case import, proof grades and signed receipts. Each
row names its source commit, the existing code it extends, its test IDs and its
status. Machine-readable gate results live in
[`release-evidence.json`](../release-evidence.json). A status of BLOCKED means
the check could not run here, not that it passed.

## Baseline

| Item | Value | Evidence |
|---|---|---|
| Branch point | `main` at `072afbf2dca42fa3bffcc850b2fa476e1a1a45f7` | `git rev-parse origin/main` |
| Latest release | v5.1.0, published 2026-11-30, 26 assets | `gh release view v5.1.0` |
| v5.1.0 tag commit | `e56c7b26a389ca0a65f226d69212d07f4eed7f03` | `git rev-parse v5.1.0^{commit}` |
| Baseline gates | gofmt, vet, build, race tests, quick benchmark | `release-evidence.json`, gate `V1-baseline` |

### Go version: README badge, go.mod and CI

- `go.mod:3` declares `go 1.27.0` and has no `toolchain` line.
- `.github/workflows/ci.yml:22,60,82` bootstrap Go `1.24` with `actions/setup-go`.
  With the default `GOTOOLCHAIN=auto`, that bootstrap downloads the go.mod
  toolchain. The CI log of run 46421523928 (main, 2026-11-30) shows
  `go: downloading go1.27.0` and a `golang.org/toolchain@v0.0.1-go1.27.0` GOROOT.
  `ci.yml:25` already runs gofmt from that switched toolchain on purpose.
- `README.md:11` shows a `Go ≥1.22` badge. Go 1.21 or later can build the
  module only by downloading go1.27.0; with `GOTOOLCHAIN=local` or no network,
  the real minimum is Go 1.27.0. The badge understates the requirement.
- Outcome: the badge is wrong as a minimum version. README changes belong to
  the docs task of this release, which updates the badge to 1.27. CI needs no
  change.

## Upstream sources

| ID | Source | Commit | License | Use in this release |
|---|---|---|---|---|
| T | ThreatDefence agentic-attack-detections | `4fe185e671b52d94acdb1007372f72862d1df5c3` | MIT | Sigma subset import, fixtures, IOCs (P0.1, P0.2) |
| S | SOCFortress Wazuh-Rules, `Agentic AI Attacks` | `5b752c7110a1952f6dcd9f1c9a89b489c1b94c08` | Unclear, see below | Comparator only (P0.10) |
| P | Pipelock | pinned in the receipt task | Apache-2.0 | ActionReceipt v1 verification (P0.8) |
| AO | Adrian-OSS | not pinned | n/a | NOT_APPLICABLE, see below |

## Work packages

Columns for every row: gap ID, upstream commit and blob, observable
prerequisites, existing implementation path or ID, classification
(covered, partial, new, unsupported), semantic difference, owner, test IDs,
status, docs link.

### P0.1 Source inventory and intelligence supply chain

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|

### P0.2 Semantic detection import

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|

### P0.3 Endpoint, network and cloud evidence

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|

### P0.4 SOC alert to sealed case

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|

### P0.5 Attribution, execution and confidence

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|

### P0.6 Regression, conformance and release

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|

### P0.7 Sensor matrix

Correlation windows: the five upstream correlation rules (`event_count` and
`value_count` over a timespan) need bounded per-key event windows. P0.7 calls
for per-principal stateful event windows, which is the justification for
adding them. They are implemented only where the semantics match exactly;
otherwise they are marked unsupported with the reason.

Per-source capability matrix:

| Source | Acquire | Parse | Offline | Continuous | Corroborate | Contradict | Export | Schema version | Privileges | Sample origin | Drop observability | Tested OS | Test ID |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|

### P0.8 Signed receipts and coverage rigor

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|
| ActionReceipt v1 verify (single, JSONL, recorder lines) | Pipelock d14af97 internal/receipt/receipt.go:29, action.go:117, chain.go:43 | none | none: internal/seal signs files only (seal.go:194,272) | direct | same canonical bytes and strict parse; rotation endorsements, outer recorder chain, legacy detected_patterns not checked | receipt task | internal/receipt TestFrozenSingle, TestFrozenChain | DONE | docs/receipts.md |
| Trust policy (pinned keys, issuer, validity, revoked) | none upstream (Pipelock pins keys by flag) | none | none | complementary | statuses trusted, valid_unknown_issuer, key_revoked, key_expired; window checked against the signer-asserted timestamp | receipt task | TestRevokedAndExpired, TestWrongKeyAndTamper, TestTrustFileValidation | DONE | docs/receipts.md |
| Chain defects and conflicts | Pipelock chain.go verifyChainTrusted | none | none | direct | reports every defect (gap, reorder, duplicate, prev_hash_mismatch, missing_genesis, run_nonce_change, key_change_unmarked) instead of stopping at the first | receipt task | TestChainDefects, TestKeyRotationTwoKeys, TestConflict | DONE | docs/receipts.md |
| Decision is not outcome | spec P0.8 | none | none | direct | no executed/not-executed field; fixed `proves` string on every result | receipt task | TestBlockedAndPermittedAreDecisionsOnly | DONE | docs/receipts.md |
| Malformed and oversized input | Pipelock receipt.go Unmarshal (duplicate keys, aliases, unknown fields) | none | none | direct | caps: 64 MiB input, 1 MiB line, depth 64 | receipt task | TestMalformed, TestHugeInput | DONE | docs/receipts.md |
| Pipelock receipt v3 (DSSE) | Pipelock CHANGELOG [Unreleased], internal/receipt/v3 | upstream release | none | direct | unreleased upstream format | none | none | UNSUPPORTED | docs/receipts.md |
| CLI `--trust-keys`, sealing raw receipts, repro.Manifest fields, evidence lineage | plan C4, C9 | this package | collect/IngestFile, repro.Manifest | direct | ParserVersion, Algorithm, Trust.SHA256 exported for it | integration task | none yet | NOT_STARTED in this branch | none |

### P0.9 Freshness and operational adoption

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|

### P0.10 Differential defensibility

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|

## Reconciliation notes

### Issue #79: agent directories moved by an environment variable

Open proposal with three questions still waiting on the owner. This release
does not implement it and adds nothing that overlaps it. Status:
NOT_APPLICABLE to v5.45.0, tracked on the issue.

### PR #80: Antigravity detection and collection

External fork PR by seanthegeek, open, with no CI checks run and six caveats
stated by its author. This release neither merges it nor builds a second
Antigravity collector. Status: NOT_APPLICABLE to v5.45.0, tracked on the PR.

### Adrian-OSS

Adrian-OSS keeps its verdicts in SQLite and behind a REST API, and rewrites
`events.jsonl` on every run. It documents no decision export format, so there
is nothing stable to import. The adapter, and the mitigation and SOAR hand-off
built on it, are NOT_APPLICABLE with that reason. No adapter is built.

### SOCFortress license

The Wazuh-Rules repository has no LICENSE file; the license appears only as a
README badge. Its rule XML is not copied into this repository. AgentDFIR ships
its own minimal Wazuh decoder and rules for its alerts, and runs the
SOCFortress rules only as a local, unredistributed comparator during
conformance testing.
