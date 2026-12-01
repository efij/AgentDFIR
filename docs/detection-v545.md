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

### P0.9 Freshness and operational adoption

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|
| P0.9-DRIFT daily upstream drift | T `4fe185e` | `rules/upstream/threatdefence.lock.json` (`.repo`, `.commit`) from the Sigma import task | pattern of `.github/workflows/release-drift.yml` | new | Report only: fails when upstream HEAD differs from the lock; opens nothing, writes nothing | Task 8 | P09-WF-YAML, P09-WF-DRIFT-LOCAL | Done locally; not run on Actions (P09-WF-GHA BLOCKED); fails with a clear message until the lockfile lands | `.github/workflows/upstream-drift.yml` |
| P0.9-WEEKLY changed-file review | T `4fe185e` | same lockfile | none | new | Same check plus the upstream files changed since the lock; upstream fetched as git objects only, never checked out or run | Task 8 | P09-WF-DRIFT-LOCAL | Done locally; not run on Actions | `.github/workflows/upstream-weekly.yml` |
| P0.9-MONTHLY conformance rerun | T `4fe185e` | upstream benchmark suite from the conformance task | `internal/cli/benchmark_cmd.go` (`--quick --no-perf --json`) | new | Rebuild, `go test ./internal/rulepack/...`, quick benchmark JSON kept as a run artifact | Task 8 | P09-WF-MONTHLY-LOCAL | Done locally; upstream suite not yet on this branch | `.github/workflows/upstream-monthly.yml` |
| P0.9-LEDGER comparison ledger | T, S, P, AO | upstream clones at the pinned commits | none | new | Machine-readable: license with evidence, category, capability boundaries, what AgentDFIR consumes, integration status, measured test counts. No ranking | Task 8 | P09-LEDGER | Done | [`comparison-ledger.json`](comparison-ledger.json) |
| P0.9-SIEM Sentinel, Splunk, Elastic examples | none | none | `internal/export/ocsf.go`, `internal/export/sarif.go`, `internal/export/sigma.go`, `internal/realtime/alert.go` (file, syslog, webhook sinks) | covered | No new code. Webhook sends no auth header, so direct posting to HEC, Logs Ingestion API or Elasticsearch needs a relay | Task 8 | P09-SIEM-SAMPLES, P09-SIEM-LIVE | Output format validated locally; live SIEM BLOCKED | [`integrations/`](integrations/sentinel.md) |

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
