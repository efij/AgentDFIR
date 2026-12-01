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
| Pinned manifest | T `4fe185e`, every tracked file | clean checkout | new `tools/sigma-import/generate.py` | new | none | Task 3 | `test_generate.py` (two runs, identical SHA-256, equal to committed) | done | `tools/sigma-import/README.md` |
| Inventory, every upstream item | T, 4,061 tracked files | none | `rules/upstream/inventory.json` | new | class framework/behavior/general from the top directory | Task 3 | counts computed by the generator | done | below |
| Lockfile | T, 589 consumed files with blob SHA | none | `rules/upstream/threatdefence.lock.json` | new | none | Task 3 | `test_generate.py` | done | `tools/sigma-import/README.md` |
| Attribution | T `LICENSE` | none | `THIRD_PARTY_NOTICES`, pack `attribution` block | new | none | Task 3 | `TestSnapshotAge` checks attribution | done | `THIRD_PARTY_NOTICES` |
| Rule ID collisions | T | none | `rulepack.CheckIDCollisions`, used by `rules validate` and the generator | new | hand-written packs may still share a rule (starter/community `CURL_PIPE_SHELL`); imported rules may not | Task 3 | `TestCheckIDCollisions` | done | |
| Pack validation | T | none | `validatePack` (`rulepack.go`) | extended | rejects unknown modifiers, regex or value over 2,048 bytes, duplicate IDs in a pack, references with `..`, leading `/`, `\` or `~` | Task 3 | `TestFieldsValidation`, `TestValidateRejectsDuplicateIDsAndTraversal` | done | |
| Stale marking | T commit date | none | `rules list` (`rules_cmd.go`) | extended | pack carries `attribution.snapshot_date`; STALE past 30 days | Task 3 | `TestSnapshotAge` | done | `tools/sigma-import/README.md` |
| Rollback | T | git history | documented procedure, `analyze --no-builtin-packs --rules <dir>` | covered | no new command | Task 3 | none (procedure) | done | `tools/sigma-import/README.md` |
| IOC import | T `iocs/indicators.csv`, 1,808 rows | none | `internal/ioc` incident pack, `hunt --iocs` | extended | adds `source`, `review_by`; past `review_by` is skipped as stale | Task 3 | `TestReviewByExpiry`, `TestThreatDefenceIOCPackLoads` | done | below |
| Exposure data | T `exposure/` | none | not imported | excluded | exposed consoles are not threat indicators | Task 3 | inventory | done | |

Inventory counts at `4fe185e` (from `rules/upstream/inventory.json`):
4,061 files; supported 470, partial 6, partial:untested 106, unsupported 235,
excluded 3,244. By kind: Sigma 344 detection files plus 5 correlation files
(5 retired), YARA 67, Suricata 148, Zeek scripts 20 (all `unsupported`: they
need their own engines, whose output loads through the yara-match,
suricata-eve and zeek adapters); Sentinel 399, Splunk 373, Elastic 12,
generated queries 1,394 (`excluded`: queries for other engines; the Sigma
source is imported instead); IOC feeds 569 (`excluded`: derived from
`iocs/indicators.csv`); exposure 7 (`excluded`).

IOC conversion: 1,808 rows, 1,683 converted. Not converted: port 39,
favicon_mmh3 35 and md5 20 (no AgentDFIR indicator kind matches them), and
31 values below the minimum length `ioc.Indicator.validate` accepts. 21
converted rows had a `review_by` before the upstream commit date and are
skipped as stale by `hunt`. Shared consoles: `feeds/ipv4.txt` holds 38 IPs
that are also in `exposure/consoles.csv`; `iocs/indicators.csv` holds 58
such IPs (the feed is a subset). All 58 are imported at `low` confidence with
the note "shared/exposed console; context only".

### P0.2 Semantic detection import

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|
| `fields` evaluator | T Sigma, 344 rules in the pack | `endpoint.Record.Raw` (Task 2) | `rulepack.Rule.MatchRecord` (`fields.go`) | new | follows `tests/sigma/run_tests.py`: whole-field case-insensitive values, `*` `?` wildcards with escapes, case-sensitive `re` search, null only for absent fields | Task 3 | `TestFieldsValueSemantics`, `TestFieldsListsAllMissingAndNull`, `TestFieldsSelectionsAndConditions` | done | `tools/sigma-import/README.md` |
| Logsource routing | T logsources (17 shapes) | adapter Source names | `rulepack.LogsourceMatches` | new | Sysmon matches both windows and linux products; generic JSONL (`export`) carries no OS and matches every OS product; Azure services all route to `azure-activity` | Task 3 | `TestFieldsLogsourceGating`, `TestThreatDefencePackLogsources` | done | |
| Correlations | T, 5 rules (event_count 3, value_count 2) | ordered records | `rulepack.Correlator` | new | sliding per-key window; fires on the event that reaches `gte`, then clears the key; keys capped, least recently updated evicted; records missing a group-by field are not counted | Task 3 | `TestCorrelationEventCount`, `TestCorrelationValueCount`, `TestCorrelatorBoundsKeys` | partial | below |
| Differential | T `tests/sigma/fixtures`, 237 files, 1,379 events | pySigma 2.2.0 in a scratch venv | `TestThreatDefenceFixtures` | new | none found | Task 3 | `TestThreatDefenceFixtures` plus oracle dump | done | `testdata/upstream/threatdefence/README.md` |
| Sigma export | pack rules | none | `export.SigmaYAML` | extended | fields rules re-emit the upstream id, logsource and detection; correlations are skipped and counted | Task 3 | `TestSigmaExport` | done | |

Correlation justification: P0.7 asks for per-principal stateful event
windows, and C7 allows a bounded window in the `fields` evaluator when the
chain engine does not fit. `internal/chain` matches ordered steps of
different predicates, not counts of one predicate per key, so the counter
lives in `rulepack.Correlator`. Sigma leaves window alignment to the
backend; a sliding window also catches bursts that straddle a fixed-window
boundary. The upstream runner does not evaluate correlations, so these five
rules are `partial`, tested only by AgentDFIR unit tests.

Differential result (pinned `4fe185e`, pySigma 2.2.0, Python 3.12):

| Measure | Count |
|---|---|
| Sigma files | 349 (339 active detections, 5 correlations, 5 retired) |
| Rules in the pack | 344 (339 detections, 5 correlations) |
| Supported | 232 |
| Partial | 6 (5 correlations, 1 webserver rule on `cs-headers`) |
| Partial:untested (no upstream fixture) | 106 |
| Unsupported Sigma rules | 0 |
| Fixture events | 1,379 (1,355 for rules in the pack, 24 for retired rules) |
| Go vs expected, own rule | 1,355 of 1,355 agree |
| Go vs pySigma oracle, own rule, per event | 1,355 of 1,355 agree |
| Go vs pySigma oracle, every event against every non-correlation rule | 467,481 of 467,481 agree (894 matches) |

The last row runs every fixture event through every rule, bypassing
logsource routing, to test value and condition semantics beyond each
rule's own fixtures. The oracle is upstream's `run_tests.py`, loaded as a
module in the scratch venv; it is not vendored.

Older binaries reject `--rules rules/` with `invalid match.type "fields"`
once this pack is in the directory.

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
