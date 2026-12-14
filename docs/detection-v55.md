# v5.5 detection ledger

This release was renamed to 5.5.0 before it was published. The ledger moved
here from its earlier file name; rows and commits are unchanged.

Tracks every work package for v5.5.0: detection of agentic threats in external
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
- Resolved: `README.md:11` now shows `Go ≥1.27.0` (release-evidence
  `V1-GO-VERSION-BADGE`, PASS row of WP9).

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

IOC conversion: 1,808 rows, 1,679 converted. Not converted: port 39,
favicon_mmh3 35 and md5 20 (no AgentDFIR indicator kind matches them),
31 values below the minimum length `ioc.Indicator.validate` accepts, and
4 values dropped by review because they can never match as written:
three globs (`cfg*.txt`, `pwn*.aspx`, `*_FSM.jsonl`) and one CIDR range
stored as a domain (`92.255.57.0/24`). Indicators match literally. The
review also lowers 15 indicators to `low`: four vendor telemetry hosts and
two CAI URLs on Alias Robotics hosts that every legitimate install contacts,
and nine generic strings such as `SystemUpdate` and `/api/beacon`. Both
lists, with a reason per value, are `IOC_LOW` and `IOC_DROP` in
`tools/sigma-import/generate.py`; the drops, with their source and
`source_url`, are listed in `counts.iocs.reviewed_overrides` of
`rules/upstream/inventory.json`. 21
converted rows had a `review_by` before the upstream commit date and are
skipped as stale by `hunt`. Shared consoles: `feeds/ipv4.txt` holds 38 IPs
that are also in `exposure/consoles.csv`; `iocs/indicators.csv` holds 58
such IPs (the feed is a subset). All 58 are imported at `low` confidence with
the note "shared/exposed console; context only".

### P0.2 Semantic detection import

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|
| `fields` evaluator | T Sigma, 344 rules in the pack | `endpoint.Record.Raw` (Task 2) | `rulepack.Rule.MatchRecord` (`fields.go`) | new | follows `tests/sigma/run_tests.py`: whole-field case-insensitive values, `*` `?` wildcards with escapes, case-sensitive `re` search, null only for absent fields | Task 3 | `TestFieldsValueSemantics`, `TestFieldsListsAllMissingAndNull`, `TestFieldsSelectionsAndConditions` | done | `tools/sigma-import/README.md` |
| Logsource routing | T logsources (17 shapes) | adapter Source names | `rulepack.LogsourceMatches` | new | Sysmon routes to the linux product when Channel or Provider names `Linux-Sysmon`, otherwise to windows; generic JSONL (`export`) carries no OS and matches every OS product; Azure services all route to `azure-activity` | Task 3 | `TestFieldsLogsourceGating`, `TestThreatDefencePackLogsources` | done | |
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
| Original field names for field rules | T `4fe185e` Sigma logsources process_creation, file_event, dns_query, registry_set, proxy, webserver, cloudtrail, azure, okta | adapter has the field | `endpoint.Record.Raw` + `SetRaw` (endpoint.go), filled in sysmon-xml, evtx, jsonl/csv, auditd, eslogger, tetragon, falco, cloud-audit, squid, zeek, dns-log | partial | Sigma names only where the source holds the value; ParentImage absent for auditd and eslogger; Tetragon command lines rebuilt from binary + arguments | Task 2 | `TestRawSysmonXML`, `TestRawEVTX4688Aliases`, `TestRawEvtxDumpJSON`, `TestRawGenericJSONLAndCSV`, `TestRawAuditd`, `TestRawLinuxAndMacOSAliases`, `TestRawCloud`, `TestRawSquidZeekDNS` | parse done; evaluated offline and live (Task 4) | [endpoint-corroboration.md](endpoint-corroboration.md#raw-field-view) |
| Web server access logs | T webserver rules (`cs-uri-stem`, `cs-uri-query`, `cs-user-agent`, `cs-method`, `cs-host`, `cs-referer`) | Apache/Nginx common or combined | new `webaccess` adapter (web.go) | new | combined logs have no request headers: `cs-headers` rules cannot match; `cs-host` only from vhost combined | Task 2 | `TestWebAccessFieldTable`, `TestExternalHostileInput/webaccess` | parse done; evaluated offline and live (Task 4) | [endpoint-corroboration.md](endpoint-corroboration.md#web-access-logs-proxy-and-waf-json-suricata-okta-wazuh-yara-otlp) |
| Structured proxy and WAF records | T proxy rules (`c-uri`, `c-useragent`, `cs-host`, `cs-method`) | JSON export with W3C names or a documented alias | new `proxy-json` adapter (web.go); `squid` gains the same names | new | metadata only; no HTTPS body | Task 2 | `TestProxyJSONFieldTable`, `TestRawSquidZeekDNS` | parse done; evaluated offline and live (Task 4) | [endpoint-corroboration.md](endpoint-corroboration.md#web-access-logs-proxy-and-waf-json-suricata-okta-wazuh-yara-otlp) |
| Suricata EVE | T Suricata content (native rules stay on Suricata) | eve.json | new `suricata-eve` adapter | new | `alert` events are another engine's verdict (`external-alert`), not observations | Task 2 | `TestSuricataFieldTable` | parse done; evaluated offline and live (Task 4) | [endpoint-corroboration.md](endpoint-corroboration.md#web-access-logs-proxy-and-waf-json-suricata-okta-wazuh-yara-otlp) |
| Okta System Log | T okta rule (`client.userAgent.rawUserAgent`) | System Log JSON | new `okta` adapter | new | identity events, kind `identity` | Task 2 | `TestOktaFieldTable` | parse done; evaluated offline and live (Task 4) | [endpoint-corroboration.md](endpoint-corroboration.md#web-access-logs-proxy-and-waf-json-suricata-okta-wazuh-yara-otlp) |
| Entra sign-in and audit logs | T azure signinlogs (`ResultType`, `userAgent`), auditlogs (`properties.message`) | diagnostic-settings JSON | `cloud-audit` Azure path (cloud.go) | partial | `ResultType`/`userAgent` aliases only for `*SignInLogs` categories; Graph API sign-in exports are not sniffed | Task 2 | `TestRawCloud` | parse done; evaluated offline and live (Task 4) | [endpoint-corroboration.md](endpoint-corroboration.md#raw-field-view) |
| Wazuh alerts as input | S alert shape | alerts.json | new `wazuh-alert` adapter | new | kind `external-alert`; sealing and the no-double-witness rule belong to Task 5 | Task 2 | `TestWazuhFieldTable` | parse done | [endpoint-corroboration.md](endpoint-corroboration.md#web-access-logs-proxy-and-waf-json-suricata-okta-wazuh-yara-otlp) |
| YARA / YARA-X matches | T YARA content (imported scanner output; since v6 also `hunt --yara`, AgentDFIR's subset scanner) | scanner text or JSON output | new `yara-match` adapter | new | scanner metadata recorded as claimed; no timestamps in the output, so the file time is used and noted | Task 2 | `TestYARAFieldTable` | parse done | [endpoint-corroboration.md](endpoint-corroboration.md#web-access-logs-proxy-and-waf-json-suricata-okta-wazuh-yara-otlp) |
| OTLP traces | none | OTLP/JSON file | new `otlp-json` adapter | new | span events and links not read; `issuer`/`tenant` from resource attributes | Task 2 | `TestOTLPFieldTable` | parse done; joins pending later tasks | [endpoint-corroboration.md](endpoint-corroboration.md#web-access-logs-proxy-and-waf-json-suricata-okta-wazuh-yara-otlp) |
| Transcript-free evaluation, offline and live | T field rules; C5 | a loaded or tailed endpoint log | `correlate.EvaluateExternal` / `ExternalEngine` (external.go), called from `analyze --endpoint` (analysis/external.go), `hunt --endpoint`, `monitor --record --tail --detect` (recorder/live.go) | new | attribution `unknown`; every matching rule survives, the same rule on the same event identity within 5 min is suppressed with a reason; external alerts are `EXTERNAL_ALERT` leads, never witnesses; rules with no loaded logsource are listed not evaluated; correlations in event-time order through a 1 min reorder window; restart checkpoint per tailed source; loss `UNKNOWN` where unknowable | Task 4 | `TestExternal*`, `TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`, `TestMonitorTailDetectAgreesWithBatch`, `TestMonitorDetectTranscriptOnlyUnchanged`, `TestLiveTap*`, `TestLiveTranscriptRuleSetIsPinned` | done; perf gate V3-stream-latency in release-evidence.json | [realtime-detection.md](realtime-detection.md#live-detection-on-endpoint-logs-monitor---record---tail-file---detect) |
| Hostile input bounds | review focus 1 | none | `scanLines` / `readLine` (endpoint.go), `jsonLinesProbe` (telemetry.go), `rawWalk` depth cap (raw.go) | covered | an over-long line is skipped and counted in every line adapter (it used to fail the file) | Task 2 | `TestExternalHostileInput`, `TestOversizedLineMemoryBound`, `TestScanLinesSkipsOversizedLine`, `TestJSONLinesProbe` | done | [endpoint-corroboration.md](endpoint-corroboration.md#raw-field-view) |

### P0.4 SOC alert to sealed case

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|
| Seal external logs into a case round | spec P0.4, plan C4 | none | `openPackage` → `ReopenChecked` (internal/cli/pkgopen.go:28-31), `Builder.PrepareFile` (casepkg.go), `TypeExternalLog` (casepkg.go:84) | new (CLI mode over existing sealing) | `collect --out --external-log [--source-name]`; symlinks and non-regular files refused, `--max-file-mb` bound, original re-hashed after the copy; source name, path, time, size, SHA-256, format in the record and the collection log; no `case add-evidence` command | Task 5 | TestSOCAlertToSealedCase, TestExternalLogBound | DONE | [adfir-spec.md](adfir-spec.md#external-logs-artifact_type-external_log) |
| Analyze sealed bytes, refs `<artifact_id>:<line>` | plan C4 | sealed external_log | `--endpoint` load loop (analysis.go) | new | sealed logs read from the store and hash-checked against their artifact id; `--endpoint` refs unchanged and labelled unsealed; dangling-ref check in the E2E test | Task 5 | TestSOCAlertToSealedCase | DONE | [action-proof.md](action-proof.md#external-sources-alerts-sealed-logs-and-receipts) |
| Wazuh alert import | spec P0.4 | wazuh-alert adapter (Task 2) | `EvaluateExternal` external-alert path (Task 4) extended | partial → extended | engine, version (`manager.version` when present), rule, severity from `rule.level` capped at HIGH, alert-text SHA-256; one finding per alert digest | Tasks 4, 5 | TestExternalAlertsIdempotentLeadAndUnsealed, TestExternalAlertIsNeverAnIndependentWitness | DONE | [siem-interop.md](siem-interop.md#wazuh) |
| Alert and its own source line are one record (Review Focus 3) | spec P0.4 | lineage keys | `correlate.Endpoint` record routing; sighting pass ignores alerts (sightings.go:90-113) | new | lineage key = SHA-256 of the source line; cross-file copies dropped before correlation (`duplicate_records`); an alert on a rule-matched sealed line is a lead for that finding and the finding names it | Task 5 | TestEndpointLineageCountsOnce, TestAssignLineageLinksAlertToItsSourceLine | DONE | [action-proof.md](action-proof.md#external-sources-alerts-sealed-logs-and-receipts) |
| Generic alert contract external-alert-v1 + OCSF 2004 | plan C10 | none | none | new | adapter `external-alert-v1`; OCSF Detection Finding minimal fields only | Task 5 | TestExternalAlertV1AndOCSF, TestExternalAlertV1Schema | DONE | [schemas/external-alert-v1.json](schemas/external-alert-v1.json) |
| Wazuh decoder, rules, dashboard | plan refinement 3, C10 | Docker | none (SOCFortress XML not copied) | new | own decoder + rules 100500-100505; dashboard saved search + table | Task 5 | wazuh-logtest in wazuh/wazuh-manager:4.14.7 (release-evidence `V2-wazuh-logtest-agentdfir`) | DONE for syslog + file sink lines: 100502 LOW, 100503 MEDIUM, 100504 HIGH from real monitor output (`V2-E2E-ADFIR-TO-WAZUH`); 100505 CRITICAL matched in wazuh-logtest on a real file-sink line with its severity edited to CRITICAL (`WAZUH-100505-CRITICAL`), not on a CRITICAL that agentdfir emitted; dashboard import BLOCKED (no dashboard stack, `WP9-WAZUH-DASHBOARD-IMPORT`) | [deploy/wazuh/README.md](../deploy/wazuh/README.md) |
| Walkthroughs and time to first verified case | plan C10 P0.9 | none | none | new | measured in a fresh temp HOME on the dev laptop; a clean real host BLOCKED | Task 5 | release-evidence `P0.9-time-to-first-verified-case` | DONE (laptop), BLOCKED (fresh host) | [walkthroughs/soc-alert-to-sealed-case.md](walkthroughs/soc-alert-to-sealed-case.md) |

### P0.5 Attribution, execution and confidence

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|
| Attribution separate from detection confidence | spec P0.5 | Finding fields (Task 1b) | `Match.Confidence` (match.go), `attributed()` (hostrules.go:165), `buildLineage` (endpoint.go) | extended | `attribution` {level, basis, hypotheses} on matches, UNLOGGED_AGENT_*, the four host-lineage rules, CLOUD_DESTRUCTIVE_BURST and native fields findings; pid joins scoped by host (or source file) and start time, exec_id preferred; same destination, program, identity or timing alone stays low; authorization unknown, never denied; `confidence`, severity and OCSF confidence unchanged | Task 6 | TestMatchAttributionAndGrade, TestPIDReuseAttributionStaysLow, TestSameDestinationAloneIsLow | DONE | [action-proof.md](action-proof.md#attribution) |
| Execution, impact and completeness states | spec P0.5, plan C8 | none | coverage (coverage.go), cloud burst (cloud.go) | extended | `execution_state` observed / not_observed, `impact_state` with the KF03 effect classes (CLOUD_DESTRUCTIVE_BURST: ATTEMPT_RECORDED, accepted delete calls only; NO_EFFECT_SUPPORTED never from absence), `source_completeness` partial / unverified / sequence_contiguous; omitted where the evidence does not say | Task 6 | TestCloudBurstImpactAttemptRecorded, TestContradictionIsUnverifiedNegative | DONE | [action-proof.md](action-proof.md#attribution) |
| Acceptance cases | spec P0.5 | none | correlate tests | new tests | benign twin, unrelated concurrent activity, PID reuse, duplicate source, clock skew, spoofed transcript, telemetry gap, positive independent witness, measurable impact, raw arguments never serialized | Task 6 | internal/correlate/proofgrade_test.go (10 tests) | DONE | [action-proof.md](action-proof.md#proof-grades) |
| CHAIN_AGENT_RECON_TO_IMPACT with external recon | spec P0.5, plan C10 | Tasks 3, 4 | discovery step FindingRules (chain/builtins.go) | extended | 29 TD recon rules (T1595/T1590 on process, proxy, DNS) count as discovery only when their record corroborated a transcript tool call (`CorroborationIndex`); no existing input changes output (goldens unchanged) | Task 6 | TestReconToImpactAcceptsLinkedTDRecon, TestTDReconRulesExist, TestV45ChainsGolden | DONE | [attack-chains.md](attack-chains.md) |
| AGENT_AUTONOMOUS_RECON_SEQUENCE, CHAIN_ADAPTIVE_RETRY_TO_BYPASS, delegation chains with external records | spec P0.5, plan C10 | none | agent_v5_p1.go:274, chain/builtins.go | not extended | not faithful: the recon sequence counts discovery calls between two recorded instructions, the adaptive chain needs a recorded refusal and a recorded success on the same target, the delegation rules need spawn records; an external record carries none of these, and a record matched to a tool call is already that call, classified by the transcript rules. Adding them would let a behavior signal stand in for agent attribution | Task 6 | none | NOT_APPLICABLE | this row |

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
| sysmon-xml | operator export (wevtutil) | yes, Raw = EventData + System names | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | partial: one event per line only; a multi-line XML event is not evaluated live | process, file, network, dns | yes | matched records only, in corroboration.json; Raw never serialized | Sysmon EventData as exported | read the export | synthetic | none (the XML path does not track record ids) | darwin (local run) | `TestRawSysmonXML` |
| evtx | file copy | yes, Raw = EventData + System names; 4688 aliases | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | no: binary EVTX is never tailed; tail a JSON lines export instead | process, file, network, dns | yes, process telemetry | matched records only, in corroboration.json; Raw never serialized | EVTX 3.x | read the file | synthetic (built in tests) | EventRecordID gaps per channel | darwin (local run) | `TestRawEVTX4688Aliases` |
| auditd | file copy | yes, `TYPE.field` + aliases | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | yes, `--auditd`/`--tail`; an event split over two polls is held one poll; tested live in `TestLiveTapFormatsLineByLine` | yes | yes | matched records only, in corroboration.json; Raw never serialized | auditd text | read audit.log (root on the host) | synthetic | audit serial gaps, lost counters | darwin (local run) | `TestRawAuditd` |
| eslogger | file copy or live | yes, whole message + aliases | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | yes via `--tail` of an eslogger JSON file (tested live in `TestLiveTapFormatsLineByLine`); `--es` captures are recorded, not evaluated live | yes | yes | matched records only, in corroboration.json; Raw never serialized | eslogger schema_version 1 | read the file | synthetic | seq_num / global_seq_num | darwin (local run) | `TestRawLinuxAndMacOSAliases` |
| tetragon | file copy | yes, whole event + aliases | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | yes, tested live in `TestLiveTapFormatsLineByLine` | yes | yes | matched records only, in corroboration.json; Raw never serialized | tetra JSON export | read the file | synthetic | rate_limit_info, process_throttle | darwin (local run) | `TestRawLinuxAndMacOSAliases` |
| falco | file copy | yes, whole alert + aliases | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | yes, tested live in `TestLiveTapFormatsLineByLine` | yes (sighting) | no | matched records only, in corroboration.json; Raw never serialized | Falco json_output | read the file | synthetic | none in the format | darwin (local run) | `TestRawLinuxAndMacOSAliases` |
| cloud-audit | operator export | yes, whole event; Azure/Entra aliases | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | partial: one JSON event per line; CloudTrail `Records` files are not; line-oriented, same path; not tested live | yes (cloud pass) | no | matched records only, in corroboration.json; Raw never serialized | CloudTrail, Azure Activity, Entra diagnostic, GCP audit | read the export | synthetic | none in the format | darwin (local run) | `TestRawCloud` |
| squid | file copy | yes, Sigma proxy names | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | yes, line-oriented, same path; not tested live | yes (sighting) | no | matched records only, in corroboration.json; Raw never serialized | native and common/combined | read access.log | synthetic | malformed and over-long lines counted | darwin (local run) | `TestRawSquidZeekDNS` |
| zeek | file copy | yes, Zeek names; QueryName for dns | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | partial: JSON logs; TSV is not (no `#fields` header per poll); line-oriented, same path; not tested live | yes (sighting) | no | matched records only, in corroboration.json; Raw never serialized | TSV with #types, JSON | read the log | synthetic | malformed lines counted | darwin (local run) | `TestRawSquidZeekDNS` |
| dns-log | file copy | yes, Sigma dns names | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | yes, line-oriented, same path; not tested live | partial (sighting) | no | matched records only, in corroboration.json; Raw never serialized | BIND, dnsmasq, Unbound, Windows DNS | read the log | synthetic | malformed lines counted | darwin (local run) | `TestRawSquidZeekDNS` |
| jsonl / csv | operator export | yes, whole document or header names | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | jsonl yes (`TestMonitorTailDetectAgreesWithBatch`); csv no (header only at the start) | yes | yes for process records | matched records only, in corroboration.json; Raw never serialized | none (alias table) | read the export | synthetic | malformed lines counted | darwin (local run) | `TestRawGenericJSONLAndCSV`, `TestRawEvtxDumpJSON` |
| webaccess | file copy | yes | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | yes, tested live in `TestLiveTapFormatsLineByLine`, `TestMonitorTailDetectAgreesWithBatch` | yes (sighting, by vhost) | no | matched records only, in corroboration.json; Raw never serialized | Apache/Nginx common, combined, vhost combined | read access.log | synthetic | malformed and over-long lines counted | darwin (local run) | `TestWebAccessFieldTable` |
| proxy-json | operator export | yes | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | yes, tested live in `TestLiveTapFormatsLineByLine` | yes (sighting) | no | matched records only, in corroboration.json; Raw never serialized | W3C names or documented aliases | read the export | synthetic | malformed lines counted | darwin (local run) | `TestProxyJSONFieldTable` |
| suricata-eve | file copy | yes | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | yes, tested live in `TestLiveTapFormatsLineByLine` | dns, http, tls, flow as sightings; alerts never | no | matched records only, in corroboration.json; Raw never serialized | EVE JSON; dns v2 and v3 | read eve.json | synthetic | malformed lines and unsupported types counted | darwin (local run) | `TestSuricataFieldTable` |
| okta | operator export | yes | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | partial: System Log as JSON lines; whole-document exports are not; line-oriented, same path; not tested live | no (kind identity) | no | matched records only, in corroboration.json; Raw never serialized | System Log API JSON | read the export | synthetic | malformed lines counted | darwin (local run) | `TestOktaFieldTable` |
| wazuh-alert | file copy | yes | yes, as `EXTERNAL_ALERT` leads (`TestExternalAlertIsNeverAnIndependentWitness`) | yes (as `EXTERNAL_ALERT` leads), tested live in `TestLiveTapFormatsLineByLine` | no (external alert) | no | matched records only, in corroboration.json; Raw never serialized | alerts.json | read alerts.json | synthetic | malformed lines counted | darwin (local run) | `TestWazuhFieldTable` |
| yara-match | operator export | yes | yes, as `EXTERNAL_ALERT` leads | YARA-X ndjson yes (tested live in `TestLiveTapFormatsLineByLine`); YARA text drops the `-s` string lines | no (external alert) | no | matched records only, in corroboration.json; Raw never serialized | yara text, yr text/json/ndjson | read the output | synthetic | malformed lines counted; no timestamps (file time, noted) | darwin (local run) | `TestYARAFieldTable` |
| otlp-json | operator export | yes | yes, `analyze`/`hunt --endpoint` (`TestAnalyzeEndpointRunsFieldsRules`, `TestHuntEndpointWithoutACase`) | no: whole-document JSON | no (kind span) | no | matched records only, in corroboration.json; Raw never serialized | OTLP/JSON traces | read the export | synthetic | malformed spans counted | darwin (local run) | `TestOTLPFieldTable` |

Agent stores (P0.7 "Agent stores", `monitor --detect`, `internal/realtime/stores.go`). Acquisition is `collect` for every row; live means a read-only in-memory snapshot parsed by the same function as the offline path (`codexdb.ParseImage`, `genericchat.ParseData`).

| Source | Acquire | Parse | Offline | Continuous | Corroborate | Contradict | Export | Schema version | Privileges | Sample origin | Drop observability | Tested OS | Test ID |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| codex thread_history / state SQLite + WAL | file copy (db and `-wal` as separate artifacts) | yes, `sqlitero` rows, committed WAL frames | yes, `triage` (`codexdb`) | yes, snapshot per change; WAL-only rows seen before checkpoint; live result equals the offline parse of the final store | no (transcript evidence) | no | events as for transcripts | Codex 0.148 column layout | read the user's `~/.codex` | sqlite3 CLI fixture (`internal/realtime/testdata`) | `TRACE_GAP` per malformed row, per stopped table walk, per unreadable or over-bound store; `STORE-PARTIAL`, `STORE-REWRITE` counts | darwin (local run) | `TestCodexStoreWALRowsAreLiveAndMatchOfflineParser`, `TestLockedDatabaseIsStillSnapshotReadOnly` |
| gemini `tmp/**/*.json` | file copy | yes | yes, `triage` (`genericchat`) | yes, snapshot per change; truncated mid-write counted as loss, no re-send after; live result equals offline | no | no | events as for transcripts | Gemini checkpoint and logs.json | read `~/.gemini` | synthetic | as above | darwin (local run) | `TestJSONStoreRewriteTruncationAndOfflineParity`, `TestStoreReplacedDuringCopyIsRetriedThenMarkedPartial` |
| cline / roo `ui_messages.json`, `api_conversation_history.json`; continue `sessions/*.json`; copilot chat `chatSessions/*.json` | file copy | yes | yes, `triage` (`genericchat`) | partial: same snapshot and parser path as gemini; not tested live per product | no | no | events as for transcripts | as offline | read the profile | none live | as above | not tested live | none live |
| cursor `store.db`, `state.vscdb` (Windsurf, Kiro), warp `warp.sqlite` | file copy | carving, not rows | yes, `triage` | no: the offline path carves JSON fragments from bytes, so there is no row identity to diff | no | no | n/a | n/a | n/a | n/a | n/a | n/a | n/a |

### P0.8 Signed receipts and coverage rigor

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|
| ActionReceipt v1 verify (single, JSONL, recorder lines) | Pipelock d14af97 internal/receipt/receipt.go:29, action.go:117, chain.go:43 | none | none: internal/seal signs files only (seal.go:194,272) | direct | same canonical bytes and strict parse; rotation endorsements, outer recorder chain, legacy detected_patterns not checked | receipt task | internal/receipt TestFrozenSingle, TestFrozenChain | DONE | docs/receipts.md |
| Trust policy (pinned keys, issuer, validity, revoked) | none upstream (Pipelock pins keys by flag) | none | none | complementary | statuses trusted, valid_unknown_issuer, key_revoked, key_expired; window checked against the signer-asserted timestamp | receipt task | TestRevokedAndExpired, TestWrongKeyAndTamper, TestTrustFileValidation | DONE | docs/receipts.md |
| Chain defects and conflicts | Pipelock chain.go verifyChainTrusted | none | none | direct | reports every defect (gap, reorder, duplicate, prev_hash_mismatch, missing_genesis, run_nonce_change, key_change_unmarked) instead of stopping at the first | receipt task | TestChainDefects, TestKeyRotationTwoKeys, TestConflict | DONE | docs/receipts.md |
| Decision is not outcome | spec P0.8 | none | none | direct | no executed/not-executed field; fixed `proves` string on every result | receipt task | TestBlockedAndPermittedAreDecisionsOnly | DONE | docs/receipts.md |
| Malformed and oversized input | Pipelock receipt.go Unmarshal (duplicate keys, aliases, unknown fields) | none | none | direct | caps: 64 MiB input, 1 MiB line, depth 64 | receipt task | TestMalformed, TestHugeInput | DONE | docs/receipts.md |
| Pipelock receipt v3 (DSSE) | Pipelock CHANGELOG [Unreleased], internal/receipt/v3 | upstream release | none | direct | unreleased upstream format | none | none | UNSUPPORTED | docs/receipts.md |
| Strict proof grade (absence is not a verified negative) | spec P0.8 para 1, review focus 4 | coverage (coverage.go) | ENDPOINT_CONTRADICTED_COMMAND (endpoint.go) | extended | `proof_grade` unverified_negative under both unverified and healthy coverage: sequence numbers establish the capture interval, but no supported source records its filter configuration; legacy CONTRADICTED/DISPROVED unchanged; `verified` only for a native rule match on a sealed line; `corroborated` only for a sealed independent record; unsealed `--endpoint` records external_unverified; an alert on the same lineage as a native finding stays a lead and leaves its grade alone | Task 6 | TestContradictionIsUnverifiedNegative, TestTelemetryGapIsNotANegative, TestClockSkewNeverCorroboratesOrVerifies, TestNativeGradeAndAlertLead | DONE | [action-proof.md](action-proof.md#proof-grades) |
| Fingerprint and repro compatibility of the new fields | spec P0.8 para 1 | none | repro.CanonicalEntry (repro.go:220) | unchanged | new fields are outside the fingerprint; an old case fixture's fingerprint is identical before and after setting them; chain goldens unchanged | Task 6 | TestProofFieldsLeaveOldFingerprintUnchanged, TestV45ChainsGolden, corpus chains golden | DONE | [action-proof.md](action-proof.md#proof-grades) |
| CLI `--trust-keys`, sealing raw receipts, repro.Manifest fields, evidence lineage | plan C4, C9 | this package | collect/IngestFile, repro.Manifest | direct | receipts detected by `receipt.Parse` at collection; verified at analysis; RECEIPT_REPORT / RECEIPT_VERIFICATION_FAILED with proof_grade none; manifest gains trust_keys, receipt_parser_version, receipt_algorithm, rule_set.digest (fingerprints of the 5 historical packages identical to the base binary) | Task 5 | TestSealedReceiptsWithTrustKeys, TestReceiptFindings, TestReceiptFieldsLeaveOldCasesAlone | DONE | [walkthroughs/receipt-to-outcome.md](walkthroughs/receipt-to-outcome.md) |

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

### P0.11 Incident AutoFreeze (KF01)

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|
| Hold recorder captures against retention | spec P0.11 design 2 | `monitor --record` | `Retention.Prune` deleted any inactive journaled capture; the only exemption was the open file (`recorder.go` Prune `active` map) | new (extends retention) | `holds.json` registry; deletion and hold placement share one lock; held bytes excluded from the size bound; unreadable registry pauses pruning | WP2 | `TestPruneNeverDeletesHeldSegments`, `TestPruneVersusHoldRace`, `TestUnreadableHoldsPausesPruning`, `TestRolloverDuringPostWindowIsHeld` | DONE | [incident-autofreeze.md](incident-autofreeze.md#holds-and-retention) |
| Detection and operator triggers independent of sinks | spec P0.11 design 1 | `--detect` | `realtime.Engine.deliver` sent findings only to sinks after `--min-severity` | new (one hook) | `Engine.OnFinding` before the filter; bounded queue of 64; duplicate, coalesced, rejected and dropped triggers journaled; context findings fire only when listed | WP2 | `TestFreezeCriteria`, `TestFindingTriggerStableAndRedacted`, `TestFreezerHoldCoalesceDedupeAndClose`, `TestFreezerRejectsOverMaxActiveAndQueueFull`, `TestFreezerOperatorRequest`, `TestWindowClampsSpoofedEventTime` | DONE | [incident-autofreeze.md](incident-autofreeze.md#triggers) |
| Held window to sealed case | spec P0.11 design 3, 4 | casepkg | `collectExternalLogs` (external_log.go), `casepkg.Builder.PrepareFile`, `prepareSigning`/`finishSeal`, `analysis.Ensure` | covered (reused) | captures sealed as `external_log:<format>`, window transcripts as `agent_session`, journal copy, sealed `freeze/incident.json`; per-capture journal prefix check; overlay `reports/autofreeze.json` | WP2 | `TestFreezeBuildSealsVerifiesAndResumes`, `TestFreezeBuildNeverClaimsCompleteOnLoss`, `TestMonitorFreezeEndToEnd` | DONE | [incident-autofreeze.md](incident-autofreeze.md#what-a-case-contains) |
| Crash, disk, sink failures | spec P0.11 acceptance b, c | none | `casepkg` rollback of unsealed rounds | new state machine | PENDING/collecting persisted before the copy; unsealed copy rebuilt, sealed copy read back; free-space reserve; never SEALED with `missing` | WP2 | `TestFreezerResumesCollectingAfterCrash`, gate tests `TestGateFreezeCrashMidCopy`, `TestGateFreezeDiskFull` | DONE (macOS local) | [incident-autofreeze.md](incident-autofreeze.md#crash-restart-disk-and-sink-failures) |
| Default off | spec P0.11 CLI | none | monitor | covered | no holds file, incident dir or status block without `--freeze-on` | WP2 | `TestMonitorFreezeOffByDefault` | DONE | [incident-autofreeze.md](incident-autofreeze.md#flags) |
| Latency and completion targets | spec P0.11 acceptance e | none | none | measured | reference: Intel i5-1038NG7 (8 threads), 16 GiB, APFS SSD, macOS 26.7.3, go1.27.4. 200 triggers while one tailed source grew at 100 lines/s through the real recorder: trigger-to-hold p50 0 ms, p95 0 ms, max 1 ms (millisecond resolution). 128 MiB case, window closed to SEALED and verified, 5 runs: 2233 to 3285 ms (p95 3285 ms). Go and Python verifiers pass. Post-seal analysis of 128 MiB is not run in-process (bound 32 MiB) | WP2 | `TestGateFreezeLatencyAndCompletion` | PASS (macOS local) | release-evidence `KF01-E-latency-completion` |
| Windows, macOS, Linux live lab | spec P0.11 acceptance d | lab hosts | none | not run | no Windows or Linux lab host here; macOS results are local laptop runs, not a lab | WP2 | none | BLOCKED | release-evidence `KF01-D-lab` |
| Explorer "Preserved incidents" view | spec P0.11 design 5 | WP2 `holds.json` | `serve` had no incident list; `recorder.OpenHolds` (internal/recorder/freeze.go:136) reads the registry without writing | extended (serve) | More › Preserved incidents: `/api/incidents` reads `~/.agentdfir/monitor/holds.json` read-only, plus the open case's `reports/autofreeze.json`; state chips with words, window, triggers, missing, coverage, case path; `verify`/`serve`/`release` commands shell-quoted, none for ids or paths with control characters. No mutating route: serve's only writes are notes and Protect (serve.go `writeAllowed`), and a release stays a journaled CLI action | WP5 | `TestIncidentsRoute`, `TestIncidentsFromCase`, `TestShellArg`, `TestFlagshipViewsReachable` | DONE | [serve.md](serve.md#views) |

### P0.12 Portable Proof Capsule (KF02)

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|
| Claim-scoped signed export | spec P0.12 | verified case (casepkg.Verify), analysis findings | export --production signs a whole-case derivative set (internal/export/production_sign.go:24 SignProduction, :56 VerifyProduction); export --support is whole-package (internal/supportpkg) | extended | `export --proof-capsule --finding`: selected findings plus the sealed line each reference resolves to (refs parsed by production.go parseRef, artifacts by artByPrefix); signed with seal.SignFile, no new crypto; raw bytes only with `--preview` digest and `--approve` | WP3 | TestProofCapsule, TestProofCapsuleRefusesUnverifiedCase | DONE | [proof-capsule.md](proof-capsule.md) |
| Original-byte binding | spec P0.12 original-bound disclosure | case SEAL.sig | seal.Verify (internal/seal/seal.go:72) over SHA256SUMS | extended | `--include-artifact` discloses whole artifacts plus SHA256SUMS, SEAL.sig, manifest.jsonl; bound only with a pinned `--seal-pubkey`; excerpts alone stay DERIVATIVE_AUTHENTIC; no fragment inclusion proof | WP3 | TestProofCapsule (exact-source, without seal key) | DONE | [proof-capsule.md](proof-capsule.md#what-a-capsule-proves-and-what-it-does-not) |
| Distinct verification outcomes | spec P0.12 (c) | none | VerifyProduction reports problems as free text | new | 12 failure codes plus ORIGINAL_BOUND_VERIFIED / DERIVATIVE_AUTHENTIC and axes integrity, issuer, binding, reproducibility; receipt status names reused | WP3 | TestProofCapsule mutation table | DONE | [proof-capsule.md](proof-capsule.md#statuses) |
| Independent Python verification | spec P0.12 (g) | none | tools/adfir-verify/adfir_verify.py verify_production | extended | `verify_capsule`: signature, members, seal binding, receipts (via signed_payload), claim support; no detectors, no `--case` | WP3 | TestProofCapsule (every mutation through both verifiers) | DONE | [proof-capsule.md](proof-capsule.md#verify) |
| Case agreement (scoped reproducibility) | spec P0.12 (d) | the original case | analysis.LoadFindings | extended | `verify <capsule> --case`: excerpts, redaction and claims compared with the case's recorded analysis (AGREES_WITH_CASE_ANALYSIS); without the case REPRODUCTION_NOT_POSSIBLE; detectors are not re-run, `verify --reproduce` does that on the case | WP3 | TestProofCapsule (with --case, alone) | DONE | [proof-capsule.md](proof-capsule.md#verify) |
| Redaction and planted secrets | spec P0.12 (e) | internal/redact | redact.Parse/String/Walk (internal/redact/redact.go:99,234,370) | reused | default `all`; refs, claim ids and findings redacted with the same policy; control characters replaced | WP3 | TestProofCapsule planted-secret check | DONE | [proof-capsule.md](proof-capsule.md#privacy) |
| Open schema | spec P0.12 (g) | none | none | new | JSON Schema 2020-12 for capsule.json | WP3 | not machine-validated (no validator in the stdlib) | DONE | [schemas/proof-capsule-v1.json](schemas/proof-capsule-v1.json) |
| Real clean machine, three OSs | spec §8 V3 | other machines | none | none | offline check run on this host only (clean temp HOME, network denied by sandbox-exec) | WP3 | P012-OFFLINE | BLOCKED | release-evidence.json |
| Explorer "Export proof" | spec P0.12 UX | WP3 `export.PlanCapsule` | serve wrote no exports of any format (no export call in internal/serve) | extended (serve) | "Export proof" on each finding: `/api/capsule?finding=<i>[&exact=1]` runs `export.PlanCapsule` with the CLI's options and writes nothing; redacted by default; shows claim, disclosure, excerpts or withheld reasons, limitations, seal and digest; the export command carries `--approve <digest>` only when raw bytes are disclosed. Digest equal to the CLI `--preview` digest (test, and a real run on the toxic-chain case) | WP5 | `TestCapsuleRoute` | DONE | [serve.md](serve.md#views) |

### P0.13 Evidence-backed Blast Radius (impact ledger)

| Gap | Upstream | Prerequisites | Existing path | Class | Semantic difference | Owner | Tests | Status | Docs |
|---|---|---|---|---|---|---|---|---|---|
| Resource-centric effect ledger | spec P0.13 | proof report, action graph | `proof.Build` chains and outcome steps (internal/proof/proof.go), lineage outcomes (internal/lineage/lineage.go `outcome`) | extended | `report --format impact`: one row per (resource id, effect, tool call), effect class from the chain's own records, evidence with role and resolution, attribution from the correlation, coverage, limitations, next evidence source; no new graph | WP4 | internal/proof TestImpact* (14 tests), TestLoadImpactSealedPackage | DONE | [impact-ledger.md](impact-ledger.md) |
| Effect classes without upgrade | spec P0.13, P0.5 | schema.Impact* (Task 6) | `impact_state` on CLOUD_DESTRUCTIVE_BURST | extended | OBSERVED_EFFECT needs a resolvable independent record; accepted cloud call, recorded denial, named destination, DNS lookup stay ATTEMPT_RECORDED; NO_EFFECT_SUPPORTED only from a resource-side refusal at attribution medium or high; contradicted command is UNKNOWN; credential reach is POSSIBLE_EXPOSURE only | WP4 | TestImpactCloudAcceptedAndRefused, TestImpactRecordedDenialStaysAttempt, TestImpactTelemetryGapAndContradiction, TestImpactCredentialScope | DONE | [impact-ledger.md](impact-ledger.md#effect-classes) |
| Pid reuse in related records | spec P0.13 acceptance | Task 6 scoped pid joins | `pidIndex.relatedOf` (internal/correlate/match.go) | fixed | a later process with a different parent taking the pid on the same machine ends the pid tie; before, its file and network records within 10 min were related to the first process | WP4 | TestRelatedSkipsReusedPID, TestImpactAliasesAndPIDReuse | DONE | [impact-ledger.md](impact-ledger.md#aliases-duplicates-and-pid-reuse) |
| Proof chain dropped a second edge into a listed node | found by the ledger gold cases | none | `builder.action` BFS (internal/proof/proof.go) | fixed | a command naming a destination hid the process's connection and its outcome; a read_file call hid the file record; now listed, outcomes added after the walk under the same citation rule | WP4 | TestImpactConnectionIsNotDisclosure, TestImpactCredentialScope, TestProofReport | DONE | [action-proof.md](action-proof.md#bounds) |
| Aliases, duplicates, bounds | spec P0.13 | none | none | new | path forms listed as alias candidates, never merged; duplicate records cited on one row; rows capped (`--max-rows`), truncation reported | WP4 | TestImpactAliasesAndPIDReuse, TestImpactDuplicateSources, TestImpactRowBound | DONE | [impact-ledger.md](impact-ledger.md#bounds) |
| Cross-case joins | spec P0.13 | correlate-cases --graph | `crosscase.Run`, graph join grades | extended | `--case PKG`: only strong resource joins (file_sha256, principal_resource) listed; every other join counted in joins_not_used; rows never merged | WP4 | TestImpactCrossCaseJoinsOnlyStrong | DONE | [impact-ledger.md](impact-ledger.md#several-cases) |
| JSON schema | spec P0.13 | none | docs/schemas | new | impact-ledger-v1.json, checked against the golden example | WP4 | TestImpactLedgerV1Schema, TestImpactGoldenExample | DONE | [schemas/impact-ledger-v1.json](schemas/impact-ledger-v1.json) |
| Precision and recall on held-out synthetic split | spec P0.13 acceptance, section 4.3 | none | none | new | seeded generator from the gold templates; held-out seeds 1000-1199; Wilson 95% intervals; same author for generator, labels and code | WP4 | TestImpactEvalHeldOut, TestImpactEvalDev, TestWilson | DONE (synthetic); independent ground truth BLOCKED | release-evidence `P0.13-heldout-precision-recall` |
| Before/after resource state comparison | spec P0.13 design | a supported inventory or snapshot format in the case | none | not built | no supported source in a case carries before/after resource observations; not compared | none | none | NOT_APPLICABLE | [impact-ledger.md](impact-ledger.md#what-it-does-not-do) |
| HTML view and explorer Impact tab | spec P0.13 UX | this JSON | `agentdfir serve` | other WP | WP5 renders the JSON; this package outputs JSON and Markdown | WP5 | none | NOT_APPLICABLE here | [impact-ledger.md](impact-ledger.md#for-the-explorer-impact-tab) |
| Explorer Impact tab | spec P0.13 UX | this JSON | `proof.LoadImpact` (internal/proof/load.go:33) | extended (serve) | More › Impact: `/api/impact` serves the ledger (bounded at 5,000 rows, cached); class chips with words, filter by class, resource, effect, cause with Show proof, attribution, evidence labelled Sealed / External, unsealed / Unresolved, limitations, next source; truncation notice with the full-ledger command | WP5 | `TestImpactRoute`, `TestFlagshipViewsReachable` | DONE | [serve.md](serve.md#views) |

## Release gates (WP9)

Run on a macOS development laptop against `f355e5c`. Rows and logs are in
`release-evidence.json` under gates `WP9-*`. Self-run by the implementer, not
an independent review.

| Gate | Status | Evidence |
|---|---|---|
| gofmt, go vet, go build -trimpath | PASS | `WP9-GOFMT`, `WP9-VET`, `WP9-BUILD-TRIMPATH` |
| go test -race ./... | PASS | rerun after the review and security fixes were merged: 93 packages ok, 0 FAIL, no data race. `V1-TEST-RACE-SECFIX-MERGED`, `V1-TEST-RACE-MERGED` (supersede `WP9-TEST-RACE` and `GO-TEST-RACE-CHANGED`) |
| benchmark --quick | PASS | verdict PASS, 0 FAIL. `WP9-BENCH-QUICK` |
| benchmark --no-perf --python-verifier | PASS | verdict PASS, Python verifier 32/32 VERIFIED. `WP9-BENCH-FULL-PYVERIFIER` |
| selfcheck --offline (macOS sandbox-exec) | PASS | `WP9-SELFCHECK-OFFLINE`; the Linux job was not run here |
| release-smoke (macOS) | PASS | `WP9-RELEASE-SMOKE-MACOS` |
| release-smoke Windows and Linux, selfcheck Linux | PASS | GitHub Actions on all three OSes. `WP9-CI-THREE-OS` (supersedes `WP9-RELEASE-SMOKE-WINDOWS-LINUX`) |
| actionlint | PASS | 0 findings on 7 workflows, shellcheck not installed. `WP9-ACTIONLINT` (supersedes `P09-WF-ACTIONLINT`) |
| OSS/Pro boundary | PASS | no new dependency, no outbound client, no Pro code, keys, endpoints or telemetry. `WP9-OSS-PRO-BOUNDARY` |
| Relative link check | PASS | 336 links, 2 old anchors fixed. `WP9-LINKCHECK` |
| Windows and Linux lab gates | BLOCKED | `WP9-LAB-WINDOWS-LINUX`, `KF01-D-lab` |
| Independent human reviewers | BLOCKED | `WP9-INDEPENDENT-REVIEWERS` |
| Section 4.3 research, V2 comparative KF endpoints | BLOCKED | `WP9-RESEARCH-4.3-V2-KF`; no superiority claim is made |
| Fresh host, clean machine | BLOCKED | `WP9-FRESH-HOST`, `P012-OFFLINE-CLEAN-MACHINE-3OS` |
| Live Sentinel, Splunk, Elastic | BLOCKED | `WP9-SIEM-LIVE`, `P09-SIEM-LIVE` |
| Wazuh dashboard import | BLOCKED | `WP9-WAZUH-DASHBOARD-IMPORT` |
| Wazuh rule 100505 (CRITICAL) | PASS, edited input | `WAZUH-100505-CRITICAL` |

Each BLOCKED row in `release-evidence.json` names what would unblock it. A
BLOCKED gate is not a pass, and the release is not complete while any P0 gate
is BLOCKED or FAIL without an owner-approved scope reduction.

## Reconciliation notes

### Issue #79: agent directories moved by an environment variable

Implemented in core (owner answers: yes, in core; hints in `collection.jsonl`
plus a summary warning, not a finding; `config_env` accepts a string or a
list). `internal/envhint` text-searches home and system startup and
environment files for every `config_env` variable during `collect` (live,
`--path`), `run`, `--import` and `--image`. Shell matches are reported only.
Plain `NAME=/abs/path` lines in `/etc/environment` and `environment.d/*.conf`
are collected as an extra config root of the product, resolved inside the
tree offline. launchd and registry values are not read. Tests:
`internal/envhint/envhint_test.go`, `internal/cli/relocate_test.go`,
`internal/diskimage/relocate_test.go`, `internal/products/configenv_test.go`.
Commits: `2b0acc7`, `f719465` (merged in `723feed`).
Status: DONE, see [DFIR interop](dfir-interop.md#agent-directories-moved-by-an-environment-variable).

### PR #80: Antigravity detection and collection

External fork PR by seanthegeek, merged as `ca65c75`, with fixes on top:
`aa40cf4` reports Antigravity conversation stores as UNSUPPORTED and `d56bdee`
builds folded Antigravity paths with slashes on Windows. No second Antigravity
collector was built. Status: DONE.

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
