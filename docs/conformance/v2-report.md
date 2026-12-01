# V2 independent competitive conformance, AgentDFIR v5.5.0

> Copied from the V2 reviewer's report. Local paths, user names and host names are replaced with placeholders (`<scratchpad>`, `<home>`, `<host>`); this copy had none to replace. The release is v5.5.0. V2-COGNITO-ARRAY and V2-SURICATA-SEVERITY below are fixed on a later commit; see the V2-FIX-COGNITO and V2-FIX-SURICATA-SEVERITY rows in `release-evidence.json`.

Reviewer: V2 independent subagent (did not implement the import). Commit under test: `762d1b8` (clean detached worktree, removed afterwards). Machine-readable records: `v2-evidence.json` (10 rows).

Environment: darwin 25.6.0 x86_64 (Intel i5-1038NG7), go1.27.4, Docker 29.10.1, `wazuh/wazuh-manager:4.14.7@sha256:e32fe983...961d6f`, Python 3.12.16, pySigma 2.2.0, PyYAML 6.0.4. Upstream: ThreatDefence `4fe185e`, SOCFortress Wazuh-Rules `5b752c7`. No paid dependencies.

## 1. Upstream oracle (ThreatDefence `tests/sigma/run_tests.py`)

`python -I -B run_tests.py`: 344 rules evaluated (339 active plus 5 retired), 237 fixture files, 1379 events, 0 failures, PASS. Raw output sha256 `75c0e56e...c89571` (`out/upstream-sigma.txt`).

## 2. AgentDFIR on the same fixtures

- The repo fixtures `testdata/upstream/threatdefence/fixtures` are byte-identical to upstream (`diff -r`), and the pack in `rules/` equals the embedded copy (`cmp`).
- `go test ./internal/rulepack -run ThreatDefence -v`: 237 files, 5 not in the pack (retired), 1355 events, 1355 agree.
- Independent check: my own per-event pySigma dump (`tools/v2_oracle.py`, which reuses upstream's evaluator) against the `ADFIR_TD_DIFF` dump gives **1355/1355 identical verdicts and 0 disagreements**. The 24 events of the 5 retired rules are out of scope.
- Inventory (`rules/upstream/inventory.json`): all 4061 files have a disposition (supported 470, partial 6, partial:untested 106, unsupported 235, excluded 3244). Active Sigma: 232 supported with a fixture, 1 partial (cs-headers), 106 partial:untested (no upstream fixture), 5 correlations partial (covered by unit tests only).

## 3. Real Wazuh analysisd (SOCFortress harness)

The first run used the sparse partial clone at `upstream/socf`, which holds only `Agentic AI Attacks/`. `analysisd -t` flagged missing parent rules (200151...) and the harness stopped. That was a setup error, not a Wazuh result, and the log is kept as `out/wazuh-run_tests.sparse-invalid.txt`. I reran on a full checkout of `5b752c7`, where the `Agentic AI Attacks/` folder is diff-identical.

Results of `run_tests.sh --upstream td@4fe185e`:

- `analysisd -t` printed nothing about rules 210000-213999.
- Converter vs pySigma: 0 mismatches.
- Fixture events: **1735** (194 rules x targets).
- Hand-written cases: **78**.
- **TOTAL 1813 cases, 0 failures.** No runtime warnings.
- Pass counts by target: lin_file 305, lin_proc 527, web 205, win_dns 81, win_file 222, win_proc 387.
- Raw output sha256: `817bdc57...51fc07a`.

The 1,845 figure in SOCFortress's README does not hold on the pinned suite. Their snapshot `12e37af` differs from `4fe185e` only by 5 Sigma rules that moved to `retired/`.

Accounted exceptions, reproduced:

- known_decoder_issue (1): `proc_creation_lnx_xalgorix_agent:3 [lin_proc]` went to 200151/3.
- other_agentic (7): `dns_query_out_of_band_testing_domain:1,:4` went to 211225, `proc_creation_lnx_hexstrike_redteam_boaz_payload_build:1,:2` to 212163, and `proc_creation_zerosecurity_live_target_test:1,:2,:3` to 212332.

## 4. Semantic coverage measure

S-supported behaviors that the real Wazuh run demonstrated: **201**. That is 194 converted rules with fixtures plus the 7 AWS behaviors in S's hand-written cases (5 detection rules and 2 bursts).

| | Count | Share |
|---|---|---|
| AgentDFIR native agreement | 200 | 99.5% |
| External, via `wazuh-alert` import | 1 | 0.5% |
| Native + external | 201 | 100% |
| Unexplained omissions | 0 | |

- The 194 native rules agree through fixture parity. The 6 AWS rules agree on S's own CloudTrail events run through `agentdfir hunt --endpoint`, and both bursts fire on the 10th and 15th event, as Wazuh's 210110 and 210111 do.
- The 81 S-converted rules with no fixture, which AgentDFIR marks partial:untested, are not demonstrated by either engine. They stay outside the 201.
- The 61 rules S does not convert are not in the 201 either: 50 proxy, 5 Azure, 1 Okta, 2 macOS, and 3 correlations (2 Azure, plus remote tasklist fan-out). AgentDFIR implements all of them natively, 38 with fixture parity.

**FAIL, V2-COGNITO-ARRAY.** A CloudTrail `SignUp` whose `requestParameters.userAttributes` is a list of `{name: custom:isAdmin}` fires Wazuh 210104 but not `TD_AWS_COGNITO_SIGNUP_ARTEX_ARTIFACTS`. The cause is in `internal/endpoint/raw.go` (`rawWalk`): it flattens arrays of objects to `.name` and `.value` keys, so `userAttributes|contains` has no value to match. The inventory row says only "no upstream fixture" and does not mention this limit.

**FAIL, V2-SURICATA-SEVERITY.** S's 8 Suricata EVE cases each import as an EXTERNAL_ALERT, but all of them land as LOW. `AlertMeta` (`internal/endpoint/extalert.go:73-91`) has no suricata-eve case, so TD confidence (High 12, Medium 10, Low 7) is ignored. AgentDFIR also cannot read SOCFortress `wazuh-yara` active-response lines (0 records); those alerts arrive through the `alerts.json` import instead.

## 5. End to end with the real engine

- **AgentDFIR to Wazuh: PASS.** I installed `deploy/wazuh` in a fresh 4.14.7 container, and `analysisd -t` returned 0. Six syslog lines and six file-sink lines from `agentdfir monitor --detect`, with the host name replaced by `host-01`, all reached "Alert to be generated" in `wazuh-logtest`. They hit rules 100502 (LOW, level 3), 100503 (MEDIUM, 7) and 100504 (HIGH, 10). 100502 had not been exercised before; 100505 (CRITICAL) still is not.
- **Wazuh to AgentDFIR: PASS.** From the harness container's `alerts.json`, I passed agentic alerts 212328, 211225, 210104 and 210111 to `agentdfir hunt --endpoint`. Each became an EXTERNAL_ALERT with `source_kind external_alert`, `proof_grade external_unverified`, engine `wazuh`, its rule_id and its alert_sha256. The full file gave 1731 records, 0 skipped and 1731 findings.

Cleanup: containers removed, worktree removed, repo not edited.
