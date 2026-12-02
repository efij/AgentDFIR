# Action proof: per-kind coverage, collection health and the evidence chain

`agentdfir report <pkg> --format proof [--json] [--session ID] [--max N] [--out file]`

For every tool call an agent recorded, the proof report shows:

- the **claim** (the command, file or destination the call names, secrets masked);
- the **evidence chain**: Human → Agent (→ subagents) → Tool call → Process → File / Network / Cloud resource → Outcome, one step per edge of the action graph (`normalized/lineage.json`);
- for every step: its **evidence state**, its **assurance** (how the link is known), its **limitations** (what it does not show) and its **source references**;
- the **coverage facts** that justify the call's state: which kind of telemetry the claim needs, whether that kind covered the call's host and time, and whether that coverage was complete.

A top section, **Telemetry coverage & health**, lists every imported telemetry file with its SHA-256, its sequence domains and gaps, the drop signals it carries, and the coverage per host and kind.

The report decides nothing new. It reads what analysis wrote (`normalized/events.jsonl`, `detections/corroboration.json`) and the action graph built from them. The output is deterministic: no wall-clock time and no absolute paths, and every list has a defined order.

## The coverage rule

Absence of a record means something only for the **kind** of telemetry that would have recorded it, on the **host** it would have been recorded on, at a **time** that telemetry was recording **completely**.

v4 computed one coverage window across every record kind. Network or file records could stretch that window, so process telemetry that had already stopped could still disprove a command. v4.5 computes coverage per (host, kind) instead:

1. **Kinds.** `process`, `file`, `network`, plus every other kind a source produces (syscall, process-fork, …). Only records that count as coverage are used: host process, file and network telemetry. DNS, proxy, auth-log, journal, PowerShell script-block, 4688-without-command-line, Windows context and cloud records only corroborate. They are listed with `counts_as_coverage: false`.
2. **Windows per source file.** A file covers a kind when it recorded that kind at least once. It then covers that kind for the whole span its records show the collector running on that host, from its first record of any kind to its last. One file is one collector configuration: one eslogger subscription, one audit rule set, one Sysmon channel. Two files with a hole between them leave the hole uncovered.
3. **Hosts.** A record names its host when the source does: EVTX `Computer`, Tetragon `node_name`, Falco `hostname`, journald `_HOSTNAME`.
   - The tool call's host is the host the case was acquired on, which is not always the machine the agent ran on.
   - A record without a host covers every host, as in v4.
   - When the telemetry names exactly one host, that host is taken to be the agent's machine, and the decision says `host attribution unverified`.
   - When it names several, only the matching one covers the call.
4. **Health.** Each window carries the intervals where its source's collection health says events may be missing (below). The coverage state of a claim is one of:
   - `healthy`: covered, and the source's sequence numbers are contiguous across the match window;
   - `unverified`: covered, but the source has no sequence numbers. This is v4 behaviour, labelled "completeness unverified";
   - `partial`: covered, but a gap or drop signal touches the match window;
   - `no_telemetry`: no telemetry of that kind for that host;
   - `outside_window`: telemetry of that kind exists, but not at that time.

A command is **DISPROVED** (CONTRADICTED) only when its coverage is `healthy` or `unverified`. `partial` never yields a contradiction: the call keeps its state, is counted under `outside_coverage_reasons.partial`, and its summary says why it was not checked for absence. File-only and network-only claims are still never disproved by absence, as in v4: telemetry may not record every file access or connection.

From v5.5 the `ENDPOINT_CONTRADICTED_COMMAND` finding also carries `proof_grade: unverified_negative`, whichever of `healthy` or `unverified` the coverage was. The legacy state stays CONTRADICTED (shown as DISPROVED). See [Proof grades](#proof-grades) for why no absence is graded `verified`.

Decision on sources without sequence numbers: they keep the v4 time-window behaviour, so they can still disprove a command, but every report labels them "completeness unverified". No v4 test expectation changed, except tests that compared records or results across input formats; those now strip the new provenance fields.

## Collection health

`collection_health` in `detections/corroboration.json` has one entry per telemetry file:

| field | meaning |
|---|---|
| `file`, `sha256`, `format` | the file as imported, and its hash |
| `records`, `first`, `last`, `kinds`, `hosts` | what it produced |
| `sequence_domains[]` | per domain: events, first/last number, gaps, missing count, gap ranges (with the times of the events on either side), the record kinds the domain produced |
| `drops[]` | signals the source wrote about itself, with the interval affected |
| `verdict` | `HEALTHY` (sequence numbers present and contiguous, no drop), `PARTIAL` (a gap or a drop), `UNKNOWN` (no sequence numbers: completeness not established) |

Sequence domains:

| source | domain | notes |
|---|---|---|
| EVTX (native) | `evtx/<channel>` | Record header id, which equals EventRecordID. Tracked for every parsed event, mapped or not. Sorted before checking, so a wrapped circular log is not read as a gap. |
| auditd | `auditd/<file>` | Audit serial, tracked for every event in the file. It restarts at boot; repeated numbers are not read as gaps, so the downtime across a reboot is not detected. |
| eslogger | `eslogger/<event type>`, `eslogger/global` | `seq_num` per type and `global_seq_num`, in stream order. A number going backwards is a collector restart, which is a gap. Close events the adapter does not import still count. |
| journald | `journald/<__SEQNUM_ID>` | `__SEQNUM`. A filtered export (`journalctl -u …`) skips numbers by design and shows as PARTIAL. Journal records only corroborate either way. |
| records given directly | their `seq` / `seq_domain` / `global_seq` | Used when a record did not come through `endpoint.Load`. |

Drop signals: Tetragon `rate_limit_info` (the interval up to the event) and `process_throttle` (from the event on); bpftrace `lost_events` (not placed in time: whole window); auditd `DAEMON_ERR` / `DAEMON_ABORT` and nonzero `lost=` / `audit_lost=`; Windows log clear 1102/104 (everything before the clear, applied to every EVTX source of that host, because 104 is written to System when any channel is cleared); Windows context records past the per-file bound (`ContextDropped`, for that kind only, whole window).

Not covered: Sysmon XML and evtx_dump JSON exports do not fill sequence numbers (UNKNOWN). The generic JSONL/CSV, Zeek, Falco, Tetragon and bpftrace adapters have no sequence numbers (UNKNOWN, apart from their drop signals). A sequence domain with more than 65,536 discontinuities is reported as too fragmented to check and counts as a gap.

## Action graph additions

- Node kind `outcome`, reached from a file, network or cloud_resource node by a `resulted_in` edge. Its `attributes.effect` is one of `file_written`, `file_deleted`, `file_renamed`, `destination_reached`, `cloud_api_accepted` or `cloud_api_refused`. An outcome exists only when a record of the effect exists: a telemetry file operation, a connection record, a cloud audit record, or the host witness finding the claimed content on disk.
- Edge `assurance`:
  - `verified`: an identifier or record both ends carry (recorded ids, pid/ppid, a record of the effect, the host witness);
  - `corroborated`: a scored correlation between two independent sources;
  - `inferred`: only named in the recorded command or tool input.
- Edge `limitations` also carry the coverage facts for the step, for example `process telemetry partial: sequence gap in auditd/audit.log: 5 missing after 14 (audit.log, 10:00:30–10:00:50)` or `completeness unverified: process telemetry carries no sequence numbers`.
- The existing edge `confidence` field keeps its v4 meaning: the correlation's HIGH/MEDIUM/LOW, on correlated edges only. All additions are optional, so earlier graphs still validate against `docs/schema/action-graph.schema.json`.

## Checking the JSON independently

`--json` is self-describing: its `verification` object repeats these rules.

- **Transcript references.** `artifact_id` is the SHA-256 of the artifact's plaintext. `manifest.jsonl` lists it with its logical path, and `artifacts[]` lists every one the report cites. The bytes are `raw/<artifact_id>`, `raw/<artifact_id>.gz`, or the chunks the manifest record lists. Hash the plaintext and compare. `line` and `offset` locate the record.
- **Telemetry references.** `telemetry_ref` is `<adapter> <record ref>` as the adapter wrote it: `audit.log:7 (serial 13)`, `sysmon:1 (record 77)`, `eslogger.jsonl:12`. `telemetry_file` names an entry of `telemetry.sources[]`, and `telemetry_sha256` is that file's hash at import. Telemetry files live outside the package, so hash your copy and find the record in it. When two imported files share a base name, `telemetry_sha256` is left empty rather than guessed.
- **Derived files.** `derived_from[]` lists `normalized/events.jsonl` and `detections/corroboration.json` with the SHA-256 of their JSON content, decompressed when stored as `.gz`. The overlay is regenerable: re-analysis of the same evidence and telemetry reproduces it.

`internal/proof/proof_test.go` does exactly this on a collected package: it re-hashes every cited artifact through the store, the telemetry file and the derived files, and ties every telemetry reference to its source.

## External sources: alerts, sealed logs and receipts

From 5.45 a finding can name where its evidence came from and how far it is proven. These fields are set only on findings that carry them; older findings leave them empty.

| `source_kind` | `proof_grade` | When |
|---|---|---|
| `external_alert` | `external_unverified` | `EXTERNAL_ALERT`: a Wazuh or `external-alert-v1`/OCSF alert. It is the other engine's verdict. `external` names the engine, its version when the alert carries one, the engine's rule ID and the SHA-256 of the alert's own JSON text. |
| `receipt` | `none` | `RECEIPT_REPORT`, `RECEIPT_VERIFICATION_FAILED`: what sealed Pipelock receipts say about a mediator's decision. A receipt is never proof of what the action did. |
| (empty) | `external_unverified` | An endpoint finding that claims corroboration while every reference it cites comes from an `--endpoint` file that is not sealed in the case. |
| (empty) | `corroborated` | An endpoint finding that claims corroboration and cites at least one record sealed in the case. |
| `native` | `verified` or `external_unverified` | A fields rule (for example a `threatdefence-sigma` rule) matched one record. `verified` when the record is a sealed line (`<artifact_id>:<line>`), `external_unverified` when it was read from an `--endpoint` path. `hunt` and `monitor` know nothing about sealing and leave the grade empty. |

Rules that keep one record from counting twice:

- **Sealed versus unsealed.** A file sealed with `collect --external-log` is read from the sealed zone, so its references are `<artifact_id>:<line>` and resolve to bytes `verify` covers. A file passed with `analyze --endpoint` is not sealed; its references stay `<file>:<line>` and an alert from it says "external, unsealed".
- **Lineage.** Every line-referenced record gets a lineage key: the SHA-256 of its source line (`endpoint.LineageOf`). An alert gets the key of the line it fired on (`full_log`, `raw.message`, `raw.event.original`, OCSF `raw_data`), a receipt the key of its own JSON. Before correlation, a record whose key another file already supplied is dropped (`correlate.dedupeLineage`, counted in `duplicate_records`), so one event delivered twice corroborates one tool call. Alerts never corroborate a tool call (the sighting pass compares only process and network records).
- **Alert as a lead.** Alerts are imported by the transcript-free evaluation (`correlate.EvaluateExternal`), after every native record. When an AgentDFIR fields rule matched the line the alert fired on (same lineage key), the alert names that finding in `related` as the one it is a lead for, and the native finding names the alert back ("one record, not a second witness"). The native finding carries the proof. Without a lineage key the evaluation falls back to the same host and event second. When the line is sealed but no rule matched it, the alert says so and stays `external_unverified`.
- **One finding per alert.** The same alert (same SHA-256 of its text) delivered in two rounds or two files yields one `EXTERNAL_ALERT`; the repeat is listed as suppressed in `detections/external.json`.
- **Severity.** Wazuh `rule.level` 12 and up is HIGH, 8 to 11 MEDIUM, 4 to 7 LOW, below 4 INFO; `external-alert-v1`/OCSF critical and high are HIGH. An alert with no severity is LOW. Never above HIGH.

## Proof grades

`proof_grade` is a scoped evidence predicate. It states what the cited evidence establishes; it is not a probability and says nothing about intent. It sits beside the legacy states (ASKED, CLAIMED, RECORDED, PARTLY CONFIRMED, CONFIRMED, DISPROVED, UNKNOWN), which keep their meaning.

| Grade | Definition | Set on |
|---|---|---|
| `verified` | An AgentDFIR rule matched a line sealed in the case, so anyone holding the case can re-run the match on bytes `verify` covers. For an absence: only with established completeness of the relevant telemetry, meaning both the capture interval and the filter configuration (which users, paths and programs the source records). | Native fields-rule findings on sealed lines. Never on an absence in this release (see below). |
| `corroborated` | A second, independent source sealed in the case agrees with the claim. Independent means a different lineage key: an alert and the log line it fired on, or one line copied into two files, are one source. | Correlation matches (`matches[].proof_grade` in `detections/corroboration.json`) whose record is sealed; endpoint findings that claim corroboration and cite a sealed record. |
| `unverified_negative` | A conclusion drawn from absence, under coverage whose completeness is not established. | `ENDPOINT_CONTRADICTED_COMMAND`. |
| `external_unverified` | Another engine's verdict, or a result resting on bytes that are not sealed in the case. | `EXTERNAL_ALERT`; native findings and matches on `--endpoint` records. |
| `none` | The evidence carries no proof weight about the action. | Receipt findings: a receipt proves a mediator's decision, not what happened. |

**DISPROVED is not a verified negative.** DISPROVED (CONTRADICTED) keeps its v4 meaning: process telemetry covering that host and time, with no gap or drop signal in the window, holds no matching process. Contiguous sequence numbers (`healthy` coverage) establish the capture interval. None of the supported sources records its filter configuration: an auditd rule set, a Sysmon configuration or an eslogger subscription can leave out a user, path or program without any gap in the sequence numbers. So a `healthy` contradiction and an `unverified` one are both `unverified_negative`; the finding's `source_completeness` tells them apart (`sequence_contiguous` versus `unverified`), and its description names the limitation. When an adapter can read the collector's filter configuration and show it covers the claim, that case can be graded `verified`; until then none is.

**Compatibility.** The grade is set only on findings that newly carry it. Chain findings, the chain goldens (`internal/chain/testdata/v45-chains.golden.json`, `internal/corpus/testdata/chains-v45.golden`) and the findings fingerprint are unchanged: `repro.CanonicalEntry` reads rule, severity, status, endpoint state, session, agent and evidence references only (`TestProofFieldsLeaveOldFingerprintUnchanged` checks an old case fixture).

## Attribution

`attribution` says how strongly the evidence ties activity to the agent. It is kept apart from detection confidence (`confidence`, unchanged), severity (unchanged), the corroboration state and the OCSF `confidence` mapping (unchanged).

| Level | Meaning |
|---|---|
| `unknown` | Nothing ties the activity to an agent session (a native fields-rule finding whose record matched no tool call). |
| `low` | Context only. A pid join without host and start-time scope (pid reuse not excluded), time overlap with a session, or the same program, destination, path or identity alone. |
| `medium` | Consistent but not unique. The OS event names the agent binary as parent; the ancestry joins by `exec_id`, or by pid on the same machine with each parent started no later than its child; the same command line within the window; or a cloud record naming the same operation on the same resource. |
| `high` | Strong identity plus corroboration with known scope: the same command line (exact or inside a shell wrapper) on a process whose scoped ancestry reaches the agent. |

The machine is the host the record names, or else the telemetry file it came from (one file, one collector). A pid with neither is not an identity. Every attribution keeps three hypotheses open, `human`, `automation` and `malicious`, and its basis says that the authorization was not recorded: unknown, which is not the same as denied.

Where it is set: correlation matches (`matches[].attribution`), `UNLOGGED_AGENT_ACTIVITY`, `UNLOGGED_AGENT_NETWORK`, the host-lineage rules (`WIN_AGENT_SUSPICIOUS_POWERSHELL`, `AGENT_PRIVILEGE_ELEVATION`, `AGENT_LOGGING_DISRUPTED`, `AGENT_EVIDENCE_SOURCE_DELETED`; the weakest level among the records behind the finding), `CLOUD_DESTRUCTIVE_BURST`, and native fields-rule findings. A native finding whose record corroborated a transcript tool call also cites that call in `evidence_refs` and takes the match's attribution: the rule describes the behavior, the match ties it to the agent.

`execution_state` (`observed`, `not_observed`) and `source_completeness` (`partial`, `unverified`, `sequence_contiguous`) are set only where the evidence states them, and absent otherwise.

`impact_state` uses the Blast Radius (KF03) effect classes, in upper case like the legacy states:

| Value | Meaning |
|---|---|
| `OBSERVED_EFFECT` | Scoped independent evidence of the resulting state or effect. |
| `ATTEMPT_RECORDED` | A request or tool call, denied or accepted, with no evidence of the outcome. |
| `POSSIBLE_EXPOSURE` | Inferred from an authorized scope or a dependency, and labelled as inferred. |
| `NO_EFFECT_SUPPORTED` | Only affirmative refusal or negative-effect evidence with a known boundary, or demonstrated complete coverage (capture interval and filter configuration). Absence, `execution_state: not_observed` and `source_completeness: sequence_contiguous` never produce it. |
| `UNKNOWN` | Missing, contradictory, weak or insufficient evidence. |

In this release only `CLOUD_DESTRUCTIVE_BURST` sets it: the provider's audit log records the delete calls as accepted (failed calls are not counted), which is `ATTEMPT_RECORDED`. An accepted API call is not proof that the resource is gone.

## Bounds

At most 5,000 actions (`--max`); the rest are counted in `actions_omitted`. Chains have at most 64 steps and go three hops below the tool call. A second edge into a node already on the chain is listed as its own step (the command names a destination and the telemetry shows the process connecting to it), and outcome steps are added after the walk, each only when it cites a record the chain already cites. The [impact ledger](impact-ledger.md) reads these chains per resource. Coverage keeps at most 256 hosts, 256 windows per (host, kind) and 100 partial intervals per entry. Coverage decisions are bounded like correlation matches (20,000). Sources keep at most 200 drop signals and 50 gap ranges per domain; the rest are counted.

## Fixtures

The coverage, health and proof tests use synthetic fixtures built in the tests: EVTX files written by `internal/endpoint/evtx/evtxtest`, auditd text, eslogger JSON lines, and a Claude Code transcript collected into a real sealed package. The Tetragon rate-limit case uses `internal/endpoint/testdata/linuxtel/tetragon.jsonl`, which is hand-made (see its README).
