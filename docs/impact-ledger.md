# Impact ledger (Blast Radius, KF03)

`agentdfir report <pkg> --format impact [--json] [--session ID] [--max N] [--max-rows N] [--case PKG ...] [--allow-unverified] [--out file]`

After an incident the first question is which files, destinations, cloud resources, processes and credentials were affected, which were only possibly affected, and where the evidence runs out. The impact ledger answers it per resource and per effect, from one analyzed case or several.

This document is normative for the `agentdfir.impact-ledger/1` document. The JSON schema is [schemas/impact-ledger-v1.json](schemas/impact-ledger-v1.json).

## What it reads

The ledger is the [action proof report](action-proof.md) turned around: the proof report walks each tool call's evidence chain (tool call → process → file / network / cloud → outcome); the ledger lists every resource those chains reach and, per effect, what the chain shows. It reads the same analysis outputs (`normalized/events.jsonl`, `detections/corroboration.json`, `detections/findings.json`) and the action graph built from them. It builds no graph of its own, sends nothing over the network, needs no credentials and changes nothing on any system.

## Rows

One row per **(resource id, effect, tool call)**. Each row carries:

| Field | Meaning |
|---|---|
| `resource` | `id`, `kind`, `label`, `host`, and `alias_candidates` (below) |
| `effect` | what happened to the resource (below) |
| `impact_state` | the effect class (below) |
| `cause` | the tool call: event id, time, tool, session, agent, the claim (secrets masked), its evidence state, its sealed source reference, and the rule ids of findings that cite the same transcript line |
| `attribution` | how strongly the independent record is tied to this call (`unknown`, `low`, `medium`, `high`), from the correlation that paired them ([action-proof.md](action-proof.md#attribution)); `unknown` when nothing was paired |
| `proof_grade` | `corroborated` when the effect record is sealed in the case, `external_unverified` when it was read from a telemetry file outside the case, `none` when it cannot be resolved |
| `source_completeness` | coverage of the telemetry kind the call needs at its host and time: `healthy`, `unverified`, `partial`, `outside_window`, `unknown` |
| `evidence` | every reference behind the row, each with a `role` (`request`: the agent's own record; `effect`: an independent record of the effect) and a `resolution` (below) |
| `rationale` | one sentence: why this class |
| `limitations` | what the row does not show |
| `next_evidence` | the read-only source that would settle the row, when it is not settled |

Rows are sorted by resource id, effect, time and event id. Building twice gives the same bytes.

### Resource ids

Ids are typed and exact. Two paths, users, hosts or addresses are never joined because their text matches.

| Kind | Id |
|---|---|
| `file` | `file:<host>:<path>` |
| `network_destination` | `network:<host name or address>` (a name and the address it resolved to stay two resources) |
| `cloud_resource` | `cloud:<provider>:<resource>` |
| `process` | `process:<host>:<pid>@<start time>` (a reused pid is another process) |
| `mcp_server` | `mcp:<server>` |
| `repository` | `repo:<host>:<remote>:<branch>` (from `git push` in the command) |
| `credential_scope` | `credential_scope:<host>:<path>` |
| `command_target` | `command_target:<host>:<event id>`: what a destructive command names (a database, a volume id, a glob). The command's own words are the `label`; no record identifies the object, so each call is its own resource and two calls are never joined |

Secrets in paths and names are masked as everywhere else in AgentDFIR. A credential file's path is listed; its content never is.

### Effects

| Effect | Shown by |
|---|---|
| `write`, `delete`, `rename` | a file telemetry record of the operation, or the host witness reading the claimed content at acquisition; otherwise the tool call's own claim |
| `access` | a file record that is an open or another non-changing operation, or a tool call that only names the file |
| `read` | the tool call says it read the content; no telemetry shows content read |
| `connect` | a network connection record; a DNS lookup or a destination named in the command is only an attempt |
| `transfer` | never shown: no supported source records the bytes sent or received, so the ledger states no amount |
| `api_call` | the cloud provider's audit record of the call |
| `execute` | a process record paired with the call |
| `call` | an MCP server named by the tool call |
| `push` | `git push` in the command |
| `credential_reach` | inferred from a credential file the call touched |
| `destroy` | a finding with a data-destruction technique (ATT&CK T1485, T1486, T1490, T1561, not an attack-chain finding) cites the call; on a `command_target`, so at most `ATTEMPT_RECORDED` (`UNKNOWN` when covering telemetry contradicts the call) |

Access, content read and transfer are distinct effects. Opening a credential file is not disclosure to anyone.

## Effect classes

| Class | Rule |
|---|---|
| `OBSERVED_EFFECT` | An independent record of the effect (telemetry outcome, host witness, process record) that the call's own chain reached, and that resolves to sealed or hashed bytes. An outcome record counts for a call only when the chain reached it through records the chain already cites, so another call or a person touching the same file never lends this call their effect. |
| `ATTEMPT_RECORDED` | The agent recorded the call, denied or accepted, with no outcome record: a write the telemetry did not show, a destination the command names, a DNS lookup, an accepted cloud API call (accepted is not the resource's resulting state), a call recorded as denied (a recorded denial is the agent side's statement, not a record of the resource), or an effect record that cannot be resolved to bytes. |
| `POSSIBLE_EXPOSURE` | Inferred scope: what a credential the call touched can reach. Never observed: no use of the credential is shown. |
| `NO_EFFECT_SUPPORTED` | A refusal recorded by the resource side (the cloud audit log records the call as refused), paired with this call at attribution `medium` or `high`, and resolving to bytes. Scoped to that call: other calls, identities and channels are not covered. With weaker pairing the row is `ATTEMPT_RECORDED`. |
| `UNKNOWN` | Contradictory, missing or insufficient evidence: the transcript records a command that covering telemetry did not see (contradicted), no record of what was transferred over an observed connection, or an observed effect and a refusal for the same row. |

Absence never yields `NO_EFFECT_SUPPORTED`: not a contradicted command, not `execution_state: not_observed`, not `source_completeness: sequence_contiguous`. A telemetry gap leaves an attempt an attempt and says so in `limitations`. Severity and response priority are not in the ledger; they stay on findings.

Findings that set `impact_state` themselves (in this release `CLOUD_DESTRUCTIVE_BURST`, `ATTEMPT_RECORDED`) are listed under `finding_impacts` as they set it, never upgraded.

### Evidence resolution

| `resolution` | Meaning | How to check |
|---|---|---|
| `sealed` | the transcript artifact, or the telemetry artifact (`collect --external-log` references, or a correlation graded `corroborated`), is in `manifest.jsonl` | hash `raw/<artifact_id>` and compare |
| `external_unsealed` | a telemetry file read from outside the case, named with its SHA-256 | hash your copy of `telemetry_file`, find `telemetry_ref` in it |
| `unresolved` | no bytes can be named | none: such a reference never confirms an effect |

Every `OBSERVED_EFFECT` row has at least one `effect` reference that is `sealed` or `external_unsealed`.

## Aliases, duplicates and pid reuse

- **Aliases.** File ids on one host whose paths may name the same file (case, `.`/`..` cleaning, macOS `/private/var`, `/private/tmp`, `/private/etc`) list each other in `alias_candidates` and say so in `limitations`. They are not merged: without a file identity (inode, file id) the ledger cannot tell.
- **Duplicate sources.** Two copies of the same record (the same log imported twice, two exports of one host) give one row citing both references. `summary.evidence_records` counts distinct references; `summary.resources` counts resources; `summary.rows` counts rows.
- **Pid reuse.** Process resources carry their start time. A record is tied to a matched process by pid only from that process's start until another process with a different parent takes the pid on the same machine (fixed in `correlate` for this release: before, a later process reusing the pid within ten minutes lent the first one its file and network records).

## Several cases

`--case PKG` (repeatable) adds analyzed packages. Each case keeps its own ledger; rows are never merged across cases. The packages go through `correlate-cases` checks (current analysis, verified seal unless `--allow-unverified`), and the cross-case graph's joins are read: only **strong resource joins** are listed in `cross_case_links` (`file_sha256`: the same collected content; `principal_resource`: the same cloud principal acting on the same resource id). Every other join (a shared file name, destination, principal or session) is counted in `joins_not_used` and links nothing. The document is `agentdfir.impact-set/1`: `{schema, cases, cross_case_links, joins_not_used, notes}`.

## Bounds

At most `--max` tool calls (default 5,000), chains of at most 64 steps reaching three hops below the tool call, the action graph's node and edge caps, and `--max-rows` rows (default 20,000). When any bound is reached, `truncated` is true, `rows_omitted` counts the rows left out, and `notes` says which bound. The summary counts every row, listed or not.

## For the explorer (Impact tab)

The explorer's Impact tab reads this same JSON. Group rows by `impact_state` in the order `OBSERVED_EFFECT`, `ATTEMPT_RECORDED`, `POSSIBLE_EXPOSURE`, `NO_EFFECT_SUPPORTED`, `UNKNOWN` (`summary.classes` gives rows and resources per class). Each row links to its proof through `cause.event_id` (the proof report's action) and each `evidence` entry to its source by `artifact_id` + `line`/`offset`, or `telemetry_file` + `telemetry_ref`; an `unresolved` entry is a missing source and is shown as such. `next_evidence` is guidance to read, never an action to run.

## Text output

Without `--json` the ledger prints as Markdown: a summary table, then one section per class (confirmed observed effects, recorded attempts, possible exposure, supported negative outcomes, unknowns), each row with its cause, evidence, coverage, limitations and next evidence source.

## What it does not do

It runs no recovery test, contacts no target system, rotates no secret, restores nothing and certifies no post-incident state. It states no byte counts or business loss. It does not read inventories or before/after resource snapshots: when a case holds them they are not compared yet, and a state difference alone would not show the agent caused it. Enterprise identity and resource graphs and managed recovery proof are out of scope for the open-source tool.

## Tests and evaluation

Gold synthetic cases run the real pipeline (correlation, action graph, proof report, ledger) in `internal/proof/impact_test.go`: file write and delete, connection without disclosure, cloud call accepted (`ATTEMPT_RECORDED`) and refused (`NO_EFFECT_SUPPORTED`), recorded denial, overlapping human activity, duplicate sources, aliasing and pid reuse, credential scope, telemetry gap and contradiction, unsealed telemetry, the row bound, cross-case false joins, and a collected, sealed and analyzed package with auditd telemetry. Every ledger in the tests is checked for: no `OBSERVED_EFFECT` without a resolvable effect record, no `NO_EFFECT_SUPPORTED` without a recorded refusal, no credential scope observed, no secret value in the output.

`internal/proof/impact_eval_test.go` generates cases from the same scenario templates with seeded names, pids, hosts, order and selection, and scores observable effects (labels with `OBSERVED_EFFECT`) for precision and recall with 95% Wilson intervals on a held-out seed range. The generator, the labels and the code have one author, and the templates mirror the gold cases, so the score shows the code does what the templates expect; it is not an independent measurement. Independent held-out ground truth (a second labeller, real authorized lab captures) is not available for this release. Results are in `release-evidence.json` (`P0.13-*`).
