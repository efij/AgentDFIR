# Incident AutoFreeze

AutoFreeze keeps the evidence of a detected incident so nobody has to see
the alert in time. When a detection you selected fires (or you ask for it),
the black-box recorder holds the captures around that moment, keeps
recording for a short post-window, and then seals the held bytes into an
ordinary `.adfir` case. You open that case later, offline, with the usual
`verify`, `analyze` and `serve` commands.

It is off by default. It is local only: no network, no upload, no remote
trigger, no remediation. It is not a new sensor: it preserves what
`monitor --record` already captures (see [black-box-recorder.md](black-box-recorder.md)).

This document is normative for the flags, states, files and journal
records below.

## Quickstart

```sh
agentdfir monitor --record --tail /var/log/falco.json \
  --freeze-on HIGH --freeze-pre 15m --freeze-post 5m \
  --freeze-budget 512MiB --freeze-dir ~/incidents

agentdfir monitor freeze status          # incidents and their state
agentdfir verify ~/incidents/<incident-id>
agentdfir serve  ~/incidents/<incident-id>
```

## Flags

All flags belong to `agentdfir monitor`. `--freeze-on` turns the feature on
and implies `--record` and `--detect`. Without `--freeze-on` the monitor
behaves exactly as before: no `holds.json`, no incident directory, no
`freeze` block in `status.json` (test `TestMonitorFreezeOffByDefault`).

| Flag | Default | Bounds | Meaning |
|---|---|---|---|
| `--freeze-on` | off | one severity and/or rule ids, comma-separated | What triggers a freeze. `HIGH` means HIGH and CRITICAL findings. `TD_X,RULE_Y` means only those rules. `HIGH,RULE_Y` means either. |
| `--freeze-pre` | `15m` | above 0, at most `24h` | Recording kept from before the trigger. |
| `--freeze-post` | `5m` | above 0, at most `1h` | Recording continued after the trigger before the case is built. |
| `--freeze-budget` | `512MiB` | `1MiB` to `2GiB` | Most evidence bytes (captures plus transcripts) copied into one case. |
| `--freeze-dir` | `~/.agentdfir/incidents` | not a symlink, not inside a watched path, not overlapping the state directory | Where cases are written (created `0700`). |

Fixed limits (not flags): at most 2 incident windows open at once; new
incidents are refused once `--freeze-dir` holds 2 GiB; 64 MiB of free
space is kept on the incident volume beyond the copy; the trigger queue
holds 64 triggers.

Related subcommands:

```
agentdfir monitor freeze [--reason text] [--dir <state-dir>]
agentdfir monitor freeze status [--json] [--dir <state-dir>]
agentdfir monitor freeze release <incident-id> --reason text [--dir <state-dir>]
```

## Triggers

**Detection.** Every finding the live engine raises, from agent transcripts
or from tailed external logs (field rules and imported SIEM alerts), is
checked before the `--min-severity` filter and before any alert sink. A
match is queued for the hold worker. Preservation does not depend on a sink:
a webhook that is down does not stop a freeze (test
`TestMonitorFreezeEndToEnd` runs with its only sink offline).

A finding matches when its rule id is listed in `--freeze-on`, or when its
severity is at or above the listed severity **and** it is not context.
Context means a building-block finding (`class: building_block`, or a rule
the catalog marks as one, such as `SHELL_EXECUTION`). Context triggers only
when its rule id is listed explicitly. A threshold is a selection
criterion, not proof of compromise.

**Operator.** `agentdfir monitor freeze --reason "..."` asks the running
monitor to freeze now. It needs a live monitor started with `--freeze-on`;
otherwise it refuses and queues nothing. The request is a file in
`<state-dir>/freeze-requests/` that the monitor reads within a second.

**Trigger id.** A detection trigger's id is the first 16 bytes (hex) of
SHA-256 over host, rule id, the finding's event time, the analysis ruleset
digest and up to 10 sorted evidence references. The same detection raised
twice has the same id and counts as a duplicate. An operator trigger's id
covers host, operator, reason and request time.

## Windows

A new incident's window runs from one pre-window before the event to one
post-window after the monitor received it:

- `from = min(event time, receive time) - pre`, using the receive time when
  the event time is missing or in the future;
- `from` is never earlier than `receive time - 2 x pre`, so a late or forged
  event time cannot hold the whole recording;
- `to = receive time + post`.

A distinct trigger received before an open window's end, on the same host,
joins that incident and extends its end to its own `receive + post`, but
never past `first trigger + 2 x post`. A trigger outside every open window
opens a new incident, unless 2 are already open or the incident directory
is over budget; then it is rejected, journaled and counted. Distinct
triggers are never dropped silently.

## States

| State | Phase | Meaning |
|---|---|---|
| `PENDING` | `post_window` | Hold placed; recording continues until the window ends. |
| `PENDING` | `collecting` | Window closed; the case is being built. |
| `SEALED` | | Case sealed, signed with the machine key when one is available, verified, and nothing held or selected is missing. The hold is released automatically. |
| `INCOMPLETE` | | Case sealed and verified, but `missing` lists evidence that existed and is not in it (over budget, a held capture gone or cut, a capture changed after it was journaled). The hold stays. |
| `FAILED` | | No usable case: `error` says why (disk space, unwritable directory, a case that does not verify). The hold stays. |
| `RELEASED` | | An operator released the hold before or instead of a sealed case. |

A case is never `SEALED` while anything in `missing` exists. What the
window could not hold because it never existed (the recorder was not
running yet) or was pruned before the hold is not loss; it is listed in
`coverage_notes`, and the window's actual coverage is what the segments
show.

## Holds and retention

Holds live in `<state-dir>/holds.json`. `monitor --retain` never deletes a
held capture: the deletion check and the hold placement take the same lock,
so a prune and a hold racing for the same file cannot both win (test
`TestPruneVersusHoldRace`). An incident still in its post-window also holds
every capture created since the hold, so a file rolled over during the
window is protected before anyone lists it. Held captures do not count
toward the `--retain` size bound, so holding old files never pushes newer
ones out; the disk can therefore exceed the bound by at most the held
bytes. When `holds.json` cannot be read, retention deletes nothing and
`monitor status` shows the problem.

Holds bind retention in every later monitor run, with or without
`--freeze-on`.

### Releasing a hold

```sh
agentdfir monitor freeze release inc-20261202T101500Z-1a2b3c4d --reason "reviewed, case exported"
```

With a running monitor the release is handed to it; without one, the
command edits `holds.json` and writes a `freeze_release` record to the
journal itself. A `SEALED` incident releases its own hold. Releasing does
not delete the case: case retention is your decision, and nothing deletes
an incident case automatically.

## What a case contains

Each incident is an ordinary `.adfir` package at `<freeze-dir>/<incident-id>`,
built through the normal acquisition path (`casepkg.Builder.PrepareFile`:
symlinks refused, bytes hashed while copied, growth during the copy
recorded). Live files are copied, never hard-linked.

| Logical path | Artifact type / collector rule | What |
|---|---|---|
| `recorder/<capture>` | `external_log` / `external_log:<format>` | Each held capture copied within the budget, captures nearest the first trigger first. `analyze` reads them like any sealed external log. |
| `<path under home>` | `agent_session` / `claude.sessions`, `codex.sessions` or `archive.sessions` | Agent transcripts the journal saw grow inside the window. |
| `recorder/journal.jsonl` | `monitor_journal` / `autofreeze.journal` | The hash-chained monitor journal as of the copy. |
| `freeze/incident.json` | `freeze_record` / `autofreeze.trigger` | The sealed trigger record (below). |

Every copied capture is checked against the journal: the copy's SHA-256
must equal the journaled prefix hash at the copied size. The result is in
the segment's `journal_check` (`verified`, `unverifiable: ...` when no
journal record ends at that size, such as a capture still being written,
or `MISMATCH`, which also goes to `missing`).

After sealing, the case is verified (`casepkg.Verify`, full depth) and
the sealed trigger record is read back; only then is the incident's state
recorded. The analysis is derived and runs afterwards, off the window loop
and one case at a time, for cases with at most 32 MiB of captures. Larger
cases are not analyzed inside the monitor (a 128 MiB case did not finish
analysis within 25 minutes on the reference laptop); run
`agentdfir analyze <case>` for them. The outcome is in the overlay record
`reports/autofreeze.json` (not sealed, regenerable). Stopping the monitor
does not wait for an analysis; an interrupted one only leaves the overlay
to rebuild.

## Crash, restart, disk and sink failures

- **Crash or kill mid-copy.** The incident is persisted as
  `PENDING/collecting` before the copy starts. On the next start the
  monitor removes the unsealed directory (it only ever holds this tool's
  copies; the originals are still held) and builds again.
- **Crash after sealing, before the result was saved.** The next start
  finds `SHA256SUMS`, verifies the case, reads the sealed trigger record
  back and records the result. Nothing is sealed twice.
- **Failed builds** are retried at start, up to 3 attempts in total.
- **Monitor stopped during the post-window** (Ctrl+C, `--cycles` reached,
  service stop). The incident stays `PENDING/post_window` and its captures
  stay held; nothing is sealed short, so a restart inside the window can
  still record the rest of it. A coverage note records when recording
  stopped. The monitor prints that on exit, and `monitor freeze status`
  shows a `next:` line while no monitor runs. To seal it, start
  `agentdfir monitor <paths> --record --freeze-on <severity>` again on the
  same state directory (test `TestFreezerStopDuringPostWindow`).
- **Window ended while the monitor was down.** The incident gets a coverage
  note and is closed with what was recorded.
- **Disk pressure.** Before copying, free space must cover the copy plus a
  64 MiB reserve, or the incident is `FAILED` with nothing copied. A copy
  that still runs out of space is `FAILED` or `INCOMPLETE`, never `SEALED`.
  Holds stay in both cases. (Free space is not measured on Windows; there
  the copy failure is the signal.)
- **Alert sink offline.** No effect on preservation.
- **Queue full.** The trigger is refused, journaled as `dropped` and counted
  in status.

## Journal records

AutoFreeze writes these records to the monitor journal
(`~/.agentdfir/monitor/journal.jsonl`), hash-chained with everything else.
None carries a `path` key. Every record also has `kind` and `monitor_utc`.
Empty fields are omitted.

| `kind` | Fields |
|---|---|
| `freeze_trigger` | `state` (`accepted`, `duplicate`, `coalesced`, `rejected`, `dropped`), `trigger_id`, `source` (`detection`, `operator`), `rule_id`, `severity`, `reason`, `received_utc`, `event_utc`, `incident`, `why` (rejected, dropped), `save_error` |
| `freeze_hold` | `incident`, `trigger_id`, `window_from_utc`, `window_to_utc`, `segments` (capture file names), `held_bytes`, `coverage_notes`, `trigger_to_hold_ms`, `save_error` |
| `freeze_collect` | `incident`, `segments` (count), `attempt`, `save_error` |
| `freeze_result` | `incident`, `state`, `case`, `seal_sha256`, `case_bytes`, `missing`, `error`, `attempt` |
| `freeze_release` | `incident`, `reason`, `by` (`monitor`, `operator`), `operator`, `error` |
| `freeze_request` | `state` (`invalid`), `file`, `why` |

## holds.json and `monitor freeze status --json`

Both are the same document, schema `agentdfir.autofreeze/1`. A local UI
reads it from `<state-dir>/holds.json` or from the command.

```json
{
  "schema": "agentdfir.autofreeze/1",
  "updated_utc": "2026-12-02T10:21:04.1Z",
  "incidents": [{
    "incident_id": "inc-20261202T101500Z-1a2b3c4d",
    "state": "SEALED",
    "phase": "",
    "host": "lab1",
    "triggers": [{
      "trigger_id": "1a2b3c4d...", "source": "detection", "rule_id": "TD_X", "severity": "HIGH",
      "summary": "redacted title", "reason": "severity HIGH at or above HIGH",
      "evidence_refs": ["..."], "event_utc": "...", "received_utc": "...", "host": "lab1",
      "ruleset_digest": "...", "operator": ""
    }],
    "duplicate_triggers": 3,
    "window_from_utc": "...", "window_to_utc": "...",
    "held_utc": "...", "trigger_to_hold_ms": 12,
    "closed_utc": "...", "completed_utc": "...",
    "segments": [{
      "path": "/home/u/.agentdfir/monitor/tail-falco-20261202T100000Z.jsonl", "source": "tail-falco",
      "created_utc": "...", "size_at_hold": 1048576,
      "artifact_id": "sha256 of the copy", "copied_bytes": 1050000,
      "journal_check": "verified: matches the journal at 1050000 bytes"
    }],
    "coverage_notes": ["..."],
    "missing": [],
    "case": "/home/u/.agentdfir/incidents/inc-20261202T101500Z-1a2b3c4d",
    "seal_sha256": "sha256 of SHA256SUMS", "case_bytes": 2100000,
    "attempts": 1, "error": "",
    "released_utc": "...", "release_reason": "case sealed and verified"
  }]
}
```

`status.json` (and `monitor status --json` under `status`) gains a
`freeze` object only when `--freeze-on` is set: `on`, `pre_sec`,
`post_sec`, `budget_bytes`, `total_budget_bytes`, `case_dir`,
`holds_file`, counts `pending`, `sealed`, `incomplete`, `failed`,
`released`, `rejected`, `queue_dropped`, and `last_trigger_to_hold_ms`,
`problem`.

The sealed `freeze/incident.json` has `schema`, `incident` (the incident
as above, at copy time, with its intended state), `budget_bytes`, `tool`,
`ruleset_digest` and `copied_utc`. The overlay `reports/autofreeze.json`
has `schema`, `derived: true`, `incident` (final), `analysis` (`not run
yet`, `done in N ms`, `failed: ...` or `not run in the monitor: ...`),
`verified_utc`, `tool`.

## Privacy

- Raw evidence stays on the host: captures, transcripts and the journal are
  copied into a `0700` directory you chose, and nothing is sent anywhere.
- Only the selected window is copied: held captures and transcripts the
  journal saw grow inside it. Segments are whole files, so a case can hold
  bytes from just outside the window; this overcollection is bounded by the
  budget and visible in each segment's `created_utc` and size.
- The trigger summary and evidence references are passed through the
  secrets redactor before they are stored.
- No credentials, memory or host-wide files are collected. Agent stores
  (SQLite) are not copied while live; the case notes them and you collect
  them with `agentdfir collect`.

## Limits

- `holds.json` keeps every held incident and the 500 most recent released
  ones; older released incidents are dropped from it and remain in the
  journal. The file is read with a 16 MiB bound; if it is unreadable,
  retention deletes nothing and `monitor status` reports why.

- An operator request and `holds.json` live in the state directory. A
  process running as the monitored user can write them: it can ask for
  freezes (bounded by the 2-window and budget limits, and journaled) or
  edit holds. The journal records every hold and release, and a root
  monitor refuses a state directory it does not own.
- Segment selection uses each capture's creation stamp and modification
  time; a capture whose mtime was set back can be left out of a window.
- Transcripts outside `~/.claude/` and `~/.codex/sessions/` are sealed as
  `archive.sessions` and read by the tolerant generic parser.
- Lab validation on Windows and Linux has not been run (release gate d is
  BLOCKED); the macOS results in `release-evidence.json` are local runs on a
  development laptop.

## Verify and open

```sh
agentdfir verify <case>                               # Go verifier
python3 tools/adfir-verify/adfir_verify.py <case>     # independent Python verifier
agentdfir serve <case>                                # existing explorer: timeline, proof, findings
```

## OSS and Pro boundary

Everything above is OSS and works offline. Remote triggers, centrally
enforced retention, off-host evidence backup and fleet coordination are not
part of it.
