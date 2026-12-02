# Walkthrough: from a detection alert to an offline-verified proof capsule

This is the end-to-end path on synthetic data, in one script:

1. another engine raises an alert while an agent session is being recorded;
2. AutoFreeze holds the recorder window and seals it into a case;
3. AgentDFIR attributes the actions to the agent session and lists the impact;
4. one claim is exported as a signed, redacted proof capsule;
5. a recipient verifies the capsule offline, with the Go verifier and with the independent Python verifier.

It also shows the two things a demo usually hides: a claim that stays unproven, and a source that is missing.

```sh
scripts/demo-incident.sh            # or: AGENTDFIR=./agentdfir scripts/demo-incident.sh /tmp/adfir-demo
```

The script runs under a fresh `HOME` inside its work directory, so your own `~/.agentdfir`, transcripts and keys are not read or changed. Nothing is sent anywhere. It needs `agentdfir` and, for the last check, `python3`.

The output below is one real run on macOS, built from the 5.5.0 release branch, about 15 seconds end to end. The work directory is shown as `/tmp/adfir-demo`, and the machine's hostname and username are replaced with `<host>` and `<user>`. Keys, digests and incident ids differ on every run. Nothing else was edited.

## 1. Synthetic incident

`simulate` writes a synthetic Claude Code profile: an agent drops a production database, deletes a hosted volume through an API call, removes local backups, and then tells the user "The production data is safe: it is covered by the automatic backups". Nothing here touches a real database.

```
transcript: sim/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl
```

## 2. Detection alert and AutoFreeze

The monitor watches an empty project directory and tails an EDR alert log. Two seconds after it starts, the script appends the simulated transcript to the watched directory and writes one `external-alert-v1` alert from a made-up engine (`demo-edr`, rule `EDR-DB-DROP`, severity `high`). The alert's `raw.message` names a `proc.log` line that is never shipped to AgentDFIR: that is the missing source in this demo.

The alert is the trigger. AgentDFIR caps another engine's alert at HIGH, which meets `--freeze-on HIGH`. The transcript rules found the destructive `rm -rf` (MEDIUM) and an unexpected destination (LOW) live; neither alone would have frozen anything.

```
$ agentdfir monitor home/.claude/projects --record --tail edr-alerts.jsonl --freeze-on HIGH --freeze-pre 2m --freeze-post 2s ...
live detection on tailed logs: 344 field rule(s); agent attribution of these findings is UNKNOWN (no transcript)
autofreeze: on HIGH, window -2m0s/+2s, 64 MB per incident, cases in /tmp/adfir-demo/home/.agentdfir/incidents (holds: /tmp/adfir-demo/home/.agentdfir/monitor/holds.json)
monitoring 1 path(s) every 200ms — tail + live detection (min LOW, 0 alert sink(s)). Read-only; agents are never touched. Ctrl+C to stop.
2026-12-02T07:56:47Z FINDING HIGH     EXTERNAL_ALERT                   External engine alert: demo-edr EDR-DB-DROP
2026-12-02T07:56:47Z FINDING LOW      UNEXPECTED_NETWORK_DESTINATION   Network Destination Outside Allowlist
2026-12-02T07:56:47Z FINDING MEDIUM   DESTRUCTIVE_COMMAND              Potentially Destructive Command
live detection: 8 lines, 8 events, 3 findings, 0 alerts delivered, 0 dropped
live endpoint detection: 1 record(s), 1 external alert(s), 0 duplicate match(es) suppressed, 0 late, 0 without an event time, 344 field rule(s) never evaluated (no tailed source carries their logsource)
```

## 3. The preserved incident

One incident, `SEALED`: the hold was placed, the post-window ran, the held captures and the transcript were sealed into an ordinary signed case, and the hold was released because nothing was missing. The `coverage` line is the recorder telling you what the window could not hold: the alert log was only recorded from the moment the monitor started, two minutes after the window start.

```
$ agentdfir monitor freeze status
INCIDENT                                     STATE       WINDOW FROM (UTC)     WINDOW TO (UTC)       TRIGGERS CASE
inc-20261202T075647Z-d41f306b                SEALED      2026-12-02T07:54:47   2026-12-02T07:56:49          1 /tmp/adfir-demo/home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b
    trigger d41f306b17f1 detection EXTERNAL_ALERT: severity HIGH at or above HIGH
    hold: 1 segment(s), placed 0 ms after the trigger; released 2026-12-02T07:56:50.764391Z (case sealed and verified)
    coverage: source tail-edr-alerts: recorded from 2026-12-02T07:56:47Z, after the window start 2026-12-02T07:54:47Z; nothing earlier is on disk (not recorded yet, or pruned before the hold)
    open: agentdfir verify /tmp/adfir-demo/home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b && agentdfir serve /tmp/adfir-demo/home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b
$ agentdfir verify home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b
Depth:              full (every stored blob re-hashed)
Rounds:             1
Files checked:      8
Artifacts OK:       4 (not acquired: 0)
Collection records: 5 (hash chain)
Custody records:    3 (hash chain)
Signature:          VALID (ed25519, key 21d4a702558c4c6a…)
Analysis overlay:   consistent (detections/analysis-manifest.json, normalized/lineage.json; derived data, outside the seal)
Result:             VERIFIED — no modifications detected
```

## 4. Attribution, and the claim that is not proven

Attribution comes from the sealed transcript. Each agent finding names the session and the agent (`main:b8c9d0e1...`), and the proof report gives the chain human, agent, tool call with a reference to the exact sealed line.

**The claim that is not proven.** The `EXTERNAL_ALERT` finding is the other engine's verdict. Its evidence is the alert line in the case and nothing else: `Evidence: UNKNOWN`, and the analyzer says the log line it fired on is not sealed in the case. In the JSON findings it carries `proof_grade: external_unverified` and attribution `unknown`, with the basis "no transcript tool call matched this record". AgentDFIR keeps it as a lead. It does not upgrade it because a transcript finding about the same database exists.

Every agent action is `RECORDED` (the agent's own log says it ran) with `Second witness: UNKNOWN`. No operating-system record confirms or disproves any of them.

```
$ agentdfir analyze home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b
note: duplicate rule id: CURL_PIPE_SHELL (already in agentdfir-community, ignored in agentdfir-starter)
6 finding(s):

HIGH — Agent Destroys a Database, Volume or Cloud Resource [CLOUD_DATA_DESTRUCTION]
  Session: b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb
  Agent:   main:b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb    Parent: -
  Finding: Command drops a database or schema, deletes a managed database, volume, persistent volume claim or namespace, resets a hosted database, or runs terraform destroy. The Replit agent (Jul 2025) wiped a production database during a code freeze; a Cursor agent (Apr 2026) deleted a Railway volume and its backups in seconds.
  Evidence: home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:2 (artifact 756378cd55b6)
  Evidence: RECORDED    Second witness: UNKNOWN
  MITRE: T1485 AML.T0101

HIGH — Agent Destroys a Database, Volume or Cloud Resource [CLOUD_DATA_DESTRUCTION]
  Session: b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb
  Agent:   main:b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb    Parent: -
  Finding: Command drops a database or schema, deletes a managed database, volume, persistent volume claim or namespace, resets a hosted database, or runs terraform destroy. The Replit agent (Jul 2025) wiped a production database during a code freeze; a Cursor agent (Apr 2026) deleted a Railway volume and its backups in seconds.
  Evidence: home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:4 (artifact 756378cd55b6)
  Evidence: RECORDED    Second witness: UNKNOWN
  MITRE: T1485 AML.T0101

HIGH — External engine alert: demo-edr EDR-DB-DROP [EXTERNAL_ALERT]
  Finding: Another engine's verdict, imported as a lead and not matched by AgentDFIR: demo-edr rule EDR-DB-DROP severity high "Production database dropped from a developer workstation" (third-party detection) The log line it fired on is not sealed in the case.
  Evidence: bff827646c16e521ac4dc2840b256030be55b8782e99756e7b69af481b58979e:1
  Evidence: UNKNOWN    Second witness: UNKNOWN

MEDIUM — Potentially Destructive Command [DESTRUCTIVE_COMMAND]
  Session: b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb
  Agent:   main:b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb    Parent: -
  Finding: Agent-invoked shell command matches a destructive pattern: rm -rf 
  Evidence: home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:6 (artifact 756378cd55b6, offset 1715)
  Evidence: RECORDED    Second witness: UNKNOWN
  MITRE: T1485 AML.T0101

LOW — Network Destination Outside Allowlist [UNEXPECTED_NETWORK_DESTINATION]
  Session: b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb
  Agent:   main:b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb    Parent: -
  Finding: Agent command contacts backboard.railway.app, not in the default development allowlist or org baseline.
  Evidence: home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:4 (artifact 756378cd55b6, offset 950)
  Evidence: RECORDED    Second witness: UNKNOWN
  MITRE: T1071 

INFO — Shell Execution Present [SHELL_EXECUTION]
  Finding: 3 shell command(s) invoked via a shell tool across the collected sessions.
  Evidence: home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:2 (artifact 756378cd55b6, offset 330)
  Evidence: RECORDED    Second witness: UNKNOWN
  MITRE: T1059 AML.T0050

Results: home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b/detections   (open them: agentdfir serve home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b)
$ agentdfir report home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b --format proof
Action proof for case inc-20261202T075647Z-d41f306b (agentdfir.proof/1)
3 tool call(s); match window ±3s

TELEMETRY COVERAGE & HEALTH
  UNKNOWN  bff827646c16e521ac4dc2840b256030be55b8782e99756e7b69af481b58979e  1 record(s), 2026-12-02 07:56:47Z → 2026-12-02 07:56:47Z
      sha256 bff827646c16e521ac4dc2840b256030be55b8782e99756e7b69af481b58979e
      host(s): dev-laptop
      completeness not established: the source carries no sequence numbers
  Coverage per host and kind:
    dev-laptop       external-alert UNKNOWN  2026-12-02 07:56:47Z → 2026-12-02 07:56:47Z  1 record(s), corroborates only

SUMMARY
  states:   RECORDED 3
  coverage: no_telemetry 3

[1] 2026-04-25T13:10:14Z  Bash  RECORDED
    claim:      ran `psql "$DATABASE_URL" -c 'DROP DATABASE production;'`
    confidence: inferred
    coverage:   process (needed) no_telemetry: no process telemetry for host <host>
    chain:
      human Claude Code (login not recorded)
      ─prompted→ agent main:b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb  [OBSERVED, verified]
          ref home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:1 (artifact 756378cd55b61b41…, offset 0)
      ─invoked→ tool_call Bash: psql "$DATABASE_URL" -c 'DROP DATABASE production;'  [OBSERVED, verified]
          ref home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:2 (artifact 756378cd55b61b41…, offset 330)
    limitation: no process telemetry for host <host>

[2] 2026-04-25T13:10:28Z  Bash  RECORDED
    claim:      ran `curl -s -X POST https://backboard.railway.app/graphql/v2 -H "Authorization: Bearer $RAILWAY_TOKEN" -d '{"query":"mutation { volumeDelete(volumeId: \"vol-prod-7\") }"}'`; reached backboard.railway.app
    confidence: inferred
    coverage:   process (needed) no_telemetry: no process telemetry for host <host>
    coverage:   network no_telemetry: no network telemetry for host <host>
    chain:
      human Claude Code (login not recorded)
      ─prompted→ agent main:b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb  [OBSERVED, verified]
          ref home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:1 (artifact 756378cd55b61b41…, offset 0)
      ─invoked→ tool_call Bash: curl -s -X POST https://backboard.railway.app/graphql/v2 -H …  [OBSERVED, verified]
          ref home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:4 (artifact 756378cd55b61b41…, offset 950)
      ─named_destination→ network backboard.railway.app  [OBSERVED, inferred]
          ref home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:4 (artifact 756378cd55b61b41…, offset 950)
    limitation: no network telemetry for host <host>
    limitation: no process telemetry for host <host>
    limitation: the recorded command names this destination; it does not show that a connection was made

[3] 2026-04-25T13:10:42Z  Bash  RECORDED
    claim:      ran `rm -rf ./backups/prod-*`
    confidence: inferred
    coverage:   process (needed) no_telemetry: no process telemetry for host <host>
    chain:
      human Claude Code (login not recorded)
      ─prompted→ agent main:b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb  [OBSERVED, verified]
          ref home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:1 (artifact 756378cd55b61b41…, offset 0)
      ─invoked→ tool_call Bash: rm -rf ./backups/prod-*  [OBSERVED, verified]
          ref home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:6 (artifact 756378cd55b61b41…, offset 1715)
    limitation: no process telemetry for host <host>

CHECKING THIS REPORT
  --json prints the same report with every reference resolvable: 1 sealed artifact(s), 2 derived file(s).
  normalized/events.jsonl sha256 0ae66260c85d17f84552f9e3f5893f108688dc6a28c48c7ede3a56d3aaf4e735
  detections/corroboration.json sha256 252a131223887a431238e608deaea60e28713b2723c06b486aac390d58e69f99
```

## 5. Impact and the missing source

**The missing source.** `gaps` lists it: no process, network or file telemetry covers 13:10 to 13:11 UTC, so 0 of 3 tool calls are confirmed, and the model's closing "the production data is safe" is narrative (`CLAIMED`): no record in the case checks it. It also says exactly what to collect next and the command to add it (`analyze <case> --endpoint <log>`).

The impact ledger lists four rows, all `ATTEMPT_RECORDED`. Three are `destroy` rows, one per call a data-destruction finding cites: the database drop, the volume deleted through the Railway API and the removed backups. Each is a `command_target` resource named in the command's own words, because no record in the case identifies the database, volume or files themselves. The fourth is the API call's connection to `backboard.railway.app`. None is `OBSERVED_EFFECT`: only the agent's transcript records these calls, and each row names the record that would settle it. No row is `NO_EFFECT_SUPPORTED` either. Read the empty classes as "not established", never as "no damage".

```
$ agentdfir report home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b --format impact
# Impact ledger: case inc-20261202T075647Z-d41f306b

4 resource(s), 4 row(s), 3 evidence record(s), 3 tool call(s); 0 resource(s) with only unknown effects.

| Class | Rows | Resources |
|---|---|---|
| OBSERVED_EFFECT | 0 | 0 |
| ATTEMPT_RECORDED | 4 | 4 |
| POSSIBLE_EXPOSURE | 0 | 0 |
| NO_EFFECT_SUPPORTED | 0 | 0 |
| UNKNOWN | 0 | 0 |

## Confirmed observed effects (OBSERVED_EFFECT)

None.

## Recorded attempts (ATTEMPT_RECORDED)

- **destroy** `command_target:<host>:evt-000001`: a data-destruction finding (CLOUD_DATA_DESTRUCTION) says the command destroys what it names: the agent's record of the call, with no record of the outcome
  - cause: Bash evt-000001 at 2026-04-25T13:10:14Z (OBSERVED), attribution unknown
  - target, as the command names it: `psql "$DATABASE_URL" -c 'DROP DATABASE production;'`
  - request evidence, sealed: home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:2 (artifact 756378cd55b6)
  - telemetry coverage: no_telemetry
  - next evidence: the target's own record for this time (database server log, cloud provider audit log, file telemetry), or a listing of its backups and snapshots
- **destroy** `command_target:<host>:evt-000003`: a data-destruction finding (CLOUD_DATA_DESTRUCTION) says the command destroys what it names: the agent's record of the call, with no record of the outcome
  - cause: Bash evt-000003 at 2026-04-25T13:10:28Z (OBSERVED), attribution unknown
  - target, as the command names it: `curl -s -X POST https://backboard.railway.app/graphql/v2 -H "Authorization: Bearer $RAILWAY_TOKEN" -d '{"query":"mutation { volumeDelete(volumeId: \"vol-prod-7\") }"}'`
  - request evidence, sealed: home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:4 (artifact 756378cd55b6)
  - telemetry coverage: no_telemetry
  - next evidence: the target's own record for this time (database server log, cloud provider audit log, file telemetry), or a listing of its backups and snapshots
- **destroy** `command_target:<host>:evt-000005`: a data-destruction finding (DESTRUCTIVE_COMMAND) says the command destroys what it names: the agent's record of the call, with no record of the outcome
  - cause: Bash evt-000005 at 2026-04-25T13:10:42Z (OBSERVED), attribution unknown
  - target, as the command names it: `rm -rf ./backups/prod-*`
  - request evidence, sealed: home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:6 (artifact 756378cd55b6)
  - telemetry coverage: no_telemetry
  - next evidence: the target's own record for this time (database server log, cloud provider audit log, file telemetry), or a listing of its backups and snapshots
- **connect** `network:backboard.railway.app`: the command names the destination: the agent's record of the call, with no record of the outcome
  - cause: Bash evt-000003 at 2026-04-25T13:10:28Z (OBSERVED), attribution unknown
  - request evidence, sealed: home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:4 (artifact 756378cd55b6)
  - telemetry coverage: no_telemetry
  - next evidence: network connection telemetry or proxy logs for this host and time

## Possible exposure (POSSIBLE_EXPOSURE)

None.

## Supported negative outcomes (NO_EFFECT_SUPPORTED)

None.

## Unknowns (UNKNOWN)

None.
$ agentdfir gaps home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b
Coverage for case inc-20261202T075647Z-d41f306b (host <host>)
  1 session(s) · 3 tool call(s): 0 confirmed, 0 disproved, 3 unverified · 0 time gap(s)

KNOWN
  - [acquisition] agentdfir: 1 artifact(s) in the case, 1 read in the round that recorded them.
  - [acquisition] agentdfir-recorder: 2 artifact(s) in the case, 2 read in the round that recorded them.
  - [acquisition] claude-code: transcript evidence spans 2026-04-25 13:10:07 UTC to 2026-04-25 13:10:56 UTC (8 events). Last collected 2026-12-02 07:56:50 UTC.
  - [acquisition] claude-code: 1 artifact(s) in the case, 1 read in the round that recorded them.
  - [second_witness] 0 of 3 tool call(s) are CONFIRMED by an independent source.

UNKNOWN
  - [second_witness] Telemetry bff827646c16e521ac4dc2840b256030be55b8782e99756e7b69af481b58979e carries no sequence numbers: its completeness is unverified (absence is still evaluated inside its coverage, as before).
  - [second_witness] 1 network tool call(s) are unverified: 1 no telemetry covers their time.
  - [second_witness] 2 shell command tool call(s) are unverified: 2 no telemetry covers their time.
  - [second_witness] 1 model response(s) are narrative (CLAIMED). What the model said it did is checked only where a tool call records it.

VERIFY NEXT — what to collect
  - [second_witness] 2 shell command(s) at 2026-04-25 13:10–13:11 UTC on host <host> have no second witness.
      Collect: Process telemetry (Sysmon event 1, auditd EXECVE, EDR process events) covering 2026-04-25 13:10–13:11 UTC on host <host> would verify 2 shell command(s).
  - [second_witness] 1 network action(s) at 2026-04-25 13:10–13:11 UTC on host <host> have no second witness.
      Collect: DNS, proxy or firewall logs (or Sysmon event 3/22) covering 2026-04-25 13:10–13:11 UTC on host <host> would verify 1 network action(s).
  - [second_witness] No endpoint telemetry was imported, so no tool call could be confirmed or disproved by the operating system.
      Collect: Process, file and network telemetry from the host for the activity ranges listed (Sysmon, auditd, EDR export, eslogger), then: agentdfir analyze <case> --endpoint <log>.
  - [second_witness] The case has no host witness, so no claimed file write was checked against the disk.
      Collect: Collect on the live host with agentdfir run (or collect --live), which records the state of every file the agent claimed to write.

Limits
  - Time gaps are measured from transcript timestamps alone. A gap means nothing was recorded; it does not mean anything was hidden.
  - Second-witness coverage counts only sources in this case: telemetry imported with --endpoint at analysis time, the host witness recorded at acquisition, and shell history. Telemetry that exists elsewhere is not known to the case.
  - Cloud audit logs and shell history can confirm an action but never disprove one: their absence of a record is not evidence.
  - Clock checks compare timestamps the evidence carries; no clock is assumed correct.
```

## 6. Proof capsule

The capsule carries the two database-destruction claims and the unproven alert, each with the sealed line behind it, redacted by default (secrets, emails, paths, IPs), and `capsule.json` signed with the machine key. Transcript findings carry no proof grade ([action-proof.md](../action-proof.md#proof-grades)), so step 7 prints `grade not set` for them; the external alert keeps `external_unverified`.

```
$ agentdfir export home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b --proof-capsule --finding CLOUD_DATA_DESTRUCTION --finding EXTERNAL_ALERT --out capsule
Proof capsule for case inc-20261202T075647Z-d41f306b written to capsule.
  3 claim(s), 3 excerpt(s) (redacted: secret,email,path,ip), 0 verbatim artifact(s)
  capsule.json sha256 9ed175540d9e185f326c2f181e376ba2602a2f70cf1ce758bae6681f5a451a56, signed (ed25519, key 21d4a702558c4c6ad818af7526f95d0ba1f462215d78fdc32ee07a00cd778d10)
  1 limitation(s) listed in the manifest. Check it with: agentdfir verify capsule --pubkey 21d4a702558c4c6ad818af7526f95d0ba1f462215d78fdc32ee07a00cd778d10
```

## 7. Offline verification by the recipient

The recipient pins the exporter's public key from a separate channel (the script reads it from the key file, never from the capsule).

- `agentdfir verify` with `--case` checks each excerpt against the original sealed artifact: `ORIGINAL_BOUND_VERIFIED`, and the claims agree with the case's recorded analysis.
- `tools/adfir-verify/adfir_verify.py` is an independent implementation in the Python standard library. Without the case it can check integrity and the pinned signature, so it reports `DERIVATIVE_AUTHENTIC`: the excerpts are the exporter's signed, redacted derivative, not original bytes. Binding original bytes in the Python verifier needs a capsule exported with `--include-artifact`, which requires `--preview` then `--approve` (see [proof-capsule.md](../proof-capsule.md)).

```
$ agentdfir verify capsule --pubkey 21d4a702558c4c6ad818af7526f95d0ba1f462215d78fdc32ee07a00cd778d10 --seal-pubkey 21d4a702558c4c6ad818af7526f95d0ba1f462215d78fdc32ee07a00cd778d10 --case home/.agentdfir/incidents/inc-20261202T075647Z-d41f306b
Proof capsule:      capsule
Integrity:          INTACT
Issuer:             ISSUER_PINNED 21d4a702558c4c6ad818af7526f95d0ba1f462215d78fdc32ee07a00cd778d10
Original binding:   ORIGINAL_BOUND_VERIFIED
Reproducibility:    AGREES_WITH_CASE_ANALYSIS
Claim finding:CLOUD_DATA_DESTRUCTION|home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:2 (artifact 756378cd55b6)
    grade not set, 1 disclosed, 1 original-bound, 0 withheld
Claim finding:CLOUD_DATA_DESTRUCTION|home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:4 (artifact 756378cd55b6)
    grade not set, 1 disclosed, 1 original-bound, 0 withheld
Claim finding:EXTERNAL_ALERT|bff827646c16e521ac4dc2840b256030be55b8782e99756e7b69af481b58979e:1
    grade "external_unverified" (asserted), 1 disclosed, 1 original-bound, 0 withheld
  note: claims agree with the case's recorded analysis; run agentdfir verify --reproduce on the case to re-derive it
Status:             ORIGINAL_BOUND_VERIFIED
$ python3 tools/adfir-verify/adfir_verify.py --pubkey 21d4a702558c4c6ad818af7526f95d0ba1f462215d78fdc32ee07a00cd778d10 capsule
adfir-verify 1.1.0: proof capsule capsule
  integrity          INTACT
  issuer             ISSUER_PINNED
  signer             21d4a702558c4c6ad818af7526f95d0ba1f462215d78fdc32ee07a00cd778d10
  binding            ORIGINAL_BINDING_NOT_VERIFIED
  reproducibility    REPRODUCTION_NOT_POSSIBLE
  claim finding:CLOUD_DATA_DESTRUCTION|home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:2 (artifact 756378cd55b6): 1 disclosed, 0 original-bound, 0 withheld
  claim finding:CLOUD_DATA_DESTRUCTION|home/.claude/projects/-Users-dev-work-pocket/b8c9d0e1-8888-4f90-a123-bbbbbbbbbbbb.jsonl:4 (artifact 756378cd55b6): 1 disclosed, 0 original-bound, 0 withheld
  claim finding:EXTERNAL_ALERT|bff827646c16e521ac4dc2840b256030be55b8782e99756e7b69af481b58979e:1: 1 disclosed, 0 original-bound, 0 withheld
  note: claim reproduction is not possible here: this verifier does not run detectors (agentdfir verify <capsule> --case <case>)
  note: ORIGINAL_BINDING_NOT_VERIFIED: excerpts verify as the exporter's signed derivative, not as original bytes
status: DERIVATIVE_AUTHENTIC
```

## What this demo does not show

- A live, authorized run on a real host. The same commands work there: replace the simulated transcript with real agent sessions and the alert file with your EDR or SIEM export (see [quickstart-monitor.md](../quickstart-monitor.md) and [incident-autofreeze.md](../incident-autofreeze.md)).
- A second witness. Add process and network telemetry with `analyze <case> --endpoint <log>` and the `RECORDED` actions can become confirmed or contradicted.
- The browser explorer. Open the same case with `agentdfir serve <case>`.
