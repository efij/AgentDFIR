# Quickstart: monitor and preserve an incident

Keep a recorder running, let a detection freeze the evidence, then prove one claim to someone else. Everything stays on this machine. Nothing here changes or stops an agent.

To see the whole path on synthetic data first, run `scripts/demo-incident.sh` ([walkthrough](walkthroughs/incident-demo.md)).

## 1. Record and freeze on a detection

```sh
agentdfir monitor --record --tail alerts.jsonl --freeze-on HIGH
```

- Watches every detected agent's transcripts and tails `alerts.jsonl`, any log the importer reads (an EDR or SIEM alert export, Falco or Tetragon JSON, Sysmon XML, `external-alert-v1` lines). Repeat `--tail` for more files.
- `--freeze-on HIGH` turns on AutoFreeze and implies `--record --detect`. A HIGH or CRITICAL finding, from a transcript or a tailed log, holds 15 minutes of recording before it (`--freeze-pre`), keeps recording 5 minutes after it (`--freeze-post`), and seals the held bytes into a signed case under `~/.agentdfir/incidents` (`--freeze-dir`). Rule ids work too: `--freeze-on CLOUD_DATA_DESTRUCTION` freezes on that rule only, `--freeze-on HIGH,CLOUD_DATA_DESTRUCTION` on either.
- Keep the monitor running past the post-window. If it stops first, the incident stays `PENDING` and its captures stay held.

Recording without freezing: `agentdfir monitor --record --tail alerts.jsonl --detect`.

## 2. Freeze by hand

From another terminal, while the monitor runs:

```sh
agentdfir monitor freeze --reason "user reported odd agent behaviour"
```

## 3. Check what was preserved

```sh
agentdfir monitor freeze status
agentdfir monitor status
agentdfir verify ~/.agentdfir/incidents/<incident-id>
```

`freeze status` shows each incident's state (`PENDING`, `SEALED`, `INCOMPLETE`, `FAILED`, `RELEASED`), its triggers, and a `coverage` line for anything the window could not hold.

## 4. Investigate the case

```sh
agentdfir analyze ~/.agentdfir/incidents/<incident-id>
agentdfir gaps    ~/.agentdfir/incidents/<incident-id>
agentdfir report  ~/.agentdfir/incidents/<incident-id> --format impact
agentdfir serve   ~/.agentdfir/incidents/<incident-id>
```

`gaps` names the sources the case lacks and what to collect next. The impact ledger lists what the evidence shows per resource; an empty class means "not established", not "no effect".

## 5. Hand one claim to someone else

```sh
agentdfir export ~/.agentdfir/incidents/<incident-id> --proof-capsule --finding CLOUD_DATA_DESTRUCTION --out claim.capsule
```

The capsule holds the selected findings and the sealed lines behind them, redacted by default, signed with this machine's key. `export` prints that key: send it to the recipient over a separate channel. The recipient runs either verifier (the Python one is `tools/adfir-verify/adfir_verify.py` in this repository, standard library only):

```sh
agentdfir verify claim.capsule --pubkey <exporter-key-hex>
python3 tools/adfir-verify/adfir_verify.py --pubkey <exporter-key-hex> claim.capsule
```

## 6. Release a hold

A sealed incident releases its hold by itself. To release one that is `PENDING` or `INCOMPLETE` after review:

```sh
agentdfir monitor freeze release <incident-id> --reason "reviewed, false positive"
```

Released captures follow `--retain` again.

More: [incident-autofreeze.md](incident-autofreeze.md), [proof-capsule.md](proof-capsule.md), [impact-ledger.md](impact-ledger.md), [black-box-recorder.md](black-box-recorder.md).
