# ThreatDefence Sigma test events (vendored)

`fixtures/*.jsonl` are copied unchanged from
[ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
`tests/sigma/fixtures/` at commit `1e852dab5ef1a0c4b3969ed1140eafb0081005fb`.
They are synthetic events written by ThreatDefence, licensed under the MIT
License (`LICENSE` in this directory). Per-file blob SHAs are in
`rules/upstream/threatdefence.lock.json`.

Each line is `{"name": ..., "expected": true|false, "event": {...}}`. The
event uses the field names of the Sigma rule whose file stem matches the
fixture file name.

`TestThreatDefenceFixtures` in `internal/rulepack` flattens each event into
`endpoint.Record.Raw` and checks the `fields` evaluator against `expected`.
Upstream's `tests/sigma/run_tests.py` (pySigma) is the reference oracle; it
is not vendored and only runs in a scratch virtualenv. To refresh, rerun
`tools/sigma-import/generate.py` at the new pinned commit and copy the
fixtures again.
