# ThreatDefence Sigma test events (vendored)

`fixtures/*.jsonl` are copied unchanged from
[ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
`tests/sigma/fixtures/` at commit `4fe185e671b52d94acdb1007372f72862d1df5c3`.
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
