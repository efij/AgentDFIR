# sigma-import

Build-time converter from a pinned
[ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
checkout (MIT) to AgentDFIR content. Nothing here runs at analysis time and
nothing here is a dependency of the Go module.

| Output | What it is |
|---|---|
| `rules/threatdefence-sigma.json` | `fields` rule pack (Sigma subset), embedded after `scripts/sync-packs.sh` |
| `rules/upstream/threatdefence-iocs.json` | incident pack, embedded and opt-in: `hunt --incident td-artex` (`--iocs` still works) |
| `rules/upstream/inventory.json` | every tracked upstream file with class, disposition and reason |
| `rules/upstream/threatdefence.lock.json` | commit, blob SHA of every consumed file, tool versions, output SHA-256 |

## Run

```sh
uv venv -p 3.12 /tmp/sigvenv            # any scratch location outside the repo
VIRTUAL_ENV=/tmp/sigvenv uv pip install --require-hashes -r tools/sigma-import/requirements.lock
git -C <td> checkout <pinned commit>    # clean checkout, no local changes
/tmp/sigvenv/bin/python -I tools/sigma-import/generate.py --upstream <td> --repo .
scripts/sync-packs.sh
TD_UPSTREAM=<td> /tmp/sigvenv/bin/python -I tools/sigma-import/test_generate.py -v
go test ./internal/rulepack/ ./internal/ioc/ ./internal/export/
```

IOC rows pass through a reviewed override table in `generate.py`:
`IOC_LOW` lowers vendor telemetry hosts and generic strings to `low`
(shown as hunt context, never a HIT alone) and `IOC_DROP` removes values
that cannot match literally, such as globs and CIDR ranges. Each entry
carries its reason; dropped values, with their upstream source and
`source_url`, are listed in the inventory under
`counts.iocs.reviewed_overrides`. Recheck both tables on every upstream bump.

`test_generate.py` runs the generator twice in scratch copies and requires
identical bytes, equal to the committed files. The generator reads upstream
files as data and never runs upstream code. It stops on a rule ID that
collides with a shipped pack rule or a built-in rule.

Then copy `tests/sigma/fixtures/*.jsonl` to
`testdata/upstream/threatdefence/fixtures/` and rerun the Go tests. The
upstream reference runner `tests/sigma/run_tests.py` can be run in the same
scratch venv as the oracle for the differential check; it is not vendored.

## What converts

A Sigma rule becomes a `fields` rule when everything it uses is in the
subset `internal/rulepack/fields.go` evaluates: field selections, the
`contains`, `startswith`, `endswith`, `all`, `re` (with `i`, `m`, `s`),
`windash`, `cased`, `cidr`, `fieldref` and `expand` (`%home_net%`)
modifiers, numbers, booleans, null, and conditions built from selection names, `1 of`, `all of`,
`them`, `and`, `or`, `not` and parentheses. Its logsource must be one an
AgentDFIR adapter carries. Anything else is listed in the inventory as
`unsupported` with the reason and is not in the pack. `event_count` and
`value_count` correlations over one converted rule become rules with a
`correlation` block, evaluated by `rulepack.Correlator`.

Dispositions: `supported` (converted, and upstream fixture events agree),
`partial` (converted with a stated limit), `partial:untested` (converted,
no upstream fixture), `unsupported`, `excluded` (not detection content for
this engine, retired, or deliberately not imported, such as `exposure/`).

## Staleness

The pack carries `attribution.snapshot_date`, the upstream commit date.
`agentdfir rules list` prints the snapshot age and marks the pack STALE
past 30 days (`rulepack.StaleAfterDays`).

## Rollback

The previous pack is the previous commit of these four files.

1. `git log --oneline -- rules/threatdefence-sigma.json` and pick the last
   good commit.
2. `git checkout <commit> -- rules/threatdefence-sigma.json rules/upstream/`
   and `testdata/upstream/threatdefence/`.
3. `scripts/sync-packs.sh`, `go generate ./internal/fingerprint`, then
   `go test ./internal/rulepack/ ./internal/ioc/ ./internal/fingerprint/`
   (the embedded IOC pack is now a fingerprint input).
4. Commit. The lockfile you restored names the upstream commit you are back on.

Without a rebuild, an installed binary can run an older pack with
`analyze --no-builtin-packs --rules <dir>`, where `<dir>` holds the older
`threatdefence-sigma.json` plus the community and starter packs. Without
`--no-builtin-packs` the embedded pack loads first and wins on every shared
rule ID.

Binaries older than the `fields` match type reject a rules directory that
contains this pack (`invalid match.type "fields"`), so `--rules rules/`
fails on them. Binaries before v6 also reject a pack that uses `re|i`,
`re|m`, `re|s`, `cased`, `cidr`, `fieldref` or `expand`
(`unsupported modifier`).
