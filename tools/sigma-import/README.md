# sigma-import

Build-time converter from a pinned
[ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
checkout (MIT) to AgentDFIR content. Nothing here runs at analysis time and
nothing here is a dependency of the Go module.

| Output | What it is |
|---|---|
| `rules/threatdefence-sigma.json` | `fields` rule pack (Sigma subset), embedded after `scripts/sync-packs.sh` |
| `rules/threatdefence-network.json` | one `TD_SURI_<sid>` rule per alerting upstream Suricata signature, embedded after `scripts/sync-packs.sh` |
| `rules/upstream/suricata/` | the upstream `.rules` files of `frameworks/*/suricata/`, `behaviors/suricata/` and `retired/*/suricata/`, copied unchanged |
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

IOC rows pass through reviewed tables in `generate.py`. `IOC_LOW` lowers
vendor telemetry hosts and generic strings to `low` (shown as hunt
context, never a HIT alone); every `port` row is `low` too. `IOC_GLOB`
names the upstream patterns (kind `glob`), and an address with a `/` is
kind `cidr`. A value too short for a free-text search becomes kind
`field`, matched in the record fields its type names (`IOC_FIELDS`) or,
for a short `string`, the fields its context names (`IOC_SHORT_STRINGS`).
`IOC_NO_FIELD` lists the short strings no record field carries; they are
counted under `not_converted` and listed, with the reason, under
`counts.iocs.reviewed_overrides`. Recheck these tables on every upstream
bump.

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

Suricata signatures are vendored as data and parsed only for `msg`, `sid`,
`rev`, `classtype`, `metadata`, `reference` and `noalert`. Each sid without
`noalert` becomes `TD_SURI_<sid>`: a `fields` rule on `alert.signature_id`
with logsource `product: suricata`, `category: external_alert`. It names
the EVE alert Suricata raised; the finding stays an external-alert lead
(`external_unverified`, never a witness), so the rule needs Suricata
running the vendored file. Severity is the higher of the classtype priority
(Suricata 8.0.8 `classification.config`: 1 HIGH, 2 MEDIUM, 3 LOW) and the
rule's `confidence` metadata, as `correlate/alerts.go` grades the alert.
The ATT&CK technique is the first `mitre_technique_id` in the embedded
ATT&CK data. A `noalert` sid only sets a flow bit and gets no rule.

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
