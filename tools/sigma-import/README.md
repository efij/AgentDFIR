# sigma-import

Build-time converter from a pinned
[ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
checkout (MIT) to AgentDFIR content. Nothing here runs at analysis time and
nothing here is a dependency of the Go module.

| Output | What it is |
|---|---|
| `rules/threatdefence-sigma.json` | `fields` rule pack (Sigma subset), embedded after `scripts/sync-packs.sh` |
| `rules/threatdefence-network.json` | one `TD_SURI_<sid>` rule per alerting upstream Suricata signature, plus `TD_SURI_<sid>_NATIVE` where AgentDFIR can match the traffic itself, embedded after `scripts/sync-packs.sh` |
| `testdata/upstream/threatdefence/network/native-eve.jsonl` | one positive and one negative EVE event per native rule, built from the rule's literals |
| `testdata/upstream/threatdefence/network/extra.jsonl` | positive and negative Zeek and EVE log lines for the Zeek ports, intel, dataset, JA4 and exposure-header rules |
| `rules/threatdefence-host.json` | `TD_OSQ_*` (the ARTEX osquery queries) and `TD_WAF_*` (WAF signature values no Sigma web rule already matches), embedded after `scripts/sync-packs.sh` |
| `testdata/upstream/threatdefence/host/fixtures.jsonl` | positive and negative osquery, EVE and pcap-body lines for the host pack |
| `rules/upstream/ja4-labels.json` | the lab's JA4 (TLS client) labels from `lab/tls-fingerprints/fingerprints.csv`, as reference data (no rule) |
| `testdata/upstream/threatdefence/network/native-pcap.jsonl`, `ports-pcap.jsonl` | one positive and one negative TCP stream per rule on pcap records (bodies, payloads), written as a pcap by the Go test |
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

A sid whose every keyword is in the native subset also becomes
`TD_SURI_<sid>_NATIVE` (logsource `product: suricata`, `category:
network`: Suricata EVE and pcap traffic records, never alerts). Semantics
follow the Suricata 8.0.8 keyword docs:

| Suricata | Becomes |
|---|---|
| `http.method`, `http.uri`, `http.uri.raw`, `http.user_agent`, `http.host`, `http.header`, `http.header_names`, `http.cookie`, `http.content_type`, `http.accept`, `http.accept_lang`, `http.stat_code`, `http.server`, `http.location`, `dns.query`, `tls.sni`, `tls.cert_subject`, `tls.cert_issuer`, `ssh.software` | the EVE or pcap field (request or response side by `flow`); EVE records derive the header buffers from `dump-all-headers` and `http.uri` from the raw `http.url` with Suricata's default normalization: path and query only, `%XX`/`%uXXXX` decoded, `\` and `//` folded, dot segments removed (`rulepack/suricata_uri.go`; the best-fit table for `%u` above 0x00FF and UTF-8 paths is not reproduced) |
| a response buffer (`http.stat_code`, `http.server`, `http.location`, `tls.cert_*`) with `flow:to_server` | unsupported: Suricata never inspects it |
| `content`, `nocase`, `startswith`, `endswith` | `contains`, `startswith`, `endswith` or equality, `cased` unless `nocase`; `http.host` is caseless (Suricata lowercases it) |
| `depth`, `offset`, `distance`, `within`, `pcre` with `R` | one `re` per chain: `A[\s\S]{d,d+w-len(B)}B` (Suricata adds `distance` to `within`) |
| `pcre` (`i`, `s`, `m`, `U`) | `re`: `$` keeps PCRE's "before a final newline", `\s` keeps `\v`; constructs RE2 lacks stop the rule (`PCRE_ONLY` lists the 10 lookaround and backreference patterns: exact rewrites, or supersets for backreferences) |
| negated `content` or `pcre` | a `not` selection, with the buffer required present |
| `bsize`, `dotprefix` | an anchored length `re`; `(?:\A\|\.)` before the content less its dot |
| header addresses and ports | `cidr` (`$HOME_NET`, `$HTTP_SERVERS` as `%home_net%`, `$EXTERNAL_NET` as its negation) and `num` on `src_ip`, `dest_ip`, `src_port`, `dest_port` |
| `threshold: type limit`, `flowbits: set` | ignored: they change how often Suricata alerts, not what matches |
| `http.request_body`, `http.response_body` | the pcap body (`http.http_request_body`, `http.http_response_body`: decoded, cut at 64 KiB, printable). Content bytes at or above 0x80 must be printable UTF-8 text, which the body keeps; control bytes, other high bytes and `nocase` on non-ASCII letters stop the rule |
| `content` or `pcre` with no sticky buffer | `tcp.payload` (`flow:to_server`) or `tcp.toclient.payload` (`to_client`): the first 4 KiB of that direction of the stream, on the stream's first record |
| `dsize:<n>` | `tcp.first_segment_len` (or `tcp.toclient.first_segment_len`) with `num`: the first segment, not every packet |
| `flowbits:isset` | the one signature that sets the bit (often `noalert`), folded in: its request conditions on the same transaction record, since pcap pairs each request with its response. A bit with several setters stops the rule |

A rule on a body, payload or segment field has logsource `product: pcap`,
`category: network`: only pcap records carry those fields (EVE and Zeek
logs have no bodies), so the logsource rejects every other record before
a value is read. `xbits`, `flags`, `flowbits:unset`, `flow:not_established`
and other keywords leave the sid without a native rule; the inventory names
the keyword under `native_unsupported`.

Zeek content goes to the same pack, read as data:

- `TD_ZEEK_*`: hand ports of the upstream Zeek behaviour and framework scripts. `zeek_ports()` names the `.zeek` lines each one follows and an anchor that must still be in that file. Request-side ports use `category: webserver` (Zeek http.log, EVE, pcap, access logs); response-header ports use the Suricata buffers (EVE `dump-all-headers`, pcap); conn, ssl and x509 ports use `product: zeek, category: network`. `TD_ZEEK_META_NOTICE` names any notice the upstream packages define, on Zeek notice.log alerts (`product: zeek-notice, category: external_alert`).
- `TD_ZINTEL_*_HIGH`, `_MEDIUM`: the `Intel::ADDR`, `SUBNET` and `SOFTWARE` rows of `frameworks/*/zeek/intel` that upstream rates high or medium (meta.desc), one rule per level, matched where Zeek's Intel framework looks (seen/*.zeek, Zeek 9.0.1), case ignored. Addresses must be global. Rows rated low, such as stock browser user agents and every retired row, are context: the inventory lists them under `context_only` and no rule matches them.
- `TD_DS_IPV4`, `TD_DS_IPV4_CIDR`: the dataset rules sids 3801070/3801071 over `feeds/suricata/td-ipv4.lst`; a complete /24 is one CIDR in the second rule.
- `TD_JA4_ARTEX_DOC` (`frameworks/artex/source-code-signals.md:21`) and `TD_EXP_ARTEX_PROXY_HEADER` (`exposure/artex-proxy-pool.csv`).

The Zeek body and segment checks (`ai-stack-probes.zeek` and the framework
`main.zeek` files, `tcp-implant.sig`) are ported by hand as data in
`zeek_body_ports()`, each naming its lines and an anchor that must still be
in the file. The response matchers of `exposure/nuclei/*.yaml` become
`TD_EXP_<template>` rules, the passive counterpart of the exposure scans.
Both run over pcap transactions. Their fixtures
(`testdata/upstream/threatdefence/network/ports-pcap.jsonl`) are pcap
streams checked by the Python mirror here and by the Go test through the
real pcap reader; `samples.jsonl` lists the notices the upstream Zeek tests
expect on the vendored sample pcaps.

Host content goes to `rules/threatdefence-host.json`:

- `TD_OSQ_*`: four queries of `frameworks/artex/osquery/artex.conf` (probe files on Linux/macOS, probe accounts, container images, console listening). Each WHERE clause becomes conditions on the result row's columns (`product: osquery`), so the rule fires on a row of any scheduled query that returns those columns, not only on upstream's query name. SQLite `LIKE` ignores ASCII case; `=` and `IN` do not.
- `TD_WAF_*`: the values of each `waf/signatures.yaml` group that no Sigma web or proxy rule already matches (`waf_covered`; the covered ones are listed in the inventory under `covered_by_sigma`), on `cs-user-agent`, `cs-uri` and `cs-headers` (`category: webserver`). Addresses stay IOC indicators. `TD_WAF_WEBSHELL_PROBE_BODY` matches the request body of pcap records (`product: pcap`).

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
