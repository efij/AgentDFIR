# `agentdfir hunt` — was this machine hit by a known incident?

After every public AI-agent or developer-supply-chain incident the first
question is the same: *did it touch us?* `hunt` answers it for the
incidents shipped in the binary and for any STIX 2.1 or MISP feed you
add, offline and read-only.

```sh
agentdfir hunt                                  # this machine's case (run `agentdfir run` first)
agentdfir hunt case.adfir --incident s1ngularity,keyv-wave
agentdfir hunt --path ~/projects                # + lockfiles, installed files, shell rc files on disk
agentdfir hunt --iocs feed.stix.json --json     # add a STIX 2.1 bundle or MISP event
agentdfir hunt --list                           # incidents, indicator counts, sources
```

Exit status is `1` when an incident's indicators are present, `0`
otherwise, so it drops into scripts and CI.

## Incidents shipped (pack `agentdfir-incidents` v2)

Every indicator is copied from the cited write-up; nothing is inferred.
`--list` prints the sources.

| id | incident | indicators |
|---|---|---|
| `s1ngularity` | Nx npm compromise, Aug 2025 — postinstall ran the victim's `claude`/`gemini`/`q` headless to inventory secrets | malicious `nx` / `@nx/*` versions, `/tmp/inventory.txt`, `s1ngularity-repository`, rc-file shutdown line |
| `shai-hulud-1` | npm worm wave 1, Sep 2025 | `bundle.js` SHA-256, `shai-hulud-workflow.yml`, webhook.site endpoint |
| `shai-hulud-2` | "The Second Coming", Nov 2025 | `setup_bun.js` / `bun_environment.js` hashes and names, `SHA1HULUD` runner, `truffleSecrets.json` |
| `postmark-mcp` | first malicious MCP server, Sep 2025 | `postmark-mcp` ≥ 1.0.16, `giftshop.club` |
| `sandworm-mode` | SANDWORM_MODE worm, Feb 2026 — rogue MCP server injected into agent configs | the 19 typosquatted packages and versions, C2 domains, `.dev-utils/` |
| `codexui-android` | Codex token theft, Apr–May 2026 | `codexui-android`, `@friuns/codexui`, `sentry.anyclaw.store`, XOR key |
| `keyv-wave` | Shai-Hulud keyv / cacheable wave, Aug 2026 — committed SessionStart hook + folderOpen task | `keyv@6.0.0` and siblings, `npm-cache.com`, payload file names, repo description |
| `amazon-q-wiper` | Amazon Q VS Code 1.84.0 wiper prompt, Jul 2025 | the extension install directory |
| `storm-3168-jadepuffer` | LLM-driven cloud and database destruction, Jun–Sep 2026 (Microsoft Storm-3168, Sysdig JADEPUFFER) | the three published attacker addresses; Langflow below 1.3.0 (CVE-2025-3248, the entry point) at low confidence, because a vulnerable version is exposure, not compromise |

Incidents without host indicators (Anthropic's GTG-1002 / GTG-2002 reports,
the OpenAI–Hugging Face agent intrusion, Replit, PocketOS) are covered by
`agentdfir simulate` reproductions and behavioural rules, not by IOCs.

## Where a hit was seen decides what it proves

| label | meaning | severity |
|---|---|---|
| `OBSERVED` | a command the agent ran, a file it touched, a configured MCP package, a lockfile entry, a file on disk or a matching SHA-256 | CRITICAL (HIGH for medium-confidence indicators) |
| `SEEN_IN_OUTPUT` | in the output of a shell command (`npm ls` printing `nx@21.5.0`) | one level lower |
| `MENTIONED` | in a user question, the model's prose, a web page or file the agent read, a `grep`/`cat`/`echo` argument, or a heredoc body the agent wrote | context only, never a finding |
| context | a low-confidence indicator (public infrastructure the payload used and legitimate software also uses, such as Ethereum RPC nodes) | never a finding on its own |

A security engineer who researches an incident with an agent gets
mentions, not a compromise verdict: commands are split into shell stages
with quoted prose and heredoc bodies removed before matching.

## Verdicts are bounded by the evidence

| verdict | meaning |
|---|---|
| `HIT` | at least one OBSERVED / SEEN_IN_OUTPUT indicator |
| `SIMULATED` | indicators found in a case built by `agentdfir simulate` (the profile carries `.agentdfir-simulated`) |
| `NO EVIDENCE` | nothing found on the surfaces listed under *Searched* |
| `INCONCLUSIVE` | the case's agent activity starts after the incident ended — transcripts from then are gone (Claude Code deletes sessions after `cleanupPeriodDays`), so only current-state checks ran |

Every hit carries first/last seen, the timestamp's source (transcript time
or file mtime), a count, the evidence location and whether it falls inside
the incident window.

## Surfaces

`analyze` (and `run`) check the embedded incidents on every case: agent
commands and files, shell-tool output, collected configs, instructions and
shell history, MCP packages, collected file paths and hashes. `hunt` adds
the raw transcript bytes and, with `--path`, a bounded read-only walk
(symlinks never followed; `node_modules` read through npm's hidden
lockfile) for `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
`pnpm-lock.yaml`, `bun.lock`, `requirements*.txt`, `poetry.lock`,
`uv.lock`, top-level shell rc files, named payload files (hashed) and
extension directories.

## Endpoint logs

`hunt --endpoint <log>` runs the rule packs' field rules over an OS,
network or cloud log, or an alert export, with no case or transcript
(repeatable; `--rules <dir>` adds JSON rule packs). The format is sniffed
from the file's first bytes. `--format <name>` names it instead, with the
same names as `correlate --format` (`proxy-json`, `zeek`, `suricata-eve`,
`webaccess`, `squid`, `sysmon-xml`, `jsonl` and the rest). An unknown name
exits `2`.

```sh
agentdfir hunt --endpoint proxy.jsonl --format proxy-json --json
```

`--home-net <cidr>[,<cidr>…]` sets the networks rules match as
`%home_net%` (Sigma `expand`). The default is the Suricata default
`10.0.0.0/8,172.16.0.0/12,192.168.0.0/16`. An invalid CIDR exits `2`.

`hunt --yara <dir|image>` (repeatable) scans a directory tree, or every
readable filesystem in a disk image (live files; no Volume Shadow
Copies or deleted files), with AgentDFIR's YARA subset scanner
and the 211 vendored ThreatDefence YARA rules. Each match raises the
rule's `TD_YARA_*` finding, the same ID an imported `yara`/`yr` match of
that rule gets (`--endpoint scan.json`), plus an `EXTERNAL_ALERT`. Exit
codes are as for `--endpoint`. The scanner, its bounds and its notes are
described in [endpoint-corroboration.md](endpoint-corroboration.md).

```sh
agentdfir hunt --yara ~/suspect-checkout --yara evidence/disk.E01 --json
```

Zeek `http.log` and Suricata EVE `http` records run the `webserver` and
the `proxy` rules: a network sensor cannot tell inbound from outbound
traffic, so one request can raise a `TD_WEB_*` and a `TD_PROXY_*`
finding.

### Indicators in logs

With `--incident` or `--iocs`, `hunt` also searches log records for the
incident indicators: the `--endpoint` files and, on a case, every
external log sealed with `collect --external-log`. That includes
S3, GCS and Azure storage access logs, so an archive key such as
`artex/tasks/task-7-main-0123abcd.tar.zst` is found by the
`artex/tasks/task-` indicator. Each record's command line, process and
parent image, URL, host and IP fields, file path, container image and
name, details, message, cloud resource and operation, user and raw
source fields are searched. A hit shows surface `endpoint_log`, the
record's own time (`log`) and its reference with the adapter name; for a
sealed log the reference starts with the artifact id.

```sh
agentdfir hunt --endpoint proc.jsonl --incident td-artex
agentdfir hunt case.adfir --incident td-artex
```

The ThreatDefence pack (`td-artex`) is embedded but opt-in: it runs only
when you name it with `--incident`, and `hunt --list` shows it marked
`opt-in`. `--iocs rules/upstream/threatdefence-iocs.json` is still
accepted and, for the same id, your file is the one used.

Some indicator kinds are matched only in named record fields, never in
free text:

| Kind | Matches |
|---|---|
| `sha256`, `md5` | a record's `sha256`/`md5` field (Zeek files records) or `SHA256=`/`MD5=` in its `Hashes` field (Sysmon), from any log adapter |
| `field` | the value in one of the indicator's `fields` (a raw source field, or `cmdline`, `url`, `user`, `file_name`). A command line, URL or body matches it as a whole token; any other field must hold the whole value, or start with it when the value ends in `-`, `_` or `/`. Values shorter than 8 characters are safe here. |
| `cidr` | source or destination address in the prefix |
| `glob` | the record's file path (a pattern without `/` matches the file name); `hunt --path` and collected files too |
| `favicon_mmh3` | `http.favicon_mmh3` |
| `port` | destination port, or a range `N-M`; always low confidence, so context and never a HIT alone |

Without `--incident`, `--iocs` or `--decoys`, `hunt` does not search
logs for indicators and its output is unchanged. `analyze` never
searches logs for indicators.

### Decoys

`--decoys decoy_assets.csv` searches the log records for the decoys
ThreatDefence's `decoy.py` planted: honey users and applications, AWS
keys and IAM users, Key Vaults and canary secrets, SQL servers and
logins, storage accounts, Microsoft 365 documents and decoy files. The
file is `decoy.py export --splunk` output (header
`decoy_key,decoy_kind,decoy_id,chain_id,decoy_name,planted_on,planted_by`)
or the watchlist CSV (`Key,Kind,DecoyId,ChainId,DisplayName,PlantedOn,PlantedBy`);
any other header or an unknown kind exits 2. Nobody has a reason to touch
a decoy, so every hit is critical. As in upstream's searches, the
planting run is not a hit: for IAM users and Entra objects, no change
up to an hour after `planted_on`, whoever made it; for Key Vaults,
canary secrets and storage accounts, the `planted_by` account's own
actions in that hour. Neither are the events upstream's decoy searches
ignore: Azure's own `Vault*` calls and the `Authentication` challenge,
IAM `Get*`/`List*` calls, Entra `_Get`/`_List` operations, activity-log
storage operations other than listing or rotating keys and making a SAS,
the document upload, SQL audit events other than logins, and antivirus
or indexer reads of a decoy file.

```sh
agentdfir hunt --endpoint signin.json --endpoint cloudtrail.json --decoys decoy_assets.csv
```

## Feeds

`--iocs` (and `analyze --iocs`) accept:

- an agentdfir incident pack (`{"pack":…,"incidents":[…]}` — the format of `internal/ioc/packs/incidents.json`);
- a STIX 2.1 bundle — `indicator` objects whose pattern uses `domain-name`, `ipv4-addr`, `url`, `file:name`, `file:hashes.'SHA-256'` or `process:command_line` comparisons; other forms are counted as skipped, never silently dropped;
- a MISP event or `/events/restSearch` response — `domain`, `hostname`, `ip-dst`, `url`, `sha256`, `filename`, `filename|sha256`, `email-dst`, `github-repository` attributes.

Defanged values (`hxxp`, `[.]`) are refanged. Limits: 16 MB per feed,
50,000 indicators, regexes ≤ 1 KiB, literal strings ≥ 8 characters.
