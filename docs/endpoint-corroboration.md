# Enrich — the second witness

An agent's transcript is witness #1: the agent's own diary. It can be wrong (the model narrated something that never ran), incomplete (a hidden subprocess), or edited. `agentdfir correlate` brings in witness #2 — the operating system's own telemetry — and re-labels every tool call by how much proof exists:

| State | Meaning |
|---|---|
| **REPORTED** | model text only — "I deleted the build dir" |
| **OBSERVED** | the agent's log has a real tool call — still only witness #1 |
| **CORROBORATED** | the OS recorded the same process / file / connection at the same moment — two independent witnesses agree |
| **CONTRADICTED** | telemetry covered that moment and shows nothing matching — it did not happen the way the transcript says |
| **UNKNOWN** | no telemetry for that moment — absence of evidence is never a contradiction |

## One command

```sh
agentdfir correlate CASE-42.adfir /var/log/audit/audit.log            # Linux auditd
agentdfir correlate CASE-42.adfir sysmon.xml                           # Windows Sysmon (XML export)
agentdfir correlate CASE-42.adfir Sysmon.evtx Security.evtx            # raw Windows event logs, no export step
agentdfir correlate CASE-42.adfir procs.jsonl netconns.csv             # Velociraptor / osquery / eslogger / EDR exports
agentdfir analyze   CASE-42.adfir --endpoint audit.log                 # same, inside the one-shot analysis
agentdfir analyze   CASE-42.adfir --endpoint cloudtrail.json           # cloud audit export: the agent's az / aws / gcloud commands
```

Format is sniffed per file (`--format auditd|sysmon-xml|evtx|jsonl|csv|cloud-audit` or any format named below to override). `--window 3s` sets the match window. Results are written back to `normalized/events.jsonl` (states + an evidence note naming the confirming record) and to `detections/corroboration.json`; `triage` merges the findings so every downstream report, OCSF/SARIF export and PDF carries the upgraded states.

## Supported telemetry

| Source | How to get it | What it yields |
|---|---|---|
| **auditd** | `/var/log/audit/audit.log` (execve auditing: `-a always,exit -F arch=b64 -S execve`) | process (SYSCALL+EXECVE, hex args decoded, CWD), network (SOCKADDR AF_INET/6), file (PATH create/delete, write opens) |
| **Sysmon** | `wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml > sysmon.xml` | EventID 1 process, 3 network, 22 network (DNS query), 11/23/2/26 file |
| **Windows .evtx** | the raw files: `C:\Windows\System32\winevt\Logs\*.evtx` (or a KAPE/triage copy) | Sysmon, Security 4688, PowerShell 4104 and more — see [Native .evtx files](#native-evtx-files) |
| **Generic JSONL / CSV** | Velociraptor (`Linux.Events.ProcessExecutions`, `Windows.System.Pslist`…), osquery `process_events`, `evtx_dump -o jsonl`, macOS `eslogger exec open create unlink` | nested JSON flattened; ~90 field aliases cover pid/ppid/exe/cmdline/parent/user/dest ip+port/file path |

| **AWS CloudTrail** | the trail's S3 objects (`{"Records":[…]}`), `aws cloudtrail lookup-events` output, or events one per line | cloud: service and API call, principal ARN, source IP, request resource names, error code |
| **Azure Activity Log** | `az monitor activity-log list -o json`, the REST `{"value":[…]}` shape, or diagnostic-settings `{"records":[…]}` blobs | cloud: Resource Manager operation, caller, resource id, client IP, Failed status |
| **GCP Cloud Audit Logs** | `gcloud logging read 'logName:cloudaudit.googleapis.com' --format=json` | cloud: service and method, principal email, resource name, caller IP, status code |

Cloud exports are read from files only: nothing calls a cloud API.

macOS unified log lacks exec argv; use `eslogger` (Endpoint Security) output.

## Native .evtx files

Raw Windows event log files are read directly by a parser written for AgentDFIR (Go standard library only, no Windows API, no third-party code). Pass the file as is: the `ElfFile` signature is sniffed, or force it with `--format evtx`. One file per argument; `--endpoint` does not take directories.

| Provider (channel) | Event ID | Becomes | Fields used |
|---|---|---|---|
| Microsoft-Windows-Sysmon (Sysmon/Operational) | 1 | process | Image, CommandLine, ProcessId, ParentProcessId, ParentImage, User |
| | 3 | network | DestinationIp, DestinationPort, DestinationHostname |
| | 11 / 2 / 23 / 26 | file (create / modify / delete / delete) | TargetFilename |
| | 22 | network (DNS query) | QueryName → destination host, Image, ProcessId |
| Microsoft-Windows-Security-Auditing (Security) | 4688 | process; process-image when no command line was audited | NewProcessName, CommandLine, NewProcessId / ProcessId (hex), ParentProcessName, user |
| Microsoft-Windows-PowerShell (PowerShell/Operational) | 4104 | script | ScriptBlockText, Execution ProcessID, MessageNumber/MessageTotal, Path |
| Service Control Manager (System) | 7045 | service + operator notice | ServiceName, ImagePath, AccountName |
| Microsoft-Windows-Eventlog (Security / System) | 1102 / 104 | log-clear + operator notice | SubjectUserName, SubjectDomainName, Channel |

Windows context events. They say what happened on the host around an agent session, but they are not execution evidence. They are read the same way from native `.evtx`, from a `wevtutil … /f:xml` export (any channel; an event with no `Provider` is taken as Sysmon) and from `evtx_dump` JSON:

| Provider (channel) | Event ID | Becomes | Fields kept |
|---|---|---|---|
| Microsoft-Windows-Sysmon (Sysmon/Operational) | 5 | process-exit | ProcessId, Image, User |
| | 12 / 13 / 14 | registry (`create-key`, `delete-key`, `delete-value`, `set-value`, `rename-key`) | TargetObject → key + value name, Details / NewName, EventType, Image, ProcessId |
| Microsoft-Windows-Security-Auditing (Security) | 4689 | process-exit | ProcessId (hex), ProcessName, subject user, non-zero Status |
| | 4625 | auth `logon-failed` | target and subject user, LogonType, IpAddress, ProcessId / ProcessName, FailureReason |
| | 4648 | auth `explicit-credentials` | subject user, target user, TargetServerName, ProcessId / ProcessName, IpAddress |
| | 4672 | auth `special-privileges` | subject user, PrivilegeList |
| | 4697 | service + operator notice (like 7045) | ServiceName, ServiceFileName, ServiceAccount, subject user |
| Microsoft-Windows-PowerShell (PowerShell/Operational) | 4103 | script, sub-type `module` | Payload (command invocations and parameter bindings), Command Name from ContextInfo, Execution ProcessID |
| Microsoft-Windows-TaskScheduler (TaskScheduler/Operational) | 106 / 140 / 141 | scheduled-task `registered` / `updated` / `deleted`, with an operator notice for 106 and 141 (140 is routine churn and gets none) | TaskName, UserContext / UserName |
| | 200 / 201 | scheduled-task `action-started` / `action-completed` | TaskName, ActionName, EnginePID, non-zero ResultCode |
| Microsoft-Windows-WMI-Activity (WMI-Activity/Operational) | 5857 / 5858 | wmi `provider-started` / `client-failure` | ProviderName, ProviderPath, HostProcess / Operation, ResultCode, ClientProcessId |
| | 5859 / 5860 | wmi `permanent-subscription` / `temporary-subscription` | NamespaceName, Query, processid, User |
| | 5861 | wmi `consumer-binding` + operator notice | CONSUMER, ESS (filter), PossibleCause (the filter and consumer definitions) |

Context records (`process-exit`, `registry`, `scheduled-task`, `wmi`, and `auth` from the Security log) never corroborate or contradict a tool call and never widen the coverage window. They are counted per kind (`context_kinds` in `corroboration.json`, and a "Windows event log context" source in `gaps`). The four rules below read them. 4103 records are `script` records and use the same strict matching as 4104; the match note reads `PowerShell module log`. The payload is never rebuilt into a command line. Each context record's reference names the record id and where it came from: `file Security.evtx, offset 73728` for `.evtx`, `file export.xml` for an XML export, `file.jsonl:12` for JSON. Free text (registry data, WMI queries and consumer definitions, 4103 payloads) is cut at 4 KiB and the cut is marked. A file keeps at most 100,000 records of each context kind. Records past that are counted as skipped (`ContextDropped`), and one note says that kind's coverage is INCOMPLETE. Records the rules act on are always kept, outside that bound: Run/RunOnce/service registry writes, 4648, task 106/140 and WMI 5861. A flood of noise of the same kind cannot push them out. Notices have their own bound per category: 1,000 each for cleared logs and service installs, and 50 each for scheduled tasks and WMI bindings, plus a line saying the rest are not shown. Task or WMI churn therefore never hides a cleared log.

| Rule | Severity | ATT&CK | Fires when |
|---|---|---|---|
| `WIN_AGENT_REGISTRY_PERSISTENCE` | HIGH | T1547.001 / T1543.003 | Sysmon 13 writes a Run / RunOnce / Policies\Explorer\Run value, or Sysmon 12/13 creates a service key or sets its ImagePath / ServiceDll, and the writing process (by pid, image path agreeing) is the agent or descends from it |
| `WIN_AGENT_SCHEDULED_TASK` | HIGH | T1053.005 | Task Scheduler 106 / 140 within 2 minutes after an agent-descended process ran `schtasks /create\|/change` (either `/` or `-`) or `Register-/Set-ScheduledTask`, or after any agent-descended `schtasks.exe`, `powershell.exe` or `pwsh.exe`, whatever its command line (the match notes when the command names the same task) |
| `WIN_AGENT_WMI_PERSISTENCE` | HIGH | T1546.003 | WMI-Activity 5861 inside a transcript session's time span (±2 min). 5861 names no process, so the tie is time only, and the finding says so. Only the exact Windows default binding is ignored: `NTEventLogEventConsumer="SCM Event Log Consumer"` bound to `SCM Event Log Filter`. A lookalike name under any other class or filter still fires |
| `WIN_AGENT_EXPLICIT_CREDENTIALS` | HIGH | T1078 | Security 4648 whose ProcessId resolves to an agent-descended process |

These rules read what the host recorded. The rule-pack rules for `schtasks /create` and `reg add …\Run` read what the transcript says the agent ran. The Windows rules therefore also fire when the transcript says nothing. Process ancestry comes from Sysmon 1 / 4688 records in the same import, so without process creation telemetry, the registry, task and credential rules cannot fire. Each rule lists at most 50 findings; any more are counted in `context_findings_omitted`.

Sysmon events go through the same mapping as the XML export, so the same events read from `Sysmon.evtx` or from `wevtutil … /f:xml` give identical records, notes and states.

**Why Sysmon event 22 is a `network` record, not a `dns` record.** The DNS query log adapters (Zeek, BIND, dnsmasq, Unbound, Windows DNS) produce kind `dns`: partial-coverage records that can at most PARTLY CONFIRM a call and never raise `UNLOGGED_*` findings, because a resolver log names a client IP, not a process. Sysmon event 22 is different: it names the process (`ProcessId`, `Image`) that made the lookup, so it is host telemetry. As a `network` record it (a) raises `UNLOGGED_AGENT_NETWORK` when the agent process resolves a name no tool call references, and (b) corroborates a call that names that host, like event 3. Moving it to kind `dns` would drop finding (a), so it stays `network`, from both the XML export and `.evtx` (the XML adapter used to skip event 22; it now maps it the same way). Event 22 records do count toward the telemetry's coverage window, as event 3 records do. A query without a `QueryName` is a recorded problem, not a record.

Script blocks (4104) are a weaker witness. They can **corroborate** a command, but only on an exact match (whitespace collapsed, case ignored) or when the whole command appears inside the block with a token boundary on both sides. Containment needs at least 12 characters and two tokens. For `powershell|pwsh -c|-Command <script>`, the inner script is tried as well. Only the first 64 KiB of a block is considered. Script blocks are not complete process telemetry, so they never contradict a command and never extend the telemetry's coverage window. A match is recorded in the event's `witness_note` with the basis `script-block:`. If a command was already CONTRADICTED by process telemetry and a matching script block exists, the state stays CONTRADICTED and the block is named in the evidence note (an in-process PowerShell host runs scripts without starting a process).

Security 4688 records with no command line (command-line auditing off) become `process-image` records. They name only the program, so the most they give is **PARTLY CONFIRMED** (`PARTIALLY_CORROBORATED`): a command, or one of its `&&` / `|` / `;` segments, must start with a program whose name equals the record's image basename (`.exe` ignored) within the window. They never contradict a command and never widen coverage, and a match is marked `process-image:` in `witness_note`. 4688 records that do carry a command line, including ones in the same file, are ordinary process telemetry and behave like Sysmon event 1.

Service installs (7045, 4697), cleared logs, scheduled-task registrations, updates and deletions, and WMI consumer bindings are listed as `notice:` lines under the log's summary (`agentdfir correlate`, and the `analyze` / `run` log). Service installs and cleared logs are not correlation input and have no rule of their own.

What the parser checks and how it handles damage:

| Check | On failure |
|---|---|
| File signature `ElfFile` | not an .evtx file: format error (other formats are then not tried) |
| File header CRC32 (first 120 bytes) | noted; chunks are still read |
| Format version 3.x | other versions noted as `UNSUPPORTED evtx format version …`; parsing is attempted |
| Chunk signature `ElfChnk` | chunk skipped and counted; all-zero (preallocated) chunks are skipped silently |
| Chunk header CRC32 and event-records CRC32 | noted; the chunk's records are still read, and each one's reference ends in `chunk checksum mismatch` |
| Record signature, size and trailing size copy | rest of that chunk skipped, next chunk read |
| Binary XML inside a record | that record skipped and counted, next record read |
| Truncated file or last chunk | what is present is read; the truncation is noted |

Binary XML support: fragment headers, elements with and without the dependency identifier, attributes, value text, CDATA, character and entity references, processing instructions (ignored as content), template instances with inline or back-referenced definitions (cached per chunk), normal and optional substitutions, names inline or by chunk offset, and all value types (strings UTF-16 and ANSI, signed/unsigned 8–64-bit integers, hex integers, reals, bool, binary, GUID, size_t, FILETIME, SYSTEMTIME, SID, arrays of these, nested BinXml).

Not read, by design: records left in chunk slack space after the free-space offset (counted and noted, not parsed), the header's dirty flag (noted; records are read as found), successful logons (Security 4624: the most frequent Security event, and it says nothing about what an agent did) and every other provider/event ID (a single note counts them and names the most common). Message strings from provider DLLs are not resolved; only the event's own data is used.

Bounds: files up to 2 GiB, read one 64 KiB chunk at a time; nesting depth 32; per-chunk and per-record caps on parsed nodes, rendered nodes and rendered text (attribute values included); a fault inside one record is converted to a recorded problem.

Fixtures are synthetic. The tests build .evtx files with a test-only writer (`internal/endpoint/evtx/evtxtest`) that emits valid headers, chunks with correct CRCs and string/template tables, and templates with substitution arrays; no real Windows logs are committed. The context-event constructors (`evtxtest.Host`) follow the providers' manifests (names, GUIDs, channels, field order), but the records are synthetic. So are the Windows corpus cases (`internal/corpus/testdata/*/windows-*`, XML exports written for the cases). A fuzz test (`FuzzChunk`) mutates chunks seeded from that writer, and `FuzzContextXML` exercises the context mapping through the XML export.

## What the engine does

1. **Tool call → record.** For each transcript tool call with a command, file or network destination, find endpoint records within ±window. Commands match by normalized equality, shell-wrapper containment (`/bin/zsh -c 'rm -rf build'`), truncated telemetry, or same program + ≥60 % token overlap; compound commands (`a && b | c`) match any segment. Files match by path suffix; network by IP or host.
2. **Agent lineage.** A record belongs to the agent if its parent image, or any ancestor in the pid tree, is an agent binary (Claude, Cursor, Codex, Gemini, Copilot, Aider, OpenCode, Warp, Code Helper…) or a `node …/@anthropic-ai/claude-code/cli.js`-style runtime invocation.
3. **Findings.**

| Rule | Severity | Fires when | Example |
|---|---|---|---|
| `ENDPOINT_CONTRADICTED_COMMAND` | HIGH | tool call inside telemetry coverage, no matching process | transcript `pytest -q`, model says "42 tests passed", auditd has no pytest → **CONTRADICTED** |
| `UNLOGGED_AGENT_ACTIVITY` | MEDIUM | agent-lineage process exec with no transcript tool call (grouped per program, runtime helpers filtered) | `nc 185.10.10.10 4444` spawned under the agent, not in any transcript |
| `UNLOGGED_AGENT_NETWORK` | HIGH | agent-lineage connection to a non-allowlisted destination with no transcript reference | Cursor's `node` child connects to `185.x.x.x:4444` |

| `CLOUD_DESTRUCTIVE_BURST` | HIGH | a cloud audit log shows one identity deleting 10+ distinct resources within 10 minutes (refused calls do not count) | a leaked service principal deletes a dozen storage accounts in six minutes |

Contradiction requires **process** telemetry covering that moment; with only network or file records, unmatched commands stay OBSERVED.

### Cloud audit logs

An agent's `az`, `aws` or `gcloud` command is **CORROBORATED** when the control plane recorded the same operation within ±2 minutes, on the same resource when the command names one: `az storage account delete -n acct1` matches `Microsoft.Storage/storageAccounts/delete` on `…/storageAccounts/acct1`, `aws s3 rb s3://b` matches `s3:DeleteBucket` for `b`, `gcloud sql instances delete db1` matches `cloudsql.instances.delete` on `…/instances/db1`. When the cloud refused the call, the note says so and names the error.

A cloud log never **contradicts** a command. The export may be for a different account, subscription or project, so a missing record means nothing. Cloud records also do not count as host telemetry: a cloud-only export gives no process coverage.

## Example

```
Endpoint log audit.log: auditd, 7 records
Endpoint correlation: 3 tool calls checked — 2 CORROBORATED, 1 CONTRADICTED, 0 outside telemetry coverage; 4 agent-lineage records, 2 unlogged.
Telemetry coverage: 2026-08-30T09:59:00Z → 2026-08-30T10:01:30Z

HIGH — Transcript Command Not Seen by the Operating System [ENDPOINT_CONTRADICTED_COMMAND]
  Finding: Transcript records tool Bash running "pytest -q" at 2026-08-30T10:00:20Z, but endpoint telemetry covering that time shows no matching process…
HIGH — Agent Process Connected to a Destination Not in the Transcript [UNLOGGED_AGENT_NETWORK]
  Finding: … nc (pid 4430, under the agent's process tree) connecting to 185.10.10.10:4444 …
```

See also: [MCP audit](mcp-audit.md) (`--gateway-log` is the same idea for MCP calls), [SIEM interop](siem-interop.md).

---

## DNS, proxy and authentication logs (partial witnesses)

These sources each see part of what happened. They can **corroborate** a tool call; they **never contradict** one, never count as telemetry coverage (a DNS log next to an auditd log does not stretch the auditd window), and never raise `UNLOGGED_*` findings: a lookup or a proxied request names a client IP, not a process, so nothing ties it to the agent's process tree. Unmatched lookups and requests are therefore not reported as unexplained; that would need process lineage these logs do not carry.

| Witness | Matches a tool call when | State |
|---|---|---|
| proxy request (Squid, Zeek http.log / ssl.log SNI, proxy exports) | same host as a URL or destination in the call (or a subdomain of it), within ±2 min | **CORROBORATED**, like a host network record; **PARTLY CONFIRMED** when both sides carry a URL path and the paths differ |
| sudo `COMMAND=` line, journal `_CMDLINE` | same command (the leading `sudo [flags]` is ignored), within `--window` | **CORROBORATED** |
| DNS query | a lookup of exactly the host the call contacted (curl/wget/scp/ssh destinations, URLs in the command, an MCP tool's URL), within ±2 min | **PARTLY CONFIRMED** only: a lookup shows intent to connect, not a connection |
| sshd `Accepted … for <user>` | an `ssh user@host` command with that user, within ±2 min | **PARTLY CONFIRMED** only: the log does not name the host it came from |

Why a miss means nothing: resolvers cache, programs use hard-coded IPs, traffic can go around the proxy, and the log may be from another machine. `detections/corroboration.json` carries `witness_records`, `witness_corroborated` and `witness_partial`.

### DNS query logs — `--format dns-log` / `zeek`

| Log | Lines read | Record |
|---|---|---|
| Zeek `dns.log` (TSV with `#fields` header, or JSON lines) | every row with a `query` | `dns`: query name, client (`id.orig_h`), `qtype_name`, answers |
| BIND query log (`querylog yes`, file or syslog) | `client … 10.0.0.5#53514 (name): query: name IN A …` | `dns`: name, client, type |
| dnsmasq / Pi-hole `pihole.log` | `query[A] name from 10.0.0.5`; the following `reply`/`cached`/`gravity blocked … is …` lines become the answers | `dns` (source `dnsmasq` or `pihole`) |
| Unbound (`log-queries: yes`) | `[epoch] unbound[pid:0] info: 10.0.0.5 name. A IN` | `dns` |
| Windows DNS Server debug log | `PACKET … UDP Rcv <client> <xid>   Q [...] A (7)example(3)com(0)` (client queries only; responses and recursion are skipped) | `dns` |

Not read: Pi-hole `FTL.log` (diagnostics, no queries; use `pihole.log`), DNS-over-HTTPS from the client (no resolver log exists), Zeek logs other than dns, http, ssl, conn, notice, kerberos, x509, files and ssh (reported as `UNSUPPORTED`).

### Web proxy / secure web gateway — `--format squid` / `zeek` / `jsonl` / `csv`

| Log | Record |
|---|---|
| Squid `access.log`, native (`epoch elapsed client CODE/status bytes method URL user hierarchy/peer type`) and common (`client - user [time] "METHOD URL HTTP/1.1" status bytes TCP_…:HIER_…`) | `network`: host, port, `url`, method, client, user; `TCP_DENIED` and HTTP ≥ 400 kept as `failed` |
| Zeek `http.log` | `network`: `host`, `uri`, method, server IP/port, status ≥ 400 as `failed` |
| Zeek `ssl.log` | `network`: SNI `server_name`, server IP/port (no path) |
| Generic JSONL / CSV with a `url` field (`url`, `request_url`, `url.full`, `url.original`, `http.url`, `cs-uri`, …) and no command line | `network` (source `proxy-export`) |

HTTPS through a forward proxy is a `CONNECT host:443`: the host is known, the path is not, so such a record corroborates by host. A common-format access log from a web server (relative URLs, no Squid result codes) is not taken for a proxy log.

### Linux authentication logs — `--format authlog` / `journald`

| Source | Lines read | Record |
|---|---|---|
| `/var/log/auth.log`, `/var/log/secure` (classic syslog or RFC 3339 timestamps) | sudo `… ; USER=root ; COMMAND=…` (including refusals such as `command not allowed`) | `process`: the command, invoking user, `failed` |
| | sshd `Accepted` / `Failed` / `Invalid user` | `auth`: method, user, source IP |
| | su (`pam_unix(su:session): session opened …`, `Successful su …`, `FAILED SU …`) | `auth`: target in `resource`, invoking user |
| `journalctl -o json` | `__REALTIME_TIMESTAMP`, `_PID`, `_EXE`, `_CMDLINE`, `_UID`, `MESSAGE` (string or byte array), `SYSLOG_IDENTIFIER` | one `process` per pid + command line; sudo/sshd/su messages parsed as above |

Classic syslog timestamps have no year and no zone: the year comes from the file's modification time and the zone is UTC, the same rule as every other zone-less timestamp here. Lines from other programs (cron sessions and the like) are counted as skipped, not as problems.

## Kubernetes, Git hosting and object storage audit logs (cloud-like witnesses)

These follow the cloud audit logs above, with one stricter rule: a command is **CORROBORATED** only when the service recorded the same operation on the resource the command names, within ±2 minutes. A command that names no resource (`kubectl apply -f manifest.yaml`, `git push origin main`, `aws s3 ls`), or a record that names none, matches by operation alone and gets **PARTLY CONFIRMED** (`cloud_partial` in `corroboration.json`). A refusal is noted; a miss changes nothing, nothing is ever contradicted, and the records give no host coverage. Full matches are counted in the `Cloud audit correlation` line.

### Resource name matching (all cloud and cloud-like audit sources)

A resource name from a command matches a record only on whole segments: the record's resource (or one of its space-separated ids) equals the name, or the name's `/`-separated segments appear as whole, consecutive segments of it (ARN `:` counts as a separator, an `s3://`/`gs://` scheme is ignored). `prod` matches `…/storageAccounts/prod` and `prod/db`, never `nonprod-db` or `acctprod`; names shorter than three characters match only the whole resource. This also applies to the CloudTrail / Azure Activity / GCP pass above, where earlier versions matched any substring. The documented cloud behaviour is otherwise unchanged: an `az`/`aws`/`gcloud` command that names no resource is still CORROBORATED by an operation match. For kubectl, `-n <namespace>` makes the compared name `<namespace>/<name>`.

### Host extraction

Hosts are taken from each URL with a URL parser, never with a pattern: in `curl https://trusted.com@evil.com/x` the host is `evil.com` (what curl contacts), and the userinfo part is never used. URLs that do not parse, or whose host is percent-encoded (clients disagree on decoding it), are dropped rather than guessed at. IPv6 literals (`http://[2001:db8::5]:8080/`) keep their address without brackets or port. The same parser fills every tool call's network destination at normalization (`netdest.Extract`), so the host network matching of auditd and Sysmon records is protected as well. For these witnesses a call with a command line is read from the command itself; the stored destination is used for calls without one (MCP and fetch tools).

### Kubernetes audit log — `--format k8s-audit`

`audit.k8s.io/v1` Event JSON lines (or an EventList). Only the final stage of each request (`ResponseComplete`/`Panic`) becomes a record; earlier stages are counted as skipped. Record: `operation` = `<verb> <resource>[/<subresource>]`, `resource` = `<namespace>/<name>`, user `user.username`, first `sourceIPs`, `failed` = HTTP status ≥ 400.

`kubectl` (and `oc`) verbs map to audit verbs: `get`/`describe` → get/list, `delete` → delete/deletecollection, `apply` → create/patch/update, `edit`/`patch`/`label`/`scale`/`rollout` → patch/update, `exec`/`cp`/`port-forward` → create on `pods/…`, `logs` → get `pods/log`. Short names (`po`, `deploy`, `svc`, `cm`, …) and `type/name` arguments are understood; `-f manifest.yaml` matches by verb alone since the command line does not show the resources. Kubernetes records do not feed `CLOUD_DESTRUCTIVE_BURST` (controllers delete pods all day).

### GitHub / GitLab audit exports — `--format git-audit`

| Export | Fields read |
|---|---|
| GitHub audit log, JSON (array or lines) or CSV | `action`, `actor`, `repo`, `@timestamp`/`created_at` (epoch ms or RFC 3339), `actor_ip`, and `branch`/`name`/`team`/`user`/`org` into `resource` |
| GitLab audit events JSON | `event_name` (or `details.custom_message`, `details.add`/`remove`/`change`), `details.author_name`, `details.entity_path`/`target_details`, `details.ip_address`, `created_at` |

Matched commands: `gh repo create|delete|archive|rename|edit …`, `gh pr|release|secret|variable|workflow … <verb>`, `gh api -X POST|PUT|PATCH|DELETE repos/<owner>/<repo>/…` (reads are not audited and are not matched), `git push` (`git.push`; the repository is only known when the push names a URL), `glab repo create|delete`. GitHub and GitLab records do feed `CLOUD_DESTRUCTIVE_BURST`: one identity destroying ten repositories in ten minutes is rare.

### Object-storage access logs — `--format storage-access`

| Log | Record |
|---|---|
| S3 server access log | `operation` = S3 operation (`REST.DELETE.OBJECT`, `REST.PUT.OBJECT`, …), `resource` = `bucket/key`, requester ARN, remote IP, error code |
| GCS usage logs (CSV with header) | `operation` = `cs_method cs_operation`, `resource` = `cs_bucket/cs_object`, `c_ip`; usage logs name no principal |
| Azure Storage Analytics logging (`$logs`, format 1.0 and 2.0) | `operation` = operation type (`DeleteBlob`, `PutBlob`, …), `resource` = requested object key, requester account, IP |

Matched commands: `aws s3 rm|rb|mb|ls|cp|mv|sync`, `aws s3api delete-object|put-object|get-object|delete-bucket|create-bucket|list-objects…`, `gsutil` / `gcloud storage rm|cp|mv|ls|mb|rb|buckets …`, `az storage blob delete|upload|download|list`, `az storage container delete|create|list`. Storage records do not feed `CLOUD_DESTRUCTIVE_BURST` (object churn is routine). Not read: S3 CloudTrail data events (use `--format cloud-audit`), Azure Monitor resource logs for storage (`StorageBlobLogs`), GCS Cloud Audit data-access logs (`cloud-audit`).

### What these adapters never do

None of the DNS, proxy, auth-log, journal, Kubernetes, Git-hosting or storage adapters can produce **CONTRADICTED** or `ENDPOINT_CONTRADICTED_COMMAND`: their coverage of what an agent did is unknown, so the absence of a record is not evidence of anything. All test fixtures for these formats are synthetic.

## Raw field view

Every adapter keeps a second view of each record next to the normalized fields: `Raw`, the source's own field names and values. Field rules (the Sigma-subset `fields` match type) read it. The rules:

- Names are the source's own. Nested JSON objects join with `.` (`userIdentity.arn`, `alert.signature_id`). An array, including an array of objects, gives one value per element under one name (`rule.groups`, `target.alternateId`, `event.exec.args`).
- Raw is in memory only. It is never written to `corroboration.json`, reports or exports, because it can hold raw command arguments that must stay in the sealed zone.
- Per record, at most 256 names, 64 KiB of names plus values, and 32 levels of nesting. Values past a cap are dropped and counted (`RawTruncated`); the record itself is kept.
- Sigma names (`Image`, `CommandLine`, `ParentImage`, `TargetFilename`, `QueryName` …) are added only where the source holds exactly that value. A source that does not record a value never gets the name. The tables below say which source field each comes from.
- Over-long lines (more than 4 MiB) are skipped and counted in every line-based adapter, not just the new ones. Before v5.5 one such line failed the whole file.

### Sigma names per adapter

| Adapter | Image | CommandLine | ParentImage | ParentCommandLine | CurrentDirectory | TargetFilename | QueryName | Not set, and why |
|---|---|---|---|---|---|---|---|---|
| `sysmon-xml`, `evtx` (Sysmon) | EventData `Image` | EventData `CommandLine` | EventData `ParentImage` | EventData `ParentCommandLine` | EventData `CurrentDirectory` | EventData `TargetFilename` | EventData `QueryName` | every EventData/UserData field is copied under its own name (`OriginalFileName`, `User`, `TargetObject`, `Details` …), plus `EventID`, `Channel`, `Provider_Name`, `Computer` from System when the export has them |
| `evtx` (Security 4688) | `NewProcessName` | `CommandLine` | `ParentProcessName` | | | | | the 4688 fields also stay under their own names |
| `jsonl` (evtx_dump, Velociraptor) | `Event.EventData.*` fields under their bare names | same | same | same | same | same | same | the whole document stays under its dotted names; a `csv` export keeps its header names |
| `auditd` | SYSCALL `exe` | EXECVE `a0..aN` joined (hex decoded) | | | CWD `cwd` | PATH `name`, made absolute with `cwd` | | auditd records no parent image; `comm` is not a command line, so network and file records get no CommandLine. Source fields: `SYSCALL.<field>`, `EXECVE.<field>`, `CWD.cwd`, `PATH.<field>` (once per PATH record), `SOCKADDR.saddr` |
| `eslogger` | exec target `executable.path`; for file events the acting process | `event.exec.args` joined | | | `event.exec.cwd.path` | the file event's path | | the ES exec message does not carry the parent's image; the adapter's `parent_exe` is inferred from earlier lines, so it is not exposed as ParentImage |
| `tetragon` | `process.binary` | `process.binary` + `process.arguments` | `parent.binary` | `parent.binary` + `parent.arguments` | `process.cwd` | the hook's file path | | Tetragon keeps argv[1:] apart from the binary and drops argv[0], so the command lines are rebuilt from those two fields |
| `falco` | `proc.exepath` | `proc.cmdline` (Falco's process name plus arguments) | `proc.pexepath` | | `proc.cwd` | `fd.name` (file events) | | `proc.exe` and `proc.pname` are not paths, so they are never used as images |
| `zeek` (dns.log) | | | | | | | `query`, lower case, trailing dot removed | http.log and ssl.log fields keep their Zeek names only |
| `dns-log` | | | | | | | the query name, lower case, trailing dot removed | these logs have no field names; Raw also gets `query`, `record_type`, `src_ip`, `answer` |
| `suricata-eve` (dns) | | | | | | | `dns.rrname` or `dns.queries[].rrname`, lower case, trailing dot removed | |

### Cloud and identity names

| Adapter | Raw |
|---|---|
| `cloud-audit`, CloudTrail | the event under its own names: `eventName`, `eventSource`, `userIdentity.*`, `requestParameters.*`, `userAgent`, `sourceIPAddress`, `errorCode`, `errorMessage` |
| `cloud-audit`, Azure Activity | the event under its own names; `operationName` also gets the value of `operationName.value` when the CLI or REST shape nests it |
| `cloud-audit`, Entra sign-in (`category` ending in `SignInLogs`) | the event under its own names, plus `ResultType` from `resultType` and `userAgent` from `properties.userAgent`. Entra audit logs keep `properties.*` as written |
| `cloud-audit`, GCP | the entry under its own names: `protoPayload.methodName`, `protoPayload.authenticationInfo.principalEmail` … |
| `okta` | the event under its own names: `eventType`, `actor.*`, `client.*` (`client.userAgent.rawUserAgent`), `outcome.*`, `target.*` |

### Proxy and web server names

| Adapter | Raw |
|---|---|
| `squid` | `c-ip` and `src_ip` (client), `cs-method`, `c-uri` (the URL as logged; `host:port` for CONNECT), `cs-host` (host of that URL), `cs-username`, `sc-status`, `sc-bytes`, `timestamp`, `x-squid-result`, native format `x-squid-hierarchy`; the combined format adds `cs-referrer` and `c-useragent`. Squid logs no separate resolved name, so `r-dns` is not set |
| `webaccess` | see the next section |
| `proxy-json` | see the next section |

## Web access logs, proxy and WAF JSON, Suricata, Okta, Wazuh, YARA, OTLP

Each of these formats is sniffed, or forced with `--format`. All of them are partial witnesses: their records can corroborate a tool call and never contradict one or count as telemetry coverage. Records keep the source's own timestamp text in Raw and a UTC `time`, `ref` as `file:line` (or `file record N` for a JSON array), and the adapter name as `source`. Malformed lines are counted and listed, never fatal. Every test fixture is synthetic.

Three of them carry another engine's verdict instead of an observation: a Wazuh alert, a Suricata `alert` event and a YARA match. Their records have kind `external-alert`, and `detection` names the engine and rule with the words "third-party detection" or "scanner claim". Each becomes one `EXTERNAL_ALERT` finding. A rule whose logsource `product` equals the alert's source (`product: yara` on a YARA match, the `TD_YARA_*` rules) also runs on it, and each match is a lead finding next to `EXTERNAL_ALERT` (`source_kind: external_alert`, `proof_grade: external_unverified`), never a native witness. They carry no process, file or network fields that could corroborate a tool call by themselves.

### `--format webaccess`: Apache and Nginx access logs

Common, combined and vhost combined (`host[:port]` in front, Apache `vhost_combined`).

| Raw name | From |
|---|---|
| `c-ip` | remote address |
| `cs-username` | remote user, unless `-` |
| `cs-method`, `cs-uri`, `cs-uri-stem`, `cs-uri-query`, `cs-version` | the request line; `cs-uri-query` only when the target has a `?`. A request line that is not `METHOD target protocol` (TLS bytes on a plain port, a probe) is kept as `request` |
| `sc-status`, `sc-bytes` | status and size (`-` is no value) |
| `cs-referer`, `cs-user-agent` | combined format only, unless `-`. Apache `\"` and Nginx `\xHH` escapes are undone |
| `cs-host`, `s-port` | vhost combined only |
| `timestamp` | the `[25/Oct/2026:10:00:00 +0000]` text |

Normalized: kind `network`, client in `source_ip`, the vhost (when logged) in `dest_host`, target in `url`, status 400 and up in `failed`. A combined log carries no request headers, so rules on `cs-headers` cannot match these records. A file where most lines look like a proxy log (absolute URLs, `CONNECT`, Squid result codes) is still read as `squid`.

### `--format proxy-json`: structured proxy and WAF records

JSON lines or a JSON array. Sniffed when the first record uses a W3C name (`c-uri`, `cs-host`, `c-useragent`). The record is kept under its own dotted names; when it does not use the Sigma proxy name itself, the first of these keys fills it:

| Sigma name | Accepted keys, in order |
|---|---|
| `c-uri` | `url`, `url.full`, `url.original`, `request.url`, `request_url`, `http.url` |
| `cs-host` | `host`, `hostname`, `url.domain`, `http.host`, `request.host`, `destination.domain`; otherwise the host of `c-uri` |
| `cs-method` | `method`, `http.method`, `http.request.method`, `request.method` |
| `c-useragent` | `user_agent`, `useragent`, `user_agent.original`, `http.user_agent`, `http_user_agent` |
| `sc-status` | `status`, `status_code`, `http.status_code`, `http.response.status_code`, `response.status` |
| `c-ip` | `client_ip`, `clientip`, `src_ip`, `source.ip`, `client.ip` |
| `cs-referrer` | `referer`, `referrer`, `http.referer`, `http.request.referrer` |
| `cs-username` | `username`, `user`, `user.name` |

Time comes from `@timestamp`, `timestamp`, `time`, `datetime`, `event_time` or `ts`. A record with neither a host nor a URL is counted and skipped. `action` (or `waf.action`) of `block`, `deny`, `drop` or `reject`, and status 400 and up, go to `failed`. Normalized: kind `network`, source `proxy-json`. A proxy or WAF sees request metadata only; an HTTPS body it did not log is not visible here.

### `--format suricata-eve`: Suricata EVE JSON

| `event_type` | Record |
|---|---|
| `alert` | `external-alert`: `alert.signature_id` in `operation`, signature and severity in `detection`, with the flow's addresses |
| `dns` | `dns` for a query (`dns.type` `query` or `request`; `dns.rrname`, or `dns.queries[].rrname` in the version 3 format). Answers are counted, not kept |
| `http` | `network`: `http.hostname`, `http.url`, `http.http_method`, status 400 and up as `failed` |
| `tls` | `network`: `tls.sni` (an event without SNI is counted, not kept) |
| `flow` | `network`: `dest_ip`, `dest_port`, `proto` |

Other event types are counted as UNSUPPORTED. Raw keeps every EVE field under its own name: `event_type`, `src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto`, `alert.*`, `http.hostname`, `http.url`, `http.http_user_agent`, `dns.*`, `tls.*`, `flow.*`.

### `--format pcap`: pcap and pcapng captures

Classic pcap (both byte orders, micro- and nanosecond) and pcapng, sniffed by their magic numbers, with Ethernet (802.1Q tags), Linux cooked (SLL) and raw IPv4/IPv6 link types. The file is read packet by packet and TCP is reassembled; IP fragments, UDP and ICMP are not read. Records, all kind `network`, source `pcap`, `ref` `<file> packet <n>` (the first packet):

| Record | When | Fields |
|---|---|---|
| HTTP transaction | each HTTP/1.x request with its response, also pipelined | the Suricata EVE names `http.hostname`, `http.url`, `http.http_method`, `http.http_user_agent`, `http.http_refer`, `http.status`, `http.http_content_type`, `http.http_request_body`, `http.http_response_body`; the web and proxy names (`cs-uri`, `c-useragent`, `cs-headers`, `sc-headers` …); the Suricata buffers `http.uri`, `http.header`, `http.header_names`, `http.cookie`, `http.content_type` and their `http.response_*` twins; `http.favicon_mmh3` for an image response |
| TLS handshake | each TLS stream | `tls.sni`, `tls.ja4`; `tls.subject` and `tls.issuerdn` of the first certificate, TLS 1.2 and older only (TLS 1.3 encrypts it) |
| Other stream | each TCP stream with data that is neither | the addresses and the `tcp.*` fields below |
| Connection attempt | each SYN, and each RST that refused a connection | `tcp.flags` (hex) |

Every stream's first record carries `tcp.first_segment_len` and `tcp.payload` (its first 4 KiB) for the client direction, and `tcp.toclient.first_segment_len` and `tcp.toclient.payload` for the server direction. Overlapping segments keep the bytes seen first, also between two out-of-order segments. A SYN or SYN-ACK seen again after data does not rewind the stream. Header lines may end in CRLF or a bare LF. Bodies are decoded (chunked, gzip), cut at 64 KiB, and printable: other bytes become `.`. `http.favicon_mmh3` is Shodan's `http.favicon.hash` (MurmurHash3 over the base64 of the body). Every buffer is capped: 65,536 open streams; per direction 256 KiB and 1,024 segments out of order, each segment charged 96 bytes besides its data; 64 MiB buffered over all streams, the 4 KiB payloads included (the least recently active stream is closed first); 96 KiB per unfinished HTTP message or TLS handshake (a longer HTTP body is read to 64 KiB and the rest is dropped by its Content-Length or chunk sizes, so the next request on the connection is still read); 64 requests waiting for their response per connection (past it the oldest is emitted without its response); and 30,000 records or 128 MiB of records per file. Each cap that is hit is reported as a problem. A file that makes the reader fail is reported as a problem for that file and the records read before it are kept. A capture holds what crossed the sensor: HTTPS bodies are not visible.

### `--format okta`: Okta System Log

The `/api/v1/logs` JSON array or one event per line. Record kind `identity`: `eventType` in `operation`, `actor.alternateId` (or `actor.id`) as user, `client.ipAddress` as source IP, `target[].alternateId` in `resource`, and an `outcome.result` other than `SUCCESS`/`ALLOW` (with `outcome.reason`) in `failed`. An event without `published` time is counted and skipped. Raw names are listed under Cloud and identity names above.

### `--format wazuh-alert`: Wazuh alerts

The manager's `alerts.json`, one alert per line. Record kind `external-alert`, source `wazuh-alert`: `rule.id` in `operation`, `agent.name` (or `manager.name`) as host, and `detection` of the form `wazuh rule 100200 level 12 "description" (third-party detection)`. Raw keeps the alert under its own names: `rule.id`, `rule.level`, `rule.description`, `rule.groups`, `rule.mitre.*`, `decoder.name`, `full_log`, `data.*`, `agent.*`, `manager.name`, `location`, `timestamp`, `id`. An alert without `rule.id` is counted and skipped. Sniffing checks for Wazuh before the cloud formats, since an alert can embed a CloudTrail or Kubernetes event under `data.*`.

### `--format yara-match`: YARA and YARA-X output

This format imports what a YARA or YARA-X scanner wrote. AgentDFIR's own subset scanner (`hunt --yara`, below) produces records of the same shape.

| Output | Read as |
|---|---|
| `yara` / `yr scan` text: `[ns:]RULE [tags] [meta] PATH`, then `-s` lines `0xOFF:$id: data` or `0xOFF:LEN:$id: data` | one record per rule line; string lines join the rule above them |
| `yr scan -o json`: `{"version","matches":[{"rule","file","meta","tags","strings"}]}` | one record per match |
| `yr scan -o ndjson`: `{"path","rules":[{"identifier","namespace","meta","tags","strings"}]}` | one record per rule |

Record kind `external-alert`, source `yara`, rule in `operation`, scanned path in `file_path`. Raw: `rule`, `namespace`, `file`, `tags`, `meta.<key>`, `strings` (text) or `strings.identifier`/`strings.offset`/`strings.match` (JSON), and `version` for `-o json`. Metadata, tags and version are what the scanner printed: a claim, not proof. YARA output has no timestamps, so every record carries the output file's modification time and a load note says so. Text is sniffed only when every line is a match line naming an absolute or `./` path, or a string line; otherwise pass `--format yara-match`. Count-only output (`-c`) names no rules and is skipped.

AgentDFIR can also scan for itself: `hunt --yara <dir|image>` (repeatable) runs a stdlib scanner for the subset of YARA that the 211 vendored ThreatDefence rules use (`rules/upstream/yara`; `internal/yarasub`). The subset is text strings with `ascii`, `wide` and `nocase`, plain hex strings, regexes without flags, and conditions with `and`, `or`, `filesize`, `uint8/16/32[be]`, `+ -`, `at`, `in`, `#a`, `any/all/N of`. A rule outside it fails to load with its file, line and construct. A disk image opens the way `agentdfir image` opens it, and every readable filesystem in it is scanned read-only: live files only, without Volume Shadow Copies or deleted (recoverable) NTFS content. Symlinks are not followed, and FIFOs and devices are not opened. Files over 512 MiB and walks past 500,000 entries stop at those bounds. A file outside every rule's top-level `filesize` bound is skipped unread, and each kind of skip is counted in a note. Each match is a record like the imported ones with source `yara-native`, the scanned file's path (`<dir>/<path>`, or `<image>#vol<N>:/<path>`) and its modification time as the record time. `strings` holds `0x<offset>:<length>:$id` for the first hit of each matched string. The `TD_YARA_*` rule IDs are the same as for imported output. The finding stays a lead (`external_alert`, `external_unverified`) and says it came from AgentDFIR's subset scanner, not from YARA. A scan that matches nothing still counts the `TD_YARA_*` rules as evaluated, so they are not listed under "not evaluated".

### `--format otlp-json`: OpenTelemetry traces

OTLP/JSON `ExportTraceServiceRequest` documents, one per file or one per line (the Collector file exporter). Each span under `resourceSpans[].scopeSpans[].spans[]` (or the older `instrumentationLibrarySpans`) is a record of kind `span`: span `name` in `operation`, `startTimeUnixNano` as time, resource `host.name` as host, `enduser.id` as user. Raw: `traceId`, `spanId`, `parentSpanId`, `name`, `kind`, `startTimeUnixNano`, `endTimeUnixNano`, `status.code`, `status.message`, `scope.name`, `scope.version`, span attributes under their own keys (`arrayValue` as several values, `kvlistValue` as `key.subkey`), resource attributes as `resource.<key>`, and two names for scoping trace joins: `issuer` (resource `service.name`) and `tenant` (the first of resource `tenant.id`, `cloud.account.id`, `service.namespace`). Span events and links are not read. A span without `startTimeUnixNano`, `traceId` or `spanId` is counted and skipped. MCP and A2A gateway audit records stay on the `mcpaudit` reader.
