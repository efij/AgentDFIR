# Microsoft Sentinel

**Validation level:** output format validated locally by running the current
binary on a repository fixture. Not tested against a live Sentinel or Log
Analytics workspace. The ingestion steps below are untested suggestions.

AgentDFIR has no Sentinel connector. Two existing outputs carry its findings
in a shape Sentinel can ingest:

| Output | Command | What you get |
|---|---|---|
| OCSF 1.3 files | `agentdfir report <case> --format ocsf` | `findings.ocsf.jsonl` (Detection Finding, class 2004) and `events.ocsf.jsonl`, one JSON object per line |
| Syslog (RFC 5424) | `agentdfir monitor --detect --alert syslog+tcp://<collector>:514` | one line per live finding, JSON envelope as the message |

The webhook sink (`--alert https://...`) sends no `Authorization` header, so
it cannot post to the Azure Logs Ingestion API on its own.

## Reproduce the samples

From a checkout, on the `download-then-execute` corpus fixture:

```bash
go build -o agentdfir ./cmd/agentdfir
./agentdfir collect --path internal/corpus/testdata/attack/download-then-execute \
  --product claude --case-id DEMO-001 --out demo-case
./agentdfir analyze demo-case
./agentdfir report demo-case --format ocsf --out demo-out
```

The live syslog sample came from `monitor` watching an empty transcript that the
fixture was then appended to, with `--alert syslog://127.0.0.1:15514` and a
local UDP listener. Use `syslog+tcp://` for a real collector.

## Sample: `demo-out/findings.ocsf.jsonl`, first line

Verbatim output of agentdfir 5.1.0 (built from this branch):

```json
{"activity_id":1,"activity_name":"Create","category_uid":2,"class_uid":2004,"confidence":"Medium","confidence_id":2,"evidences":[{"data":{"line":2,"reference":".claude/projects/-repo/s.jsonl:2 (artifact 769089536d11)"},"file":{"name":"s.jsonl","path":".claude/projects/-repo/s.jsonl","type_id":1}}],"finding_info":{"analytic":{"name":"CURL_PIPE_SHELL","type":"Rule","type_id":1},"attacks":[{"technique":{"uid":"T1059.004"},"version":"ATT&CK"},{"technique":{"uid":"AML.T0050"},"version":"ATLAS"}],"desc":"Command downloads remote content and pipes it directly into a shell interpreter.","title":"Remote Script Piped to Shell","types":["Agent Activity"],"uid":"5266a9de-63dc-5f90-b6fa-1849bc139105"},"message":"Remote Script Piped to Shell","metadata":{"log_name":"agentdfir.findings","product":{"name":"AgentDFIR","vendor_name":"AgentDFIR","version":"5.1.0"},"uid":"5266a9de-63dc-5f90-b6fa-1849bc139105","version":"1.3.0"},"severity":"High","severity_id":4,"status":"New","status_id":1,"time":1796156694464,"type_uid":200401,"unmapped":{"agentdfir.agent_id":"main:k2","agentdfir.case_id":"DEMO-001","agentdfir.corroboration_state":"OBSERVED","agentdfir.endpoint_corroboration":"UNKNOWN","agentdfir.false_positive_notes":"Common in legitimate installers (brew, rustup); verify the source domain.","agentdfir.parent_agent_id":"","agentdfir.related":null,"agentdfir.rule_id":"CURL_PIPE_SHELL","agentdfir.session_id":"k2"}}
```

The file held three findings: `CURL_PIPE_SHELL`, `UNEXPECTED_NETWORK_DESTINATION`
and `SHELL_EXECUTION`.

## Sample: syslog line from `monitor`

Captured from the wire. The host name and the absolute transcript path were
replaced with `host-01` and `/home/analyst/...`; nothing else was changed.

```text
<37>1 2026-12-01T20:29:14Z host-01 agentdfir - UNEXPECTED_NETWORK_DESTINATION - {"time":"2026-12-01T20:29:14.847881Z","source":"agentdfir-monitor","host":"host-01","finding":{"rule_id":"UNEXPECTED_NETWORK_DESTINATION","severity":"LOW","title":"Network Destination Outside Allowlist","description":"Agent command contacts 203.0.113.9, not in the default development allowlist or org baseline.","session_id":"k2","agent_id":"main:k2","evidence_refs":["/home/analyst/watch/p/s.jsonl:2 (artifact live, offset 149)"],"status":"OBSERVED","endpoint_corroboration":"UNKNOWN","mitre_attack":"T1071","false_positive_notes":"Internal registries and project APIs are common; add via baseline/--known-destinations."},"producer":"agentdfir 5.1.0"}
```

`<37>` is facility auth (4) and severity notice (5), the mapping for `LOW` in
`internal/realtime/alert.go`. The live run on this fixture raised one finding;
the offline run above raised three.

## Getting it into Sentinel (untested)

- **OCSF files:** collect `findings.ocsf.jsonl` as a custom JSON log with the
  Azure Monitor Agent into a custom table, or send it through the Logs
  Ingestion API with a client you run. The OCSF fields arrive as columns or as
  one dynamic column, depending on your data collection rule.
- **Syslog:** point `--alert syslog+tcp://` at a Linux syslog forwarder that
  the Azure Monitor Agent collects from. The JSON envelope starts at the first
  `{` of the message. A starting query, not run against a workspace:

```kql
Syslog
| where ProcessName == "agentdfir"
| extend alert = parse_json(substring(SyslogMessage, indexof(SyslogMessage, "{")))
| project TimeGenerated, HostName, rule = tostring(alert.finding.rule_id),
          severity = tostring(alert.finding.severity), alert
```

Everything AgentDFIR cannot map to OCSF (corroboration state, agent lineage,
evidence artifact and line) is under `unmapped.agentdfir.*`, so an analyst can
get from a Sentinel row back to the sealed case. See
[siem-interop.md](../siem-interop.md) for the full field mapping.
