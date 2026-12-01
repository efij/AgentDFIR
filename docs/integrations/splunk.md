# Splunk

**Validation level:** output format validated locally by running the current
binary on a repository fixture. Not tested against a live Splunk instance. The
inputs and searches below are untested suggestions. The pySigma Splunk backend
was not installed here, so the Sigma conversion step was not run.

AgentDFIR has no Splunk app. Three existing outputs fit Splunk:

| Output | Command | What you get |
|---|---|---|
| JSON lines alert file | `agentdfir monitor --detect --alert /var/log/agentdfir/alerts.jsonl` | one JSON envelope per live finding, appended |
| Syslog (RFC 5424) | `agentdfir monitor --detect --alert syslog+tcp://<host>:514` | the same envelope as the syslog message |
| Sigma | `agentdfir rules export --sigma rules --out sigma/` | one Sigma YAML per declarative rule, for conversion to SPL |

The webhook sink (`--alert https://...`) sends no `Authorization` header, so it
cannot post to the HTTP Event Collector on its own.

## Reproduce the samples

From a checkout:

```bash
go build -o agentdfir ./cmd/agentdfir
mkdir -p watch/p && : > watch/p/s.jsonl
./agentdfir monitor watch --detect --quiet --alert alerts.jsonl --cycles 6 --interval 1s &
sleep 3
cat internal/corpus/testdata/attack/download-then-execute/.claude/projects/-repo/s.jsonl >> watch/p/s.jsonl
wait
./agentdfir rules export --sigma rules --out sigma
```

`rules export` wrote 86 Sigma files from the shipped packs on this branch.

## Sample: `alerts.jsonl`

One line was written. The host name was replaced with `host-01`; nothing else
was changed.

```json
{"time":"2026-12-01T20:30:41.264031Z","source":"agentdfir-monitor","host":"host-01","finding":{"rule_id":"UNEXPECTED_NETWORK_DESTINATION","severity":"LOW","title":"Network Destination Outside Allowlist","description":"Agent command contacts 203.0.113.9, not in the default development allowlist or org baseline.","session_id":"k2","agent_id":"main:k2","evidence_refs":["watch/p/s.jsonl:2 (artifact live, offset 149)"],"status":"OBSERVED","endpoint_corroboration":"UNKNOWN","mitre_attack":"T1071","false_positive_notes":"Internal registries and project APIs are common; add via baseline/--known-destinations."},"producer":"agentdfir 5.1.0"}
```

The live run raised one finding on this fixture. An offline `analyze` of the
same transcript raised three, including `CURL_PIPE_SHELL`; see
[sentinel.md](sentinel.md) for that output.

## Sample: `sigma/agentdfir-community--curl-pipe-shell.yml`

Verbatim. The `date` field is the day of the export run.

```yaml
title: "Remote Script Piped to Shell"
id: 8bf27d62-14a8-578b-af63-3af09aeca458
name: "CURL_PIPE_SHELL"
status: experimental
description: "Command downloads remote content and pipes it directly into a shell interpreter."
references:
  - "https://genai.owasp.org/llm-top-10/"
author: "AgentDFIR rule pack agentdfir-community v7"
date: 2026-12-01
tags:
  - agentdfir.command
  - attack.t1059
  - attack.t1059.004
  - atlas.aml_t0050
logsource:
  category: process_creation
  product: agentdfir
detection:
  selection:
    CommandLine|re: "(curl|wget)[^|;&]*\\|\\s*(ba|z|da)?sh"
  condition: selection
falsepositives:
  - "Common in legitimate installers (brew, rustup); verify the source domain."
level: high
```

The export sets `logsource.product: agentdfir`. Before hunting the same command
line in your EDR or Sysmon data, set the `logsource` to your product or map it
in your converter pipeline.

## Getting it into Splunk (untested)

- **Alert file:** monitor it with a Universal Forwarder.

```ini
# inputs.conf
[monitor:///var/log/agentdfir/alerts.jsonl]
sourcetype = _json
index = security
```

```spl
index=security sourcetype=_json source="/var/log/agentdfir/alerts.jsonl"
| table time host finding.rule_id finding.severity finding.title finding.evidence_refs{}
```

- **Syslog:** send to a TCP input you already run. The JSON envelope starts at
  the first `{` of the message; extract it with `rex` before `spath`.
- **Sigma:** with pySigma and its Splunk backend installed,
  `sigma convert -t splunk sigma/` prints SPL. Not run here.

Every finding names the sealed evidence (`evidence_refs`: artifact, line,
offset), so a Splunk alert leads back to the case package.
