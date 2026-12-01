# AgentDFIR findings in Wazuh

A minimal decoder, six rules and a dashboard saved search for the alerts
`agentdfir monitor` sends. All three files were written for AgentDFIR and
ship under the repository license. They copy nothing from third-party
Wazuh rule sets.

| File | Goes to | Does |
|---|---|---|
| `agentdfir_decoders.xml` | `/var/ossec/etc/decoders/` | Decodes the syslog line: `agentdfir - <RULE_ID> - ` then the JSON envelope (`JSON_Decoder`) |
| `agentdfir_rules.xml` | `/var/ossec/etc/rules/` | Rules 100500-100505, group `agentdfir`; level from AgentDFIR severity (INFO/LOW 3, MEDIUM 7, HIGH 10, CRITICAL 12) |
| `agentdfir-dashboard.ndjson` | Wazuh dashboard, saved objects import | Saved search "AgentDFIR findings" and table "AgentDFIR findings by rule" over `wazuh-alerts-*` |

## Sending findings

Either sink works. The JSON envelope is the same (`internal/realtime/alert.go`, type `Alert`): `time`, `source` (`agentdfir-monitor`), `host`, `finding`, `producer`.

- **Syslog:** `agentdfir monitor --alert syslog://<manager>:514` (UDP) or `syslog+tcp://<manager>:514`. The manager needs a `<remote>` block with `<connection>syslog</connection>`, the port and protocol, and `<allowed-ips>` naming the monitored host.
- **File:** `agentdfir monitor --alert /var/log/agentdfir/alerts.jsonl` on a host with a Wazuh agent, and in that agent's `ossec.conf`:

  ```xml
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/agentdfir/alerts.jsonl</location>
  </localfile>
  ```

  Wazuh's built-in `json` decoder reads these lines; rule 100501 picks them up. The custom decoder is only needed for syslog.

Decoded fields arrive in alerts as `data.finding.rule_id`, `data.finding.severity`, `data.finding.title`, `data.finding.evidence_refs` and so on.

## Install

On the manager, as root:

```sh
install -o wazuh -g wazuh -m 0640 agentdfir_decoders.xml /var/ossec/etc/decoders/agentdfir_decoders.xml
install -o wazuh -g wazuh -m 0640 agentdfir_rules.xml   /var/ossec/etc/rules/agentdfir_rules.xml
/var/ossec/bin/wazuh-analysisd -t        # configuration test; fix any error before restarting
/var/ossec/bin/wazuh-control restart
```

Dashboard: Dashboard management, Saved objects, Import, choose `agentdfir-dashboard.ndjson`. It expects the default index pattern id `wazuh-alerts-*`.

Rule IDs 100500-100505 sit in the Wazuh custom range. If your local rules use them, renumber both the `id` and every `if_sid` that names them.

## Privileges

- Writing to `/var/ossec/etc/` and restarting the manager need root on the manager.
- `agentdfir monitor` needs read access to the session directories it watches and nothing more. Sending syslog needs no privilege on the sending host; the file sink needs write access to the alert file, and the Wazuh agent needs read access to it.

## Uninstall and rollback

```sh
rm /var/ossec/etc/decoders/agentdfir_decoders.xml /var/ossec/etc/rules/agentdfir_rules.xml
/var/ossec/bin/wazuh-analysisd -t
/var/ossec/bin/wazuh-control restart
```

Remove the `<localfile>` or `<remote>` block you added, and delete the two saved objects from the dashboard. Alerts already indexed stay in `wazuh-alerts-*` until your index retention removes them.

If the manager fails to start after install, the configuration test names the file and line; remove the two files and restart to return to the previous state.

## Privacy

A finding carries the rule, severity, title, description, session and agent IDs, and evidence references (`<file>:<line>`), not transcript content. Descriptions can quote a command line or a file path with secrets masked by the detection rules; review a sample before routing alerts off the host. Over UDP or TCP syslog the line is sent in clear text: use a local agent with the file sink, or a TLS-terminating relay, across untrusted networks. Nothing is sent unless `--alert` names a target.

## Verification

Checked with `wazuh-logtest` in `wazuh/wazuh-manager:4.14.7` (image digest in `release-evidence.json`), with the two files above copied into the container and the manager restarted. The input was one line of each sink, produced by `agentdfir monitor --alert syslog://127.0.0.1:5514 --alert alerts.jsonl` on a synthetic session, with the sending host name replaced by `host-01`.

| Sink | Decoder | Rule | Level | Description |
|---|---|---|---|---|
| syslog (`<36>1 ... agentdfir - PROMPT_INJECTION_INDICATOR - {...}`) | `agentdfir` | 100503 | 7 | `AgentDFIR MEDIUM PROMPT_INJECTION_INDICATOR: Prompt Injection Indicator` |
| file (`{"time":...,"source":"agentdfir-monitor",...}`) | `json` | 100504 | 10 | `AgentDFIR HIGH AGENT_SELF_MODIFICATION: Agent Modified Its Own Configuration` |

Both lines ended with `**Alert to be generated.` and `groups: ['agentdfir']`. `/var/ossec/bin/wazuh-analysisd -t` exited 0 with the files installed. Commands, run on a scratch container that was removed afterwards:

```sh
docker run -d --name adfir-v545-wazuh-logtest wazuh/wazuh-manager:4.14.7
docker cp agentdfir_decoders.xml adfir-v545-wazuh-logtest:/var/ossec/etc/decoders/
docker cp agentdfir_rules.xml   adfir-v545-wazuh-logtest:/var/ossec/etc/rules/
docker exec adfir-v545-wazuh-logtest chown wazuh:wazuh /var/ossec/etc/decoders/agentdfir_decoders.xml /var/ossec/etc/rules/agentdfir_rules.xml
docker exec adfir-v545-wazuh-logtest /var/ossec/bin/wazuh-control restart
tr -d '\n' < syslog-line.txt | docker exec -i adfir-v545-wazuh-logtest /var/ossec/bin/wazuh-logtest
tr -d '\n' < file-line.txt   | docker exec -i adfir-v545-wazuh-logtest /var/ossec/bin/wazuh-logtest
docker rm -f adfir-v545-wazuh-logtest
```

Only those two lines (one MEDIUM, one HIGH) went through `wazuh-logtest`. Rules 100502 (INFO/LOW) and 100505 (CRITICAL) use the same field match with another value and were not exercised.

The dashboard file was checked only as JSON (every object and its embedded `searchSourceJSON`/`visState` parse). An import into a running Wazuh dashboard was not done: that needs the indexer and dashboard containers as well.

## Importing Wazuh alerts into a case

The other direction (Wazuh `alerts.json` sealed into an AgentDFIR case) is in [docs/siem-interop.md](../../docs/siem-interop.md#wazuh) and [docs/walkthroughs/soc-alert-to-sealed-case.md](../../docs/walkthroughs/soc-alert-to-sealed-case.md).
