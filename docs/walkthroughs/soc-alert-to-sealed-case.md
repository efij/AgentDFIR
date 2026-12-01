# Walkthrough: a Wazuh alert to a sealed, verified case

A SOC analyst has a Wazuh alert and the log line it fired on. This walkthrough seals both into a case, analyzes the sealed bytes, verifies the case with AgentDFIR and with the independent Python verifier, makes a redacted copy for a vendor, and shows that one flipped bit fails verification.

Everything below was run with the 5.45 branch build on synthetic input, in a fresh temporary `HOME` (no prior key, no prior case). Paths are shortened to `/tmp/demo`. The five "host rule ... not evaluated" lines analyze prints for this input are left out.

**Measured time to the first verified case:** 6.3 s from an empty `HOME` (`collect` of both files, including first-run signing key creation, plus `verify`), on one macOS laptop run. A clean real host was not measured.

## Input

`auth.log` (two synthetic lines, the second carries an email address):

```
Oct 25 10:00:00 web-01 sshd[4242]: Accepted publickey for deploy from 203.0.113.9 port 51234 ssh2
Oct 25 10:00:05 web-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/mail -s report ops@example.com
```

`alerts.json`: one Wazuh alert (rule 5715) whose `full_log` is the first line of `auth.log`.

## Commands and output

```
$ agentdfir collect --out case.adfir --external-log alerts.json --source-name wazuh --external-log auth.log --source-name web-01-auth
  sealed e0517d8f30a947e7  wazuh  alerts.json (425 bytes, wazuh-alert)
  sealed ba897639bacd8ec1  web-01-auth  auth.log (229 bytes, authlog)
  Seal b54b9b29acf8ba47 · round 1 · signed 7001c7cd7d89ffba · anchored
Case:      ADFIR-20261201-220525-8f254633
Package:   case.adfir
Round:     1
Sealed:    SHA256SUMS written; run `agentdfir verify` to confirm integrity, then `agentdfir analyze` to read the sealed logs.

$ agentdfir verify case.adfir
Depth:              full (every stored blob re-hashed)
Rounds:             1
Files checked:      6
Artifacts OK:       2 (not acquired: 0)
Collection records: 4 (hash chain)
Custody records:    3 (hash chain)
Signature:          VALID (ed25519, key 46bbb5a893526cce…)
Result:             VERIFIED — no modifications detected
$ agentdfir analyze case.adfir
Normalized: 0 events, 0 entities, 0 relationships (0 artifact(s) parsed, 0 reused from the overlay)
Sealed external log e0517d8f30a9 (wazuh): wazuh-alert, 1 records (0 skipped)
Sealed external log ba897639bacd (web-01-auth): authlog, 3 records (0 skipped)
Endpoint correlation: 0 checked — 0 CORROBORATED, 0 CONTRADICTED, 0 outside coverage; 0 unlogged agent records
DNS/proxy/auth-log correlation: 4 record(s) — 0 CORROBORATED, 0 PARTLY CONFIRMED
Rule packs: 3 pack(s), 429 rule(s), 0 finding(s)
Transcript-free rules: 344 fields rule(s) over 4 record(s): 1 finding(s) (1 external alert(s)), 0 duplicate match(es) suppressed, 271 rule(s) not evaluated (no loaded source carries their logsource; see detections/external.json)
MCP audit: 0 server(s) in 0 config(s), 0 finding(s)
Extensions: 0 IDE extension(s), 0 plugin(s), 0 skill file(s), 0 finding(s)
Incident IOCs: 9 incident(s) checked, 0 with indicators present
Provenance: 0 instruction file(s) attributed, 0 write(s) to uncollected instruction paths, 0 finding(s)
Attack chains: 20 chain(s) evaluated, 0 matched
note: duplicate rule id: CURL_PIPE_SHELL (already in agentdfir-community, ignored in agentdfir-starter)

1 finding(s):

INFO — External engine alert: wazuh 5715 [EXTERNAL_ALERT]
  Finding: Another engine's verdict, imported as a lead and not matched by AgentDFIR: wazuh rule 5715 level 3 "sshd: authentication success." (third-party detection)
  Related: the line the alert fired on is sealed at ba897639bacd8ec1bf66220446ac130702530c505c4f217d9dd03a68c6dad482:1; no AgentDFIR finding cites it
  Evidence: e0517d8f30a947e718d7d2f28df29dc8fedc7da1eda76a30896fce07c1c6fc5a:1
  Evidence: UNKNOWN    Second witness: UNKNOWN

Results: case.adfir/detections   (open them: agentdfir serve case.adfir)

$ python3 tools/adfir-verify/adfir_verify.py case.adfir
adfir-verify 1.1.0 (spec 0.2.2): case.adfir
  archived_seals       0
  artifacts_verified   2
  collection_records   4
  custody_records      3
  files_checked        6
  rounds               1
  signature            valid (ed25519, key 46bbb5a893526cce)
  analysis files       VERIFIED (detections/analysis-manifest.json, normalized/lineage.json)
VERIFIED -- no modifications detected

$ agentdfir export --support case.adfir
Support package written to case.adfir.support
Redacted 1 secret/PII value(s) across 1 artifact(s). Categories/counts recorded in redaction-manifest.json (no values stored).
Original forensic package is unmodified.

$ agentdfir verify case.adfir.support
Signature:          none (package is unsigned)
Result:             VERIFIED — no modifications detected
$ # flip one bit in the sealed auth.log blob, then:
$ agentdfir verify case.adfir
Depth:              full (every stored blob re-hashed)
Rounds:             1
Files checked:      6
Artifacts OK:       2 (not acquired: 0)
Collection records: 4 (hash chain)
Custody records:    3 (hash chain)
Signature:          VALID (ed25519, key 46bbb5a893526cce…)
Analysis overlay:   consistent (detections/analysis-manifest.json, normalized/lineage.json; derived data, outside the seal)
Result:             FAILED — 2 problem(s):
  - raw/ba897639bacd8ec1bf66220446ac130702530c505c4f217d9dd03a68c6dad482: hash mismatch (evidence modified)
  - external/web-01-auth/auth.log: content-address mismatch
exit 1
```

## What to read in the output

- Both files are sealed as `external_log` artifacts of round 1; `collect` records the source name, original path, acquisition time, size, SHA-256 and detected format of each.
- The transcript-free rules ran over the four sealed records; none of them matched these two benign lines, so the only finding is the alert.
- The alert becomes one `EXTERNAL_ALERT` finding. Its evidence is the alert line in the case (`<artifact_id>:1`). It names the sealed line it fired on and says no AgentDFIR finding cites that line, so it stays the other engine's claim (`proof_grade: external_unverified`, `external.alert_sha256` in `--json` output). Had a rule matched that line, the alert would name that finding as the one it is a lead for, and that finding would name the alert back.
- The support export redacted the email address in the sealed `auth.log` copy and is itself a verifiable package. The original case is unchanged.
- After one bit of the sealed `auth.log` blob was flipped, `verify` fails and names the artifact.
