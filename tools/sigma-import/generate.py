#!/usr/bin/env python3
"""Convert a pinned ThreatDefence agentic-attack-detections checkout into
AgentDFIR content.

    python3 tools/sigma-import/generate.py --upstream <td checkout> [--repo .]

Writes, deterministically (same inputs, same bytes):
  rules/threatdefence-sigma.json            fields rule pack (Sigma subset)
  rules/threatdefence-network.json          TD_SURI_<sid> rules over imported Suricata alerts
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
import hashlib
import io
import ipaddress
import itertools
import json
import re
import re._parser as sre_parse
import subprocess
import sys
from importlib import metadata
from pathlib import Path

import yaml
from sigma.rule import SigmaRule

GENERATOR_VERSION = "6"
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
        if p.name in (PACK + ".json", YARA_PACK + ".json", SURI_PACK + ".json"):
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
}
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
    text = "".join(out)
    if any(ord(ch) >= 0x80 for ch in text):
        raise Unsupported("content: byte >= 0x80")
    return text


def re_lit(s):
    """RE2 (and Python) escape of a literal."""
    out = []
    for ch in s:
        if ch.isalnum() or ch in " _-/:,=@'\"%&<>!#~`;":
            out.append(ch)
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


def native_rule(head, o, sid, tier1):
    """TD_SURI_<sid>_NATIVE for one signature, or Unsupported naming the
    first keyword outside the subset. Returns (rule, superset)."""
    proto = head[1]
    if proto not in NATIVE_PROTOS:
        raise Unsupported(f"protocol {proto}")
    if len(head) != 7 or head[4] != "->":
        raise Unsupported(f"header direction {' '.join(head[4:5])}")
    to_client, bufs, order, buf, transforms, superset = None, {}, [], None, {}, False
    for k, v in o:
        if k in NATIVE_IGNORED:
            continue
        if k == "flow":
            for f in (x.strip() for x in v.split(",")):
                if f in ("to_server", "from_client"):
                    to_client = False
                elif f in ("to_client", "from_server"):
                    to_client = True
                elif f != "established":
                    raise Unsupported(f"flow:{f}")
        elif k in NATIVE_BUFFERS:
            buf = k
            if k not in bufs:
                bufs[k] = []
                order.append(k)
        elif k in ("http.request_body", "http.response_body"):
            raise Unsupported(f"{k} (body buffer, PR 4d-3)")
        elif k == "content":
            if buf is None:
                raise Unsupported("content without a sticky buffer (payload, PR 4d-3)")
            neg = v.startswith("!")
            bufs[buf].append({"t": "content", "neg": neg, "lit": suri_content(v[1:] if neg else v)})
        elif k in ("nocase", "startswith", "endswith", "depth", "offset", "distance", "within"):
            last = bufs[buf][-1] if buf and bufs[buf] else None
            if last is None or last["t"] != "content":
                raise Unsupported(f"{k} without a content")
            if k in ("nocase", "startswith", "endswith"):
                last[k] = True
            elif not re.fullmatch(r"\d{1,4}", v):
                raise Unsupported(f"{k}:{v}")
            else:
                last[k] = int(v)
        elif k == "pcre":
            neg, body, rel, uri, sup, fl = pcre_parts(v, sid)
            superset = superset or sup
            b = "http.uri" if uri else buf
            if b is None:
                raise Unsupported("pcre without a sticky buffer (payload, PR 4d-3)")
            if uri and b not in bufs:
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
        else:
            raise Unsupported(k + (":" + v.split(",")[0] if k in ("flowbits", "threshold", "xbits") else ""))
    if proto != "ip" and not order:
        raise Unsupported("no sticky buffer (tcp header or payload, PR 4d-3)")
    conds, negs = [], []
    src, sport, dst, dport = head[2], head[3], head[5], head[6]
    if to_client:  # the record's src_ip is the client, which this packet goes to
        src, sport, dst, dport = dst, dport, src, sport
    for spec, field in ((src, "src_ip"), (sport, "src_port"), (dst, "dest_ip"), (dport, "dest_port")):
        native_nets(spec, field, conds, negs)
    for b in order:
        req, resp = NATIVE_BUFFERS[b]
        if req and resp:
            if to_client is None:
                raise Unsupported(f"{b} without flow direction")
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
    uniq = []
    if not conds:
        raise Unsupported("nothing to match")
    for c in conds:
        if c not in uniq and not (c["values"] == [""] and any(o["field"] == c["field"] and o["values"] != [""] for o in conds)):
            uniq.append(c)
    sels = {"match": [uniq]}
    for n, c in enumerate(negs, 1):
        sels[f"not_{n}"] = [[c]]
    cond = " and ".join(["match"] + [f"not not_{n}" for n in range(1, len(negs) + 1)])
    r = dict(tier1)
    r.update(
        id=tier1["id"] + "_NATIVE",
        description=(f"AgentDFIR evaluates the vendored ThreatDefence Suricata signature sid {sid} itself over Suricata EVE and pcap records "
                     f"(the {', '.join(order) or 'address'} keywords as record fields)."
                     + (" The signature's PCRE uses a backreference, which RE2 cannot run: this port repeats the captured pattern and is a superset." if superset else "")),
        false_positive_notes="The same traffic Suricata would alert on, read from the fields AgentDFIR holds; $HOME_NET and $HTTP_SERVERS are --home-net (default RFC 1918). EVE http records carry headers only with dump-all-headers.",
        match={"type": "fields", "logsource": {"product": "suricata", "category": "network"}, "selections": sels, "condition": cond})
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


def pick_addr(field, conds, negs, cands):
    for a in cands:
        raw = {field: [a]}
        if all(cond_holds(c, raw) for c in conds) and not any(cond_holds(c, raw) for c in negs):
            return a
    raise Unsupported(f"fixture: no {field}")


def native_fixtures(r, proto):
    """(positive, negative) EVE events for one native rule."""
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
        if rule_holds(r, eve_raw(fix_doc(proto, fv, "x"))):
            break
    else:
        raise Unsupported("fixture: no positive event")
    pos = fix_doc(proto, fv, r["id"] + ":match")
    # Negative: one character of one matched value changed.
    for f in [c["field"] for c in conds if c["values"] != [""]] + ["src_ip", "dest_ip"]:
        v = fv[f]
        if f.endswith("_ip"):
            tries = [a for a in FIX_ADDRS if a != v]
        elif f.endswith("_port"):
            tries = [p for p in ("80", "50000", "1") if p != v]
        else:
            tries = [v[:i] + rep + v[i + 1:] for i in range(len(v)) for rep in "#Q0" if v[i] != rep and " " <= v[i] <= "~"]
        for nv in tries:
            alt = dict(fv, **{f: nv})
            if not rule_holds(r, eve_raw(fix_doc(proto, alt, "x"))):
                return pos, fix_doc(proto, alt, r["id"] + ":nomatch")
    raise Unsupported("fixture: no negative event")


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
    unsupported, superset, pcre_seen = {}, [], set()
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
                nr, sup = native_rule(head, o, sid, r)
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
            "attribution": dict(attribution, notice="Rules naming ThreatDefence Suricata signatures (vendored unchanged in rules/upstream/suricata/) under the MIT License. See THIRD_PARTY_NOTICES."),
            "rules": rules}
    by_kw = {}
    for why in unsupported.values():
        by_kw[why] = by_kw.get(why, 0) + 1
    counts = {"files": len(files), "sids": len(sids), "rules": len(rules) - len(natives), "noalert": noalert,
              "native": {"rules": len(natives), "unsupported": len(unsupported), "superset_sids": sorted(superset, key=int),
                         "unsupported_by_reason": dict(sorted(by_kw.items()))}}
    fixture_lines = b"".join(dump_line(e) for e in fixtures)
    return pack, vendored, items, counts, fixture_lines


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
        NATIVE_FIXTURES: suri_fixtures,
    }
    # The pcaps and captures.jsonl are vendored unchanged as test data under
    # internal/endpoint/testdata/ (pcap reader, JA4 vectors).
    vendored = {p for p in tracked if p.endswith(".pcap")} | {"lab/tls-fingerprints/captures.jsonl"}
    consumed = sorted({it["path"] for it in sig} | {"LICENSE", "iocs/indicators.csv", "exposure/consoles.csv"}
                      | {f"tests/sigma/fixtures/{s}.jsonl" for s in fixtures} | set(yara_ids) | set(suri_items) | vendored)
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
