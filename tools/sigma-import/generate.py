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
import json
import re
import subprocess
import sys
from importlib import metadata
from pathlib import Path

import yaml
from sigma.rule import SigmaRule

GENERATOR_VERSION = "5"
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
    """Vendored files, the network pack, inventory items and counts."""
    files = sorted(p for p in tracked if SURI_GLOB.match(p))
    vendored, rules, items, sids, noalert = {}, [], {}, set(), 0
    for rel in files:
        data = (td / rel).read_bytes()
        vendored[SURI_DIR + rel] = data
        file_rules, file_noalert = [], 0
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
            if r is None:
                file_noalert += 1
                continue
            file_rules.append(r["id"])
            rules.append(r)
        noalert += file_noalert
        reason = f"vendored to {SURI_DIR}{rel}; each alerting sid names an imported Suricata EVE alert (TD_SURI_<sid>), which needs Suricata running this file"
        if file_noalert:
            reason += f"; {file_noalert} noalert sid(s) only set a flow bit and get no rule"
        items[rel] = {"path": rel, "blob": blobs[rel], "class": classify(rel)[0], "kind": "suricata",
                      "disposition": "partial", "reason": reason, "rule_ids": sorted(file_rules)}
    rules.sort(key=lambda r: int(r["id"][len("TD_SURI_"):]))
    pack = {"pack": SURI_PACK, "version": version,
            "attribution": dict(attribution, notice="Rules naming ThreatDefence Suricata signatures (vendored unchanged in rules/upstream/suricata/) under the MIT License. See THIRD_PARTY_NOTICES."),
            "rules": rules}
    counts = {"files": len(files), "sids": len(sids), "rules": len(rules), "noalert": noalert}
    return pack, vendored, items, counts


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
    suri_pack, suri_files, suri_items, suri_counts = convert_suricata(td, tracked, blobs, commit, valid_attack, version, pack["attribution"])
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
    print(f"suricata: {suri_counts['files']} files, {suri_counts['sids']} sids, {suri_counts['rules']} rules, {suri_counts['noalert']} noalert")


if __name__ == "__main__":
    main()
