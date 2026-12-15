"""Determinism check for generate.py.

    TD_UPSTREAM=<pinned ThreatDefence checkout> python3 tools/sigma-import/test_generate.py -v

Runs the generator twice into two scratch copies of the inputs it reads and
requires byte-identical outputs, equal to the files committed in rules/.
"""
import hashlib
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
INPUTS = ["rules/starter-pack.json", "rules/community-pack.json", "internal/catalog/catalog.go",
          "internal/mitre/data/attack-enterprise.json"]
OUTPUTS = ["rules/threatdefence-sigma.json", "rules/threatdefence-yara.json", "rules/threatdefence-network.json",
           "rules/upstream/threatdefence-iocs.json", "rules/upstream/inventory.json", "rules/upstream/threatdefence.lock.json",
           "testdata/upstream/threatdefence/network/native-eve.jsonl", "testdata/upstream/threatdefence/network/extra.jsonl",
           "rules/upstream/ja4-labels.json", "testdata/upstream/threatdefence/network/native-pcap.jsonl",
           "testdata/upstream/threatdefence/network/ports-pcap.jsonl",
           "rules/threatdefence-host.json", "testdata/upstream/threatdefence/host/fixtures.jsonl"]


def outputs(root):
    """OUTPUTS plus the vendored .yar and Suricata .rules files."""
    return OUTPUTS + sorted(p.relative_to(root).as_posix() for p in (root / "rules/upstream/yara").glob("*.yar")) \
        + sorted(p.relative_to(root).as_posix() for p in (root / "rules/upstream/suricata").rglob("*.rules"))


def run_once(td, root):
    for rel in INPUTS:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, root / rel)
    subprocess.run([sys.executable, "-I", str(HERE / "generate.py"), "--upstream", td, "--repo", str(root)],
                   check=True, capture_output=True)
    return {rel: hashlib.sha256((root / rel).read_bytes()).hexdigest() for rel in outputs(root)}


@unittest.skipUnless(os.environ.get("TD_UPSTREAM"), "set TD_UPSTREAM to a pinned ThreatDefence checkout")
class Deterministic(unittest.TestCase):
    def test_two_runs_identical_and_committed(self):
        td = os.environ["TD_UPSTREAM"]
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            first, second = run_once(td, Path(a)), run_once(td, Path(b))
        self.assertEqual(first, second)
        committed = {rel: hashlib.sha256((REPO / rel).read_bytes()).hexdigest() for rel in outputs(REPO)}
        self.assertEqual(first, committed, "committed outputs are stale: rerun generate.py")
        for rel, sha in sorted(first.items()):
            if not rel.endswith((".rules", ".yar")):
                print(sha, rel)
        print(len(first) - len(OUTPUTS), "vendored .yar and .rules files identical")


class ConvertDetection(unittest.TestCase):
    def test_v6_modifiers_and_booleans(self):
        sys.path.insert(0, str(HERE))
        import generate
        sels, cond = generate.convert_detection({
            "sel": {"a|re|i": "x", "b|cidr": ["10.0.0.0/8"], "c": True, "d": [False, True], "e|fieldref": "f",
                    "g|contains|cased": "Y", "h|cidr|expand": "%home_net%"},
            "condition": "sel"})
        self.assertEqual(cond, "sel")
        self.assertEqual(sels["sel"], [[
            {"field": "a", "mods": ["re", "i"], "values": ["x"]},
            {"field": "b", "mods": ["cidr"], "values": ["10.0.0.0/8"]},
            {"field": "c", "values": ["true"]},
            {"field": "d", "values": ["false", "true"]},
            {"field": "e", "mods": ["fieldref"], "values": ["f"]},
            {"field": "g", "mods": ["contains", "cased"], "values": ["Y"]},
            {"field": "h", "mods": ["cidr", "expand"], "values": ["%home_net%"]}]])
        for bad in ({"x|contains": True}, {"x": [True, "y"]}, {"x|base64": "y"},
                    # combinations internal/rulepack/fields.go compileCond rejects
                    {"x|fieldref|contains": "y"}, {"x|re|expand": "%home_net%"}, {"x|i": "y"},
                    {"x|re|cased": "y"}, {"x|cidr|contains": "10.0.0.0/8"}, {"x|cidr": "host.example"},
                    {"x|expand": "%nosuch%"}, {"x|fieldref|expand": "y"}):
            with self.assertRaises(generate.Unsupported):
                generate.convert_detection({"sel": bad, "condition": "sel"})


class IOCOverrides(unittest.TestCase):
    def test_overrides_kinds_and_fields(self):
        sys.path.insert(0, str(HERE))
        import generate
        hdr = "type,value,confidence,context,actor,source,source_url,reported,review_by,framework\n"
        rows = ["domain,strix.gateway.scarf.sh,high,telemetry,,,,,,strix",
                "string,NSUpdate,medium,task name,,,,,,neurosploit",
                "url,https://logs.aliasrobotics.com/upload,high,telemetry,,,,,,cai",
                "string,cfg*.txt,medium,glob,,,https://example.test/antifox,,,artex",
                "ipv4,92.255.57.0/24,medium,range,,,,,,artex",
                "string,{{1337*73}},low,literal probe,,,,,,burp",
                "string,NSUpdate-keep-me,high,not overridden,,,,,,neurosploit",
                "port,8787,high,console port,,,,,,artex",
                "user_agent,cyber,high,exact UA,,,,,,cyber-harness",
                "string,art18-,medium,comment prefix,,,,,,artex",
                "md5,D726A8B4886C636F76CA6D30EF6A6FF4,high,beacon,,,,,,cyberstrikeai",
                "favicon_mmh3,-576220750,high,console icon,,,,,,artex",
                "string,ZQ,low,table prefix,,,,,,cairn",
                "string,qq,low,unreviewed short string,,,,,,x"]
        with tempfile.TemporaryDirectory() as d:
            td = Path(d)
            for rel, body in {"iocs/indicators.csv": hdr + "\n".join(rows) + "\n",
                              "exposure/consoles.csv": "address,port\n", "feeds/ipv4.txt": ""}.items():
                (td / rel).parent.mkdir(parents=True, exist_ok=True)
                (td / rel).write_text(body, encoding="utf-8")
            pack, counts = generate.convert_iocs(td, "v", "2026-01-01")
        got = {i["value"]: (i["kind"], i["confidence"], tuple(i.get("fields", ())))
               for inc in pack["incidents"] for i in inc["indicators"]}
        self.assertEqual(got, {
            "strix.gateway.scarf.sh": ("domain", "low", ()), "NSUpdate": ("string", "low", ()),
            "https://logs.aliasrobotics.com/upload": ("url", "low", ()),
            "cfg*.txt": ("glob", "medium", ()), "92.255.57.0/24": ("cidr", "medium", ()),
            "{{1337*73}}": ("string", "low", ()), "NSUpdate-keep-me": ("string", "high", ()),
            "8787": ("port", "low", ()),
            "cyber": ("field", "high", ("c-useragent", "cs-user-agent", "userAgent")),
            "art18-": ("field", "medium", ("cmdline",)),
            "D726A8B4886C636F76CA6D30EF6A6FF4": ("md5", "high", ()),
            "-576220750": ("favicon_mmh3", "high", ())})
        self.assertEqual(counts["converted"], 12)
        self.assertEqual(counts["reviewed_overrides"]["lowered"], 3)
        self.assertEqual(counts["not_converted"], {"string (reviewed: no record field carries it)": 1,
                                                   "string (too short to match safely)": 1})
        self.assertEqual([x["value"] for x in counts["reviewed_overrides"]["no_record_field"]], ["ZQ"])
        json.dumps(counts)  # inventory must stay serialisable


class YaraRules(unittest.TestCase):
    def test_names_and_meta_only_from_real_rules(self):
        sys.path.insert(0, str(HERE))
        import generate
        src = r"""/* rule Commented_Out { condition: true } */
rule A_One // rule Not_A_Rule
{
    meta:
        description = "says \"hi\" { not a brace"
        confidence = "high"
        score = 80
    strings:
        $re = /https?:\/\/x\/\/y/ ascii
        $hex = { 7B 7D }
        $s = "rule Fake {" ascii
    condition:
        filesize < 1MB and ($re or $hex or $s)
}
rule B_Two { condition: true }
"""
        self.assertEqual(generate.yara_rules("t.yar", src),
                         [("A_One", {"description": 'says "hi" { not a brace', "confidence": "high", "score": "80"}),
                          ("B_Two", {})])
        for bad in ('import "pe"\nrule X { condition: true }', "private rule X { condition: true }",
                    "rule X : tag { condition: true }", 'rule X { meta: d = "a\\x01" condition: true }'):
            with self.assertRaises(SystemExit):
                generate.yara_rules("t.yar", bad)


class SuricataTier1(unittest.TestCase):
    def test_parse_noalert_and_escapes(self):
        sys.path.insert(0, str(HERE))
        import generate
        valid = {"T1071.001", "T1595.002"}
        line = (r'alert http any any -> any any (msg:"TD a \"quoted\" \; title"; http.uri; content:"/a|3b|b\;c"; '
                r'reference:url,example.test/x; classtype:attempted-recon; sid:3800001; rev:2; '
                r'metadata:created_at 2026_12_04, confidence High, mitre_technique_id T9999, mitre_technique_id T1071.001;)')
        head, o = generate.suri_options(line)
        self.assertEqual(head[0], "alert")
        sid, r = generate.suri_rule(o, "behaviors/suricata/x.rules", "c0ffee", "b10b", valid)
        self.assertEqual((sid, r["id"], r["title"]), ("3800001", "TD_SURI_3800001", 'TD a "quoted" ; title'))
        # attempted-recon is priority 2 (MEDIUM); confidence High raises it.
        self.assertEqual((r["severity"], r["confidence"], r["mitre_attack"]), ("HIGH", "high", "T1071.001"))
        self.assertIn("https://example.test/x", r["references"])
        self.assertEqual(r["match"]["selections"]["selection"][0][0], {"field": "alert.signature_id", "mods": ["num"], "values": ["3800001"]})
        _, o = generate.suri_options(line.replace("rev:2;", "rev:2; flowbits:set,x; noalert;"))
        self.assertEqual(generate.suri_rule(o, "x", "c", "b", valid), ("3800001", None))
        for bad in (line.replace("sid:3800001", "sid:abc"), line.replace("attempted-recon", "made-up"),
                    line.replace("confidence High", "confidence Sure"), line.replace(";)", ")"),
                    line.replace("reference:url,", "reference:cve,")):
            with self.assertRaises(ValueError):
                generate.suri_rule(generate.suri_options(bad)[1], "x", "c", "b", valid)


# Sids of the ledger units PR 4d-2 closes natively (td-audit-data/ledger.tsv,
# rows whose pr column names 4d-2, rule_ids TD_SURI_<sid>_NATIVE).
LEDGER_4D2 = set("""
3800001 3800003 3800004 3800006 3800009 3800020 3800021 3800026 3800031 3800032 3800033 3800042
3800066 3800067 3800071 3800073 3800079 3800080 3800084 3800510 3800511 3801003 3801004 3801043
3801112 3802001 3802002 3803010 3803011 3804006 3805020 3806002 3806003 3809001 3810004 3811321
3811322 3811323 3811801 3811802 3811804 3812701 3812703 3813107 3813129 3813181 3813183 3813184
3813189 3813192 3813193 3813194 3813242 3813268 3813301 3813302 3813303 3813304 3813367 3813446
3813480 3813481 3813482 3813483 3813484 3813485 3813486 3813487 3813488 3813489 3813490 3813491
3813492 3813493 3813494 3813495 3813496 3813497 3813498 3813499 3813500 3813501 3813502 3813503
3813504 3813505 3813506 3813507 3813508 3813509 3813510 3813511 3813512 3813513 3813514 3813515
3813516 3813517 3815011 3816020 3817008 3817009 3817025 3817321 3817361 3817363 3817365 3817366
3817404 3817408 3817411 3817412 3817413 3817418 3817503 3817614 3817615 3817618 3817902 3818005
3818006 3818007 3818011 3818013 3818021 3818023 3818102 3818105 3818117 3818122 3818305 3818308
3818311 3818414 3818704 3818711 3818713 3818715 3818801 3818802 3819106 3819215 3819309 3819317
3819319 3819320 3819401 3819411 3819416 3819506 3819513 3819520 3819606 3819711 3819716 3819717
3819718 3819719 3819720 3819723 3819801 3819803 3819911 3819931 3819932""".split())


# The _NATIVE sids of the ledger's PR 4d-3 rows (body and payload buffers).
# 3801088 (xbits across connections) and 3801134 (flowbits with a threshold
# across transactions) need correlation rules and stay Tier 1 only.
LEDGER_4D3 = set("""
3800040 3800041 3800043 3800081 3800082 3800083 3800085 3800086 3800088 3800089 3801001 3801002 
3801005 3801006 3801007 3801020 3801021 3801032 3801044 3801045 3801061 3801062 3801063 3801065 
3801067 3801069 3801088 3801134 3802010 3802011 3802020 3802021 3803012 3804003 3804004 3804014 
3805010 3805021 3806001 3806004 3806011 3806013 3807001 3807002 3808002 3808003 3808008 3808009 
3808010 3809002 3809004 3809007 3809008 3809009 3810002 3810005 3810006 3810007 3810009 3810010 
3810011 3811001 3811002 3811310 3811312 3811313 3811324 3811803 3812501 3812502 3812503 3812504 
3812505 3812603 3812604 3812605 3812702 3812802 3812803 3812804 3812904 3812905 3812906 3812908 
3812911 3812912 3812913 3813002 3813010 3813104 3813105 3813106 3813121 3813122 3813123 3813124 
3813125 3813126 3813127 3813128 3813163 3813164 3813182 3813186 3813202 3813203 3813204 3813205 
3813206 3813223 3813243 3813244 3813245 3813261 3813262 3813263 3813264 3813265 3813266 3813267 
3813282 3813284 3813310 3813311 3813322 3813323 3813342 3813366 3813373 3813374 3813422 3813423 
3813424 3813441 3813442 3813443 3813444 3813445 3814001 3814002 3814003 3814004 3814005 3814006 
3814020 3814021 3815012 3815013 3815015 3816004 3816030 3816031 3817007 3817011 3817020 3817021 
3817022 3817023 3817024 3817101 3817102 3817103 3817105 3817205 3817206 3817212 3817215 3817216 
3817217 3817218 3817221 3817222 3817322 3817323 3817324 3817341 3817342 3817343 3817344 3817362 
3817364 3817367 3817368 3817405 3817409 3817410 3817414 3817415 3817416 3817417 3817510 3817511 
3817513 3817514 3817515 3817516 3817517 3817606 3817607 3817610 3817611 3817613 3817701 3817702 
3817703 3817704 3817705 3817706 3817707 3817708 3817910 3817911 3817912 3817913 3817914 3817915 
3818009 3818010 3818018 3818019 3818020 3818022 3818024 3818101 3818103 3818104 3818106 3818107 
3818108 3818109 3818113 3818114 3818115 3818116 3818201 3818210 3818211 3818212 3818213 3818214 
3818215 3818301 3818302 3818303 3818304 3818310 3818312 3818314 3818404 3818405 3818406 3818407 
3818408 3818410 3818411 3818412 3818413 3818510 3818511 3818512 3818513 3818514 3818515 3818516 
3818517 3818601 3818602 3818603 3818604 3818605 3818607 3818608 3818702 3818706 3818709 3818712 
3818716 3818717 3818810 3818811 3818812 3818813 3818814 3818815 3818816 3818903 3818904 3818905 
3819010 3819011 3819014 3819015 3819101 3819102 3819103 3819104 3819105 3819107 3819108 3819109 
3819201 3819202 3819203 3819204 3819205 3819206 3819207 3819208 3819209 3819210 3819211 3819214 
3819216 3819217 3819218 3819219 3819220 3819221 3819225 3819226 3819301 3819302 3819303 3819304 
3819305 3819306 3819307 3819308 3819310 3819311 3819312 3819313 3819314 3819316 3819318 3819322 
3819410 3819413 3819414 3819415 3819504 3819505 3819507 3819508 3819509 3819510 3819511 3819512 
3819517 3819518 3819519 3819603 3819604 3819610 3819611 3819709 3819710 3819714 3819715 3819721 
3819722 3819802 3819805 3819808 3819809 3819905 3819907 3819908 3819909 3819912 3819917""".split()) - {"3801088", "3801134"}


def gen():
    sys.path.insert(0, str(HERE))
    import generate
    return generate


def native(line):
    g = gen()
    head, o = g.suri_options(line)
    sid, t1 = g.suri_rule(o, "x", "c", "b", set())
    return g.native_rule(head, o, sid, t1, {})[0]


def conds(r):
    return {c["field"]: c for c in r["match"]["selections"]["match"][0]}


HDR = 'alert http any any -> any any (msg:"m"; flow:established,to_server; {} classtype:misc-activity; sid:3800001; rev:1; metadata:confidence Low;)'


class SuricataNative(unittest.TestCase):
    def test_suricata_translation_covers_ledger(self):
        inv = json.loads((REPO / "rules/upstream/inventory.json").read_text())
        unsup = {sid: why for it in inv["items"] for sid, why in it.get("native_unsupported", {}).items()}
        self.assertEqual({s: unsup[s] for s in LEDGER_4D2 | LEDGER_4D3 if s in unsup}, {})
        rules = {r["id"]: r for r in json.loads((REPO / "rules/threatdefence-network.json").read_text())["rules"]}
        self.assertEqual(sorted(s for s in LEDGER_4D2 | LEDGER_4D3 if f"TD_SURI_{s}_NATIVE" not in rules), [])
        # Every sid without a native rule names the keyword that stopped it.
        self.assertEqual(sorted(unsup.values()), ["flags", "flags", "flow:not_established", "flowbits:unset", "xbits:isset"])

    def test_suricata_distance_within_to_regex(self):
        g = gen()
        r = native(HDR.format('http.header; content:"X-Note|3a 20|v"; nocase; content:"<e>|0d 0a|"; distance:8; within:5;'))
        pat = conds(r)["http.header"]["values"][0]
        self.assertEqual(pat, r"(?i:X-Note: v)[\s\S]{8,8}<e>\x0d\x0a")
        # B must start at least distance bytes after A and end within
        # distance+within bytes of it (Suricata adds distance to within).
        hit = lambda s: re.search(g.py_re(pat), s) is not None
        self.assertTrue(hit("x-note: v12345678<e>\r\n"))
        self.assertFalse(hit("X-Note: v1234567<e>\r\n"))
        self.assertFalse(hit("X-Note: v123456789<e>\r\n"))
        r = native(HDR.format('http.uri; content:"7919191"; content:"6841"; distance:0; within:16;'))
        pat = conds(r)["http.uri"]["values"][0]
        self.assertEqual(pat, r"7919191[\s\S]{0,12}6841")
        r = native(HDR.format('http.header; content:"Authorization|3a| "; nocase; content:"eyJ"; distance:0;'))
        self.assertEqual(conds(r)["http.header"]["values"][0], r"(?i:Authorization: )[\s\S]*eyJ")
        # pcre /R joins the preceding content; a leading ^ anchors at its end.
        r = native(HDR.format('http.uri; content:"/a/"; pcre:"/^[0-9]+$/R";'))
        self.assertEqual(conds(r)["http.uri"]["values"][0], r"/a/(?:[0-9]+(?:\n?\z))")
        r = native(HDR.format('http.uri; content:"/a/"; depth:9;'))
        self.assertEqual(conds(r)["http.uri"]["values"][0], r"\A[\s\S]{0,6}/a/")
        # depth counts from offset (detect-depth.c): the content ends by offset+depth.
        r = native(HDR.format('http.uri; content:"/a/"; offset:2; depth:4;'))
        pat = conds(r)["http.uri"]["values"][0]
        self.assertEqual(pat, r"\A[\s\S]{2,3}/a/")
        hit = lambda v: re.search(gen().py_re(pat), v) is not None
        self.assertEqual([hit("xx/a/"), hit("xxx/a/"), hit("x/a/"), hit("xxxx/a/")], [True, True, False, False])

    def test_buffers_and_header(self):
        r = native(HDR.format('http.host; content:"evil.test"; http.user_agent; content:"ua/"; startswith; content:"x"; endswith; bsize:11;'))
        c = conds(r)
        self.assertEqual(c["http.hostname"]["mods"], ["contains"])  # the host buffer is lowercased
        ua = [x for x in r["match"]["selections"]["match"][0] if x["field"] == "http.http_user_agent"]
        self.assertEqual([x["values"][0] for x in ua], ["ua/", "x", r"\A[\s\S]{11,11}\z"])
        r = native(HDR.replace("to_server", "to_client").format('http.header; content:"realm"; http.cookie; content:!"a=1";'))
        s = r["match"]["selections"]
        self.assertIn("http.response_header", conds(r))
        self.assertEqual(s["not_1"], [[{"field": "http.response_cookie", "mods": ["contains", "cased"], "values": ["a=1"]}]])
        self.assertEqual(r["match"]["condition"], "match and not not_1")
        r = native('alert http $HOME_NET any -> [$EXTERNAL_NET,!169.254.169.254] 8000:8001 (msg:"m"; flow:to_server; http.uri; content:"/x"; classtype:misc-activity; sid:3800002; rev:1; metadata:confidence Low;)'
                   .replace("8000:8001", "[8000:8001]"))
        c = conds(r)
        self.assertEqual(c["src_ip"], {"field": "src_ip", "mods": ["cidr", "expand"], "values": ["%home_net%"]})
        self.assertEqual(c["dest_port"]["values"], ["8000", "8001"])
        self.assertEqual(sorted(x[0]["values"][0] for k, v in r["match"]["selections"].items() if k != "match" for x in v), ["%home_net%", "169.254.169.254"])
        with self.assertRaises(gen().Unsupported):
            native(HDR.format('http.host; content:"Evil";'))
        with self.assertRaisesRegex(gen().Unsupported, "response buffer"):
            native(HDR.format('http.stat_code; content:"200";'))  # to_server: Suricata never inspects it

    def test_body_and_payload_buffers(self):
        """Bodies, payloads and segment sizes route to pcap records only."""
        r = native(HDR.format('http.method; content:"POST"; http.request_body; content:"|22|jsonrpc|22|";'))
        self.assertEqual(r["match"]["logsource"], {"product": "pcap", "category": "network"})
        self.assertEqual(r["match"]["selections"]["match"][0][0], {"field": "http.http_request_body", "mods": ["contains", "cased"], "values": ['"jsonrpc"']})
        r = native(HDR.replace("to_server", "to_client").format('http.response_body; content:"<title>|e8 a1 8d e8 bf b9|";'))
        self.assertEqual(conds(r)["http.http_response_body"]["values"], ["<title>衍迹"])  # UTF-8 text, kept by pcap's printable body
        self.assertEqual(native(HDR.format('http.uri; content:"/x";'))["match"]["logsource"]["product"], "suricata")
        for opts, why in (('http.response_body; content:"a|00|b";', "control byte"), ('http.response_body; content:"|ff|";', "not UTF-8"),
                          ('http.response_body; content:"|c3 a9|"; nocase;', "nocase on non-ASCII"), ('http.uri; content:"|c3 a9|";', "byte >= 0x80"),
                          ('http.response_body; pcre:"/a\\x01/";', "control byte")):
            with self.assertRaisesRegex(gen().Unsupported, why, msg=opts):
                native(HDR.format(opts))
        tcp = 'alert tcp any any -> any 445 (msg:"m"; flow:established,{}; {} classtype:misc-activity; sid:3800004; rev:1; metadata:confidence Low;)'
        r = native(tcp.format("to_server", 'dsize:4; content:"CSB1"; depth:4;'))
        self.assertEqual([(c["field"], c["values"]) for c in r["match"]["selections"]["match"][0]],
                         [("tcp.first_segment_len", ["4"]), ("tcp.payload", [r"\A[\s\S]{0,0}CSB1"]), ("dest_port", ["445"])])
        self.assertIn("tcp.toclient.payload", conds(native(tcp.format("to_client", 'content:"__X__";'))))
        with self.assertRaisesRegex(gen().Unsupported, "without flow direction"):
            native(tcp.format("established", 'content:"x";').replace("established,established", "established"))

    def test_flowbits_folded_into_the_transaction(self):
        """A tested bit is its one setter's request on the same record; two setters stop it."""
        g = gen()
        setter = 'alert http $EXTERNAL_NET any -> $HTTP_SERVERS any (msg:"m"; flow:established,to_server; http.uri; content:"/v1/models"; startswith; flowbits:set,b; noalert; classtype:misc-activity; sid:3800005; rev:1;)'
        tester = HDR.replace("to_server", "to_client").format('flowbits:isset,b; http.stat_code; content:"200"; http.response_body; content:"|22|data|22|";')
        head, o = g.suri_options(tester)
        sid, t1 = g.suri_rule(o, "x", "c", "b", set())
        sh, so = g.suri_options(setter)
        r, _ = g.native_rule(head, o, sid, t1, {"b": [(sh, so, "3800005")]})
        c = conds(r)
        self.assertEqual((c["http.uri"]["mods"], c["http.status"]["values"], c["http.http_response_body"]["values"]), (["startswith", "cased"], ["200"], ['"data"']))
        self.assertIn({"field": "dest_ip", "mods": ["cidr", "expand"], "values": ["%home_net%"]}, r["match"]["selections"]["match"][0])
        with self.assertRaisesRegex(g.Unsupported, "2 setters"):
            g.native_rule(head, o, sid, t1, {"b": [(sh, so, "1"), (sh, so, "2")]})

    def test_dotprefix(self):
        g = gen()
        r = native('alert dns any any -> any any (msg:"m"; dns.query; dotprefix; content:".b8t.shop"; nocase; endswith; classtype:misc-activity; sid:3800003; rev:1; metadata:confidence Low;)')
        pat = g.py_re(conds(r)["dns.query"]["values"][0])
        for name, want in (("b8t.shop", True), ("x.B8T.shop", True), ("xb8t.shop", False), ("b8t.shop.au", False)):
            self.assertEqual(re.search(pat, name) is not None, want, name)
        r = native('alert dns any any -> any any (msg:"m"; dns.query; dotprefix; content:".microsoft.com"; classtype:misc-activity; sid:3800003; rev:1; metadata:confidence Low;)')
        pat = g.py_re(conds(r)["dns.query"]["values"][0])
        for name, want in (("microsoft.com", True), ("maps.microsoft.com.au", True), ("xmicrosoft.com", False)):
            self.assertEqual(re.search(pat, name) is not None, want, name)

    def test_pcre_to_re2(self):
        g = gen()
        self.assertEqual(g.pcre_to_re2(r"a\sb\S[\s-]$", False), r"a[\t\n\v\f\r ]b[^\t\n\v\f\r ][\t\n\v\f\r -](?:\n?\z)")
        self.assertEqual(g.pcre_to_re2(r"(?:x$|y)", False), r"(?:x(?:\n?\z)|y)")
        self.assertEqual(g.pcre_to_re2(r"x$", True), "x$")
        for bad in (r"a$b", r"a++", r"(?>a)", r"\h", r"[[:alpha:]]", r"\xff", r"a{,3}" + "\\Z"):
            with self.assertRaises(g.Unsupported, msg=bad):
                g.pcre_to_re2(bad, False)
        # PCRE $ also matches before a final newline; the port keeps that.
        self.assertIsNotNone(re.search(g.py_re(g.pcre_to_re2("ab$", False)), "ab\n"))
        self.assertIsNone(re.search(g.py_re(g.pcre_to_re2("ab$", False)), "ab\nc"))

    def test_pcre_only_constructs_listed(self):
        g = gen()
        self.assertEqual(set(g.PCRE_ONLY), {"3817209", "3817210", "3801044", "3801045", "3817409", "3817410", "3817411", "3801122", "3801123"})
        self.assertEqual(sum(len(v) for v in g.PCRE_ONLY.values()), 10)  # 10 pcre options in 9 sids (plan "Exactness")
        for sid, entries in g.PCRE_ONLY.items():
            for orig, port, kind in entries:
                self.assertTrue(g.pcre_only(orig), sid)
                self.assertFalse(g.pcre_only(port), sid)
                g.pcre_to_re2(port, False)  # RE2-expressible

    def test_pcre_only_exact_rewrites(self):
        """Python's re runs the original lookarounds; over every string from
        the patterns' own alphabet the rewrite agrees with the original."""
        g = gen()
        same = lambda a, b, s, f=0: (re.search(a, s, f) is None) == (re.search(b, s, f) is None)
        orig, port, _ = g.PCRE_ONLY["3817209"][0]
        for n in range(0, 7):
            for tail in itertools.product("ai.x0A", repeat=n):
                s = "neurosploit" + "".join(tail)
                self.assertTrue(same(orig, port, s, re.I), s)
        for sid, prefix in (("3801044", ': "'), ("3801045", ': {"name": "'), ("3801045", ': {"_meta": {"a": 1}, "name": "')):
            for orig, port, _ in g.PCRE_ONLY[sid]:
                names = re.search(r"\(\?i:([^)]*)\)", orig).group(1).split("|")[:3]
                mids = ["".join(m) for n in range(4) for m in itertools.product('xA -"', repeat=n)]
                mids += [c * k for c in "x-" for k in (38, 39, 40, 41)] + [c * 39 + "-" for c in "xA"]
                for mid in mids:
                    for name in names + [names[0].upper()]:
                        for after in ("", "a", "A", "-", "\n", '"'):
                            s = prefix + mid + name + after
                            self.assertTrue(same(orig, port, s), (sid, s))

    def test_pcre_only_supersets(self):
        """A backreference port matches whatever the original matches, and
        more: the repeated value need not be equal."""
        g = gen()
        cases = {"3817411": ("?a=vgl0123abcd&b=vgl0123abcd", "?a=vgl0123abcd&b=vglffffffff"),
                 "3817409": ("=vgl0123abcd&b=vgl0123abcd", "=vgl0123abcd&b=vglffffffff"),
                 "3817410": ('"vgl0123abcd", "k": "vgl0123abcd"', '"vgl0123abcd", "k": "vglffffffff"'),
                 "3801122": ("' or 1=1", "' or 1=2")}
        for sid, (both, only_port) in cases.items():
            orig, port, kind = g.PCRE_ONLY[sid][0]
            self.assertEqual(kind, "superset")
            self.assertTrue(re.search(orig, both, re.I | re.S) and re.search(port, both, re.I | re.S), sid)
            self.assertTrue(re.search(port, only_port, re.I | re.S) and not re.search(orig, only_port, re.I | re.S), sid)


class NetworkExtra(unittest.TestCase):
    def test_extra_rules_cover_ledger(self):
        """The ledger's ZEEK-*, ZINTEL-*, DS-IPV4-* and JA-* rule ids for 4d-2 (td-audit-data/ledger.tsv)."""
        want = {"TD_ZEEK_B_BACKUP_SERVED", "TD_ZEEK_B_BACKUP_SWEEP", "TD_ZEEK_B_REALM", "TD_ZEEK_ARTEX_PROBEPATH", "TD_ZEEK_ARTEX_AUTH",
                "TD_ZEEK_HEX_TOOLAPI", "TD_ZEEK_LUAN_UA", "TD_ZEEK_LUAN_COOKIE", "TD_ZEEK_B_MODEL_API", "TD_ZEEK_B_WSUS_PORT",
                "TD_ZEEK_META_NOTICE", "TD_ZEEK_CSAI_CERT", "TD_ZINTEL_FRAMEWORKS_SOFTWARE_HIGH", "TD_ZINTEL_FRAMEWORKS_SOFTWARE_MEDIUM",
                "TD_ZINTEL_FRAMEWORKS_ADDR_HIGH", "TD_ZINTEL_FRAMEWORKS_ADDR_MEDIUM", "TD_ZINTEL_FRAMEWORKS_SUBNET_MEDIUM",
                "TD_DS_IPV4", "TD_DS_IPV4_CIDR", "TD_JA4_ARTEX_DOC"}
        rules = json.loads((REPO / "rules/threatdefence-network.json").read_text())["rules"]
        ids = {r["id"] for r in rules}
        self.assertEqual(sorted(want - ids), [])
        # Intel rows upstream rates low (all retired rows, stock browser UAs, exposed consoles)
        # are inventory context, never a rule value.
        inv = json.loads((REPO / "rules/upstream/inventory.json").read_text())
        ctx = {v: why for it in inv["items"] for v, why in it.get("context_only", {}).items()}
        chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
        for v in (chrome, "axios/1.8.4", "api.mail.tm"):
            self.assertIn(v, ctx)
        values = {x for r in rules if r["id"].startswith("TD_ZINTEL") for m in r["match"]["selections"].values() for cs in m for c in cs for x in c["values"]}
        self.assertFalse(values & set(ctx), "a low-rated intel value is a rule value")
        self.assertTrue(all(r["severity"] == r["id"].rsplit("_", 1)[1] for r in rules if r["id"].startswith("TD_ZINTEL")))
        labels = json.loads((REPO / "rules/upstream/ja4-labels.json").read_text())["labels"]
        self.assertEqual(len(labels), 68)  # fingerprints.csv rows at 093444b
        self.assertTrue(all(set(l) == {"ja4", "stack", "client", "client_versions", "runtime", "tls_library", "alpn", "user_agent"} for l in labels))

    def test_values_are_checked(self):
        g = gen()
        for bad in (["10.1.2.3"], ["192.168.0.0/16"], ["127.0.0.1"], ["not-an-ip"]):
            with self.assertRaises(SystemExit, msg=bad):
                g.ip_list(bad, "t")
        self.assertEqual(g.ip_list(["8.8.8.8", "2001:4860::/32"], "t"), ["8.8.8.8", "2001:4860::/32"])
        for bad in (["a\x00b"], ["é"], [""], ["x" * 513]):
            with self.assertRaises(SystemExit, msg=bad):
                g.text_values(bad, "t")


class HostContent(unittest.TestCase):
    def test_host_rules_cover_ledger(self):
        """The ledger's 4d-4 rule ids (td-audit-data/ledger.tsv)."""
        ids = {r["id"] for r in json.loads((REPO / "rules/threatdefence-host.json").read_text())["rules"]}
        for rid in ("TD_OSQ_ARTEX_PROBE_FILES_NIX", "TD_OSQ_ARTEX_PROBE_ACCOUNTS", "TD_OSQ_ARTEX_CONTAINER_IMAGES",
                    "TD_OSQ_ARTEX_CONSOLE_LISTENING", "TD_WAF_WEBSHELL_PROBE_BODY"):
            self.assertIn(rid, ids)

    def test_waf_dedupe(self):
        g = gen()
        web = [{"id": "TD_WEB_X", "match": {"logsource": {"category": "webserver"}, "condition": "1 of selection_*",
                "selections": {"selection_ua": [[{"field": "cs-user-agent", "mods": ["contains"], "values": ["artex-readonly/"]}]],
                               "selection_both": [[{"field": "cs-uri", "mods": ["contains"], "values": ["zzz"]},
                                                   {"field": "cs-method", "values": ["GET"]}]]}}},
               {"id": "TD_WEB_Y", "match": {"logsource": {"category": "webserver"}, "condition": "selection and not filter",
                "selections": {"selection": [[{"field": "cs-uri", "mods": ["contains"], "values": ["hermes"]}]]}}}]
        self.assertEqual(g.waf_covered("artex-readonly/1.0", "user_agent", "contains", True, web), ["TD_WEB_X"])
        self.assertEqual(g.waf_covered("x-artex-readonly/", "user_agent", "starts_with", True, web), ["TD_WEB_X"])
        self.assertEqual(g.waf_covered("zzz-nonexistent", "uri", "contains", True, web), [])  # AND with the method
        self.assertEqual(g.waf_covered("/hermes-results/", "uri", "contains", False, web), [])  # the rule has a not
        self.assertEqual(g.waf_miss("abc"), "Qbc")


if __name__ == "__main__":
    unittest.main()
