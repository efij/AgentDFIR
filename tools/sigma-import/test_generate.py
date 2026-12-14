"""Determinism check for generate.py.

    TD_UPSTREAM=<pinned ThreatDefence checkout> python3 tools/sigma-import/test_generate.py -v

Runs the generator twice into two scratch copies of the inputs it reads and
requires byte-identical outputs, equal to the files committed in rules/.
"""
import hashlib
import json
import os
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
           "rules/upstream/threatdefence-iocs.json", "rules/upstream/inventory.json", "rules/upstream/threatdefence.lock.json"]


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


if __name__ == "__main__":
    unittest.main()
