"""Determinism check for generate.py.

    TD_UPSTREAM=<pinned ThreatDefence checkout> python3 tools/sigma-import/test_generate.py -v

Runs the generator twice into two scratch copies of the inputs it reads and
requires byte-identical outputs, equal to the files committed in rules/.
"""
import hashlib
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
OUTPUTS = ["rules/threatdefence-sigma.json", "rules/upstream/threatdefence-iocs.json",
           "rules/upstream/inventory.json", "rules/upstream/threatdefence.lock.json"]


def run_once(td, root):
    for rel in INPUTS:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / rel, root / rel)
    subprocess.run([sys.executable, "-I", str(HERE / "generate.py"), "--upstream", td, "--repo", str(root)],
                   check=True, capture_output=True)
    return {rel: hashlib.sha256((root / rel).read_bytes()).hexdigest() for rel in OUTPUTS}


@unittest.skipUnless(os.environ.get("TD_UPSTREAM"), "set TD_UPSTREAM to a pinned ThreatDefence checkout")
class Deterministic(unittest.TestCase):
    def test_two_runs_identical_and_committed(self):
        td = os.environ["TD_UPSTREAM"]
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            first, second = run_once(td, Path(a)), run_once(td, Path(b))
        self.assertEqual(first, second)
        committed = {rel: hashlib.sha256((REPO / rel).read_bytes()).hexdigest() for rel in OUTPUTS}
        self.assertEqual(first, committed, "committed outputs are stale: rerun generate.py")
        for rel, sha in sorted(first.items()):
            print(sha, rel)


if __name__ == "__main__":
    unittest.main()
