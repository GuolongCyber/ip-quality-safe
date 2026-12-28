"""Static pin checks for the online launchers. These tests never use the network."""
import hashlib
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OnlineLauncher(unittest.TestCase):
    def test_hash_pins_match_the_published_core(self):
        launcher = (ROOT / "ip-safe.ps1").read_text(encoding="ascii")
        release = "https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.1.0/"
        self.assertIn(release + "ip-safe-windows-x64.zip", launcher)
        self.assertIn("cdc1d94f8600199ed447e0cc2d8d3c78a18d366822e745d20c3d8d32f7672a1e", launcher)
        script = hashlib.sha256((ROOT / "ip-safe.py").read_bytes()).hexdigest()
        self.assertIn(script, launcher)
        self.assertRegex(launcher, r"raw\.githubusercontent\.com/GuolongCyber/ip-quality-safe/[a-f0-9]{40}/ip-safe\.py")
        self.assertIn("Get-FileHash -LiteralPath", launcher)
        self.assertIn("Remove-Item -LiteralPath $tmp", launcher)
        self.assertNotRegex(launcher.lower(), r"set-executionpolicy|invoke-expression|start-process|runas")

    def test_commands_in_readme(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for suffix in ["sh", "ps1"]:
            uri = "https://raw.githubusercontent.com/GuolongCyber/ip-quality-safe/online-v1/ip-safe." + suffix
            self.assertIn(uri, readme)
        self.assertEqual(len(re.findall(r"^.*online-v1/ip-safe\..* --direct --full$", readme, re.M)), 2)


if __name__ == "__main__":
    unittest.main()
