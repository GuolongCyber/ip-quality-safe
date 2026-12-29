"""Static pin checks for the online launchers. These tests never use the network."""
import hashlib
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OnlineLauncher(unittest.TestCase):
    def test_hash_pins_match_the_published_core(self):
        launcher = (ROOT / "ip-safe.ps1").read_text(encoding="ascii")
        release = "https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.5.0/"
        self.assertIn(release + "ip-safe-windows-x64.zip", launcher)
        self.assertIn("aa6f7afb710d51449fd985093d1d0ce2403950eef1a9a99312e5a360625c06b8", launcher)
        script = hashlib.sha256((ROOT / "ip-safe.py").read_bytes()).hexdigest()
        self.assertIn(script, launcher)
        self.assertRegex(launcher, r"raw\.githubusercontent\.com/GuolongCyber/ip-quality-safe/v1\.5\.0/ip-safe\.py")
        self.assertIn("Get-FileHash -LiteralPath", launcher)
        self.assertIn("Remove-Item -LiteralPath $tmp", launcher)
        self.assertNotRegex(launcher.lower(), r"set-executionpolicy|invoke-expression|start-process|runas")

    def test_commands_in_readme(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for suffix in ["sh", "ps1"]:
            uri = "https://raw.githubusercontent.com/GuolongCyber/ip-quality-safe/v1.5.0/ip-safe." + suffix
            self.assertIn(uri, readme)
        self.assertEqual(len(re.findall(r"^.*v1.5.0/ip-safe\..* --direct --full --intel --open --color always$", readme, re.M)), 2)


if __name__ == "__main__":
    unittest.main()
