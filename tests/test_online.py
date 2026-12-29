"""Static pin checks for the online launchers. These tests never use the network."""
import hashlib
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OnlineLauncher(unittest.TestCase):
    def test_hash_pins_match_the_published_core(self):
        launcher = (ROOT / "ip-safe.ps1").read_text(encoding="ascii")
        release = "https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.3.0/"
        self.assertIn(release + "ip-safe-windows-x64.zip", launcher)
        self.assertIn("b87a2e5364c0cdc6c36eabfe4bae6e7de1b489542406c1b87517d860d0f61063", launcher)
        script = hashlib.sha256((ROOT / "ip-safe.py").read_bytes()).hexdigest()
        self.assertIn(script, launcher)
        self.assertRegex(launcher, r"raw\.githubusercontent\.com/GuolongCyber/ip-quality-safe/v1\.3\.0/ip-safe\.py")
        self.assertIn("Get-FileHash -LiteralPath", launcher)
        self.assertIn("Remove-Item -LiteralPath $tmp", launcher)
        self.assertNotRegex(launcher.lower(), r"set-executionpolicy|invoke-expression|start-process|runas")

    def test_commands_in_readme(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for suffix in ["sh", "ps1"]:
            uri = "https://raw.githubusercontent.com/GuolongCyber/ip-quality-safe/v1.3.0/ip-safe." + suffix
            self.assertIn(uri, readme)
        self.assertEqual(len(re.findall(r"^.*v1.3.0/ip-safe\..* --direct --full --intel --open --color always$", readme, re.M)), 2)


if __name__ == "__main__":
    unittest.main()
