"""Country metadata and safe, local graphics in all report formats."""
import html
import json
from pathlib import Path
import re
import subprocess
import unittest
import xml.etree.ElementTree as ET

from support import load_app, launcher

app = load_app()
ROOT = Path(__file__).resolve().parents[1]


class CountryDisplay(unittest.TestCase):
    def test_canada_is_a_country_not_a_state(self):
        self.assertEqual(app.country_name("CA"), "加拿大 Canada (CA)")
        self.assertEqual(app.flag_emoji("CA"), "🇨🇦")
        flag = ET.fromstring(app.flag_svg("CA", 0, 12, 48))
        self.assertEqual(flag.get("aria-label"), "加拿大 Canada (CA)")
        self.assertEqual(float(flag.get("width")), 2 * float(flag.get("height")))
        self.assertEqual(flag.get("viewBox"), "0 0 9600 4800")

    def test_all_local_flags_use_only_vector_geometry(self):
        self.assertEqual(len(app.COUNTRY_DATA), 249)
        for code, (zh, en, _, _) in app.COUNTRY_DATA.items():
            with self.subTest(code=code):
                self.assertRegex(code, r"^[A-Z]{2}$")
                self.assertTrue(zh and en)
                self.assertEqual(len(app.flag_emoji(code)), 2)
                raw = app.flag_svg(code, 10, 10, 20)
                self.assertNotRegex(raw.lower(), r"href|url\(|script|onload|onerror|data:|javascript:|<image")
                for node in ET.fromstring(raw).iter():
                    self.assertIn(node.tag, {"svg", "title", "path", "g", "circle", "ellipse"})
                    self.assertLessEqual(set(node.attrib), {
                        "aria-label", "x", "y", "width", "height", "viewBox", "role", "overflow",
                        "d", "fill", "stroke", "stroke-width", "stroke-miterlimit", "stroke-linejoin",
                        "cx", "cy", "r", "rx", "ry", "opacity", "fill-rule", "clip-rule"})

    def test_unknown_or_missing_region_does_not_get_a_flag(self):
        for code in ("XX", "ZZ", "EU", "QW", None, "not-a-code"):
            self.assertEqual(app.flag_svg(code, 10, 10, 20), "")
            self.assertNotIn("<svg", app.country_html(code))
            self.assertNotIn("country_name", app.enrich_places({"country_code": code}))
        self.assertNotIn("<script>", app.country_html("<script>"))
        self.assertEqual(app.cc_code("uk"), "GB")
        self.assertEqual(app.country_name(app.cc_code("ca")), "加拿大 Canada (CA)")

    def test_overview_full_evidence_and_terminal(self):
        data = app.demo_report()
        group = app.exit_groups(data)[0]
        for svg in (app.overview_svg(data, group), app.overview_svg(data, group, True), app.svg_report(data)):
            root = ET.fromstring(svg)
            self.assertIn("加拿大 Canada (CA)", svg)
            self.assertTrue(any(e.get("aria-label") == "加拿大 Canada (CA)" for e in root.iter()))
            visible = " ".join(n.text or "" for n in root.iter() if n.tag.endswith("}text"))
            self.assertIn("加拿大", visible)
            self.assertIn("Canada", visible)
        self.assertIn("加拿大 Canada (CA)", app.evidence_content(data))
        self.assertIn("加拿大 Canada (CA)", app.render(data))

    def test_site_and_database_countries_are_independent(self):
        report = app.demo_report()
        row = report["results"][0]
        row["checks"][0]["country_code"] = "JP"
        row["sites"][0]["country_code"] = "GB"
        page = app.html_report(report)
        for name in ("加拿大 Canada (CA)", "日本 Japan (JP)", "英国 United Kingdom (GB)"):
            self.assertIn(html.escape(name), page)
        self.assertNotIn(app.flag_svg("US", 0, 6, 24), app.evidence_content(report))

    def test_json_preserves_original_codes(self):
        result = subprocess.run([*launcher(), "--demo", "-j"], check=True, capture_output=True, timeout=15)
        row = json.loads(result.stdout)["results"][0]
        for data in (row, row["checks"][0], row["sites"][0], row["intel"][0]["sources"][0]):
            self.assertEqual(data["country_code"], "CA")
            self.assertEqual(data["country_name"], "Canada")
            self.assertEqual(data["country_name_zh"], "加拿大")
            self.assertEqual(data["country_flag"], "🇨🇦")
        self.assertNotIn("country_name", next(item for item in row["sites"] if not item["country_code"]))

    def test_launcher_download_limit_includes_all_icons(self):
        launcher_code = (ROOT / "ip-safe.ps1").read_text("ascii")
        size_limit = int(re.search(r"\$raw \$program \$scriptHash (\d+)", launcher_code)[1])
        self.assertLess((ROOT / "ip-safe.py").stat().st_size, size_limit)


if __name__ == "__main__":
    unittest.main()
