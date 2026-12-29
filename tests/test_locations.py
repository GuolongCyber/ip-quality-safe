"""Check state/city resolution, masking and mixed-route independence offline."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from support import launcher, load_app

app = load_app()


def encoded(data):
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


def base(name, region=None, city=None, country="US"):
    return dict(provider=name, ip="192.0.*.*", exit_id="A", country_code=country,
                version=4, region=region, city=city)


class LocationParsing(unittest.TestCase):
    def test_all_seven_providers(self):
        ip = "1.1.1.1"
        values = {
            "ipquery": {"ip": ip, "location": {"country_code": "US", "state": "California", "city": "Los Angeles"}},
            "ippure": {"ip": ip, "countryCode": "US", "regionCode": "CA", "city": "Los Angeles"},
            "ipforai": {"ipv4": {"ip": ip, "countryCode": "US", "region": "California", "city": "洛杉矶"}},
            "ipfast": {"ok": True, "data": {"ip": ip, "geo": {"country_code": "US", "region": "US-CA",
                                                             "city": "Los Angeles"}}},
            "ipwhois": {"ip": ip, "country_code": "US", "region_code": "CA", "city": "Los Angeles"},
            "ipinfo": {"ip": ip, "country": "US", "region": "California", "city": "Los Angeles"},
            "ip2loc": {"ip": ip, "country_code": "US", "region_name": "California", "city_name": "Los Angeles"},
        }
        for source, data in values.items():
            with self.subTest(source=source):
                data.update(latitude=19.76, longitude=-81.258, postalCode="90210", loc="secret-coordinates")
                item = app.parse_source(encoded(data), source, 4, False, include_place=True)[1]
                self.assertEqual((item["city"], item["city_zh"]), ("Los Angeles", "洛杉矶"))
                self.assertEqual((item["region"], item["region_zh"]), ("California", "加利福尼亚州"))
                for private in ("19.76", "81.258", "90210", "secret-coordinates", ip):
                    self.assertNotIn(private, json.dumps(item))

    def test_countries_and_subdivisions_are_distinct(self):
        ca = app.normalize_place("CA", "ON", "Toronto")
        self.assertEqual((ca["region_zh"], ca["city_zh"]), ("安大略省", "多伦多"))
        self.assertNotEqual(app.normalize_place("CA", "CA", "Ontario")["region"], "California")
        self.assertEqual(app.normalize_place("US", "LA", "New Orleans")["region"], "Louisiana")
        self.assertIsNone(app.normalize_place("US", None, "LA")["city"])
        self.assertIsNone(app.normalize_place("US", "CA", None)["city"])
        self.assertEqual(app.normalize_place("US", "CA", "Ontario")["city_zh"], "安大略市")
        self.assertEqual(app.normalize_place("CA", "QC", "Montréal")["city_zh"], "蒙特利尔")

    def test_no_external_controls_or_guessed_cities(self):
        for text in ["1.1.1.1", "123456", "x\ncity", "<svg>", "\x1b[0m", "http://host", "Unknown", "N/A", "a" * 100]:
            self.assertIsNone(app.clean_location(text))
        obj = app.normalize_place("US", "Oregon", "Silverton")
        self.assertIsNone(obj["city_zh"])
        self.assertIn("Silverton", app.place_label(obj))
        self.assertEqual(app.normalize_place("US", "MO", "St. Louis")["city_zh"], "圣路易斯")

    def test_current_address_modes_do_not_add_requests(self):
        seen = []
        def mock(url, kind, family, route):
            seen.append(url)
            return 200, encoded({"ip": "1.1.1.1", "location": {
                "country_code": "US", "state": "CA", "city": "Los Angeles"}}), 2
        quick = app.collect(app.options(["--direct"]), mock)
        self.assertNotIn("Los Angeles", json.dumps(quick))
        for option in (["--city"], ["--full", "--provider", "ipquery", "--sites", "none"]):
            result = app.collect(app.options(["--direct"] + option), mock)
            summary = result["results"][0]["locations"]["A"]
            self.assertEqual(summary["status"], "single")
            self.assertIn("洛杉矶", app.render(result))
        self.assertEqual(seen, [app.SOURCES["ipquery"][1]] * 3)


class Agreement(unittest.TestCase):
    def test_aliases_and_disagreement(self):
        data = [base("a", "CA", "Los Angeles"), base("b", "California", "洛杉矶"),
                base("c", "US-CA", "Los Ángeles"), base("d", "CA", "Santa Monica")]
        loc = app.location_result(data, None)
        self.assertEqual((loc["region"], loc["city"], loc["status"]), ("California", "Los Angeles", "majority"))
        self.assertEqual((loc["agreeing"], loc["total"]), (3, 4))
        self.assertIn("3 / 4", app.location_caption(loc))

    def test_same_city_name_different_states(self):
        data = [base("a", "Oregon", "Portland"), base("b", "ME", "Portland")]
        loc = app.location_result(data, None)
        self.assertEqual(loc["status"], "conflict")
        self.assertIsNone(loc["region"])
        self.assertIsNone(loc["city"])
        self.assertIn("待确认", app.place_label(loc))

    def test_no_false_match_on_tie_or_missing_values(self):
        data = [base("a", "CA", "Los Angeles"), base("b", "California", "San Diego")]
        loc = app.location_result(data, None)
        self.assertEqual((loc["status"], loc["region"], loc["city"]), ("conflict", "California", None))
        self.assertEqual(app.location_result([base("a", "CA")], None)["status"], "region")
        self.assertEqual(app.location_result([base("a")], None)["status"], "unknown")
        self.assertEqual(app.location_result([base("a", country="CA"), base("b")], None)["status"], "conflict")

    def test_filtered_out_wrong_location_records(self):
        bundle = {"sources": [
            dict(state="mismatch", name="a", country_code="US", city="Chicago"),
            dict(state="ok", name="b", country_code="DE", city="Berlin"),
            dict(state="partial", name="c", country_code="US", region="California", city="Los Angeles")]}
        loc = app.location_result([base("x", "CA", "Los Angeles")], bundle)
        self.assertEqual((loc["total"], loc["city_zh"]), (2, "洛杉矶"))
        result = app.location_result([base("a", "CA", "Los Angeles"), base("b", "NY")], None)
        self.assertEqual((result["region"], result["city"]), ("California", "Los Angeles"))

    def test_each_address_has_its_own_summary(self):
        report = app.demo_report()
        row = report["results"][0]
        row.update(same_egress=False, intel=[], sites=[])
        one, two = base("Alpha", "CA", "Los Angeles"), base("Beta", "ON", "Toronto", "CA")
        two.update(exit_id="B", ip="198.51.*.*")
        row["checks"] = [one, two]
        app.project_locations(report, True)
        left, right = app.exit_groups(report)
        svg_a, svg_b = [app.overview_svg(report, group) for group in (left, right)]
        self.assertIn("洛杉矶", svg_a)
        self.assertNotIn("多伦多", svg_a)
        self.assertIn("多伦多", svg_b)
        self.assertNotIn("洛杉矶", svg_b)


class LocationReport(unittest.TestCase):
    def test_offline_la_on_all_surfaces(self):
        report = app.demo_report(los_angeles=True)
        row = report["results"][0]
        self.assertEqual(row["region"], "us")
        self.assertEqual(row["locations"]["A"]["agreeing"], 9)
        self.assertEqual(row["locations"]["A"]["total"], 11)
        self.assertTrue(all("city" not in item for item in row["sites"]))
        board = app.overview_svg(report, app.exit_groups(report)[0])
        for text in (app.render(report), app.svg_report(report), board, app.html_report(report),
                     app.evidence_content(report), encoded(app.enrich_places(report)).decode()):
            for label in ("加利福尼亚州", "洛杉矶", "Los Angeles"):
                self.assertIn(label, text)
            self.assertNotIn("多伦多", text)
        self.assertLess(int(ET.fromstring(board).get("height")), 800)

    def test_hide_before_rendering_including_evidence(self):
        report = app.demo_report(los_angeles=True, include_place=False)
        for channel in [app.render(report), app.svg_report(report), app.html_report(report),
                        encoded(app.enrich_places(report)).decode()]:
            for city in ("Los Angeles", "洛杉矶", "Santa Monica", "California", "圣莫尼卡", "加利福尼亚州"):
                self.assertNotIn(city, channel)
        self.assertIn("美国", app.render(report))
        with self.assertRaises(app.UserError):
            app.options(["--direct", "--city", "--no-city"])

    def test_demo_mode_cannot_be_mixed_with_live_queries(self):
        for mode in (["--demo"], ["--direct"], ["--ip", "1.1.1.1"], ["--share-ip"], ["-x", "http://127.0.0.1:7890"]):
            with self.assertRaises(app.UserError):
                app.options(["--demo-la"] + mode)
        proc = subprocess.run([*launcher(), "--demo-la", "-j"], capture_output=True, check=True, timeout=15)
        report = json.loads(proc.stdout)
        self.assertTrue(report["demo"])
        self.assertEqual(report["results"][0]["locations"]["A"]["country_code"], "US")

    def test_specific_ip_and_city_suppression(self):
        def fake(query, kind, *args):
            if kind == "intel" and query.source == "freegeo":
                return 200, encoded(dict(ipAddress="1.1.1.1", countryCode="US", regionName="California",
                                         cityName="Los Angeles")), 8
            return 503, b"", 1
        with tempfile.TemporaryDirectory() as temp:
            opts = ["--direct", "--ip", "1.1.1.1"]
            view = app.collect(app.options(opts), fake, Path(temp))
            self.assertIn("洛杉矶", app.render(view))
            masked = app.collect(app.options(opts+["--no-city"]), fake, Path(temp))
            self.assertNotIn("Los Angeles", json.dumps(masked))
            self.assertNotIn("洛杉矶", app.html_report(masked))


if __name__ == "__main__":
    unittest.main()
