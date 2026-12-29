"""Full reports use synthetic public-address fields, never live lookups."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from support import SCRIPT, PYTHON, launcher, load_app

app = load_app()
IP = "1.1.1.1"
DATA = {
    "ippure": {"ip": IP, "asn": 13335, "countryCode": "CA", "isResidential": True, "fraudScore": 0},
    "ipforai": {"dualStack": False, "ipv4": {"ip": IP, "asn": 13335, "countryCode": "CA",
                 "isProxy": 0, "torExit": False, "accessType": "residential", "score": 93,
                 "networkType": "isp", "ai": [{"id": "claude", "status": "supported"}]}},
    "ipfast": {"ok": True, "data": {"ip": IP, "net": {"type": "residential", "asn": "AS13335"},
               "geo": {"country_code": "CA"}, "risk": 28, "flags": {"hosting": False, "abuse": True}}},
    "ipwhois": {"success": True, "ip": IP, "country_code": "CA",
                "connection": {"type": "hosting", "asn": 13335}},
    "ipinfo": {"ip": IP, "org": "AS13335 private example", "country": "CA"},
    "ipquery": {"ip": IP, "location": {"country_code": "CA"}, "isp": {"asn": "AS13335"},
                "risk": {"is_vpn": False, "is_datacenter": True, "risk_score": 30}},
    "ip2loc": {"ip": IP, "asn": "13335", "is_proxy": True, "country_code": "CA"},
}


def encode(data):
    return json.dumps(data).encode()


def fake(url, kind, family, route):
    for key in app.DATABASES:
        if url == app.source_url(key, family):
            return 200, encode(DATA[key]), 50
    if url.endswith("/cdn-cgi/trace"):
        return 200, b"HTTP/2 200\r\n\r\nip=1.1.1.1\nloc=GB\n", 9
    return 200, b"HTTP/2 200\r\n\r\n<body>hello</body>", 12


class Databases(unittest.TestCase):
    def test_seven_schemas(self):
        found = {}
        for key, data in DATA.items():
            addr, item = app.parse_source(encode(data), key, 4, False)
            self.assertEqual(item["ip"], "1.1.*.*")
            self.assertEqual(item["asn"], "AS13335")
            self.assertEqual(item["country_code"], "CA")
            self.assertNotIn("private", json.dumps(item))
            found[key] = item
        self.assertEqual([x["score"] for x in found.values() if x["metric"]], [0, 7, 28, 30])
        self.assertIs(found["ipforai"]["flags"]["is_proxy"], False)
        self.assertEqual(found["ipforai"]["policy"], {"claude": "supported"})
        self.assertIs(found["ipfast"]["flags"]["is_abuse"], True)
        self.assertEqual(found["ipwhois"]["usage"], "机房")
        self.assertIs(found["ip2loc"]["flags"]["is_proxy"], True)
        self.assertIsNone(found["ipinfo"]["flags"]["is_vpn"])

    def test_ipv6_profile_and_multiple_choices(self):
        address = "2606:4700:4700::1111"
        value = {"ipv4": None, "ipv6": {"ip": address, "countryCode": "JP", "score": 0}}
        parsed = app.parse_source(encode(value), "ipforai", 6, False)[1]
        self.assertEqual(parsed["score"], 100)
        self.assertNotIn(address, json.dumps(parsed))
        value["ipv4"] = DATA["ipforai"]["ipv4"]
        with self.assertRaises(app.Failure):
            app.parse_source(encode(value), "ipforai", None, False)

    def test_incomplete_response_uses_no_defaults(self):
        for label, item in [("ippure", {"ip": IP}), ("ipforai", {"ipv4": {"ip": IP}}),
                            ("ipfast", {"ok": True, "data": {"ip": IP}})]:
            check = app.parse_source(encode(item), label, None, False)[1]
            self.assertIsNone(check["score"])
            self.assertFalse(any(v is not None for v in check["flags"].values()))
        with self.assertRaises(app.Failure):
            app.parse_source(encode({"ok": False, "data": {"ip": IP}}), "ipfast", None, False)

    def test_country_selection(self):
        opt = app.options(["--direct", "--full"])
        self.assertEqual(len(app.REGIONS), 10)
        for key, (_, codes, keys) in app.REGIONS.items():
            self.assertTrue(all(k in app.SITES for k in keys.split()))
            for code in codes.split():
                self.assertEqual(app.resolve_region(opt, code), key)
        self.assertEqual(app.resolve_region(opt, None), "none")
        self.assertIsNone(app.majority(["US", "JP"]))
        self.assertEqual(app.majority(["US", "JP", "JP"]), "JP")

    def test_complete_plan_matches_requests(self):
        seen = []
        def check(url, kind, family, route):
            seen.append(url)
            self.assertIsNotNone(route)
            self.assertNotIn(IP, url)
            return fake(url, kind, family, route)
        args = ["-x", "socks5h://127.0.0.1:10101", "--full", "-R", "us"]
        opt = app.options(args)
        result = app.collect(opt, check)
        self.assertTrue(result["complete"])
        row = result["results"][0]
        self.assertEqual(len(row["sites"]), 27)
        self.assertEqual(len(row["checks"]), 7)
        self.assertEqual(row["region"], "us")
        self.assertEqual(row["country_code"], "CA")
        self.assertNotIn(IP, json.dumps(result))
        self.assertNotIn("127.0.0.1", json.dumps(result))
        self.assertEqual(len(seen), 37)
        data = io.StringIO()
        with redirect_stdout(data):
            app.preview(app.options(args + ["--preview", "-j"]))
        listed = json.loads(data.getvalue())["plan"][0]["requests"]
        self.assertCountEqual([v["url"] for v in listed], seen)
        self.assertTrue(all(v["method"] == "GET" for v in listed))

    def test_transient_api_problem_and_proxy_failure_are_distinct(self):
        seen = []
        def partial(url, kind, family, route):
            seen.append(url)
            if len(seen) == 1:
                return 429, b"untrusted response", 40
            if len(seen) == 3:
                raise app.Failure("连接失败")
            return fake(url, kind, family, route)
        report = app.collect(app.options(["-x", "http://127.0.0.1:81", "--full"]), partial)
        self.assertTrue(report["stopped"])
        self.assertFalse(report["complete"])
        self.assertEqual(len(seen), 3)
        self.assertNotIn("untrusted", app.svg_report(report))
        self.assertIn("429", app.render(report))

    def test_mixed_egress_disables_automatic_region(self):
        def mismatched(url, kind, family, route):
            if url == app.SOURCES["ippure"][1]:
                return 200, b'{"ip":"1.1.1.2","countryCode":"CA"}', 1
            return fake(url, kind, family, route)
        report = app.collect(app.options(["--direct", "--full"]), mismatched)
        row = report["results"][0]
        self.assertFalse(row["same_egress"])
        self.assertEqual(row["region"], "none")
        self.assertEqual(len(row["sites"]), 15)
        self.assertNotIn("地区政策来自", app.render(report))
        self.assertIn("出口不同", app.render(report))


class ServiceEvidence(unittest.TestCase):
    def test_restricted_and_unverified(self):
        result = app.application_evidence
        self.assertEqual(result("youtube", 200, b"Premium is not available in your country")["result"], "受限")
        self.assertEqual(result("claude", 200, b'<script>{"blocked":"not available in your country"}</script>')["result"], "可达")
        self.assertEqual(result("claude", 200, b'<!-- not available in your country -->')["result"], "可达")
        self.assertEqual(result("prime", 403, b'{"isServiceRestricted":false}')["result"], "拒绝")
        self.assertEqual(result("prime", 200, b'{"currentTerritory":"CA","isServiceRestricted":false}')["result"], "地区支持")
        self.assertEqual(result("disney", 200, b'{"inSupportedLocation":false}')["result"], "受限")
        self.assertEqual(result("claude", 403, b"<title>Just a moment...</title>")["result"], "验证")
        self.assertEqual(result("claude", 401, b"")["result"], "认证")
        self.assertEqual(result("google", 429, b"")["result"], "限流")
        self.assertEqual(result("chatgpt", 200, b"OK")["result"], "可达")

    def test_redirect_does_not_confer_entitlement(self):
        msg = b"HTTP/1.1 302 Found\r\nLocation: https://www.spotify.com/ca-en/signup/?tag=private\r\n\r\n"
        status = app.application_evidence("spotify", 302, msg)
        self.assertEqual(status["result"], "跳转")
        self.assertEqual(status["country_code"], "CA")
        self.assertNotIn("private", str(status))
        self.assertIsNone(app.application_evidence("spotify", 302, msg.replace(b"www.spotify.com", b"spoof.invalid"))["country_code"])

    def test_independent_edge_country(self):
        opt = app.options(["--direct", "--full", "--sites", "chatgpt,gemini"])
        report = app.collect(opt, fake)
        row = report["results"][0]
        self.assertEqual(row["country_code"], "CA")
        self.assertEqual(row["sites"][0]["country_code"], "GB")
        self.assertEqual(row["sites"][0]["country_source"], "edge")
        self.assertIsNone(row["sites"][1]["country_code"])
        self.assertNotIn(IP, json.dumps(row))

    def test_ambiguous_region_and_wiki(self):
        body = b'{"region":"JP","nested":{"region":"US"}}'
        self.assertIsNone(app.application_evidence("tiktok", 200, body)["country_code"])
        wiki = {"query": {"userinfo": {"id": 0, "name": IP, "blockid": 123}}}
        status = app.application_evidence("wikipedia", 200, encode(wiki))
        self.assertNotIn(IP, json.dumps(status))
        self.assertEqual(status["result"], "受限")

    def test_pages_use_original_route_and_never_redirect(self):
        proxy = app.proxy_url("socks5://127.0.0.1:7890")
        for site in app.SITES:
            for _, url in app.site_requests(site, True):
                args = app.curl_args(url, "page", None, proxy)
                self.assertEqual(args[args.index("--proxy") + 1], proxy.url)
                self.assertIn("--max-filesize", args)
                self.assertIn("--include", args)
                self.assertNotIn("--location", args)
                self.assertNotIn("--insecure", args)
                self.assertEqual(args[-1], url)
        with self.assertRaises(app.Failure):
            app.curl_args("https://any.invalid/", "page", None, proxy)


class Presentation(unittest.TestCase):
    def test_shell_and_python_are_synchronized(self):
        text = SCRIPT.read_text(encoding="utf-8").split("<<'IPSAFE_PY'\n", 1)[1]
        core, tail = text.split("\nIPSAFE_PY\n", 1)
        self.assertFalse(tail.strip())
        self.assertEqual(core, PYTHON.read_text(encoding="utf-8").split("\n", 3)[-1].rstrip("\n"))

    def test_terminal_width_and_clean_text(self):
        report = app.demo_report()
        for columns in [24, 27, 32, 36, 40, 44, 52, 68, 70, 78, 79, 80, 89, 92, 100, 104]:
            plain = app.render(report, False, columns)
            color = app.render(report, True, columns)
            self.assertNotIn("\033", plain)
            self.assertIn("\033[", color)
            self.assertEqual(re.sub(r"\033\[[0-9;]*m", "", color).replace(" \n", "\n").strip().split(),
                             plain.split())
            for line in plain.splitlines():
                self.assertLessEqual(app.width(line), columns, line)

    def test_demo_outputs_offline(self):
        with patch.object(app, "check_curl", side_effect=AssertionError), patch.object(
                app, "collect", side_effect=AssertionError), redirect_stdout(io.StringIO()):
            with tempfile.TemporaryDirectory() as tmp:
                for ext in ("svg", "html", "txt", "json"):
                    target = Path(tmp) / ("离线报告." + ext)
                    self.assertEqual(app.main(["--demo", "-o", str(target)]), 0)
                    text = target.read_text(encoding="utf-8")
                    self.assertNotIn("\x1b", text)
                    if ext == "json":
                        self.assertTrue(json.loads(text)["demo"])
                    else:
                        self.assertIn("合成数据", text)
                    with self.assertRaises(app.UserError):
                        app.main(["--demo", "-o", str(target)])

    def test_svg_and_html_are_static_and_escaped(self):
        report = app.demo_report()
        report["results"][0]["sites"][0]["name"] = '<script>alert("bad")</script>'
        svg, page = app.svg_report(report), app.html_report(report)
        root = ET.fromstring(svg)
        self.assertTrue(root.tag.endswith("svg"))
        self.assertIn("Content-Security-Policy", page)
        self.assertIn("default-src 'none'", page)
        self.assertIn("查看检测依据", page)
        self.assertEqual(page.count("<script"), 1)
        self.assertIn("script-src 'sha256-", page)
        self.assertNotIn("https://", page)
        self.assertNotIn("href=", page)
        self.assertNotIn("src=", page)
        self.assertIn("&lt;script&gt;", svg)
        for label in ["IP 类型属性", "风险评分", "风险因子", "流媒体与 AI", "北美"]:
            self.assertIn(label, svg)

    def test_missing_fields_never_turn_into_zero(self):
        report = app.collect(app.options(["--direct", "--full", "--sites", "none"]), fake)
        report["results"][0]["checks"][0]["score"] = None
        self.assertIn("未提供", app.render(report))
        self.assertIn("未提供", app.svg_report(report))
        self.assertEqual([app.grade(n) for n in (0, 9, 10, 25, 55, 80, 100)], [0, 0, 1, 2, 3, 4, 4])

    def test_piped_demo_and_masked_offline_sample(self):
        proc = subprocess.run([*launcher(), "--demo", "-j"], timeout=15, capture_output=True)
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertTrue(data["demo"] and data["masked"])
        self.assertEqual(len(data["results"][0]["sites"]), 27)
        self.assertFalse(b"\033" in proc.stdout)

    def test_demo_and_network_are_exclusive(self):
        for other in [["--direct"], ["-x", "http://127.0.0.1:8080"], ["--sites", "ai"],
                      ["--full-ip"], ["--preview"], ["--dual"]]:
            with self.assertRaises(app.UserError):
                app.options(["--demo"] + other)


if __name__ == "__main__":
    unittest.main()
