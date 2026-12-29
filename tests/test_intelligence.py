"""Synthetic fixtures for local reputation and single-address lookups. No live queries."""
from contextlib import redirect_stdout
import io
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from support import load_app

app = load_app()
SAMPLE = ipaddress.ip_address("1.1.1.1")
SAMPLE6 = ipaddress.ip_address("2606:4700:4700::1111")
SECRETS = {key: "fixture_" + key for key, header in app.INTEL_KEYS.values()}


def encode(value):
    return json.dumps(value).encode("utf-8")


def fixture(source, addr=SAMPLE):
    ip = str(addr)
    values = {
        "technik": {"status": "success", "ip": ip, "proxy": False, "hosting": False, "as": "AS13335 test",
                    "countryCode": "AU", "regionName": "Victoria", "city": "Melbourne"},
        "freegeo": {"ipAddress": ip, "asn": 13335, "cityName": "Sydney", "countryCode": "AU"},
        "ipapi": {"ip": ip, "asn": {"asn": 13335, "type": "hosting"}, "company": {"type": "business"},
                  "location": {"country_code": "AU"}, "is_vpn": True, "is_proxy": False, "is_abuser": False},
        "proxycheck": {"status": "ok", ip: {"network": {"asn": "AS13335", "type": "residential"},
                          "detections": {"risk": 0, "vpn": False, "proxy": False, "confidence": 85},
                          "location": {"country_code": "AU"}}},
        "abuse": {"data": {"ipAddress": ip, "totalReports": 8, "numDistinctUsers": 3, "abuseConfidenceScore": 75}},
        "crowd": {"ip": ip, "reputation": "suspicious", "behaviors": [
            {"name": "http:scan"}, {"name": "ssh:bruteforce"}, {"name": "unknown-field"}]},
        "vt": {"data": {"type": "ip_address", "id": ip, "attributes": {"asn": 13335, "last_analysis_stats":
               {"malicious": 3, "suspicious": 2, "harmless": 17, "undetected": 52}}}},
    }
    return values[source]


def feed(name):
    if name in ("drop4", "drop6", "asndrop"):
        entry = {"drop4": {"cidr": "1.1.1.0/24"}, "drop6": {"cidr": "2606:4700:4700::/48"},
                 "asndrop": {"asn": 13335}}[name]
        return encode(entry) + b'\n{"type":"metadata","records":1}\n'
    return b"# TEST\n192.0.2.1\n"


def dummy(url, kind, family, route):
    if kind == "feed":
        key = next(k for k, v in app.FEEDS.items() if url == v)
        return 200, feed(key), 1
    if kind == "intel":
        return 200, encode(fixture(url.source)), 12
    return 200, encode({"ip": str(SAMPLE), "risk": {"risk_score": 0}}), 4


class IntelligenceInput(unittest.TestCase):
    def test_only_one_public_ip(self):
        for invalid in ["0.0.0.0", "100.64.0.1", "10.0.0.1", "127.0.0.1", "192.168.0.1",
                        "224.0.0.1", "169.254.169.254", "::", "::1", "fe80::1", "fe80::1%en0",
                        "::ffff:1.1.1.1", "2001:db8::2", "1.1.1.1/24", "1.1.1.1,1.1.1.2", "x.invalid",
                        "https://any.invalid", "1.1.1.1\n", "1.1.1.1?key=a"]:
            with self.subTest(invalid=invalid), self.assertRaises(app.UserError):
                app.options(["--direct", "--ip", invalid])
        self.assertEqual(app.options(["--offline", "--ip", str(SAMPLE6)]).ip, SAMPLE6)

    def test_disallow_unrelated_network_actions(self):
        for suffix in [["--sites", "ai"], ["-R", "us"], ["--ip", str(SAMPLE6)], ["--dual"], ["-4"], ["--full"]]:
            with self.assertRaises(app.UserError):
                app.options(["--direct", "--ip", str(SAMPLE)] + suffix)
        for cmd in [["--offline"], ["--offline", "--share-ip", "--ip", str(SAMPLE)],
                    ["--offline", "--ip", str(SAMPLE), "--asn", "9999999999"],
                    ["--demo", "--ip", str(SAMPLE)], ["--direct", "--asn", "AS123"]]:
            with self.assertRaises(app.UserError):
                app.options(cmd)

    def test_profile_flags_and_typed_values(self):
        for source in app.INTEL_NAMES:
            value = app.parse_intel(encode(fixture(source)), source, SAMPLE)
            self.assertEqual(value["state"], "ok")
            self.assertNotIn(str(SAMPLE), json.dumps(value))
            self.assertEqual(app.parse_intel(encode(fixture(source)), source, SAMPLE6)["state"], "mismatch")
        data = app.parse_intel(encode(fixture("proxycheck", SAMPLE6)), "proxycheck", SAMPLE6)
        self.assertEqual(data["score"], 0)
        self.assertIs(data["flags"]["is_proxy"], False)
        self.assertEqual(data["confidence"], 85)
        ab = app.parse_intel(encode(fixture("abuse")), "abuse", SAMPLE)
        self.assertEqual((ab["score"], ab["reports_90d"], ab["reporters"]), (75, 8, 3))
        crowd = app.parse_intel(encode(fixture("crowd")), "crowd", SAMPLE)
        self.assertEqual(set(crowd["behaviors"]), {"扫描", "暴力尝试"})
        self.assertEqual(app.parse_intel(encode(fixture("vt")), "vt", SAMPLE)["votes"]["malicious"], 3)

    def test_limited_ipapi_has_no_implicit_booleans(self):
        data = app.parse_intel(encode({"ip": str(SAMPLE), "asn": "AS13335 Example",
                                       "city": "Toronto", "country": "Canada"}), "ipapi", SAMPLE)
        self.assertEqual(data["state"], "partial")
        self.assertEqual(data["asn"], "AS13335")
        self.assertTrue(all(value is None for value in data["flags"].values()))

    def test_partial_and_failed_services(self):
        opt = app.options(["--direct", "--ip", str(SAMPLE)])
        for code, label in [(429, "quota"), (301, "redirect"), (403, "denied"), (502, "unavailable"), (200, "invalid")]:
            reply = app.lookup_intel("technik", SAMPLE, opt, lambda *args: (code, b"{}", 23), True)
            self.assertEqual(reply["state"], label)
            self.assertFalse(reply["flags"])
        vt = fixture("vt")
        vt["data"]["attributes"]["last_analysis_stats"] = {"malicious": 0, "timeout": 88}
        with self.assertRaises(ValueError):
            app.parse_intel(encode(vt), "vt", SAMPLE)

    def test_untrusted_data_does_not_escape(self):
        for value in ["1.1.1.1", "name\nforged", "x\u202etest", "<img>", "https://base.invalid",
                      "\033[2J", "one; two", "x" * 10000]:
            self.assertIsNone(app.safe_place(value))
        self.assertEqual(app.safe_place("Saint-Étienne"), "Saint-Étienne")
        self.assertEqual(app.safe_place("北京市"), "北京市")
        with self.assertRaises(ValueError):
            app.parse_intel(b'{"ip":"1.1.1.1","ip":"1.1.1.2"}', "ipapi", SAMPLE)

    def test_preview_redacts_keys_and_target(self):
        with patch.dict(os.environ, SECRETS), redirect_stdout(io.StringIO()) as stdout:
            app.preview(app.options(["--preview", "--ip", str(SAMPLE), "-j"]))
        plan = json.loads(stdout.getvalue())
        self.assertNotIn(str(SAMPLE), stdout.getvalue())
        for key in SECRETS.values():
            self.assertNotIn(key, stdout.getvalue())
        entries = plan["plan"][0]["requests"]
        self.assertEqual(sum(v["address"] == "submitted" for v in entries), 7)
        self.assertEqual(sum(v["kind"] == "feed" for v in entries), 6)

    def test_keys_are_sent_only_by_stdin_to_matched_host(self):
        with patch.dict(os.environ, SECRETS):
            for source, (var, header) in app.INTEL_KEYS.items():
                query = app.IntelQuery(source, str(SAMPLE))
                metrics = b"{}\n200|0|0|1|127.0.0.1|19090|0.024"
                with patch.object(app.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, metrics)) as run:
                    app.request(query, "intel", None, app.proxy_url("socks5h://127.0.0.1:19090"))
                config = run.call_args.kwargs["input"].decode()
                self.assertIn(app.INTEL_BASE[source], config)
                self.assertIn(header + ": " + SECRETS[var], config)
                if source == "abuse":
                    self.assertIn("maxAgeInDays=90", config)
                for k, key in SECRETS.items():
                    self.assertNotIn(key, str(run.call_args.args))
                    self.assertNotIn(key, str(run.call_args.kwargs["env"]))
                    if k != var:
                        self.assertNotIn(key, config)
                self.assertNotIn(str(SAMPLE), str(run.call_args.args))

    def test_invalid_configuration_is_rejected_before_curl(self):
        for query in [app.IntelQuery("other", str(SAMPLE)), app.IntelQuery("technik", "1.1.1.1\noutput = x"),
                      app.IntelQuery("abuse", ""), "https://arbitrary.invalid/"]:
            with self.assertRaises(app.UserError):
                app.curl_args(query, "intel", None, None)
        with self.assertRaises(app.Failure):
            app.curl_args("https://any.invalid/", "feed", None, None)
        with patch.dict(os.environ, {"IPSAFE_IPAPI_KEY": "bad\nheader=bad"}), self.assertRaises(app.UserError):
            app.intel_input(app.IntelQuery("ipapi", str(SAMPLE)))


class LocalLists(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.cache = Path(self.temp.name) / "feeds"
        self.opt = app.options(["--direct", "--ip", str(SAMPLE)])

    def test_prefix_asn_and_address_family(self):
        snap = {k: dict(app.parse_feed(k, feed(k)), state="cache") for k in app.FEEDS}
        v4 = app.list_results(SAMPLE, "AS13335", snap)
        self.assertEqual([s["hit"] for s in v4], [True, True, False, False, False, False])
        v6 = app.list_results(SAMPLE6, None, snap)
        self.assertIs(v6[0]["hit"], True)
        self.assertEqual(v6[1]["state"], "no_asn")
        self.assertTrue(all(r["hit"] is None and r["state"] == "unsupported" for r in v6[2:]))
        snap["tor"] = dict(app.parse_feed("tor", b"1.1.1.1\n"), state="fresh")
        self.assertTrue(app.list_results(SAMPLE, "AS13335", snap)[-1]["hit"])

    def test_truncated_and_malformed_lists(self):
        for key, raw in [("et", b""), ("cins", b"<html>oops</html>"), ("tor", b"1.1.1.1\nbad data"),
                         ("drop4", b'{"cidr":"1.0.0.0/8"}\n'), ("drop4", feed("drop6")),
                         ("asndrop", feed("asndrop").replace(b'"records":1', b'"records":10')),
                         ("drop4", feed("drop4").replace(b"1.1.1.0/24", b"0.0.0.0/0"))]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                app.parse_feed(key, raw)

    def test_cache_hit_and_cooldown(self):
        calls = []
        def capture(*params):
            calls.append(params)
            return dummy(*params)
        r = app.get_feed("drop4", self.opt, capture, self.cache)
        self.assertEqual(r["state"], "fresh")
        self.assertEqual(app.get_feed("drop4", self.opt, capture, self.cache)["state"], "cache")
        self.assertEqual(len(calls), 1)
        self.assertNotIn(str(SAMPLE), str(calls))
        (self.cache / "drop4.list").write_bytes(b"invalid")
        self.assertEqual(app.get_feed("drop4", self.opt, capture, self.cache)["state"], "cooldown")
        self.assertEqual(len(calls), 1)

    def test_stale_is_not_a_clean_or_positive_match(self):
        app.get_feed("blocklist", self.opt, dummy, self.cache)
        item = self.cache / "blocklist.list"
        then = app.time.time() - app.FEED_TTL["blocklist"] * 2
        os.utime(item, (then, then))
        cached = app.get_feed("blocklist", self.opt, lambda *p: self.fail("unexpected request"), self.cache)
        self.assertEqual(cached["state"], "stale")
        row = app.list_results(SAMPLE, None, {"blocklist": cached})
        self.assertIsNone(next(r for r in row if r["id"] == "blocklist")["hit"])

    def test_offline_never_enters_transport_or_installs_dependencies(self):
        app.get_feed("drop4", self.opt, dummy, self.cache)
        with patch.object(app, "feed_cache", return_value=self.cache), patch.object(
                app.subprocess, "run", side_effect=AssertionError("network in offline mode")), \
                redirect_stdout(io.StringIO()) as stdout:
            rc = app.main(["--offline", "--ip", str(SAMPLE), "-j"])
        self.assertEqual(rc, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["route"], "offline")
        self.assertEqual(result["results"][0]["intel"][0]["summary"]["matches"], 1)
        self.assertNotIn(str(SAMPLE), stdout.getvalue())

    def test_missing_cache_does_not_materialize_files_or_say_clean(self):
        opt = app.options(["--offline", "--ip", "1.1.1.2"])
        out = app.collect(opt, lambda *p: self.fail("unexpected network"), self.cache)
        self.assertFalse(self.cache.exists())
        score = out["results"][0]["intel"][0]["summary"]
        self.assertIsNone(score["score"])
        self.assertEqual(score["rating"], "证据不足")
        self.assertNotIn("未命中", app.render(out))

    def test_current_egress_is_private_by_default(self):
        calls = []
        def checked(*args):
            calls.append(args)
            return dummy(*args)
        with patch.dict(os.environ, SECRETS):
            data = app.collect(app.options(["--intel", "--direct"]), checked, self.cache)
        self.assertEqual(sum(q[1] == "intel" for q in calls), 4)
        self.assertTrue(all(not q[0].target for q in calls if q[1] == "intel"))
        self.assertFalse(data["results"][0]["intel"][0]["submitted"])
        self.assertNotIn(str(SAMPLE), json.dumps(data))
        self.assertTrue(all(not f.name.endswith((".json", ".html")) for f in self.cache.iterdir()))

    def test_explicit_mode_keeps_target_separate_from_network_family(self):
        calls = []
        def checked(*args):
            calls.append(args)
            return dummy(*args)
        with patch.dict(os.environ, SECRETS):
            result = app.collect(self.opt, checked, self.cache)
        self.assertEqual(len(calls), 13)
        self.assertTrue(all(c[2] is None for c in calls))
        self.assertTrue(all(c[1] in ("feed", "intel") for c in calls))
        bundle = result["results"][0]["intel"][0]
        self.assertTrue(bundle["submitted"])
        self.assertEqual(bundle["summary"]["sources_used"], 6)
        self.assertEqual(bundle["summary"]["rating"], "高")
        self.assertEqual(bundle["summary"]["matches"], 2)
        self.assertEqual(bundle["asn"], "AS13335")
        text = app.render(result) + app.svg_report(result) + app.html_report(result) + json.dumps(result)
        self.assertNotIn(str(SAMPLE), text)
        self.assertTrue(all(k not in text for k in SECRETS.values()))
        self.assertIn("近 90 天举报 8 次", text)
        self.assertIn("Mississauga", app.render(app.demo_report()))
        ET.fromstring(app.svg_report(result))

    def test_egress_disagreement_disables_forwarding(self):
        def check(url, kind, *args):
            if url == app.SOURCES["ippure"][1]:
                return 200, b'{"ip":"1.1.1.2"}', 3
            if kind == "intel":
                self.assertEqual(url.target, "")
            return dummy(url, kind, *args)
        opts = app.options(["--direct", "--provider", "both", "--share-ip"])
        result = app.collect(opts, check, self.cache)
        self.assertEqual(len(result["results"][0]["intel"]), 2)
        self.assertTrue(all(not b["submitted"] for b in result["results"][0]["intel"]))

    def test_proxy_never_falls_back(self):
        seen = []
        def stop(*args):
            seen.append(args)
            raise app.Failure("连接失败")
        settings = app.options(["--ip", str(SAMPLE), "-x", "socks5h://127.0.0.1:7890"])
        data = app.collect(settings, stop, self.cache)
        self.assertTrue(data["stopped"])
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][3], settings.route)
        self.assertNotIn("127.0.0.1", app.render(data))


class LocalModel(unittest.TestCase):
    def test_grades_and_no_evidence(self):
        self.assertEqual([app.rating(n) for n in (0, 15, 16, 39, 40, 69, 70, 100)], [0, 0, 1, 1, 2, 2, 3, 3])
        self.assertIsNone(app.assessment([], [], "未知")["score"])
        for key, expected in [("drop4", 90), ("drop6", 90), ("asndrop", 90), ("et", 85),
                              ("cins", 75), ("blocklist", 70), ("tor", 65)]:
            signal = [{"hit": True, "name": "test", "id": key}]
            self.assertEqual(app.assessment([], signal, "未知")["score"], expected)

    def test_no_duplicate_votes(self):
        anon = {"flags": {"is_vpn": True, "is_proxy": True}}
        self.assertEqual(app.assessment([anon, anon], [], "未知")["score"], 50)
        self.assertEqual(app.assessment([anon, anon], [], "托管")["score"], 53)

    def test_reputation_thresholds(self):
        for item in ({"id": "vt", "votes": {"malicious": 3}}, {"id": "abuse", "score": 75},
                     {"id": "crowd", "reputation": "malicious"}):
            self.assertEqual(app.assessment([item], [], "未知")["score"], 80)
        all_data = [app.parse_intel(encode(fixture(s)), s, SAMPLE) for s in app.INTEL_NAMES]
        result = app.assessment(all_data, [{"hit": True, "id": "drop4", "name": "test"}], "托管")
        self.assertEqual([part["points"] for part in result["categories"]], [90, 45, 80, 25, 35])
        self.assertEqual(result["score"], 100)


if __name__ == "__main__":
    unittest.main()
