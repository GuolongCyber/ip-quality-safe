"""Offline behavior, privacy properties and command-line compatibility."""
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from support import launcher, load_app

app = load_app()
PROXY = "socks5h://127.0.0.1:19090"
# Synthetic fields; the public resolver address is just input, never a request target.
SAMPLE = {"ip": "1.1.1.1", "isp": {"asn": "AS13335", "org": "example"},
          "location": {"country_code": "AU", "city": "secret", "latitude": 51.12345},
          "risk": {"risk_score": 0, "is_tor": False, "is_vpn": True, "is_proxy": "true"}}


def run_cli(*args):
    return subprocess.run([*launcher(), *args], capture_output=True,
                          text=True, encoding="utf-8", timeout=15, check=False)


class Interface(unittest.TestCase):
    def test_usage_and_self_test(self):
        for args in [(), ("--help",), ("--self-test",), ("--version",)]:
            proc = run_cli(*args)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(proc.stdout.strip())

    def test_no_implicit_route(self):
        for args in [["-4"], ["-j"], ["-I", "-S", "-n"], ["--sites", "ai"]]:
            with self.assertRaises(app.UserError):
                app.options(args)

    def test_safe_preview(self):
        proc = run_cli("--preview", "-x", PROXY, "--sites", "chatgpt,ai,chatgpt",
                       "--provider", "both", "-I", "-S", "-n")
        self.assertEqual(proc.returncode, 0)
        self.assertNotIn("127.0.0.1", proc.stdout)
        self.assertEqual(proc.stdout.count("GET "), 2)
        self.assertEqual(proc.stdout.count("HEAD "), len(app.GROUPS["ai"]))
        self.assertEqual(proc.stdout.count("chatgpt.com/"), 1)

    def test_bad_args_never_echo_secrets(self):
        proc = run_cli("--preview", "-x", "http://name:veryprivatetext@127.0.0.1:8080")
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("veryprivatetext", proc.stdout + proc.stderr)

    def test_preview_json(self):
        proc = run_cli("--preview", "-j", "-x", PROXY, "--provider", "ipify", "-6")
        self.assertNotIn("127.0.0.1", proc.stdout)
        result = json.loads(proc.stdout)
        self.assertIs(result["preview"], True)
        self.assertEqual(result["plan"][0]["requests"], [{"method": "GET", "url": app.IPIFY[6]}])

    def test_mutually_exclusive_or_invalid(self):
        for args in [["--direct", "-x", PROXY], ["-x", PROXY, "-x", PROXY],
                     ["--direct", "--dual", "-6"], ["-x", PROXY, "--dual"],
                     ["--direct", "-6", "-4"], ["--direct", "--sites", "https://example.invalid"],
                     ["--direct", "--sites", "ai,"], ["--direct", "--provider", "unknown"],
                     ["--dir"], ["-y"], ["--preview", "-o", "unused.json"]]:
            with self.subTest(args=args), self.assertRaises(app.UserError):
                app.options(args)

    def test_only_literal_proxy(self):
        for raw in ["", "http://localhost", "https://host.invalid:8080",
                    "http://127.0.0.1:88/path", "socks4://127.0.0.1:88",
                    "http://127.0.0.1:88?x", "http://127.0.0.1:0",
                    "http://127.0.0.1:99999", "http://0.0.0.0:80", "http://[::]:80",
                    "socks5h://[fe80::a%en0]:88", "http://127.0.0.1:8080\n",
                    "file:///etc/hosts", "http://localhost:80#x"]:
            with self.subTest(raw=raw), self.assertRaises(app.UserError):
                app.proxy_url(raw)
        self.assertEqual(app.proxy_url("socks5://localhost:19090").url, PROXY)
        self.assertEqual(app.proxy_url("https://[::1]:8080").address, "::1")


class Privacy(unittest.TestCase):
    def test_projection_redaction_zero_and_null(self):
        raw = json.dumps(SAMPLE).encode()
        addr, item = app.parse_source(raw, "ipquery", 4, False)
        self.assertEqual(str(addr), SAMPLE["ip"])
        self.assertEqual(item["ip"], "1.1.*.*")
        self.assertEqual(item["score"], 0)
        self.assertIs(item["flags"]["is_tor"], False)
        self.assertIsNone(item["flags"]["is_proxy"])
        self.assertIsNone(item["flags"]["is_mobile"])
        self.assertEqual(item["asn"], "AS13335")
        self.assertEqual(item["country_code"], "AU")
        for value in [SAMPLE["ip"], "secret", "latitude", "example", "51.12345"]:
            self.assertNotIn(value, json.dumps(item))

    def test_ipv6_and_full_ip(self):
        ip = "2606:4700:4700::1111"
        for full in [True, False]:
            addr, item = app.parse_source(json.dumps({"ip": ip}).encode(), "ipify", 6, full)
            self.assertEqual(ip, str(addr))
            self.assertEqual(item["ip"], ip if full else "2606:4700:*:*:*:*:*:*")
            self.assertNotIn("score", item)
        self.assertEqual(app.mask(ipaddress.ip_address("2001:db8::1")), "2001:0db8:*:*:*:*:*:*")

    def test_ippure_and_invalid_values(self):
        val = {"ip": "1.1.1.1", "asn": 13335, "isResidential": True,
               "countryCode": "AU", "fraudScore": 12}
        item = app.parse_source(json.dumps(val).encode(), "ippure", None, False)[1]
        self.assertEqual(item["asn"], "AS13335")
        self.assertEqual(item["score"], 12)
        self.assertIs(item["flags"]["is_residential"], True)
        for risk in [True, -1, 101, "0", [], {}]:
            val.update(asn="AS13335\nsecret", countryCode="US\x1b[31m", fraudScore=risk)
            item = app.parse_source(json.dumps(val).encode(), "ippure", None, False)[1]
            self.assertIsNone(item["asn"])
            self.assertIsNone(item["country_code"])
            self.assertIsNone(item["score"])
            self.assertNotIn("secret", json.dumps(item))

    def test_invalid_bodies_and_addresses(self):
        bodies = [b"", b"not-json", b"[]", b"null", b"\xff", b"{}",
                  b'{"ip":"1.1.1.1","ip":"1.1.1.1"}', b'{"ip":"1.1.1.1","score":NaN}',
                  b'{"ip":"1.1.1.1","error":"bad"}', b'{"ip":"1.1.1.1","success":false}',
                  b'[' * 2000 + b']' * 2000, b' ' * 33000 + b'{"ip":"1.1.1.1"}']
        bodies += [json.dumps({"ip": value}).encode() for value in
                   [1, None, "::1", "127.0.0.1", "192.168.3.2", "0.0.0.0", "224.1.2.3",
                    "999.1.2.3", "::ffff:127.0.0.1", "1.1.1.1\n", "2001:db8::1%test"]]
        for body in bodies:
            with self.assertRaises(app.Failure):
                app.parse_source(body, "ipquery", None, False)
        with self.assertRaises(app.Failure):
            app.parse_source(b'{"ip":"1.1.1.1"}', "ipify", 6, False)

    def test_exclusive_output_and_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            ordinary, symlink = Path(d) / "new.json", Path(d) / "link.json"
            paths = [ordinary]
            if os.name != "nt":
                symlink.symlink_to(ordinary)
                with self.assertRaises(app.UserError):
                    app.save(symlink, "bad")
                paths.append(symlink)
            self.assertFalse(ordinary.exists())
            app.save(ordinary, "original")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(ordinary.stat().st_mode), 0o600)
            for path in paths:
                with self.assertRaises(app.UserError):
                    app.save(path, "bad")
            self.assertEqual(ordinary.read_text(), "original")

    def test_different_egresses_never_merged(self):
        def fake(url, head, family, route):
            ip = "1.1.1.1" if "ipquery" in url else "1.1.1.2"
            return 200, json.dumps({"ip": ip}).encode(), 1
        report = app.collect(app.options(["--direct", "--provider", "both"]), fake)
        row = report["results"][0]
        self.assertFalse(row["same_egress"])
        self.assertEqual(len(row["checks"]), 2)
        self.assertIn("出口不同", app.render(report))
        for value in ["1.1.1.1", "1.1.1.2"]:
            self.assertNotIn(value, json.dumps(report) + app.render(report))


class Transport(unittest.TestCase):
    def test_fixed_targets_and_options(self):
        http = app.proxy_url("http://127.0.0.1:8080")
        for route in [None, http, app.proxy_url(PROXY), app.proxy_url("https://[::1]:8443")]:
            for head, targets in [(True, app.SITES), (False, app.SOURCES)]:
                for _, url in targets.values():
                    args = app.curl_args(url, head, 6, route)
                    self.assertEqual(args[:2], [app.CURL, "-q"])
                    self.assertEqual(args[args.index("--url") + 1], url)
                    self.assertEqual(args[args.index("--proto") + 1], "=https")
                    self.assertEqual(args[args.index("--noproxy") + 1], "" if route else "*")
                    self.assertEqual(args[args.index("--proxy") + 1], route.url if route else "")
                    self.assertEqual("--ipv6" in args, not route)
                    self.assertEqual("--head" in args, head)
                    self.assertIn("--tlsv1.2", args)
                    self.assertFalse(set(args) & {"--location", "-L", "-d", "--data", "--form",
                                                  "--upload-file", "--insecure", "-k", "--config"})
        for target in ["http://api.ipquery.io/", "file:///etc/hosts",
                       "https://api.ipquery.io/?ip=1.1.1.1", "https://example.invalid/"]:
            with self.assertRaises(app.Failure):
                app.curl_args(target, False, None, None)

    def test_environment_isolation_and_peer(self):
        meta = b'{"ip":"1.1.1.1"}\n200|0|0|1|127.0.0.1|19090|0.111'
        malicious = {"NO_PROXY": "*", "HTTPS_PROXY": "http://trap.invalid:1234",
                     "ALL_PROXY": "http://trap.invalid", "CURL_HOME": "/tmp", "SSLKEYLOGFILE": "secret"}
        with patch.dict(os.environ, malicious), patch.object(app.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, meta)
            code, data, ms = app.request(app.SOURCES["ipquery"][1], False, None, app.proxy_url(PROXY))
            self.assertEqual((code, data, ms), (200, b'{"ip":"1.1.1.1"}', 111))
            self.assertFalse(set(run.call_args.kwargs["env"]) & set(malicious))
            self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
            self.assertFalse(run.call_args.kwargs.get("shell", False))
            for bad in [b"200|1|0|1|127.0.0.1|19090|1", b"200|0|0|0|127.0.0.1|19090|1",
                        b"200|0|1|1|127.0.0.1|19090|1", b"200|0|0|1|127.0.0.1|443|1",
                        b"200|0|0|1|127.0.0.2|19090|1", b"bad", b"200|0|0|1|127.0.0.1|19090|nan"]:
                run.return_value = subprocess.CompletedProcess([], 0, b"{}\n" + bad)
                with self.assertRaises(app.Failure):
                    app.request(app.SOURCES["ippure"][1], False, None, app.proxy_url(PROXY))

    def test_proxy_failure_stops_all_requests(self):
        calls = []
        def fail(url, head, family, route):
            calls.append(route)
            raise app.Failure("offline")
        args = app.options(["-x", PROXY, "--provider", "both", "--sites", "ai,media"])
        result = app.collect(args, fail)
        self.assertEqual(calls, [app.proxy_url(PROXY)])
        self.assertFalse(result["complete"])
        self.assertNotIn("127.0.0.1", app.render(result))

    def test_site_status_not_unlock(self):
        def fake(url, head, family, route):
            if head:
                return 403, b"secret", 10
            return 200, json.dumps(SAMPLE).encode(), 2
        report = app.collect(app.options(["--direct", "--sites", "chatgpt"]), fake)
        self.assertNotIn("secret", app.render(report))
        self.assertIn("请求被拒绝", app.render(report))
        for code in (301, 401, 403, 405, 429, 451, 503):
            self.assertNotEqual(app.site_status(200), app.site_status(code))

    def test_separate_ipv4_ipv6_partial_failure(self):
        def fake(url, head, family, route):
            if family == 6:
                raise app.Failure("offline")
            return 200, json.dumps(SAMPLE).encode(), 3
        opt = app.options(["--direct", "--dual", "--provider", "ipify"])
        result = app.collect(opt, fake)
        self.assertFalse(result["complete"])
        self.assertEqual([x["requested_family"] for x in result["results"]], [4, 6])
        self.assertEqual(result["results"][0]["checks"][0]["ip"], "1.1.*.*")
        self.assertEqual(app.source_url("ipify", 6), app.IPIFY[6])
        self.assertEqual(app.source_url("ipify", 4), app.IPIFY[4])


if __name__ == "__main__":
    unittest.main()
