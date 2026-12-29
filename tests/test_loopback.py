"""Loopback-only tests using the host's curl and a temporary test certificate.

The proxy never forwards data. Domains under .invalid exist only in the test
process. No credentials, trust-store changes or live IP queries are required.
"""
import json
import os
from pathlib import Path
import socketserver
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from support import launcher, load_app


def receive(sock, size):
    buf = bytearray()
    while len(buf) < size:
        part = sock.recv(size - len(buf))
        if not part:
            raise EOFError
        buf.extend(part)
    return bytes(buf)


def header(sock):
    data = bytearray()
    while not data.endswith(b"\r\n\r\n"):
        if len(data) >= 8192:
            raise ValueError("unexpected header length")
        data.extend(receive(sock, 1))
    return bytes(data)


class LocalFixture(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(4)
        server = self.server
        try:
            if server.kind == "socks5h":
                version, count = receive(sock, 2)
                if version != 5 or b"\x00" not in receive(sock, count):
                    raise ValueError("unexpected SOCKS greeting")
                sock.sendall(b"\x05\x00")
                if receive(sock, 4) != b"\x05\x01\x00\x03":
                    raise ValueError("SOCKS must delegate a hostname to the proxy")
                name = receive(sock, receive(sock, 1)[0])
                port = int.from_bytes(receive(sock, 2), "big")
                server.events.append(("SOCKS", name.decode("ascii"), port))
                sock.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            elif server.kind == "http":
                first = header(sock).split(b"\r\n")[0]
                server.events.append(first.decode("ascii"))
                if server.refuse:
                    sock.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                    return
                sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            with server.context.wrap_socket(sock, server_side=True) as tls:
                message = header(tls)
                server.events.append(message.split(b"\r\n")[0].decode("ascii"))
                server.headers.append(message.lower())
                data = server.data
                response = (b"HTTP/1.1 " + str(server.status).encode() + b" Response\r\n"
                            b"Content-Type: application/json\r\nConnection: close\r\n"
                            b"Location: https://never.invalid/\r\n"
                            b"Content-Length: " + str(len(data)).encode() + b"\r\n\r\n")
                tls.sendall(response)
                if not message.startswith(b"HEAD "):
                    tls.sendall(data)
        except (ssl.SSLError, EOFError, BrokenPipeError, ConnectionResetError):
            # Negative tests intentionally abort on a rejected certificate or body.
            pass
        except Exception as error:
            server.errors.append(str(error))


class CurlLoopback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        d = Path(cls.temp.name)
        cls.cert, key, conf = d / "server.crt", d / "key.pem", d / "test.cnf"
        conf.write_text("[req]\nprompt=no\ndistinguished_name=subject\nx509_extensions=ext\n"
                        "[subject]\nCN=check.invalid\n[ext]\nbasicConstraints=critical,CA:TRUE\n"
                        "subjectAltName=DNS:check.invalid,DNS:site.invalid,IP:127.0.0.1\n")
        openssl = Path("/usr/bin/openssl")
        if os.name == "nt":
            openssl = Path(os.environ["ProgramFiles"]) / "Git" / "usr" / "bin" / "openssl.exe"
        if not openssl.is_file():
            raise unittest.SkipTest("The optional local TLS tests require OpenSSL")
        subprocess.run([str(openssl), "req", "-new", "-x509", "-nodes", "-days", "1",
                        "-newkey", "rsa:2048", "-keyout", str(key), "-out", str(cls.cert),
                        "-config", str(conf), "-sha256"], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=20)
        cls.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.ctx.load_cert_chain(str(cls.cert), str(key))

    def setUp(self):
        self.app = app = load_app()
        app.SOURCES = {"ipquery": ("IPQuery", "https://check.invalid/?format=json")}
        app.SITES = {"chatgpt": ("ChatGPT", "https://site.invalid/")}
        self.server = srv = socketserver.TCPServer(("127.0.0.1", 0), LocalFixture)
        self.port = srv.server_address[1]
        srv.kind, srv.refuse, srv.status = "http", False, 200
        srv.context, srv.events, srv.errors, srv.headers = self.ctx, [], [], []
        srv.data = b'{"ip":"1.1.1.1","risk":{"risk_score":0},"token":"discard"}'
        self.worker = threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True)
        self.worker.start()
        self.original = app.curl_args

        def local_ca(*args):
            cmd = self.original(*args)
            # This only changes trust for the subprocess in this test.
            return cmd[:2] + ["--cacert", str(self.cert)] + cmd[2:]
        app.curl_args = local_ca

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=3)
        self.assertEqual(self.server.errors, [])

    def run_report(self, *extra):
        proxy = "%s://127.0.0.1:%d" % (self.server.kind, self.port)
        return self.app.collect(self.app.options(["-x", proxy, *extra]))

    def test_http_connect_and_head(self):
        with patch.dict(os.environ, {"NO_PROXY": "*", "HTTPS_PROXY": "http://127.0.0.1:1"}):
            report = self.run_report("--sites", "chatgpt")
        self.assertTrue(report["complete"], report)
        self.assertEqual(self.server.events, ["CONNECT check.invalid:443 HTTP/1.1",
                                             "GET /?format=json HTTP/1.1",
                                             "CONNECT site.invalid:443 HTTP/1.1", "HEAD / HTTP/1.1"])
        for request in self.server.headers:
            for marker in (b"authorization:", b"cookie:", b"1.1.1.1", b"127.0.0.1"):
                self.assertNotIn(marker, request)
        output = json.dumps(report) + self.app.render(report)
        for marker in ("discard", "1.1.1.1", "127.0.0.1"):
            self.assertNotIn(marker, output)

    def test_reputation_key_is_private_and_host_specific(self):
        # Local TLS terminates here. Use a test value, never a real key.
        test_key = "fixture-value-only"
        self.app.INTEL_BASE["abuse"] = "https://check.invalid/api/v2/check"
        self.app.INTEL_BASE["technik"] = "https://site.invalid/ipgeo/"
        route = self.app.proxy_url("http://127.0.0.1:%d" % self.port)
        with patch.dict(os.environ, {"IPSAFE_ABUSEIPDB_KEY": test_key}):
            for provider in ["abuse", "technik"]:
                query = self.app.IntelQuery(provider, "1.1.1.1")
                response = self.app.request(query, "intel", None, route)
                self.assertEqual(response[0], 200)
        self.assertEqual(self.server.events, [
            "CONNECT check.invalid:443 HTTP/1.1",
            "GET /api/v2/check?ipAddress=1.1.1.1&maxAgeInDays=90 HTTP/1.1",
            "CONNECT site.invalid:443 HTTP/1.1", "GET /ipgeo/1.1.1.1 HTTP/1.1"])
        self.assertIn(b"key: fixture-value-only", self.server.headers[0])
        self.assertNotIn(test_key.encode(), self.server.headers[1])
        self.assertNotIn(test_key, str(self.server.events))

    def test_feed_never_includes_target_and_no_second_fetch(self):
        self.app.FEEDS["tor"] = "https://site.invalid/torlist"
        self.server.data = b"192.0.2.1\n"
        options = self.app.options(["-x", "http://127.0.0.1:%d" % self.port, "--ip", "1.1.1.1"])
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d) / "feeds"
            a = self.app.get_feed("tor", options, self.app.request, directory)
            b = self.app.get_feed("tor", options, self.app.request, directory)
            self.assertEqual((a["state"], b["state"]), ("fresh", "cache"))
        self.assertEqual(self.server.events, ["CONNECT site.invalid:443 HTTP/1.1", "GET /torlist HTTP/1.1"])
        self.assertNotIn(b"1.1.1.1", self.server.headers[0])

    def test_full_get_checks_headers_without_replaying_ip(self):
        self.app.EDGES = {}
        self.app.PAGES = {}
        report = self.run_report("--full", "--provider", "ipquery", "--sites", "chatgpt")
        self.assertTrue(report["complete"], report)
        self.assertEqual(self.server.events[-1], "GET / HTTP/1.1")
        self.assertEqual(len(self.server.events), 4)
        site = report["results"][0]["sites"][0]
        self.assertEqual(site["result"], "可达")
        self.assertIsNone(site["country_code"])
        self.assertNotIn("1.1.1.1", self.app.svg_report(report))
        self.assertNotIn("discard", self.app.html_report(report))

    def test_socks_delegates_names(self):
        self.server.kind = "socks5h"
        report = self.run_report("--sites", "chatgpt")
        self.assertTrue(report["complete"], report)
        self.assertEqual(self.server.events[::2],
                         [("SOCKS", "check.invalid", 443), ("SOCKS", "site.invalid", 443)])

    def test_direct_tls_with_local_destination(self):
        self.server.kind = "direct"
        self.app.HTTPS_PORT = self.port
        local_ca = self.app.curl_args

        def direct_fixture(*args):
            cmd = local_ca(*args)
            return cmd[:2] + ["--connect-to", ":443:127.0.0.1:%d" % self.port] + cmd[2:]
        self.app.curl_args = direct_fixture
        opt = self.app.options(["--direct", "-4", "--sites", "chatgpt"])
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:1"}):
            report = self.app.collect(opt)
        self.assertTrue(report["complete"], report)
        self.assertEqual(self.server.events, ["GET /?format=json HTTP/1.1", "HEAD / HTTP/1.1"])
        self.assertIn("1.1.*.*", self.app.render(report))
        self.assertNotIn("1.1.1.1", self.app.render(report))

    def test_untrusted_https_proxy_fails(self):
        self.server.kind = "https"
        self.app.curl_args = self.original
        report = self.run_report()
        self.assertFalse(report["complete"])
        self.assertFalse(self.server.headers)

    def test_no_redirect_followed(self):
        self.server.status = 302
        report = self.run_report("--sites", "chatgpt")
        self.assertFalse(report["complete"])
        self.assertIn("302", self.app.render(report))
        self.assertEqual(len(self.server.events), 2)

    def test_too_large(self):
        self.server.data = b" " * (self.app.BODY_LIMIT + 500)
        report = self.run_report()
        self.assertFalse(report["complete"])
        self.assertIn("curl 63", self.app.render(report))

    def test_certificate_failure(self):
        self.app.curl_args = self.original
        report = self.run_report("--sites", "chatgpt")
        self.assertFalse(report["complete"])
        self.assertEqual(len(self.server.events), 1)
        self.assertIn("证书", self.app.render(report))

    def test_real_cli_rejected_proxy(self):
        # The unmodified script sees only this local proxy, which refuses CONNECT.
        self.server.refuse = True
        with tempfile.TemporaryDirectory() as d:
            output, secret = Path(d) / "report.json", Path(d) / "trace"
            (Path(d) / ".curlrc").write_text("trace = " + str(secret) + "\n")
            env = dict(os.environ, HOME=d, CURL_HOME=d, NO_PROXY="*", no_proxy="*",
                       HTTPS_PROXY="http://127.0.0.1:1", SSLKEYLOGFILE=str(secret))
            proc = subprocess.run([*launcher(), "-x", "http://127.0.0.1:%d" % self.port,
                                   "--provider", "both", "--sites", "ai", "-o", str(output)],
                                  timeout=15, capture_output=True, env=env)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertFalse(json.loads(proc.stdout)["complete"])
            self.assertEqual(output.read_bytes(), proc.stdout.replace(b"\r\n", b"\n"))
            if os.name != "nt":
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertFalse(secret.exists())
            self.assertEqual(self.server.events, ["CONNECT api.ipquery.io:443 HTTP/1.1"])
            self.assertNotIn(b"127.0.0.1", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
