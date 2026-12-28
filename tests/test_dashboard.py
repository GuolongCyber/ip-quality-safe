"""Dark terminal and local HTML regression tests, no browser or network required."""
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
import io
import os
import re
import tempfile
import unittest
from unittest.mock import patch

from support import load_app

app = load_app()


class Dashboard(unittest.TestCase):
    def test_apple_basic_80_column_terminal(self):
        with patch.dict(os.environ, {"TERM_PROGRAM": "Apple_Terminal"}):
            text = app.render(app.demo_report(), color=True, cols=79)
        for line in text.splitlines():
            self.assertTrue(line.startswith("\033[48;5;234m"))
            self.assertTrue(line.endswith("\033[0m"))
            clean = re.sub(r"\033\[[0-9;]*m", "", line)
            self.assertEqual(app.width(clean), 79)
        self.assertIn("IP2Loc", next(x for x in text.splitlines() if "IPPure" in x))

    def test_true_color_background_and_plain_text(self):
        with patch.dict(os.environ, {"TERM_PROGRAM": "", "COLORTERM": "truecolor"}):
            text = app.render(app.demo_report(), color=True)
        self.assertIn("\033[48;2;14;24;41m", text)
        self.assertNotIn("\033", app.render(app.demo_report()))

    def test_failed_checks_still_open_and_errors_are_grouped(self):
        report = app.demo_report()
        report.update(demo=False, route="direct", complete=False)
        row = report["results"][0]
        row["sites"] = [dict(id=k, name=v, error="超时（curl 28）", group="web")
                        for k, v in (("google", "Google"), ("wikipedia", "Wiki"))]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            with patch.object(app, "collect", return_value=report), patch.object(app, "check_curl"), \
                 patch.object(app, "launch_report", return_value=True) as launch, \
                 redirect_stdout(io.StringIO()) as stdout:
                rc = app.main(["--direct", "--full", "--open", "-o", str(path)])
            self.assertEqual(rc, 1)
            launch.assert_called_once_with(str(path))
            self.assertEqual(stdout.getvalue().count("curl 28"), 1)
            content = path.read_text(encoding="utf-8")
            self.assertIn("Google、Wiki", content)
            self.assertIn("<svg", content)
            self.assertIn("Content-Security-Policy", content)
            self.assertNotIn("合成数据", content)

    def test_temporary_html_only_when_requested(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(app.tempfile, "mkdtemp", return_value=tmp), \
             patch.object(app, "launch_report", return_value=True) as launch, \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(app.main(["--demo"]), 0)
            launch.assert_not_called()
            self.assertEqual(app.main(["--demo", "--open"]), 0)
            report = Path(tmp) / "report.html"
            launch.assert_called_once_with(str(report))
            self.assertIn("合成数据", report.read_text(encoding="utf-8"))
            with self.assertRaises(app.UserError):
                app.main(["--demo", "--open", "-o", str(report)])
            self.assertEqual(launch.call_count, 1)

    def test_fail_closed_and_never_open_untrusted_urls(self):
        for args in [["--preview", "--open"], ["--demo", "--open", "-j"],
                     ["--demo", "--open", "-o", "unsafe.txt"]]:
            with self.assertRaises(app.UserError):
                app.options(args)
        with self.assertRaises(app.UserError):
            app.launch_report("https://example.invalid/report.html")
        with self.assertRaises(app.UserError):
            app.launch_report("script.cmd")

    def test_open_only_the_fresh_absolute_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Example & Report.html"
            app.save(path, app.html_report(app.demo_report()))
            if os.name == "nt":
                with patch.object(app.os, "startfile") as invoke:
                    self.assertTrue(app.launch_report(str(path)))
                    invoke.assert_called_once_with(str(path))
            else:
                with patch.object(app.subprocess, "run") as invoke:
                    self.assertTrue(app.launch_report(str(path)))
                    call = invoke.call_args.args[0]
                    self.assertEqual(call[1], str(path))
                    self.assertIn(call[0], ("/usr/bin/open", "/usr/bin/xdg-open"))
                    self.assertNotIn("shell", invoke.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
