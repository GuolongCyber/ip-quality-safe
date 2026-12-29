"""Keep one-screen layout, PNG export, CSP and the full evidence view in sync."""
import base64
import copy
import hashlib
from html.parser import HTMLParser
import re
import unittest
from xml.etree import ElementTree as ET

from support import load_app

app = load_app()


class Inspector(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.unsafe = []
        self.ids = []
        self.scripts = []
        self.policy = None
        self.in_script = False
        self.feed(page)
        self.close()

    def handle_starttag(self, tag, attrs):
        attrib = dict(attrs)
        if "id" in attrib:
            self.ids.append(attrib["id"])
        if tag == "script":
            self.in_script = True
            self.scripts.append("")
        if tag == "meta" and attrib.get("http-equiv") == "Content-Security-Policy":
            self.policy = attrib["content"]
        if tag in ("iframe", "object", "link", "embed", "form") or any(
                key.lower().startswith("on") or key in ("href", "src", "srcset", "data") for key, _ in attrs):
            self.unsafe.append(tag)

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.in_script:
            self.scripts[-1] += data


class Overview(unittest.TestCase):
    def setUp(self):
        self.data = app.demo_report()
        self.group = app.exit_groups(self.data)[0]

    def test_one_visible_summary_and_controls(self):
        page = app.html_report(self.data)
        parsed = Inspector(page)
        self.assertEqual(len(parsed.ids), len(set(parsed.ids)))
        for target in ("overview", "full", "evidence", "copy", "download", "status", "fallback"):
            self.assertIn(target, parsed.ids)
        self.assertIn('id="overview" aria-label="一屏总览">', page)
        self.assertIn('id="full" aria-label="完整报告" hidden', page)
        self.assertIn('id="evidence" aria-label="检测依据" hidden', page)
        self.assertIn("保存 PNG", page)
        self.assertIn("复制图片", page)
        self.assertIn(app.svg_report(self.data), page)

    def test_all_services_and_sources_fit_the_desktop_board(self):
        svg = app.overview_svg(self.data, self.group)
        root = ET.fromstring(svg)
        self.assertEqual(root.get("width"), "1536")
        self.assertLess(int(root.get("height")), 800)
        for item in self.data["results"][0]["sites"]:
            self.assertIn(item["name"], svg)
        for entry in self.group["checks"]:
            self.assertIn(entry["provider"], svg)
        for text in ("综合风险", "本地名单", "声誉信号", "位置对照", "合成数据", "服务与地区"):
            self.assertIn(text, svg)
        self.assertIn("27 个站点", svg)
        self.assertNotIn("复制图片", svg)

    def test_clipboard_is_write_only_and_png_is_local(self):
        controller = app.REPORT_JS
        for feature in ("'image/png'", "navigator.clipboard.write", "canvas.toBlob", "new ClipboardItem",
                        "URL.createObjectURL", "URL.revokeObjectURL", "fallback(await png"):
            self.assertIn(feature, controller)
        for forbidden in ("fetch(", "clipboard.read", "XMLHttpRequest", "sendBeacon", "localStorage", "eval(",
                          "WebSocket", "innerHTML", "http:", "https:"):
            self.assertNotIn(forbidden, controller)

    def test_fixed_script_only_even_with_injected_text(self):
        self.data["results"][0]["sites"][0]["name"] = '</script><script>bad()</script><img src=x onerror=bad()>'
        self.data["results"][0]["sites"][0]["status"] = '<a href="x">bad</a>'
        page = app.html_report(self.data)
        inspector = Inspector(page)
        self.assertFalse(inspector.unsafe)
        self.assertEqual(inspector.scripts, [app.REPORT_JS])
        digest = base64.b64encode(hashlib.sha256(app.REPORT_JS.encode()).digest()).decode()
        self.assertIn("script-src 'sha256-" + digest + "';", inspector.policy)
        self.assertIn("connect-src 'none'", inspector.policy)
        self.assertIn("img-src blob:", inspector.policy)
        self.assertNotIn("script-src 'unsafe-inline'", inspector.policy)
        self.assertEqual(len(re.findall(r"script-src ", inspector.policy)), 1)

    def test_family_switch_uses_independent_data(self):
        alternative = copy.deepcopy(self.data["results"][0])
        alternative["requested_family"] = 6
        for item in alternative["checks"]:
            item.update(ip="2001:0db8:*:*:*:*:*:*", version=6)
        self.data["results"].append(alternative)
        groups = app.exit_groups(self.data)
        self.assertEqual([g["label"] for g in groups], ["IPv4", "IPv6"])
        second = app.overview_svg(self.data, groups[1])
        self.assertIn("2001:0db8:", second)
        self.assertNotIn("192.0.*.*", second)
        self.assertIn('id="scope"', app.html_report(self.data))

    def test_mixed_routes_never_pool_scores(self):
        row = self.data["results"][0]
        row["same_egress"] = False
        row["checks"][1].update(exit_id="B", ip="198.51.*.*")
        other = copy.deepcopy(row["intel"][0])
        other["exit_id"] = "B"
        other["summary"]["score"] = 88
        row["intel"].append(other)
        a, b = app.exit_groups(self.data)
        self.assertEqual((len(a["checks"]), len(b["checks"])), (6, 1))
        self.assertNotIn("198.51.*.*", app.overview_svg(self.data, a))
        self.assertIn("198.51.*.*", app.overview_svg(self.data, b))
        self.assertNotEqual(a["bundle"]["summary"]["score"], b["bundle"]["summary"]["score"])

    def test_short_report_and_failure(self):
        for item in ({"provider": "ipify", "ip": "192.0.*.*", "version": 4, "elapsed_ms": 1, "exit_id": "A"},
                     {"provider": "ipify", "error": "连接失败"}):
            row = self.data["results"][0]
            row.update(checks=[item], intel=[], sites=[])
            page = app.html_report(self.data)
            self.assertIn("未取得地址" if "error" in item else "仅获取公网地址", page)
            self.assertNotIn("27 个站点", page)
            self.assertIn("检测依据", page)

    def test_compact_keeps_real_totals(self):
        compact = app.overview_svg(self.data, self.group, narrow=True)
        root = ET.fromstring(compact)
        self.assertLess(int(root.get("width")), int(root.get("height")))
        self.assertIn("27 个站点", compact)
        self.assertIn("合成数据", compact)
        self.assertIn("完整报告", compact)


if __name__ == "__main__":
    unittest.main()
