#!/bin/bash -p
# SPDX-License-Identifier: AGPL-3.0-only
# IP Quality Safe. Independent rewrite based on Stance-git/ip-quality.
# See NOTICE for the upstream revision and the changes in this version.
if [ -n "${BASH_VERSION:-}" ] && [ "${BASH_SOURCE[0]}" != "$0" ]; then
    printf '%s\n' '请直接运行 ip-safe.sh。' >&2
    return 2
fi
umask 077
if [ ! -x /usr/bin/python3 ]; then
    printf '%s\n' '需要系统 Python 3.9 或以上版本。没有安装任何软件。' >&2
    exit 3
fi
exec /usr/bin/python3 -I -S -B -X utf8 - "$@" <<'IPSAFE_PY'
import argparse
import ipaddress
import json
import math
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from typing import NamedTuple

VERSION = "1.0.0"
CURL = "/usr/bin/curl"
CLEAN_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
BODY_LIMIT = 32768
HTTPS_PORT = 443

# Fixed destinations only. Never concatenate an observed address or a response
# field into another request. There is deliberately no general URL option.
SOURCES = {
    "ipquery": ("IPQuery", "https://api.ipquery.io/?format=json"),
    "ippure": ("IPPure", "https://my.ippure.com/v1/info"),
    "ipify": ("ipify", "https://api64.ipify.org/?format=json"),
}
IPIFY = {4: "https://api.ipify.org/?format=json", 6: "https://api6.ipify.org/?format=json"}
SITES = {
    "chatgpt": ("ChatGPT", "https://chatgpt.com/"),
    "claude": ("Claude", "https://claude.ai/"),
    "gemini": ("Gemini", "https://gemini.google.com/"),
    "grok": ("Grok", "https://grok.com/"),
    "meta": ("Meta AI", "https://www.meta.ai/"),
    "netflix": ("Netflix", "https://www.netflix.com/"),
    "youtube": ("YouTube", "https://www.youtube.com/"),
    "disney": ("Disney+", "https://www.disneyplus.com/"),
    "spotify": ("Spotify", "https://open.spotify.com/"),
    "prime": ("Prime Video", "https://www.primevideo.com/"),
    "tiktok": ("TikTok", "https://www.tiktok.com/"),
}
GROUPS = {"ai": ("chatgpt", "claude", "gemini", "grok", "meta"),
          "media": ("netflix", "youtube", "disney", "spotify", "prime", "tiktok")}
FLAGS = {"is_vpn": "VPN", "is_proxy": "代理", "is_tor": "Tor", "is_datacenter": "机房",
         "is_mobile": "移动网络", "is_residential": "住宅"}
HELP = """IP Quality Safe  {version}     ·     本地出口 IP 检测

  ./ip-safe.sh --direct                       直连 IPQuery，按实际出口检测
  ./ip-safe.sh -x socks5h://127.0.0.1:7890     只走指定代理
  ./ip-safe.sh --preview --sites ai            离线预览将会访问的地址
  ./ip-safe.sh --self-test                     离线自检

联网时必须选择 --direct 或 -x。忽略环境代理和 .curlrc，代理失败不会改走直连。
服务方能看到连接出口。报告默认掩码，省略城市、坐标、代理地址和原始响应。

  --provider ipquery|ippure|both|ipify   默认 IPQuery。both 分别查询两家，ipify 只查 IP
  -4 / -6 / --dual                       指定地址族或直连双栈，默认自动选择
  --sites ai,media                       可选，逐个发送 HTTPS HEAD，不跟随跳转
  --sites chatgpt,claude,netflix         也可以从下面列表单选或组合
  -f, --full-ip                          只在本机报告中显示完整 IP
  -j, --json                             以 JSON 输出
  -o, --output FILE                      保存到新建的 .json 或 .txt 文件，权限 0600
  -I, -S, -n, --no-img                   兼容旧参数。无图床、邮件探测或自动安装
  -h, --help / --version                 查看帮助或版本

代理支持 http、https、socks5h，socks5 自动升级为远端解析。只接收 IP 和端口，
localhost 映射为 127.0.0.1。不接受账号密码。代理下 -4/-6 校验返回的出口地址族。
站点代号  {sites}
"""


class UserError(Exception):
    pass


class Failure(Exception):
    """Only fixed, local text is permitted here. Never relay curl or server data."""


class Route(NamedTuple):
    url: str
    address: str
    port: int


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UserError("参数无效或相互冲突。用 --help 查看用法。")


def proxy_url(raw):
    # No userinfo, local target-DNS lookups, paths, URLs in credentials or zones.
    match = re.fullmatch(r"(https?|socks5h?)://(localhost|[0-9.]+|\[[0-9A-Fa-f:]+\]):([0-9]{1,5})", raw)
    if not match:
        raise UserError("代理仅支持 协议://IP:端口。不要在命令行输入账号密码。")
    scheme, host, port = match.groups()
    if host == "localhost":
        host = "127.0.0.1"
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        raise UserError("代理 IP 无效。")
    if addr.is_unspecified or addr.is_multicast or not 1 <= int(port) <= 65535:
        raise UserError("代理地址或端口无效。")
    if scheme == "socks5":
        scheme = "socks5h"
    remote = "[%s]" % addr if addr.version == 6 else str(addr)
    return Route("%s://%s:%d" % (scheme, remote, int(port)), str(addr), int(port))


def options(args):
    p = Parser(prog="ip-safe.sh", add_help=False, allow_abbrev=False)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--direct", action="store_true")
    mode.add_argument("-x", "--proxy", action="append")
    family = p.add_mutually_exclusive_group()
    family.add_argument("-4", dest="family", action="store_const", const=4)
    family.add_argument("-6", dest="family", action="store_const", const=6)
    family.add_argument("--dual", action="store_true")
    p.add_argument("--provider", choices=(*SOURCES, "both"), default="ipquery")
    p.add_argument("--sites", default=None)
    p.add_argument("-j", "--json", action="store_true")
    p.add_argument("-f", "--full-ip", action="store_true")
    p.add_argument("-o", "--output")
    p.add_argument("--preview", action="store_true")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--version", action="store_true")
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("-I", "--no-img", "--no-image", "-S", "-n", action="store_true")
    opt = p.parse_args(args)
    if not args or opt.help or opt.version:
        print(VERSION if opt.version else HELP.format(version=VERSION, sites=", ".join(SITES)))
        sys.exit(0)
    if opt.self_test:
        if len(args) != 1:
            raise UserError("--self-test 请单独使用。")
        return opt
    if opt.proxy and (len(opt.proxy) != 1 or opt.dual):
        raise UserError("只接受一个代理。代理模式不支持 --dual。")
    opt.route = proxy_url(opt.proxy[0]) if opt.proxy else None
    if not (opt.route or opt.direct or opt.preview):
        raise UserError("未联网。请明确选择 --direct 或 -x，或用 --preview 预览。")
    selected = []
    for item in (opt.sites.split(",") if opt.sites is not None else ()):
        if item not in GROUPS and item not in SITES:
            raise UserError("未知站点。用 --help 查看可用代号。")
        selected.extend(GROUPS.get(item, (item,)))
    opt.sites = list(dict.fromkeys(selected))
    opt.providers = ["ipquery", "ippure"] if opt.provider == "both" else [opt.provider]
    opt.families = [4, 6] if opt.dual else [opt.family]
    if opt.output is not None:
        if opt.preview or not opt.output.lower().endswith((".txt", ".json")):
            raise UserError("输出仅支持新建的 .txt 或 .json 文件。预览模式不写文件。")
        if os.path.lexists(opt.output):
            raise UserError("输出路径已存在，未覆盖。")
        if opt.output.lower().endswith(".json"):
            opt.json = True
        elif opt.json:
            raise UserError("JSON 报告请使用 .json 后缀。")
    return opt


def source_url(name, family):
    if name == "ipify" and family:
        return IPIFY[family]
    return SOURCES[name][1]


def route_title(opt):
    if opt.route:
        return "指定代理 · " + opt.route.url.split(":")[0]
    return "直连" if opt.direct else "未选择网络路径"


def preview(opt):
    plan = []
    for family in opt.families:
        calls = [("GET", source_url(p, family)) for p in opt.providers]
        calls.extend(("HEAD", SITES[key][1]) for key in opt.sites)
        plan.append({"family": family or "auto",
                     "requests": [{"method": method, "url": url} for method, url in calls]})
    if opt.json:
        print(json.dumps({"preview": True, "route": route_title(opt), "plan": plan},
                         ensure_ascii=False, indent=2))
        return
    print("离线预览  ·  " + route_title(opt))
    for row in plan:
        print("自动选择地址族" if row["family"] == "auto" else "IPv%d" % row["family"])
        for item in row["requests"]:
            print("  %-5s %s" % (item["method"], item["url"]))
    print("未发起网络请求。实际检测时，目标服务会看到连接出口。")


def check_curl():
    try:
        proc = subprocess.run([CURL, "-q", "--version"], env=CLEAN_ENV, timeout=4,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True)
    except (OSError, subprocess.SubprocessError):
        raise Failure("系统 curl 不可用。")
    match = re.match(rb"curl (\d+)\.(\d+)\.(\d+)", proc.stdout)
    if not match or tuple(map(int, match.groups())) < (8, 7, 0):
        raise Failure("需要 curl 8.7.0 或以上版本以核验代理与响应限制。")


def curl_args(url, head, family, route):
    allowed = {v[1] for v in SITES.values()} if head else ({v[1] for v in SOURCES.values()} | set(IPIFY.values()))
    if url not in allowed or not url.startswith("https://"):
        raise Failure("目标不在 HTTPS 白名单内。")
    cmd = [CURL, "-q", "--silent", "--globoff", "--proto", "=https",
           "--proto-redir", "=https", "--max-redirs", "0", "--tlsv1.2",
           "--connect-timeout", "4", "--max-time", "9", "--retry", "0",
           "--user-agent", "IPQualitySafe/" + VERSION]
    if route:
        # Remote DNS via HTTP CONNECT or SOCKS5h. Never use a proxy hostname.
        cmd += ["--noproxy", "", "--proxy", route.url]
    else:
        cmd += ["--noproxy", "*", "--proxy", ""]
        if family:
            cmd += ["--ipv%d" % family]
    if head:
        cmd += ["--head", "--output", os.devnull]
    else:
        cmd += ["--max-filesize", str(BODY_LIMIT), "--header", "Accept: application/json"]
    fields = ("%{response_code}|%{ssl_verify_result}|%{num_redirects}|%{proxy_used}|"
              "%{remote_ip}|%{remote_port}|%{time_total}")
    cmd += ["--write-out", "\n" + fields, "--url", url]
    return cmd


def request(url, head, family, route):
    try:
        result = subprocess.run(curl_args(url, head, family, route), env=CLEAN_ENV,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=12, check=False)
    except subprocess.TimeoutExpired:
        raise Failure("超时")
    except OSError:
        raise Failure("无法启动 curl")
    if result.returncode:
        reason = {5: "代理解析失败", 6: "无法解析域名", 7: "连接失败",
                  28: "超时", 35: "TLS 握手失败", 51: "证书校验失败",
                  56: "隧道或连接失败", 60: "证书校验失败", 63: "响应超过大小限制",
                  77: "信任证书不可用", 97: "代理握手失败"}.get(result.returncode, "传输失败")
        raise Failure("%s（curl %d）" % (reason, result.returncode))
    body, sep, metrics = result.stdout.rpartition(b"\n")
    if not sep or len(body) > BODY_LIMIT or len(metrics) > 256:
        raise Failure("响应或连接信息异常")
    try:
        code, verify, hops, proxied, peer, port, elapsed = metrics.decode("ascii").split("|")
        if (verify != "0" or hops != "0" or proxied != ("1" if route else "0")
                or not re.fullmatch(r"[1-5][0-9]{2}", code)):
            raise ValueError
        peer = ipaddress.ip_address(peer)
        if route and (str(peer) != route.address or int(port) != route.port):
            raise ValueError
        if not route and (int(port) != HTTPS_PORT or (family and peer.version != family)):
            raise ValueError
        seconds = float(elapsed)
        if not 0 <= seconds <= 60:
            raise ValueError
    except ValueError:
        raise Failure("无法确认 TLS、响应状态或所选网络路径，已停止")
    return int(code), body, round(seconds * 1000)


def no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError
        obj[key] = value
    return obj


def invalid_number(_):
    raise ValueError


def obj(value):
    return value if isinstance(value, dict) else {}


def score(value):
    if type(value) in (float, int) and 0 <= value <= 100 and math.isfinite(value):
        return value
    return None


def mask(address):
    if address.version == 4:
        return ".".join(str(address).split(".")[:2]) + ".*.*"
    return ":".join(address.exploded.split(":")[:2]) + ":*:*:*:*:*:*"


def parse_source(data, provider, family, full):
    # Publish only typed, bounded fields. In particular no server-controlled
    # free text, console escapes, rDNS, coordinates, cookies or error bodies.
    try:
        if not 0 < len(data) <= BODY_LIMIT:
            raise ValueError
        value = json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicates,
                           parse_constant=invalid_number)
        raw = obj(value).get("ip")
        if not isinstance(raw, str) or not re.fullmatch(r"[a-fA-F0-9:.]{2,45}", raw):
            raise ValueError
        if "error" in value or value.get("success") is False:
            raise ValueError
        addr = ipaddress.ip_address(raw)
        if not addr.is_global or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
            raise ValueError
    except (ValueError, RecursionError, OverflowError):
        raise Failure("响应无效，未得到可信格式的公网地址")
    if family and family != addr.version:
        raise Failure("地址族不符，请求 IPv%d，实际返回 IPv%d" % (family, addr.version))
    item = {"provider": SOURCES[provider][0], "ip": str(addr) if full else mask(addr),
            "version": addr.version}
    if provider == "ipify":
        return addr, item
    if provider == "ipquery":
        risk = obj(value.get("risk"))
        raw_asn = obj(value.get("isp")).get("asn")
        cc = obj(value.get("location")).get("country_code")
        signals = {k: risk.get(k) for k in FLAGS if k != "is_residential"}
        metric, number = "risk_score", risk.get("risk_score")
    else:
        raw_asn, cc = value.get("asn"), value.get("countryCode")
        signals = {"is_residential": value.get("isResidential")}
        metric, number = "fraudScore", value.get("fraudScore")
    asn = None
    if isinstance(raw_asn, str) or (type(raw_asn) is int and 0 < raw_asn <= 4294967295):
        match = re.fullmatch(r"(?:AS)?([1-9][0-9]{0,9})", str(raw_asn))
        if match and int(match.group(1)) <= 4294967295:
            asn = "AS" + match.group(1)
    country = cc if isinstance(cc, str) and re.fullmatch(r"[A-Z]{2}", cc) else None
    item.update(asn=asn, country_code=country, metric=metric, score=score(number),
                flags={k: v if type(v) is bool else None for k, v in signals.items()})
    return addr, item


def site_status(code):
    if code in (301, 302, 303, 307, 308):
        return "跳转，未跟随"
    if 200 <= code < 300:
        return "站点有响应"
    if code >= 500:
        return "服务端错误"
    return {401: "需要认证", 403: "请求被拒绝", 404: "页面不存在",
            405: "不支持 HEAD", 407: "代理需要认证", 429: "受到限流",
            451: "访问受限"}.get(code, "状态待确认")


def collect(opt, fetch=request):
    report = {"version": VERSION, "time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "route": opt.route.url.split(":")[0] if opt.route else "direct",
              "masked": not opt.full_ip, "complete": True, "results": []}
    for family in opt.families:
        row = {"requested_family": family or "auto", "checks": [], "sites": [],
               "same_egress": None}
        report["results"].append(row)
        addresses = []
        for source in opt.providers:
            try:
                code, payload, elapsed = fetch(source_url(source, family), False, family, opt.route)
                if code != 200:
                    raise Failure("IP 查询返回 HTTP %d" % code)
                addr, result = parse_source(payload, source, family, opt.full_ip)
                addresses.append(addr)
                result["elapsed_ms"] = elapsed
                row["checks"].append(result)
            except Failure as err:
                row["checks"].append({"provider": SOURCES[source][0], "error": str(err)})
                report["complete"] = False
                if opt.route:
                    return report
        if len(addresses) > 1:
            row["same_egress"] = len(set(addresses)) == 1
        if not addresses:
            continue
        for site in opt.sites:
            title, url = SITES[site]
            try:
                code, _, elapsed = fetch(url, True, family, opt.route)
                row["sites"].append({"name": title, "http": code, "status": site_status(code),
                                     "elapsed_ms": elapsed})
            except Failure as err:
                row["sites"].append({"name": title, "error": str(err)})
                report["complete"] = False
                if opt.route:
                    return report
    return report


def render(report):
    route = report["route"]
    via = "直连" if route == "direct" else "指定代理 · " + route
    display = "地址已掩码" if report["masked"] else "显示完整 IP"
    lines = ["IP Quality Safe  " + VERSION, "%s  ·  %s  ·  %s" % (report["time_utc"], via, display)]
    for row in report["results"]:
        fam = row["requested_family"]
        lines.append("")
        lines.append("出口检测" if fam == "auto" else "IPv%d 出口检测" % fam)
        for item in row["checks"]:
            tag = item["provider"]
            if "error" in item:
                lines.append("  %s  ·  %s" % (tag, item["error"]))
                continue
            lines.append("  %s  ·  IPv%d  %s  ·  %d ms" % (tag, item["version"], item["ip"], item["elapsed_ms"]))
            if "metric" in item:
                value = item["score"]
                lines.append("  国家或地区  %s    ASN  %s    %s  %s" % (
                    item["country_code"] or "未知", item["asn"] or "未知",
                    item["metric"], "未知" if value is None else str(value)))
                lines.append("  " + "    ".join("%s %s" % (FLAGS[k], {True: "是", False: "否", None: "未知"}[v])
                                               for k, v in item["flags"].items()))
        if row["same_egress"] is False:
            lines.append("  两家返回的出口不同，不能把两组结果视为同一个 IP。")
        elif row["same_egress"] is True:
            lines.append("  两家返回的出口 IP 一致。评分口径不同，请分别参考。")
        if row["sites"]:
            lines.append("")
            lines.append("站点响应  ·  仅测 HTTPS HEAD，无法判断登录、播放或地区解锁")
            for site in row["sites"]:
                detail = site["error"] if "error" in site else "HTTP %d  %-5s  %d ms" % (
                    site["http"], site["status"], site["elapsed_ms"])
                lines.append("  %-12s  %s" % (site["name"], detail))
    if not report["complete"]:
        lines += ["", "代理模式已停止，未改用直连。" if route != "direct" else "有项目未完成，详见上方结果。"]
    return "\n".join(lines)


def save(path, text):
    # Exclusive creation also rejects dangling symlinks, FIFOs and devices.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(text.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise UserError("输出路径已存在，未覆盖。")
    except OSError:
        raise UserError("无法写入完整报告。请检查输出目录、权限和可用空间。")


def self_test():
    check_curl()
    proxy = proxy_url("socks5://127.0.0.1:7890")
    checks = [
        proxy.url == "socks5h://127.0.0.1:7890",
        mask(ipaddress.ip_address("192.0.2.34")) == "192.0.*.*",
        mask(ipaddress.ip_address("2001:db8::7")) == "2001:0db8:*:*:*:*:*:*",
        score(True) is None and score(0) == 0,
        site_status(401) != site_status(200),
    ]
    for group, head in [(SITES, True), (SOURCES, False)]:
        for _, url in group.values():
            cmd = curl_args(url, head, None, proxy)
            checks.append(cmd[1] == "-q" and cmd[cmd.index("--proxy") + 1] == proxy.url
                          and cmd[cmd.index("--noproxy") + 1] == "" and "--location" not in cmd)
    calls = []

    def fixture(url, head, family, route):
        calls.append((url, head, route))
        raise Failure("离线模拟连接失败")

    opt = options(["-x", proxy.url, "--sites", "ai", "--provider", "both"])
    report = collect(opt, fixture)
    checks.append(not report["complete"] and calls == [(SOURCES["ipquery"][1], False, proxy)])
    if not all(checks):
        raise Failure("自检未通过。")
    print("离线自检通过，未发起网络请求。")


def main():
    if sys.version_info < (3, 9):
        raise Failure("需要 Python 3.9 或以上版本。")
    opt = options(sys.argv[1:])
    if opt.self_test:
        self_test()
        return 0
    if opt.preview:
        preview(opt)
        return 0
    check_curl()
    if sys.stderr.isatty():
        names = [SOURCES[p][0] for p in opt.providers]
        print("%s  ·  %s  ·  %d 个可选站点。服务方能看到出口 IP。" %
              (route_title(opt), " / ".join(names), len(opt.sites)), file=sys.stderr)
    report = collect(opt)
    text = (json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)
            if opt.json else render(report)) + "\n"
    if opt.output:
        save(opt.output, text)
    sys.stdout.write(text)
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except UserError as err:
        print(str(err), file=sys.stderr)
        sys.exit(2)
    except Failure as err:
        print(str(err), file=sys.stderr)
        sys.exit(3)
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(1)
IPSAFE_PY
