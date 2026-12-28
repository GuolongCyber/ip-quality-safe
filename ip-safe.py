#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# IP Quality Safe. See NOTICE for upstream credit and changes.
import argparse
import html
import shutil
import unicodedata
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import math
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from typing import NamedTuple

VERSION = "1.2.0"


def transport_runtime():
    if os.name != "nt":
        return "/usr/bin/curl", {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    import ctypes as c
    kernel = c.WinDLL("kernel32", use_last_error=True)
    buf = c.create_unicode_buffer(32768)
    count = kernel.GetSystemDirectoryW(buf, len(buf))
    if not 0 < count < len(buf):
        raise SystemExit("无法取得 Windows 系统目录。")
    system = buf.value
    root = os.path.dirname(system)
    return os.path.join(system, "curl.exe"), {
        "SystemRoot": root, "WINDIR": root, "PATH": system, "LC_ALL": "C",
    }


CURL, CLEAN_ENV = transport_runtime()
CURL_CWD = os.path.dirname(CURL)


def enable_console_color():
    if os.name != "nt":
        return True
    if not sys.stdout.isatty():
        return False
    import atexit
    import ctypes as c
    import msvcrt
    kernel = c.WinDLL("kernel32", use_last_error=True)
    handle = c.c_void_p(msvcrt.get_osfhandle(sys.stdout.fileno()))
    mode = c.c_uint32()
    if not kernel.GetConsoleMode(handle, c.byref(mode)):
        return False
    if not kernel.SetConsoleMode(handle, mode.value | 0x0005):
        return False
    atexit.register(kernel.SetConsoleMode, handle, mode.value)
    return True


def windows_private_fd(path):
    """CREATE_NEW with a protected DACL for the caller's SID and LocalSystem."""
    import ctypes as c
    from ctypes import wintypes as w
    import msvcrt
    kernel = c.WinDLL("kernel32", use_last_error=True)
    security = c.WinDLL("advapi32", use_last_error=True)
    void, ref = c.c_void_p, c.byref
    token, size = w.HANDLE(), w.DWORD()

    def require(ok):
        if not ok:
            raise c.WinError(c.get_last_error())

    class Attributes(c.Structure):
        _fields_ = [("length", w.DWORD), ("descriptor", void), ("inherit", w.BOOL)]

    kernel.GetCurrentProcess.restype = w.HANDLE
    security.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, c.POINTER(w.HANDLE)]
    require(security.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ref(token)))
    sid_text = w.LPWSTR()
    descriptor = void()
    try:
        # TokenUser starts with a SID_AND_ATTRIBUTES whose first field is PSID.
        security.GetTokenInformation(token, 1, None, 0, ref(size))
        require(0 < size.value < 65536)
        data = c.create_string_buffer(size.value)
        require(security.GetTokenInformation(token, 1, data, size, ref(size)))
        sid = void.from_buffer(data)
        require(security.ConvertSidToStringSidW(sid, ref(sid_text)))
        acl = "D:P(A;;FA;;;%s)(A;;FA;;;SY)" % sid_text.value
        require(security.ConvertStringSecurityDescriptorToSecurityDescriptorW(acl, 1, ref(descriptor), None))
        attrs = Attributes(c.sizeof(Attributes), descriptor, False)
        create = kernel.CreateFileW
        create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.POINTER(Attributes), w.DWORD, w.DWORD, w.HANDLE]
        create.restype = w.HANDLE
        handle = create(os.path.abspath(path), 0x40000000, 0, ref(attrs), 1, 0x00200080, None)
        if handle == void(-1).value:
            raise c.WinError(c.get_last_error())
        try:
            return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
        except OSError:
            kernel.CloseHandle(w.HANDLE(handle))
            raise
    finally:
        if descriptor:
            kernel.LocalFree(descriptor)
        if sid_text:
            kernel.LocalFree(c.cast(sid_text, void))
        kernel.CloseHandle(token)


def validate_output(path):
    if os.name == "nt":
        import pathlib
        drive, rest = os.path.splitdrive(path)
        if (drive.startswith(("\\", "/")) or ":" in rest or
                any(part.split(".")[0].strip().upper() in
                    {"CON", "PRN", "AUX", "NUL", "CLOCK$", "CONIN$", "CONOUT$"} or
                    re.fullmatch(r"(?i)(COM|LPT)[0-9¹²³]", part.split(".")[0].strip())
                    for part in pathlib.PureWindowsPath(path).parts)):
            raise UserError("请选择本机普通文件，不能使用网络共享、设备名或备用数据流。")
    if os.path.lexists(path):
        raise UserError("输出路径已存在，未覆盖。")


BODY_LIMIT = 32768
HTTPS_PORT = 443

# Fixed destinations only. Never concatenate an observed address or a response
# field into another request. There is deliberately no general URL option.
SOURCES = {
    "ippure": ("IPPure", "https://my.ippure.com/v1/info"),
    "ipforai": ("IPForAI", "https://ipforai.cc/json"),
    "ipfast": ("IPFast", "https://ipfastcheck.com/check"),
    "ipwhois": ("IPWHOIS", "https://ipwho.is/"),
    "ipinfo": ("IPinfo", "https://ipinfo.io/json"),
    "ipquery": ("IPQuery", "https://api.ipquery.io/?format=json"),
    "ip2loc": ("IP2Loc", "https://api.ip2location.io/"),
    "ipify": ("ipify", "https://api64.ipify.org/?format=json"),
}
IPIFY = {4: "https://api.ipify.org/?format=json", 6: "https://api6.ipify.org/?format=json"}
DATABASES = tuple(k for k in SOURCES if k != "ipify")
SITES = {
    "tiktok": ("TikTok", "https://www.tiktok.com/"),
    "disney": ("Disney+", "https://www.disneyplus.com/"),
    "netflix": ("Netflix", "https://www.netflix.com/"),
    "youtube": ("YouTube", "https://www.youtube.com/"),
    "prime": ("PrimeVid", "https://www.primevideo.com/"),
    "spotify": ("Spotify", "https://open.spotify.com/"),
    "reddit": ("Reddit", "https://www.reddit.com/"),
    "chatgpt": ("ChatGPT", "https://chatgpt.com/"),
    "claude": ("Claude", "https://claude.ai/"),
    "gemini": ("Gemini", "https://gemini.google.com/"),
    "grok": ("Grok", "https://grok.com/"),
    "meta": ("Meta AI", "https://www.meta.ai/"),
    "google": ("Google", "https://www.google.com/"),
    "cloudflare": ("CF Edge", "https://www.cloudflare.com/"),
    "wikipedia": ("Wiki", "https://en.wikipedia.org/"),
    "max": ("HBO Max", "https://www.hbomax.com/"),
    "hulu": ("Hulu", "https://www.hulu.com/welcome"),
    "peacock": ("Peacock", "https://www.peacocktv.com/"),
    "paramount": ("Paramt+", "https://www.paramountplus.com/"),
    "discovery": ("Discov+", "https://www.discoveryplus.com/"),
    "amc": ("AMC+", "https://www.amcplus.com/"),
    "sling": ("Sling TV", "https://www.sling.com/"),
    "fubo": ("Fubo TV", "https://www.fubo.tv/"),
    "tubi": ("Tubi TV", "https://tubitv.com/"),
    "pluto": ("Pluto TV", "https://pluto.tv/"),
    "philo": ("Philo", "https://www.philo.com/"),
    "britbox": ("BritBox", "https://www.britbox.com/"),
    "abema": ("ABEMA", "https://abema.tv/"),
    "tver": ("TVer", "https://tver.jp/"),
    "hulujp": ("Hulu JP", "https://www.hulu.jp/"),
    "dmm": ("DMM TV", "https://tv.dmm.com/"),
    "niconico": ("Niconico", "https://www.nicovideo.jp/"),
    "radiko": ("Radiko", "https://radiko.jp/"),
    "bbc": ("BBC", "https://www.bbc.co.uk/iplayer"),
    "itvx": ("ITVX", "https://www.itv.com/"),
    "channel4": ("Channel4", "https://www.channel4.com/"),
    "channel5": ("5", "https://www.channel5.com/"),
    "bili": ("Bilibili", "https://www.bilibili.com/"),
    "iqiyi": ("iQIYI", "https://www.iq.com/"),
    "viu": ("Viu", "https://www.viu.com/"),
    "tvb": ("myTV", "https://www.mytvsuper.com/"),
    "kktv": ("KKTV", "https://www.kktv.me/"),
    "litv": ("LiTV", "https://www.litv.tv/"),
    "mewatch": ("meWatch", "https://www.mewatch.sg/"),
    "wavve": ("Wavve", "https://www.wavve.com/"),
    "tving": ("TVING", "https://www.tving.com/"),
    "kbs": ("KBS", "https://www.kbs.co.kr/"),
    "naver": ("Naver TV", "https://tv.naver.com/"),
    "binge": ("Binge", "https://binge.com.au/"),
    "sbs": ("SBS AU", "https://www.sbs.com.au/ondemand/"),
    "abc": ("ABC", "https://iview.abc.net.au/"),
    "nine": ("9Now", "https://www.9now.com.au/"),
    "ten": ("10 Play", "https://10play.com.au/"),
    "arte": ("ARTE", "https://www.arte.tv/"),
    "zdf": ("ZDF", "https://www.zdf.de/"),
    "joyn": ("Joyn", "https://www.joyn.de/"),
    "canal": ("Canal+", "https://www.canalplus.com/"),
    "rai": ("RaiPlay", "https://www.raiplay.it/"),
    "youku": ("Youku", "https://www.youku.com/"),
    "qq": ("腾讯视频", "https://v.qq.com/"),
}
GROUPS = {
    "media": ("tiktok", "disney", "netflix", "youtube", "prime", "spotify", "reddit"),
    "ai": ("chatgpt", "claude", "gemini", "grok", "meta"),
    "web": ("google", "cloudflare", "wikipedia"),
}
GROUP_LABEL = {"media": "流媒体与社交平台", "ai": "AI 服务", "web": "搜索与站点访问"}
REGIONS = {
    "us": ("北美 · US / CA", "US CA MX", "max hulu peacock paramount discovery amc sling fubo tubi pluto philo britbox"),
    "jp": ("日本 · JP", "JP", "abema tver hulujp dmm niconico radiko"),
    "gb": ("英国 · GB", "GB", "bbc itvx channel4 channel5 discovery paramount pluto"),
    "tw": ("中国台湾 · TW", "TW", "bili iqiyi kktv litv max"),
    "hk": ("中国香港 · HK", "HK MO", "tvb viu bili iqiyi max"),
    "sg": ("东南亚 · SG", "SG MY TH ID PH VN", "mewatch viu iqiyi max"),
    "kr": ("韩国 · KR", "KR", "wavve tving kbs naver"),
    "au": ("大洋洲 · AU / NZ", "AU NZ", "binge sbs abc nine ten britbox paramount"),
    "eu": ("欧洲 · EU", "DE AT CH FR BE LU NL IT ES PT SE NO FI DK IE PL CZ RO HU BG GR UA", "arte zdf joyn canal rai discovery pluto"),
    "cn": ("中国大陆 · CN", "CN", "bili youku qq"),
}
# The page and edge targets are constants. Location headers are never fetched.
PAGES = {
    "netflix": "https://www.netflix.com/title/81280792",
    "youtube": "https://www.youtube.com/premium",
    "spotify": "https://www.spotify.com/signup",
    "gemini": "https://gemini.google.com/app",
    "cloudflare": "https://www.cloudflare.com/cdn-cgi/trace",
    "wikipedia": "https://en.wikipedia.org/w/api.php?action=query&meta=userinfo&uiprop=blockinfo&format=json",
}
EDGES = {k: SITES[k][1] + "cdn-cgi/trace" for k in ("chatgpt", "claude", "grok")}
PAGE_LIMIT = 2 * 1024 * 1024
FLAGS = {"is_proxy": "代理", "is_tor": "Tor", "is_vpn": "VPN", "is_datacenter": "服务器",
         "is_abuse": "滥用", "is_bot": "机器人", "is_mobile": "移动网络", "is_residential": "住宅"}
HELP = """IP Quality Safe  {version}     ·     本地出口 IP 检测

  ./ip-safe.sh --demo --open                  在本机打开深色演示报告
  ./ip-safe.sh --demo -o preview.svg          保存本地演示图
  ./ip-safe.sh --direct --full --open         七库对照、服务检测并打开深色报告
  ./ip-safe.sh -x socks5h://127.0.0.1:7890 --full
  ./ip-safe.sh --direct                       只查 IPQuery
  ./ip-safe.sh --full --preview               离线列出请求目标
  ./ip-safe.sh --self-test                    离线自检

联网时必须选择 --direct 或 -x。忽略环境代理和 .curlrc，代理失败不会改走直连。
服务方能看到连接出口。报告默认掩码，省略城市、坐标、代理地址和原始响应。

  --full                       多库与页面检测，自动选择地区组
  --provider NAME              ipquery、ippure、both、ipify、ipforai、ipfast、
                               ipwhois、ipinfo、ip2loc 或 all
  -4 / -6 / --dual             指定地址族或直连双栈，默认自动选择
  --sites ai,media,web         选择分组或站点。none 关闭全局组
  --sites chatgpt,netflix      选择单项。未开 --full 时只发 HEAD
  -R, --region REGION          auto、none、us、jp、gb、tw、hk、sg、kr、au、eu、cn
  --open                       本机打开深色 HTML 报告，默认写入系统临时目录\n  --color auto|always|never    默认按终端自动着色，兼容 NO_COLOR
  -f, --full-ip                在本机报告中显示完整 IP
  -j, --json                   以 JSON 输出
  -o, --output FILE            新建 .svg、.html、.json 或 .txt，仅本地保存
  -I, -S, -n, --no-img         兼容旧参数。无图床、邮件探测或自动安装
  -h, --help / --version       查看帮助或版本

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
    mode.add_argument("--demo", action="store_true")
    family = p.add_mutually_exclusive_group()
    family.add_argument("-4", dest="family", action="store_const", const=4)
    family.add_argument("-6", dest="family", action="store_const", const=6)
    family.add_argument("--dual", action="store_true")
    p.add_argument("--full", action="store_true")
    p.add_argument("--open", action="store_true", dest="open_report")
    p.add_argument("--provider", choices=(*SOURCES, "both", "all"))
    p.add_argument("--sites")
    p.add_argument("-R", "--region", type=str.lower, choices=("auto", "none", *REGIONS))
    p.add_argument("--color", choices=("always", "never", "auto"), default="auto")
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
        usage = HELP.format(version=VERSION, sites=", ".join(SITES))
        if os.name == "nt":
            usage = usage.replace("./ip-safe.sh", "ip-safe.cmd")
        print(VERSION if opt.version else usage)
        sys.exit(0)
    if opt.self_test:
        if len(args) != 1:
            raise UserError("--self-test 请单独使用。")
        return opt
    if opt.proxy and (len(opt.proxy) != 1 or opt.dual):
        raise UserError("只接受一个代理。代理模式不支持 --dual。")
    opt.route = proxy_url(opt.proxy[0]) if opt.proxy else None
    if not (opt.route or opt.direct or opt.preview or opt.demo):
        raise UserError("未联网。请明确选择 --direct 或 -x。离线可用 --demo 或 --preview。")
    if opt.demo and (opt.preview or opt.family or opt.dual or opt.full_ip or opt.provider or opt.sites is not None or opt.region):
        raise UserError("演示使用固定合成数据，只能搭配输出选项。")
    opt.full = opt.full or opt.demo
    opt.provider = opt.provider or ("all" if opt.full else "ipquery")
    opt.providers = {"all": list(DATABASES), "both": ["ipquery", "ippure"]}.get(opt.provider, [opt.provider])
    opt.families = [4, 6] if opt.dual else [opt.family]
    opt.region = opt.region or ("auto" if opt.full and opt.sites is None else "none")
    groups = opt.sites if opt.sites is not None else ("media,ai,web" if opt.full else "none")
    selected = []
    for item in (groups.split(",") if groups != "none" else ()):
        if item not in GROUPS and item not in SITES:
            raise UserError("未知站点。用 --help 查看可用代号。")
        selected.extend(GROUPS.get(item, (item,)))
    opt.sites = list(dict.fromkeys(selected))
    if opt.open_report and (opt.json or opt.preview or
                            (opt.output is not None and not opt.output.lower().endswith(".html"))):
        raise UserError("--open 仅支持 HTML 报告，不能与 -j 或 --preview 同用。")
    if opt.output is not None:
        ext = os.path.splitext(opt.output)[1].lower()
        if opt.preview or ext not in (".txt", ".json", ".svg", ".html"):
            raise UserError("输出仅支持新建的 .txt、.json、.svg 或 .html 文件。预览不写文件。")
        validate_output(opt.output)
        if ext == ".json":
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


def regional_sites(key, base):
    return [s for s in REGIONS[key][2].split() if s not in base] if key in REGIONS else []


def resolve_region(opt, country):
    if opt.region != "auto":
        return opt.region
    for key, (_, codes, _) in REGIONS.items():
        if country in codes.split():
            return key
    return "none"


def site_requests(site, full):
    if not full:
        return [("HEAD", SITES[site][1])]
    result = [("GET", PAGES.get(site, SITES[site][1]))]
    if site in EDGES:
        result.append(("GET", EDGES[site]))
    return result


def preview(opt):
    def describe(service_ids):
        return [{"method": method, "url": url} for s in service_ids for method, url in site_requests(s, opt.full)]
    plan = []
    for family in opt.families:
        requests = [{"method": "GET", "url": source_url(p, family)} for p in opt.providers]
        requests += describe(opt.sites + regional_sites(opt.region, opt.sites))
        plan.append({"family": family or "auto", "requests": requests})
    extra = {}
    if opt.region == "auto":
        extra = {key: describe(regional_sites(key, opt.sites)) for key in REGIONS}
    if opt.json:
        print(json.dumps({"preview": True, "route": route_title(opt), "plan": plan,
                          "conditional_regions": extra}, ensure_ascii=False, indent=2))
        return
    print("离线预览  ·  " + route_title(opt))
    for row in plan:
        print("自动选择地址族" if row["family"] == "auto" else "IPv%d" % row["family"])
        for item in row["requests"]:
            print("  %-5s %s" % (item["method"], item["url"]))
    if extra:
        print("条件请求  ·  每个地址族至多选择一个地区组。-R none 可关闭。")
        for key, items in extra.items():
            print("  %s  %s" % (key, "  ".join(i["url"] for i in items)))
    print("未发起网络请求。实际检测时，目标服务会看到连接出口。")


def check_curl():
    try:
        proc = subprocess.run([CURL, "-q", "--version"], env=CLEAN_ENV, cwd=CURL_CWD, timeout=4,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True)
    except (OSError, subprocess.SubprocessError):
        raise Failure("系统 curl 不可用。")
    match = re.match(rb"curl (\d+)\.(\d+)\.(\d+)", proc.stdout)
    if not match or tuple(map(int, match.groups())) < (8, 7, 0):
        raise Failure("需要 curl 8.7.0 或以上版本以核验代理与响应限制。")


def curl_args(url, head, family, route):
    allowed = {v[1] for v in SITES.values()} if head else ({v[1] for v in SOURCES.values()} | set(IPIFY.values()))
    if head == "page":
        allowed |= set(PAGES.values()) | set(EDGES.values())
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
    if head == "page":
        cmd += ["--include", "--suppress-connect-headers", "--max-filesize", str(PAGE_LIMIT)]
    elif head:
        cmd += ["--head", "--output", os.devnull]
    else:
        cmd += ["--max-filesize", str(BODY_LIMIT), "--header", "Accept: application/json"]
    fields = ("%{response_code}|%{ssl_verify_result}|%{num_redirects}|%{proxy_used}|"
              "%{remote_ip}|%{remote_port}|%{time_total}")
    cmd += ["--write-out", "\n" + fields, "--url", url]
    return cmd


def request(url, head, family, route):
    try:
        result = subprocess.run(curl_args(url, head, family, route), env=CLEAN_ENV, cwd=CURL_CWD,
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
        if result.returncode == 63:
            raise ContentFailure("响应超过大小限制（curl 63）")
        raise Failure("%s（curl %d）" % (reason, result.returncode))
    body, sep, metrics = result.stdout.rpartition(b"\n")
    limit = PAGE_LIMIT + 128 * 1024 if head == "page" else BODY_LIMIT
    if not sep or len(body) > limit or len(metrics) > 256:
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


def load_payload(data):
    if not 0 < len(data) <= BODY_LIMIT:
        raise ValueError
    return json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicates, parse_constant=invalid_number)


def cc_code(value):
    if isinstance(value, str) and re.fullmatch(r"[a-zA-Z]{2}", value):
        code = value.upper()
        if code not in ("XX", "ZZ", "EU", "AP", "T1", "UN"):
            return "GB" if code == "UK" else code
    return None


def as_number(raw):
    if isinstance(raw, str) or (type(raw) is int and 0 < raw <= 4294967295):
        match = re.fullmatch(r"(?:AS)?([1-9][0-9]{0,9})", str(raw))
        if match and int(match.group(1)) <= 4294967295:
            return "AS" + match.group(1)
    return None


def yes_no(raw):
    if type(raw) is bool:
        return raw
    if type(raw) is int and raw in (0, 1):
        return bool(raw)
    return None


def net_type(value):
    if not isinstance(value, str):
        return None
    kind = value.lower().replace(" ", "_").replace("-", "_")
    for title, aliases in (
        ("家宽", ("residential", "broadband", "residential_isp", "residential_likely", "home")),
        ("运营商", ("isp", "fixed_line_isp", "isp_likely")),
        ("机房", ("dch", "datacenter", "datacenter_likely", "hosting", "hosting_provider", "data_center", "cloud", "cloud_provider")),
        ("商业", ("com", "business", "commercial", "enterprise", "corporate")),
        ("移动", ("mob", "mobile", "cellular", "mobile_network", "mobile_isp")),
        ("教育", ("edu", "education", "university")),
        ("政务", ("gov", "government")),
        ("中转", ("cdn", "transit", "backbone", "content_delivery_network")),
        ("混合", ("mixed", "hybrid", "isp/mob")),
    ):
        if kind in aliases:
            return title
    return None


def project_db(value, provider):
    # Only expose bounded classifications, never external organization names,
    # coordinates, URLs or arbitrary labels.
    asn, cc, metric, number = None, None, None, None
    usage, company, policy = None, None, {}
    signals = {}
    if provider == "ipquery":
        risk = obj(value.get("risk"))
        asn = obj(value.get("isp")).get("asn")
        cc = obj(value.get("location")).get("country_code")
        signals = {k: risk.get(k) for k in ("is_vpn", "is_proxy", "is_tor", "is_datacenter", "is_mobile")}
        metric, number = "risk_score", risk.get("risk_score")
    elif provider == "ippure":
        asn, cc = value.get("asn"), value.get("countryCode")
        signals = {"is_residential": value.get("isResidential"), "is_datacenter": value.get("isDatacenter")}
        metric, number = "fraudScore", value.get("fraudScore")
    elif provider == "ipforai":
        asn, cc = value.get("asn"), value.get("countryCode")
        usage, company = net_type(value.get("accessType")), net_type(value.get("networkType"))
        signals = {"is_proxy": value.get("isProxy"), "is_tor": value.get("torExit"),
                   "is_vpn": value.get("isVpn"), "is_abuse": value.get("isAbuser")}
        if usage == "机房":
            signals["is_datacenter"] = True
        quality = score(value.get("score"))
        metric, number = "100 - environmentScore", 100 - quality if quality is not None else None
        for service in value.get("ai", []) if isinstance(value.get("ai"), list) else []:
            key, status = obj(service).get("id"), obj(service).get("status")
            if key in GROUPS["ai"] and status in ("supported", "unsupported", "limited", "blocked"):
                policy[key] = status
    elif provider == "ipfast":
        flags, net = obj(value.get("flags")), obj(value.get("net"))
        asn, cc = net.get("asn"), obj(value.get("geo")).get("country_code")
        usage = net_type(obj(value.get("usage")).get("key")) or net_type(net.get("type"))
        signals = {"is_" + k: flags.get(k) for k in ("vpn", "proxy", "tor", "abuse", "mobile")}
        signals["is_datacenter"] = flags.get("hosting")
        metric, number = "risk", value.get("risk")
    elif provider == "ipwhois":
        conn, sec = obj(value.get("connection")), obj(value.get("security"))
        asn, cc = conn.get("asn"), value.get("country_code")
        usage, company = net_type(conn.get("type")), net_type(obj(value.get("company")).get("type"))
        signals = {"is_" + k: sec.get(k) for k in ("proxy", "vpn", "tor", "bot")}
        signals["is_datacenter"] = sec.get("hosting")
    elif provider == "ipinfo":
        org = value.get("org")
        first = org.split(" ", 1)[0] if isinstance(org, str) else None
        asn, cc = obj(value.get("asn")).get("asn") or first, value.get("country")
        usage = net_type(obj(value.get("asn")).get("type"))
        company = net_type(obj(value.get("company")).get("type"))
        privacy = obj(value.get("privacy"))
        signals = {"is_" + k: privacy.get(k) for k in ("proxy", "vpn", "tor")}
        signals["is_datacenter"] = privacy.get("hosting")
    elif provider == "ip2loc":
        asn, cc = value.get("asn"), value.get("country_code")
        proxy = obj(value.get("proxy"))
        signals = {"is_proxy": value.get("is_proxy"), "is_vpn": proxy.get("is_vpn"),
                   "is_tor": proxy.get("is_tor"), "is_datacenter": proxy.get("is_data_center"),
                   "is_abuse": proxy.get("is_spammer"), "is_bot": proxy.get("is_web_crawler")}
        usage = net_type(value.get("usage_type"))
        company = net_type(value.get("as_usage_type"))
    flags = {k: yes_no(v) for k, v in signals.items()}
    if not usage:
        if flags.get("is_residential") is True:
            usage = "家宽"
        elif flags.get("is_mobile") is True:
            usage = "移动"
        elif flags.get("is_datacenter") is True:
            usage = "机房"
        elif flags.get("is_residential") is False:
            usage = "非住宅"
    if usage == "家宽":
        flags["is_residential"] = True
    if usage == "机房" and "is_datacenter" not in flags:
        flags["is_datacenter"] = True
    return dict(asn=as_number(asn), country_code=cc_code(cc), metric=metric, score=score(number),
                flags=flags, usage=usage, company=company, policy=policy)


def parse_source(data, provider, family, full):
    try:
        value = obj(load_payload(data))
        if provider == "ipfast":
            if value.get("ok") is not True:
                raise ValueError
            value = obj(value.get("data"))
        if provider == "ipforai" and ("ipv4" in value or "ipv6" in value):
            versions = (family,) if family else (4, 6)
            choices = [value.get("ipv%d" % v) for v in versions if obj(value.get("ipv%d" % v)).get("ip")]
            if len(choices) != 1:
                raise ValueError
            value = choices[0]
        raw = value.get("ip")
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
    if provider != "ipify":
        item.update(project_db(value, provider))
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


class ContentFailure(Failure):
    """The endpoint responded but its content could not be used."""


def page_parts(raw):
    # Discard interim HTTP 1xx blocks. Never save or render the response headers.
    location = ""
    if not raw.startswith(b"HTTP/"):
        return "", raw[:PAGE_LIMIT]
    for _ in range(5):
        headers, marker, raw = raw.partition(b"\r\n\r\n")
        if not marker or len(headers) > 131072:
            raise ContentFailure("页面响应头异常")
        if re.match(rb"HTTP/\S+\s+1[0-9]{2}\b", headers):
            continue
        loc = re.search(rb"(?im)^location:[ \t]*([^\r\n]{1,2048})", headers)
        if loc:
            location = loc.group(1).decode("ascii", "ignore").strip()
        return location, raw[:PAGE_LIMIT]
    raise ContentFailure("页面响应头异常")


def trace_country(raw):
    match = re.search(rb"(?m)^loc=([A-Z]{2})\r?$", raw[:8192])
    return cc_code(match.group(1).decode("ascii")) if match else None


# A country shown by an application or edge is separate from the IP databases.
REGION_KEYS = {
    "tiktok": "region", "youtube": "INNERTUBE_CONTEXT_GL|contentRegion",
    "prime": "currentTerritory", "disney": "viewerCountryCode|currentCountry",
    "netflix": "currentCountry|requestCountry|geoCountry",
    "spotify": "currentCountry|marketCountry", "reddit": "userCountry|geoCountry",
    "gemini": "userCountryCode|geoCountry", "meta": "viewer_country|countryCode",
    "max": "currentTerritory|territoryCode", "hulu": "geoCountry",
    "tubi": "countryCode|country", "pluto": "clientCountry|geoCountry",
    "discovery": "mainTerritoryCode", "peacock": "userCountry|geoCountry",
}
NEGATIVE = ("not available in your country", "not available in your region",
            "not available in your area", "unavailable in your country",
            "isn't available in your country", "isn’t available in your country",
            "unavailable in your location", "not available in your location",
            "unsupported_country", "unsupported country", "app-unavailable-in-region",
            "geo_restricted", "geoblocked", "仅限中国大陆地区", "您所在的地区暂不支持")


def visible_copy(text):
    """Exclude hidden localization bundles from negative availability checks."""
    # Linear scanning over a capped prefix, without executing markup or JS.
    lowered = text.lower()
    out, start = [], 0
    tags = re.compile(r"<(script|style|template|noscript|svg)\b[^>]{0,2048}>|<!--[\s\S]{0,16384}?-->|<[^>]{0,2048}>")
    while start < len(lowered):
        token = tags.search(lowered, start)
        if not token:
            out.append(lowered[start:])
            break
        out.append(lowered[start:token.start()])
        start = token.end()
        if token[1]:
            end_marker = "</" + token[1] + ">"
            closing = lowered.find(end_marker, start)
            if closing < 0:
                break
            start = closing + len(end_marker)
    return " ".join(html.unescape(" ".join(out)).split())


def application_flag(text, name):
    flags = set(re.findall(r'"' + name + r'"\s*:\s*(true|false)\b', text))
    return next(iter(flags)) == "true" if len(flags) == 1 else None


def application_evidence(site, code, raw):
    loc, body = page_parts(raw)
    text = body[:768 * 1024].decode("utf-8", "ignore")
    lower = text.lower()
    visible = visible_copy(text)
    prime_lock = application_flag(text, "isServiceRestricted") if site == "prime" else None
    disney_ok = application_flag(text, "inSupportedLocation") if site == "disney" else None
    region, source = None, None
    if site == "cloudflare" and code == 200:
        region = trace_country(body)
        source = "edge" if region else None
    if site in REGION_KEYS and code in (200, 206):
        matches = re.findall(r'"(?:' + REGION_KEYS[site] + r')"\s*:\s*"([A-Za-z]{2})"', text)
        countries = {cc_code(cc) for cc in matches} - {None}
        if len(countries) == 1:
            region, source = countries.pop(), "page"
    if site == "netflix" and code == 200 and not region:
        matches = re.findall(r'"id"\s*:\s*"([A-Z]{2})"\s*,\s*"countryName"', text)
        if len(set(matches)) == 1:
            region, source = cc_code(matches[0]), "page"
    dest = loc.lower().split("?", 1)[0].split("#", 1)[0]
    if site == "spotify" and code in (301, 302, 303, 307, 308):
        match = re.fullmatch(r"(?:https://www\.spotify\.com)?/([a-z]{2})(?:-[a-z]{2,4})?/signup/?", dest)
        if match:
            region, source = cc_code(match.group(1)), "redirect"
    if not region:
        source = None

    def verdict(short, detail):
        return {"result": short, "status": detail, "country_code": region, "country_source": source}

    if code == 429:
        return verdict("限流", "请求频率受限")
    if code >= 500:
        return verdict("异常", "服务端错误")
    if code == 451:
        return verdict("受限", "HTTP 451 访问受限")
    if code in (301, 302, 303, 307, 308):
        if any(tag in dest for tag in ("/unavailable", "/why-not-available", "/app-unavailable-in-region", "/geo-blocked")):
            return verdict("受限", "站点跳转至不可用提示页")
        if "/sorry/" in dest or "/challenge/" in dest:
            return verdict("验证", "站点跳转至验证页")
        return verdict("跳转", "未跟随跳转，无法确认访问权限")
    if ("<title>just a moment" in lower or "<title>attention required!" in lower or
            any(t in visible for t in ("verify you are human", "unusual traffic from your computer network"))):
        return verdict("验证", "站点要求验证")
    if code in (200, 206, 400, 403):
        blocked_code = re.search(r'"(?:code|error|error_code)"\s*:\s*"(?:unsupported_country|unsupported_country_region_territory|geo_restricted|geoblocked)"', lower)
        if any(t in visible for t in NEGATIVE) or blocked_code:
            return verdict("受限", "页面明确提示地区受限")
        if site == "prime" and prime_lock is True:
            return verdict("受限", "服务返回地区限制标记")
        if site == "disney" and disney_ok is False:
            return verdict("受限", "服务返回不支持当前地区")
    if code not in (200, 206):
        return verdict(short_status(code), site_status(code))
    if site == "wikipedia":
        try:
            member = obj(obj(load_payload(body)).get("query")).get("userinfo")
        except (ValueError, RecursionError, OverflowError):
            member = None
        if isinstance(member, dict) and any(k in member for k in ("blockid", "blockedby", "blockexpiry")):
            return verdict("受限", "维基接口返回封禁条目")
        if isinstance(member, dict) and "id" in member:
            return verdict("未见封禁", "接口未返回本地封禁条目，未测试编辑权限")
    if site == "prime" and region and prime_lock is False:
        return verdict("地区支持", "服务明确返回无地区限制")
    if site == "disney" and disney_ok is True:
        return verdict("地区支持", "服务明确返回支持当前地区")
    if site == "youtube" and region and re.search(r"<title[^>]*>[^<]{0,80}YouTube Premium", text, re.I):
        return verdict("套餐页", "找到本地化 Premium 介绍页")
    if site == "netflix" and ("81280792" in text and re.search(r'"@type"\s*:\s*"(?:TVSeries|Movie|VideoObject)"', text)):
        return verdict("片页", "找到指定片名的详情页，未测试播放")
    return verdict("可达", "收到页面响应，未确认地区权限")


def short_status(code):
    if 200 <= code < 300:
        return "可达"
    if code in (301, 302, 303, 307, 308):
        return "跳转"
    if code >= 500:
        return "异常"
    return {401: "认证", 403: "拒绝", 404: "未找到", 405: "不支持", 407: "认证", 429: "限流",
            451: "受限"}.get(code, "待确认")


def site_check(site, opt, family, fetch):
    reqs = site_requests(site, opt.full)
    code, raw, elapsed = fetch(reqs[0][1], "page" if opt.full else True, family, opt.route)
    result = {"name": SITES[site][0], "id": site, "http": code, "elapsed_ms": elapsed,
              "method": "代理" if opt.route else "直连"}
    if not opt.full:
        result.update(status=site_status(code), result=short_status(code), country_code=None, country_source=None)
        return result
    result.update(application_evidence(site, code, raw))
    if len(reqs) > 1 and not result["country_code"] and code < 400 and result["result"] != "验证":
        try:
            edge, edge_raw, ms = fetch(reqs[1][1], "page", family, opt.route)
            result["edge_http"] = edge
            result["elapsed_ms"] += ms
            if edge == 200:
                country = trace_country(page_parts(edge_raw)[1])
                if country:
                    result.update(country_code=country, country_source="edge")
        except Failure as err:
            if opt.route and not isinstance(err, ContentFailure):
                raise
            result["edge_error"] = str(err)
    return result


def draw_progress(opt, stage, done, count):
    if not getattr(opt, "show_progress", False):
        return
    cols = min(74, max(24, shutil.get_terminal_size((75, 24)).columns - 1))
    bars = min(28, cols - 22)
    filled = round(done * bars / count) if count else 0
    message = "%s  %s%s  %d/%d" % (stage, "━" * filled, "─" * (bars - filled), done, count)
    print("\r" + fit(message, cols), file=sys.stderr, end="", flush=True)


def request_group(keys, fn, opt, stage):
    """Fixed order for rendering. Proxy mode stays serial to stop on route failure."""
    def check(key):
        try:
            return key, fn(key), None
        except Failure as err:
            return key, None, err
    def ordered(progress):
        for index, result in enumerate(progress, start=1):
            draw_progress(opt, stage, index, len(keys))
            yield result

    if keys:
        draw_progress(opt, stage, 0, len(keys))
    if opt.route or len(keys) < 2:
        yield from ordered(map(check, keys))
    else:
        with ThreadPoolExecutor(max_workers=5) as pool:
            yield from ordered(pool.map(check, keys))


def majority(items):
    counts = Counter(items)
    if counts:
        value, weight = counts.most_common(1)[0]
        if weight * 2 > len(items):
            return value
    return None


def collect(opt, fetch=request):
    report = {"version": VERSION, "time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "route": opt.route.url.split(":")[0] if opt.route else "direct", "full": opt.full,
              "masked": not opt.full_ip, "complete": True, "results": [], "demo": False}
    for family in opt.families:
        row = {"requested_family": family or "auto", "checks": [], "sites": [],
               "same_egress": None, "region": "none"}
        report["results"].append(row)
        addresses = []

        def database(source):
            code, payload, elapsed = fetch(source_url(source, family), False, family, opt.route)
            if code != 200:
                raise ContentFailure("IP 查询返回 HTTP %d" % code)
            try:
                addr, result = parse_source(payload, source, family, opt.full_ip)
            except Failure as err:
                raise ContentFailure(str(err))
            result["elapsed_ms"] = elapsed
            return addr, result

        for source, value, err in request_group(opt.providers, database, opt, "IP 数据库"):
            if err:
                row["checks"].append({"provider": SOURCES[source][0], "error": str(err)})
                report["complete"] = False
                if opt.route and not isinstance(err, ContentFailure):
                    report["stopped"] = True
                    return report
                continue
            addr, result = value
            if addr not in addresses:
                addresses.append(addr)
            result["exit_id"] = chr(65 + addresses.index(addr))
            row["checks"].append(result)
        valid = [item for item in row["checks"] if "error" not in item]
        if len(valid) > 1:
            row["same_egress"] = len(addresses) == 1
        if not valid:
            continue
        country = majority([item["country_code"] for item in valid if item.get("country_code")])
        row["country_code"] = country
        # Mixed destinations could be split routing; do not infer a target region.
        row["region"] = resolve_region(opt, country if len(addresses) == 1 else None)
        extra = regional_sites(row["region"], opt.sites)
        targets = opt.sites + extra

        def check_site(key):
            return site_check(key, opt, family, fetch)

        for key, value, err in request_group(targets, check_site, opt, "服务检测"):
            if err:
                value = {"name": SITES[key][0], "id": key, "error": str(err)}
                report["complete"] = False
            value["group"] = next((name for name, keys in GROUPS.items() if key in keys), "regional" if key in extra else "other")
            row["sites"].append(value)
            if err and opt.route and not isinstance(err, ContentFailure):
                report["stopped"] = True
                return report
    return report


def demo_report():
    # Fixed documentation addresses and synthetic data, never used as fallbacks.
    samples = [
        ("IPPure", "家宽", None, "fraudScore", 5, ".......1"),
        ("IPForAI", "运营商", "家宽", "100 - environmentScore", 12, "00......"),
        ("IPFast", "家宽", None, "risk", 22, "00000.01"),
        ("IPWHOIS", "运营商", None, None, None, "........"),
        ("IPinfo", None, None, None, None, "........"),
        ("IPQuery", "机房", None, "risk_score", 31, "0001..0."),
        ("IP2Loc", None, None, None, None, "0......."),
    ]
    db = []
    for i, (name, usage, company, metric, value, bits) in enumerate(samples):
        flags = {key: {"1": True, "0": False, ".": None}[v] for key, v in zip(FLAGS, bits)}
        policy = {"chatgpt": "supported", "claude": "supported", "gemini": "limited", "grok": "supported"} if name == "IPForAI" else {}
        db.append(dict(provider=name, ip="192.0.*.*", country_code="CA", version=4, exit_id="A",
                       elapsed_ms=[136, 224, 172, 115, 93, 166, 242][i], asn="AS64512", flags=flags,
                       metric=metric, score=value, usage=usage, company=company, policy=policy))
    sites = []
    overrides = {"youtube": "套餐页", "prime": "地区支持", "spotify": "跳转", "netflix": "片页",
                 "meta": "受限", "disney": "地区支持", "wikipedia": "未见封禁",
                 "hulu": "受限", "peacock": "拒绝", "amc": "跳转", "philo": "受限",
                 "sling": "认证", "fubo": "跳转", "pluto": "验证"}
    for group, items in [*GROUPS.items(), ("regional", regional_sites("us", []))]:
        for i, key in enumerate(items):
            label = overrides.get(key, "可达")
            country = "CA" if key in ("chatgpt", "grok", "claude", "cloudflare", "prime", "disney", "youtube",
                                      "tiktok", "netflix", "spotify", "tubi", "max") else None
            origin = "redirect" if key == "spotify" else "edge" if key in (*EDGES, "cloudflare") else "page"
            sites.append(dict(id=key, name=SITES[key][0], group=group, result=label,
                              http={"跳转": 302, "拒绝": 403, "认证": 401, "受限": 451, "验证": 403}.get(label, 200),
                              country_code=country, country_source=origin if country else None,
                              method="直连", elapsed_ms=74 + i * 19, status="合成示例"))
    row = dict(requested_family=4, checks=db, same_egress=True, sites=sites, region="us", country_code="CA")
    return dict(version=VERSION, time_utc="DEMO", route="demo", masked=True, complete=True, full=True, demo=True, results=[row])


# Shared rows power the terminal, text, SVG and HTML reports.
GRADES = ("极低", "低", "中等", "高", "极高")
BANDS = (0, 10, 25, 55, 80, 100)
GRADE_STYLE = ("green", "teal", "amber", "orange", "red")
TONE = {"fg": "#eef5ff", "muted": "#97a9c1", "faint": "#7287a2", "link": "#88c9f5",
        "green": "#55e6ae", "teal": "#5edbd0", "amber": "#ffca62", "orange": "#ffa47d",
        "red": "#ff8287", "accent": "#55dfce", "white": "#ffffff", "line": "#2b3d58"}
BACK = {"green": "#087958", "teal": "#116967", "amber": "#925511",
        "orange": "#a94828", "red": "#bd3447", "muted": "#263852", "link": "#235781",
        "accent": "#126057", "faint": "#263852"}
RESULT_STYLE = {"可达": "green", "地区支持": "green", "套餐页": "teal", "片页": "teal",
                "未见封禁": "teal", "跳转": "link", "认证": "amber", "验证": "amber",
                "限流": "orange", "受限": "red", "拒绝": "red", "异常": "red",
                "失败": "red", "超时": "orange"}
SCORED = ("IPPure", "IPForAI", "IPFast", "IPQuery")


def grade(value):
    return sum(value >= edge for edge in BANDS[1:-1])


def field(value, style="fg"):
    return ("—", "faint") if value is None or value == "" else (str(value), style)


def chip(value, tone):
    return field(value, "@" + tone)


def region_cell(value):
    return field("[" + value + "]" if value else None, "link")


def type_cell(value):
    return chip(value, {"家宽": "green", "移动": "teal", "机房": "amber",
                        "商业": "amber", "非住宅": "muted", "运营商": "link"}.get(value, "muted"))


def flag_cell(value, risk=True):
    if value is None:
        return field(None)
    if not risk:
        return field("是" if value else "否", "link")
    return field("是" if value else "否", "red" if value else "green")


def chunks(items, size):
    for pos in range(0, len(items), size):
        yield items[pos:pos + size]


def layout(report, columns=7):
    rows = []

    def put(kind, *values):
        rows.append((kind, *values))

    def matrix(label, cells):
        put("matrix", label, cells)

    def note(message, style="muted"):
        put("note", message, style)

    for row in report["results"]:
        start = len(rows)
        checks = row["checks"]
        valid = [item for item in checks if "error" not in item]
        exits = {item["exit_id"]: item for item in reversed(valid)}
        mixed = row.get("same_egress") is False
        fam = row.get("requested_family", "auto")
        family = "IPv%d" % fam if fam != "auto" else "自动"
        route = {"direct": "直连", "demo": "离线演示"}.get(report["route"], "代理")
        put("section", "01", "出口信息", route + "  /  " + family)
        if mixed:
            note("各库看到的出口不同，请按出口编号分别阅读。", "amber")
        for letter, item in sorted(exits.items()):
            subset = [v for v in valid if v["exit_id"] == letter]
            country = majority([v["country_code"] for v in subset if v.get("country_code")])
            asn = majority([v["asn"] for v in subset if v.get("asn")])
            put("identity", ("出口 " + letter) if mixed else "出口地址", item["ip"],
                "IPv%d" % item["version"], country or "未知", asn or "未知",
                "%d / %d" % (len(subset), len(checks)))
        if not valid:
            note("未取得有效的公网地址。", "red")
        for item in checks:
            if "error" in item:
                note(item["provider"] + "   " + item["error"], "amber")
        if valid and not (len(checks) == 1 and valid[0]["provider"] == "ipify"):
            put("section", "02", "IP 类型属性", "%d 个数据源" % len(checks))
            for part in chunks(checks, columns):
                matrix("数据库", [field(x["provider"], "fg") for x in part])
                if mixed:
                    matrix("出口", [field(x.get("exit_id"), "amber") for x in part])
                matrix("使用类型", [type_cell(x.get("usage")) for x in part])
                matrix("网络类型", [type_cell(x.get("company")) for x in part])
                matrix("响应耗时", [field(str(x["elapsed_ms"]) + " ms", "muted") if "elapsed_ms" in x
                                  else field("失败", "red") for x in part])
                put("gap",)
            scores = [item for name in SCORED for item in checks if item["provider"] == name]
            if scores:
                put("section", "03", "风险评分", "0 – 100   /   分值越低，风险越低")
                put("scale",)
                for item in scores:
                    label = item["provider"] + ("/" + item["exit_id"] if mixed and "exit_id" in item else "")
                    put("meter", label, item.get("score"))
                if any(v["provider"] == "IPForAI" for v in scores):
                    note("IPForAI 以 100 减去环境分。颜色按统一分段显示，原始口径各异。")
            put("section", "04" if scores else "03", "风险因子", "—  表示未提供")
            for part in chunks(checks, columns):
                matrix("数据库", [field(x["provider"], "fg") for x in part])
                matrix("地区", [region_cell(x.get("country_code")) for x in part])
                for key, title in FLAGS.items():
                    flags = [x.get("flags", {}).get(key) for x in part]
                    if any(f is not None for f in flags) or (report["full"] and key in ("is_proxy", "is_tor", "is_vpn", "is_datacenter", "is_abuse")):
                        matrix(title, [flag_cell(v, key not in ("is_mobile", "is_residential")) for v in flags])
                put("gap",)
        sites = row["sites"]
        if not sites:
            continue
        put("section", "%02d" % (1 + sum(r[0] == "section" for r in rows[start:])),
            "流媒体与 AI 服务检测", "%d 项  /  %s" % (len(sites), "页面检测" if report["full"] else "HEAD"))
        policies = {} if mixed else next((d["policy"] for d in valid if d.get("policy")), {})
        for group in ("media", "ai", "web", "other", "regional"):
            items = [s for s in sites if s["group"] == group]
            if not items:
                continue
            title = GROUP_LABEL.get(group, "其他站点")
            if group == "regional":
                title = "地区流媒体  /  " + REGIONS[row["region"]][0]
            put("group", title, len(items))
            for offset, part in enumerate(chunks(items, columns)):
                if offset:
                    put("gap",)
                matrix("服务商", [field(x["name"], "fg") for x in part])
                status = [x.get("result") or ("超时" if "超时" in x.get("error", "") else "失败") for x in part]
                matrix("状态", [chip(x, RESULT_STYLE.get(x, "muted")) for x in status])
                if report["full"]:
                    matrix("地区", [region_cell(x.get("country_code")) for x in part])
                matrix("路径", [field(x.get("method"), "teal") for x in part])
                matrix("HTTP", [field(x.get("http"), "muted") for x in part])
                if group == "ai" and policies:
                    labels = {"supported": "支持", "limited": "有限", "blocked": "受限", "unsupported": "不支持"}
                    matrix("地区政策", [field(labels.get(policies.get(x["id"])), "link") for x in part])
            if group == "ai" and policies:
                note("地区政策来自 IPForAI，仅作参考。")
        note("可达仅表示站点响应。地区来自该站点或其边缘节点，路径为本机请求方式。")
        problems = {}
        for site in sites:
            if "error" in site:
                problems.setdefault(site["error"], []).append(site["name"])
            elif not report["full"] and site["http"] >= 400:
                problems.setdefault(site["status"], []).append(site["name"])
        for why, affected in problems.items():
            note(why + "   " + "、".join(affected), "amber")
    if report.get("stopped"):
        note("代理模式已停止，未改用直连。", "red")
    elif not report["complete"]:
        note("部分项目未完成，缺失结果不参与判断。", "amber")
    return rows


def width(text):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def fit(text, limit, center=False):
    if width(text) > limit:
        text = text[:max(0, limit - 1)]
        while width(text) + 1 > limit:
            text = text[:-1]
        text += "…"
    spare = limit - width(text)
    left = spare // 2 if center else 0
    return " " * left + text + " " * (spare - left)


def wrap(text, limit):
    line = ""
    for ch in text:
        if width(line) + width(ch) > limit:
            yield line
            line = ""
        line += ch
    if line:
        yield line


def rgb(code):
    return ";".join(str(int(code[i:i + 2], 16)) for i in (1, 3, 5))


def header_label(report):
    if report["demo"]:
        return "离线演示 · 合成数据"
    return report["time_utc"][:19].replace("T", " ") + " UTC"


def render(report, color=False, cols=94):
    cols = min(104, max(24, cols))
    name_w = 9 if cols == 79 else 10
    ncols = max(1, min(7, (cols - name_w) // 10))
    track = cols - 24
    lines = []
    simple = (os.environ.get("TERM_PROGRAM") == "Apple_Terminal" or
              (os.getenv("TERM", "").endswith("256color") and not os.getenv("COLORTERM")))

    def paint(text, tone="fg", bold=False):
        if not color:
            return text
        back = tone.startswith("@")
        tint = tone[1:] if back else tone
        if simple:
            fg = {"fg": 255, "muted": 249, "faint": 245, "link": 117, "green": 84,
                  "teal": 80, "amber": 221, "orange": 215, "red": 210, "accent": 86, "line": 240}
            bg = {"green": 29, "teal": 30, "amber": 136, "orange": 166, "red": 160, "muted": 238,
                  "link": 25, "accent": 29, "faint": 238}
            code = ("38;5;231;48;5;%d" % bg[tint]) if back else ("38;5;%d" % fg[tint])
            return "\033[" + ("1;" if bold else "") + code + "m" + text + "\033[0m"
        tint_fg = TONE["white" if back else tint]
        bg = ";48;2;" + rgb(BACK[tint]) if back else ""
        return "\033[" + ("1;" if bold else "") + "38;2;" + rgb(tint_fg) + bg + "m" + text + "\033[0m"

    def split(title, detail, tone):
        if width(title) + width(detail) + 4 > cols:
            detail = ""
        return paint(title, tone, True) + paint(" " + "─" * max(0, cols - width(title) - width(detail) - 2) + " ", "line") + paint(detail, "muted")

    lines.append(split("IP QUALITY SAFE  " + report["version"], "" if report["demo"] else header_label(report), "accent"))
    if report["demo"]:
        lines.append(paint("  合成数据  ·  未联网  ", "@amber", True))
    elif not report["masked"]:
        lines.append(paint("  含完整 IP 地址  ", "@amber", True))
    for kind, *args in layout(report, ncols):
        if kind == "section":
            index, title, detail = args
            if lines[-1]:
                lines.append("")
            lines.append(split(index + "  " + title, detail, "fg"))
        elif kind == "identity":
            label, address, family, cc, asn, count = args
            for line in wrap("%s  %s  [%s]  %s  ·  %s" % (address, family, cc, asn, count), cols - name_w):
                lines.append(paint(fit(label, name_w), "link") + paint(line, "green", True))
                label = ""
        elif kind == "group":
            if lines[-1]:
                lines.append("")
            lines.append(paint(fit("▎" + args[0], cols).rstrip(), "accent", True))
        elif kind == "matrix":
            title, values = args
            size = max(10, (cols - name_w) // len(values))
            line = paint(fit(title, name_w), "link")
            for text, tone in values:
                label = fit(text, size - 2, True)
                line += " " + paint(label, tone, tone.startswith("@")) + " "
            lines.append(line)
        elif kind == "scale":
            if track >= 30:
                marks = [round(track * x / 100) for x in BANDS]
                if marks[1] < 4:
                    marks[1] = 4
                stripes = [paint(fit(label, marks[i+1] - marks[i], True), "@" + GRADE_STYLE[i], True)
                           for i, label in enumerate(GRADES)]
                lines.append(paint(fit("风险分段", 12), "link") + "".join(stripes))
        elif kind == "meter":
            label, score_value = args
            level = grade(score_value) if score_value is not None else None
            name = paint(fit(label, 12), "link")
            if level is None:
                lines.append(name + paint("未提供", "faint"))
                continue
            tone = GRADE_STYLE[level]
            amount = max(0, min(track, round(score_value * track / 100)))
            bar = paint("━" * amount, tone) + paint("─" * (track - amount), "line")
            lines.append(name + bar + " " + paint(("%g" % round(score_value, 1)).rjust(5), tone, True)
                         + " " + paint(GRADES[level], tone))
        elif kind == "note":
            lines.extend(paint("  " + line, args[1]) for line in wrap(args[0], cols - 2))
        elif kind == "gap" and lines[-1]:
            lines.append("")
    if not color:
        return "\n".join(line.rstrip() for line in lines).strip("\n")
    # Keep the dashboard dark on a light terminal without changing its profile.
    base = "\033[48;5;234m" if simple else "\033[48;2;14;24;41m"
    reset = "\033[0m"
    styled = []
    for line in lines:
        used = width(re.sub(r"\x1b\[[0-9;]*m", "", line))
        styled.append(base + line.replace(reset, reset + base) + " " * max(0, cols - used) + reset)
    return "\n".join(styled)


def svg_report(report):
    """Fixed geometry with escaped text nodes. No links, images, JS or remote CSS."""
    size, left, right, grid = 1120, 40, 1080, 176
    parts = []
    emit = parts.append

    def rect(x, y, w, h, fill, r=0):
        emit('<rect x="%g" y="%g" width="%g" height="%g" rx="%g" fill="%s"/>' %
             (x, y, w, h, r, fill))

    def text(x, y, value, tone="fg", px=19, bold=False, align="start"):
        emit('<text x="%g" y="%g" fill="%s" font-size="%d" font-weight="%d" text-anchor="%s">%s</text>' %
             (x, y, TONE[tone], px, 700 if bold else 400, align, html.escape(str(value))))

    def pill(x, y, w, label, tone, h=27):
        rect(x, y, w, h, BACK[tone], 5)
        text(x + w / 2, y + h / 2 + 6, label, "white", 17, True, "middle")

    rect(0, 0, size, 4, TONE["accent"])
    for i, high in enumerate([10, 20, 32, 24]):
        rect(left + 9 * i, 60 - high, 6, high, TONE["accent"], 2)
    text(90, 55, "IP 质量检测", "fg", 29, True)
    text(287, 53, "IP QUALITY SAFE   /   " + report["version"], "muted", 16)
    if report["demo"]:
        pill(878, 28, 202, "离线演示 · 合成数据", "amber", 32)
    else:
        text(right, 53, header_label(report), "muted", 17, False, "end")
    y = 81
    if not report["masked"]:
        text(left, y + 15, "当前报告含完整 IP，分享前请检查。", "amber", 17, True)
        y += 30
    odd = False
    for kind, *args in layout(report, 7):
        if kind == "section":
            index, title, detail = args
            y += 11
            rect(left, y, 42, 30, "#183d48", 6)
            text(left + 21, y + 21, index, "accent", 17, True, "middle")
            text(left + 56, y + 23, title, "fg", 23, True)
            x1 = left + 75 + width(title) * 12.4
            x2 = right - width(detail) * 9.1 - 20
            if x2 > x1:
                rect(x1, y + 15, x2 - x1, 1, TONE["line"])
            text(right, y + 21, detail, "muted", 16, False, "end")
            y += 44
            odd = False
        elif kind == "identity":
            label, address, family, cc, asn, count = args
            rect(left, y, right - left, 78, "#15243a", 9)
            x_values = ((60, label + " · " + family, address), (512, "国家或地区", cc),
                        (710, "自治系统", asn), (934, "数据源", count))
            for x, name, value in x_values:
                if x != 60:
                    rect(x - 25, y + 15, 1, 48, TONE["line"])
                text(x, y + 26, name, "muted", 16)
                px = 22 if len(value) < 27 else 16
                text(x, y + 57, value, "accent" if x == 60 else "fg", px, True)
            y += 87
        elif kind == "group":
            rect(left, y + 9, 4, 18, TONE["accent"], 1)
            text(left + 15, y + 25, args[0], "accent", 19, True)
            text(right, y + 24, "%02d 项" % args[1], "muted", 16, False, "end")
            y += 36
            odd = False
        elif kind == "matrix":
            title, values = args
            step = (right - grid) / len(values)
            if odd:
                rect(left - 8, y, right - left + 16, 33, "#121f32", 5)
            odd = not odd
            text(left, y + 23, title, "link", 18)
            for i, (label, tone) in enumerate(values):
                x = grid + (i + 0.5) * step
                if tone.startswith("@"):
                    w = min(108, step - 12)
                    pill(x - w / 2, y + 3, w, label, tone[1:])
                else:
                    px = 17 if tone in ("muted", "faint") else 18
                    text(x, y + 23, label, tone, px, title in ("数据库", "服务商"), "middle")
            y += 33
        elif kind == "scale":
            text(left, y + 21, "风险分段", "link", 18)
            for i, title in enumerate(GRADES):
                x, w = grid + 7.3 * BANDS[i], 7.3 * (BANDS[i+1] - BANDS[i])
                rect(x, y, w - 2, 28, BACK[GRADE_STYLE[i]], 3)
                text(x + w / 2, y + 20, title, "white", 16, True, "middle")
            text(967, y + 21, "分值", "link", 16, False, "middle")
            text(1044, y + 21, "等级", "link", 16, False, "middle")
            y += 37
        elif kind == "meter":
            label, value = args
            text(left, y + 22, label, "fg", 18, True)
            rect(grid, y + 11, 730, 10, "#243852", 5)
            for edge in BANDS[1:-1]:
                rect(grid + 7.3 * edge - 1, y + 11, 2, 10, "#101a2b")
            if value is not None:
                i = grade(value)
                tone = GRADE_STYLE[i]
                length = 7.3 * value
                if length:
                    rect(grid, y + 11, length, 10, TONE[tone], 5)
                emit('<circle cx="%g" cy="%g" r="6" fill="%s" stroke="#101a2b" stroke-width="2"/>' %
                     (grid + length, y + 16, TONE[tone]))
                text(967, y + 22, ("%g" % round(value, 1)), tone, 18, True, "middle")
                text(1044, y + 22, GRADES[i], tone, 17, True, "middle")
            else:
                text(1011, y + 22, "未提供", "muted", 16, False, "middle")
            y += 33
        elif kind == "note":
            for line in wrap(args[0], 102):
                text(left, y + 21, line, args[1], 16)
                y += 29
        elif kind == "gap":
            y += 10
            odd = False
    rect(left, y + 10, right - left, 1, TONE["line"])
    text(left, y + 42, "离线演示  /  所有数值均为合成数据" if report["demo"] else "仅本地生成  /  报告未上传",
         "amber" if report["demo"] else "accent", 16, True)
    text(right, y + 42, "IP QUALITY SAFE    •    " + VERSION, "muted", 15, False, "end")
    height = y + 65
    root = ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" '
            'role="img" aria-label="IP 质量检测报告"><title>IP 质量检测报告</title>'
            '<rect width="100%%" height="100%%" fill="#0e1829"/>'
            '<g font-family="Menlo,Consolas,PingFang SC,Heiti SC,Microsoft YaHei,sans-serif">') % (size, height, size, height)
    return root + "\n" + "\n".join(parts) + "\n</g></svg>\n"


def html_report(report):
    out = ['<!doctype html><html lang="zh-CN"><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
           '<title>IP 质量检测 · 本地报告</title>',
           '<style>body{background:#08111e;color:#eef5ff;margin:0 auto;padding:16px;max-width:1120px;font:16px/1.6 system-ui}'
           'svg{max-width:100%;height:auto;display:block;border-radius:12px}summary{cursor:pointer;color:#55dfce;padding:16px 0}'
           'table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:9px;border-bottom:1px solid #2b3d58}'
           'th{color:#88c9f5}main{overflow:auto} @media(max-width:680px){svg{min-width:780px}}'
           '@media print{body{padding:0}svg{min-width:0;max-height:95vh;print-color-adjust:exact}}</style>',
           '<body><main>', svg_report(report), '</main>']
    for row in report["results"]:
        if not row["sites"]:
            continue
        out.append('<details><summary>查看检测依据与响应时间</summary><table><thead><tr>'
                   '<th>站点</th><th>HTTP</th><th>地区依据</th><th>响应时间</th><th>说明</th></tr></thead><tbody>')
        for item in row["sites"]:
            source = {"page": "页面", "edge": "边缘节点", "redirect": "跳转路径"}.get(item.get("country_source"), "—")
            evidence = item.get("status", item.get("error", "—"))
            vals = [item["name"], item.get("http", "—"), source, str(item.get("elapsed_ms", "—")) + " ms", evidence]
            out.append("<tr>" + "".join("<td>" + html.escape(str(v)) + "</td>" for v in vals) + "</tr>")
        out.append("</tbody></table></details>")
    return "".join(out) + "</body></html>\n"


def save(path, text):
    # Exclusive creation also rejects dangling symlinks, FIFOs and devices.
    validate_output(path)
    try:
        if os.name == "nt":
            fd = windows_private_fd(path)
        else:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(text.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise UserError("输出路径已存在，未覆盖。")
    except OSError:
        raise UserError("无法写入完整报告。请检查输出目录、权限和可用空间。")


def launch_report(path):
    # Only open HTML just written by save(). Never hand a network URL to the OS.
    absolute = os.path.abspath(path)
    if not absolute.lower().endswith(".html") or not os.path.isfile(absolute) or os.path.islink(absolute):
        raise UserError("只能打开新建的本地 HTML 文件。")
    try:
        if os.name == "nt":
            os.startfile(absolute)
        else:
            opener = "/usr/bin/open" if sys.platform == "darwin" else "/usr/bin/xdg-open"
            subprocess.run([opener, absolute], check=True, timeout=12, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        print("无法自动打开，请手动打开本地报告 " + ascii(absolute), file=sys.stderr)
        return False
    return True


def write_report(opt, report, text):
    path = opt.output
    if opt.open_report and not path:
        try:
            directory = tempfile.mkdtemp(prefix="ip-safe-report-")
        except OSError:
            raise UserError("无法创建本地报告目录，请用 -o 选择新的 .html 文件。")
        path = os.path.join(directory, "report.html")
    if not path:
        return True
    ext = os.path.splitext(path)[1].lower()
    formats = {".svg": svg_report, ".html": html_report, ".txt": lambda data: render(data) + "\n"}
    save(path, formats[ext](report) if ext in formats else text)
    if not opt.open_report:
        return True
    if not launch_report(path):
        return False
    if not opt.output:
        print("已打开本机深色报告，文件保存在系统临时目录。", file=sys.stderr)
    return True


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
    checks.extend([len(demo_report()["results"][0]["sites"]) == 27,
                   application_evidence("prime", 403, b"")["result"] == "拒绝"])
    for group, head in [(SITES, True), (SOURCES, False)]:
        for _, url in group.values():
            cmd = curl_args(url, head, None, proxy)
            checks.append(cmd[1] == "-q" and cmd[cmd.index("--proxy") + 1] == proxy.url
                          and cmd[cmd.index("--noproxy") + 1] == "" and "--location" not in cmd)
    for key in SITES:
        for _, url in site_requests(key, True):
            cmd = curl_args(url, "page", None, proxy)
            checks.append(cmd[cmd.index("--proxy") + 1] == proxy.url and "--location" not in cmd)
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


def interactive():
    print("\n  IP QUALITY SAFE    " + VERSION)
    print("  ────────────────────────────────────")
    print("  1   查看离线示例")
    print("  2   直连检测 · 七库和服务检测")
    print("  3   指定代理 · 七库和服务检测")
    print("  4   查看网络请求清单（离线）")
    print("  5   运行自检（离线）")
    print("  0   退出\n")
    print("  联网检测时目标服务能看到连接出口。报告默认掩码。")
    try:
        choice = input("  选择 [0–5]，回车退出  ").strip()
        if choice in ("", "0"):
            return 0
        if choice == "1":
            args = ["--demo"]
        elif choice == "2":
            args = ["--direct", "--full"]
        elif choice == "3":
            proxy = input("  代理地址，例如 socks5h://127.0.0.1:7890（不含账号密码）  ").strip()
            proxy_url(proxy)
            args = ["-x", proxy, "--full"]
        elif choice == "4":
            return main(["--preview", "--full"])
        elif choice == "5":
            return main(["--self-test"])
        else:
            raise UserError("未选择有效项目。")
        if input("  在浏览器打开本地深色报告？[Y/n]  ").strip().lower() not in ("n", "no"):
            args.append("--open")
        return main(args)
    except EOFError:
        return 0


def main(args=None):
    if sys.version_info < (3, 9):
        raise Failure("需要 Python 3.9 或以上版本。")
    args = sys.argv[1:] if args is None else args
    if args == ["--menu"]:
        return interactive()
    opt = options(args)
    if opt.self_test:
        self_test()
        return 0
    if opt.preview:
        preview(opt)
        return 0
    if opt.demo:
        report = demo_report()
    else:
        check_curl()
        if sys.stderr.isatty():
            names = [SOURCES[p][0] for p in opt.providers]
            print("%s  ·  %s  ·  服务方可看到出口 IP。正在检测…" %
                  (route_title(opt), " / ".join(names)), file=sys.stderr)
        opt.show_progress = sys.stderr.isatty() and not opt.json and opt.full
        try:
            report = collect(opt)
        finally:
            if opt.show_progress:
                print(file=sys.stderr)
    color = opt.color == "always" or (opt.color == "auto" and sys.stdout.isatty()
                                     and not os.getenv("NO_COLOR") and os.getenv("TERM") != "dumb")
    if color and sys.stdout.isatty():
        color = enable_console_color()
    columns = shutil.get_terminal_size((95, 24)).columns - 1 if sys.stdout.isatty() else 94
    text = (json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)
            if opt.json else render(report, color, columns)) + "\n"
    opened = write_report(opt, report, text)
    sys.stdout.write(text)
    return 0 if report["complete"] and opened else 1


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
