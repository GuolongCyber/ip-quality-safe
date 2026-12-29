#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# IP Quality Safe. See NOTICE for upstream credit and changes.
import argparse
import base64
import hashlib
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
import time
import stat
from pathlib import Path
from datetime import datetime, timezone
from typing import NamedTuple

VERSION = "1.5.0"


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

# Fixed destinations only. Address-parameter lookups require --ip or --share-ip.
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

  ./ip-safe.sh --demo --open                  在本机打开多伦多演示报告
  ./ip-safe.sh --demo-la --open               查看洛杉矶合成样例
  ./ip-safe.sh --direct --city --open         只查询 IPQuery 并显示城市
  ./ip-safe.sh --demo -o preview.svg          保存本地演示图
  ./ip-safe.sh --direct --full --open         七库对照、服务检测并打开深色报告
  ./ip-safe.sh -x socks5h://127.0.0.1:7890 --full
  ./ip-safe.sh --direct                       只查 IPQuery
  ./ip-safe.sh --direct --intel --open        查本机出口、风险信号与本地名单
  ./ip-safe.sh --direct --ip 1.1.1.1 --open   查指定公网 IPv4 / IPv6
  ./ip-safe.sh --offline --ip 1.1.1.1         只查本地已有名单
  ./ip-safe.sh --full --preview               离线列出请求目标
  ./ip-safe.sh --self-test                    离线自检

联网时必须选择 --direct 或 -x。忽略环境代理和 .curlrc，代理失败不会改走直连。
服务方可看到出口。省州和城市为 IP 估计值，地址默认掩码，不展示坐标或代理地址。

  --city / --no-city           显示或隐藏省州与城市。完整版、增强版和指定地址默认显示
  --intel                      对照风险信号、地区、ASN 和六类本地名单
  --share-ip                   允许把检测到的单一出口 IP 提交到固定情报接口
  --ip IP                      使用指定公网 IP，联网时会提交地址，不探测目标
  --offline --ip IP [--asn N]  仅对照缓存，缺失不会自动联网
  --full                       多库与页面检测，自动选择地区组
  --provider NAME              ipquery、ippure、both、ipify、ipforai、ipfast、
                               ipwhois、ipinfo、ip2loc 或 all
  -4 / -6 / --dual             指定地址族或直连双栈，默认自动选择
  --sites ai,media,web         选择分组或站点。none 关闭全局组
  --sites chatgpt,netflix      选择单项。未开 --full 时只发 HEAD
  -R, --region REGION          auto、none、us、jp、gb、tw、hk、sg、kr、au、eu、cn
  --open                       打开一屏总览，点击报告即可复制 PNG 图片
  --color auto|always|never    默认按终端自动着色，兼容 NO_COLOR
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


# v1.3: All queries are single-address lookups at fixed providers. The
# requested IP is input data for their APIs, never the destination of a socket.
class IntelQuery(NamedTuple):
    source: str
    target: str = ""


INTEL_NAMES = {"freegeo": "FreeIPAPI", "technik": "TechnikNews", "ipapi": "ipapi.is", "proxycheck": "proxycheck",
               "abuse": "AbuseIPDB", "crowd": "CrowdSec", "vt": "VirusTotal"}
INTEL_KEYS = {"ipapi": ("IPSAFE_IPAPI_KEY", "X-API-Key"),
              "abuse": ("IPSAFE_ABUSEIPDB_KEY", "Key"),
              "crowd": ("IPSAFE_CROWDSEC_KEY", "x-api-key"),
              "vt": ("IPSAFE_VIRUSTOTAL_KEY", "x-apikey")}
INTEL_BASE = {"freegeo": "https://free.freeipapi.com/api/v1/json", "technik": "https://api.techniknews.net/ipgeo/",
              "ipapi": "https://api.ipapi.is/",
              "proxycheck": "https://proxycheck.io/v3/",
              "abuse": "https://api.abuseipdb.com/api/v2/check",
              "crowd": "https://cti.api.crowdsec.net/v2/smoke/",
              "vt": "https://www.virustotal.com/api/v3/ip_addresses/"}
NEEDS_ADDRESS = ("abuse", "crowd", "vt")
FEEDS = {
    "drop4": "https://www.spamhaus.org/drop/drop_v4.json",
    "drop6": "https://www.spamhaus.org/drop/drop_v6.json",
    "asndrop": "https://www.spamhaus.org/drop/asndrop.json",
    "et": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    "cins": "https://cinsscore.com/list/ci-badguys.txt",
    "blocklist": "https://lists.blocklist.de/lists/all.txt",
    "tor": "https://check.torproject.org/torbulkexitlist",
}
LIST_NAMES = {"drop4": "Spamhaus DROP", "drop6": "Spamhaus DROPv6", "asndrop": "Spamhaus ASN-DROP",
              "et": "ET Compromised", "cins": "CINS Army", "blocklist": "Blocklist.de", "tor": "Tor Exit"}
INTEL_LIMIT = 1024 * 1024
FEED_LIMIT = 8 * 1024 * 1024
FEED_TTL = {"drop4": 86400, "drop6": 86400, "asndrop": 86400,
            "et": 21600, "cins": 21600, "blocklist": 3600, "tor": 3600}
STALE_AFTER = 3
BAD_SOURCE = {"missing_key": "无密钥", "disabled": "未启用", "mismatch": "出口不同",
              "quota": "限流", "unavailable": "不可用", "denied": "未授权",
              "invalid": "数据异常", "offline": "离线", "transport": "连接失败",
              "redirect": "未跟随", "needs_ip": "需授权", "partial": "精简数据", "ok": "有效"}


def public_address(raw):
    if not isinstance(raw, str) or not re.fullmatch(r"[a-fA-F0-9:.]{2,45}", raw):
        raise ValueError
    ip = ipaddress.ip_address(raw)
    if (not ip.is_global or ip.is_multicast or ip.is_unspecified or ip.is_reserved
            or ip.is_loopback or ip.is_link_local or ip.is_private or
            (ip.version == 6 and (ip.ipv4_mapped or ip.is_site_local))):
        raise ValueError
    return ip


def intel_input(query):
    if not isinstance(query, IntelQuery) or query.source not in INTEL_BASE:
        raise UserError("非法情报来源。")
    name, raw = query
    try:
        address = str(public_address(raw)) if raw else ""
    except ValueError:
        raise UserError("仅接受单个公网 IPv4 或 IPv6。")
    if not address and name in NEEDS_ADDRESS:
        raise UserError("此服务需要明确授权查询的公网 IP。")
    url = INTEL_BASE[name]
    if address:
        if name == "abuse":
            url += "?ipAddress=" + address.replace(":", "%3A") + "&maxAgeInDays=90"
        elif name == "freegeo":
            url += "/" + address
        elif name == "ipapi":
            url += "?q=" + address.replace(":", "%3A")
        else:
            url += address
    # Feed the fixed URL and optional key through stdin. Neither is embedded
    # in curl's process arguments, report, errors, or any on-disk curl config.
    payload = 'url = "' + url + '"\n'
    if name in INTEL_KEYS:
        variable, header = INTEL_KEYS[name]
        key = os.environ.get(variable, "")
        if key:
            if not re.fullmatch(r"[A-Za-z0-9_.~+/=-]{4,512}", key):
                raise UserError(variable + " 的格式无效。")
            payload += 'header = "' + header + ': ' + key + '"\n'
        elif name in NEEDS_ADDRESS:
            raise UserError(variable + " 未配置。")
    return payload.encode("ascii")


def intel_plan(opt):
    entries = []
    for name, base in INTEL_BASE.items():
        if opt.offline:
            continue
        if name in NEEDS_ADDRESS and not opt.share_ip:
            continue
        if name in NEEDS_ADDRESS and not os.environ.get(INTEL_KEYS[name][0]):
            continue
        entries.append({"method": "GET", "url": base, "kind": "intel",
                        "address": "submitted" if opt.share_ip else "connection"})
    for key, url in FEEDS.items():
        if opt.offline or (opt.ip and key == ("drop6" if opt.ip.version == 4 else "drop4")):
            continue
        entries.append({"method": "GET", "url": url, "kind": "feed", "address": "none"})
    return entries


def options(args):
    p = Parser(prog="ip-safe.sh", add_help=False, allow_abbrev=False)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--direct", action="store_true")
    mode.add_argument("-x", "--proxy", action="append")
    mode.add_argument("--demo", action="store_true")
    mode.add_argument("--demo-la", action="store_true")
    geo = p.add_mutually_exclusive_group()
    geo.add_argument("--city", dest="city", action="store_true", default=None)
    geo.add_argument("--no-city", dest="city", action="store_false")
    mode.add_argument("--offline", action="store_true")
    p.add_argument("--ip", action="append", metavar="PUBLIC_IP")
    p.add_argument("--asn")
    p.add_argument("--intel", action="store_true")
    p.add_argument("--share-ip", action="store_true")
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
    opt.demo = opt.demo or opt.demo_la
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
    if opt.demo and (opt.ip or opt.share_ip or opt.asn is not None):
        raise UserError("合成演示不接受真实 IP 或 ASN。")
    if opt.ip:
        if len(opt.ip) != 1 or opt.family or opt.dual or opt.provider or opt.region or opt.sites is not None or opt.full:
            raise UserError("--ip 只接受一个公网地址，不与出口检测、地址族或站点选项混用。")
        try:
            opt.ip = public_address(opt.ip[0])
        except ValueError:
            raise UserError("只支持单个公网 IPv4 / IPv6 地址，不能使用主机名或网段。")
    if opt.asn is not None:
        if not opt.offline:
            raise UserError("--asn 只用于离线名单查询。")
        opt.asn = as_number(opt.asn.upper())
        if opt.asn is None:
            raise UserError("请提供有效的 ASN。")
    if opt.offline and (not opt.ip or opt.share_ip):
        raise UserError("--offline 需要 --ip，不能与 --share-ip 一起使用。")
    opt.share_ip = bool(opt.share_ip or (opt.ip and not opt.offline))
    opt.intel = bool(opt.intel or opt.share_ip or opt.ip or opt.demo)
    if not (opt.route or opt.direct or opt.offline or opt.preview or opt.demo):
        raise UserError("未联网。请明确选择 --direct 或 -x。离线可用 --demo 或 --preview。")
    if opt.demo and (opt.preview or opt.family or opt.dual or opt.full_ip or opt.provider or opt.sites is not None or opt.region):
        raise UserError("演示使用固定合成数据，只能搭配输出选项。")
    opt.full = opt.full or opt.demo
    if opt.city is None:
        opt.city = (opt.full or opt.intel) and not opt.offline
    opt.provider = opt.provider or ("all" if opt.full else "ipquery")
    opt.providers = {"all": list(DATABASES), "both": ["ipquery", "ippure"]}.get(opt.provider, [opt.provider])
    opt.families = [4, 6] if opt.dual else [opt.family]
    if opt.ip:
        opt.providers = []
        opt.families = [opt.ip.version]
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
    if opt.offline:
        return "离线名单"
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
        if opt.intel:
            requests += intel_plan(opt)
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
    if opt.intel:
        print("单一地址将提交给下列启用的情报接口。" if opt.share_ip else
              "不主动提交 IP 参数。名单仅在需要更新时下载。")
    for row in plan:
        print("自动选择地址族" if row["family"] == "auto" else "IPv%d" % row["family"])
        for item in row["requests"]:
            suffix = "  [提交完整地址]" if item.get("address") == "submitted" else ""
            print("  %-5s %s%s" % (item["method"], item["url"], suffix))
    if extra:
        print("条件请求  ·  每个地址族至多选择一个地区组。-R none 可关闭。")
        for key, items in extra.items():
            print("  %s  %s" % (key, "  ".join(i["url"] for i in items)))
    print("离线模式仅检查已有缓存。" if opt.offline else "未发起网络请求。实际检测时，目标服务会看到连接出口。")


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
    if head == "feed":
        allowed = set(FEEDS.values())
    if head == "intel":
        intel_input(url)  # Re-validate the fixed provider and typed address.
    elif not isinstance(url, str) or url not in allowed or not url.startswith("https://"):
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
    if head == "intel":
        cmd += ["--max-filesize", str(INTEL_LIMIT), "--header", "Accept: application/json"]
    elif head == "feed":
        cmd[cmd.index("--max-time") + 1] = "35"
        cmd += ["--max-filesize", str(FEED_LIMIT)]
    elif head == "page":
        cmd += ["--include", "--suppress-connect-headers", "--max-filesize", str(PAGE_LIMIT)]
    elif head:
        cmd += ["--head", "--output", os.devnull]
    else:
        cmd += ["--max-filesize", str(BODY_LIMIT), "--header", "Accept: application/json"]
    fields = ("%{response_code}|%{ssl_verify_result}|%{num_redirects}|%{proxy_used}|"
              "%{remote_ip}|%{remote_port}|%{time_total}")
    cmd += ["--write-out", "\n" + fields]
    cmd += ["--config", "-"] if head == "intel" else ["--url", url]
    return cmd


def request(url, head, family, route):
    try:
        source = {"input": intel_input(url)} if head == "intel" else {"stdin": subprocess.DEVNULL}
        result = subprocess.run(curl_args(url, head, family, route), env=CLEAN_ENV, cwd=CURL_CWD,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=40 if head == "feed" else 12, check=False, **source)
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
    limit = {"page": PAGE_LIMIT + 128 * 1024, "feed": FEED_LIMIT, "intel": INTEL_LIMIT}.get(head, BODY_LIMIT)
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


def parse_source(data, provider, family, full, include_place=False):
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
        if include_place:
            item.update(database_place(value, provider, item["country_code"]))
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


def feed_cache():
    uid = str(os.getuid()) if hasattr(os, "getuid") else "current"
    return Path(tempfile.gettempdir()) / ("ip-quality-safe-lists-v1-" + uid)


def cache_dir(path, offline):
    if not offline:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise OSError
    if hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise OSError


def parse_feed(key, data):
    if not data or len(data) > FEED_LIMIT:
        raise ValueError
    try:
        lines = data.decode("utf-8-sig").splitlines()
    except UnicodeError:
        raise ValueError
    if not lines or len(lines) > 400000:
        raise ValueError
    by_family = {4: set(), 6: set()}
    prefixes, systems = [], set()
    count = 0
    metadata = None
    for line in lines:
        if len(line) > 4096:
            raise ValueError
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if key in ("drop4", "drop6", "asndrop"):
            if metadata is not None:
                raise ValueError
            row = obj(json.loads(line, object_pairs_hook=no_duplicates, parse_constant=invalid_number))
            if row.get("type") == "metadata":
                metadata = row.get("records")
                if type(metadata) is not int or not metadata:
                    raise ValueError
                continue
            if key == "asndrop":
                asn = as_number(row.get("asn"))
                if asn is None:
                    raise ValueError
                systems.add(asn)
            else:
                cidr = row.get("cidr")
                if not isinstance(cidr, str) or "/" not in cidr:
                    raise ValueError
                net = ipaddress.ip_network(cidr)
                if net.version != int(key[-1]) or net.prefixlen < (8 if net.version == 4 else 16):
                    raise ValueError
                prefixes.append(net)
        else:
            line = line.split("#", 1)[0].strip()
            if not re.fullmatch(r"[0-9A-Fa-f:.]{2,45}", line):
                raise ValueError
            ip = ipaddress.ip_address(line)
            by_family[ip.version].add(ip.packed)
        count += 1
    if not count or (key in ("drop4", "drop6", "asndrop") and count != metadata):
        raise ValueError
    return {"count": count, "prefixes": prefixes, "systems": systems, "addresses": by_family}


def read_feed_cache(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
            or not 0 < info.st_size <= FEED_LIMIT):
        raise OSError
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        return stream.read(FEED_LIMIT + 1), info.st_mtime


def cache_bytes(dest, body):
    # Only public list bytes enter this cache. Never retain submitted IPs or reports.
    fd, tmp = tempfile.mkstemp(prefix=".incoming-", dir=dest.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        os.replace(tmp, dest)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def get_feed(key, opt, fetch, directory):
    now = time.time()
    ttl = FEED_TTL[key]
    path = directory / (key + ".list")
    last_attempt = directory / (key + ".attempt")
    try:
        cache_dir(directory, opt.offline)
    except OSError:
        return {"state": "missing" if opt.offline else "cache_error"}
    cached = None
    try:
        data, modified = read_feed_cache(path)
        age = now - modified
        if 0 <= age <= ttl * STALE_AFTER:
            cached = parse_feed(key, data)
            cached.update(state="cache" if age < ttl else "stale", fetched=int(modified))
            if age < ttl:
                return cached
    except (OSError, ValueError, RecursionError):
        pass
    if opt.offline:
        return cached or {"state": "missing"}
    # An exclusive attempt marker prevents parallel processes from polling the
    # same feed repeatedly. Even failed Spamhaus fetches have a one-hour gap.
    try:
        if os.path.lexists(last_attempt):
            elapsed = now - last_attempt.lstat().st_mtime
            if elapsed < 3600:
                return cached or {"state": "cooldown"}
            last_attempt.unlink()
        with last_attempt.open("xb"):
            pass
    except OSError:
        return cached or {"state": "cooldown"}
    try:
        status, data, _ = fetch(FEEDS[key], "feed", None, opt.route)
        if status != 200:
            return cached or {"state": "error"}
        result = parse_feed(key, data)
        cache_bytes(path, data)
        result.update(state="fresh", fetched=int(now))
        return result
    except (OSError, ValueError, RecursionError, ContentFailure):
        return cached or {"state": "invalid"}
    except Failure:
        if opt.route:
            raise
        return cached or {"state": "error"}


def list_results(address, asn, snapshot):
    records = []
    for key in (("drop4" if address.version == 4 else "drop6"), "asndrop", "et", "cins", "blocklist", "tor"):
        item = snapshot.get(key, {"state": "missing"})
        status = item["state"]
        hit = None
        if status in ("fresh", "cache"):
            if key == "asndrop":
                if asn:
                    hit = asn in item["systems"]
                else:
                    status = "no_asn"
            elif key.startswith("drop"):
                hit = any(address in network for network in item["prefixes"])
            elif not item["addresses"][address.version]:
                status = "unsupported"
            else:
                hit = address.packed in item["addresses"][address.version]
        records.append({"id": key, "name": LIST_NAMES[key], "state": status, "hit": hit,
                        "records": item.get("count"), "fetched": item.get("fetched")})
    return records


def safe_place(raw):
    """Short location labels only. Never expose network-controlled markup or controls."""
    if not isinstance(raw, str) or len(raw) > 72:
        return None
    s = unicodedata.normalize("NFC", raw).strip()
    if (not s or not any(c.isalpha() for c in s) or s.lower() in ("unknown", "none", "null")
            or not all(c.isalpha() or unicodedata.category(c) == "Mn" or c in " -'’()" for c in s)):
        return None
    return " ".join(s.split())[:45]


# The same two letters can mean different things. A subdivision is only
# expanded in the namespace of its reported country (US-CA vs CA).
REGION_NAMES = {
    "US": """
AL Alabama 阿拉巴马州
AK Alaska 阿拉斯加州
AZ Arizona 亚利桑那州
AR Arkansas 阿肯色州
CA California 加利福尼亚州
CO Colorado 科罗拉多州
CT Connecticut 康涅狄格州
DE Delaware 特拉华州
DC District of Columbia 哥伦比亚特区
FL Florida 佛罗里达州
GA Georgia 佐治亚州
HI Hawaii 夏威夷州
ID Idaho 爱达荷州
IL Illinois 伊利诺伊州
IN Indiana 印第安纳州
IA Iowa 艾奥瓦州
KS Kansas 堪萨斯州
KY Kentucky 肯塔基州
LA Louisiana 路易斯安那州
ME Maine 缅因州
MD Maryland 马里兰州
MA Massachusetts 马萨诸塞州
MI Michigan 密歇根州
MN Minnesota 明尼苏达州
MS Mississippi 密西西比州
MO Missouri 密苏里州
MT Montana 蒙大拿州
NE Nebraska 内布拉斯加州
NV Nevada 内华达州
NH New Hampshire 新罕布什尔州
NJ New Jersey 新泽西州
NM New Mexico 新墨西哥州
NY New York 纽约州
NC North Carolina 北卡罗来纳州
ND North Dakota 北达科他州
OH Ohio 俄亥俄州
OK Oklahoma 俄克拉何马州
OR Oregon 俄勒冈州
PA Pennsylvania 宾夕法尼亚州
RI Rhode Island 罗得岛州
SC South Carolina 南卡罗来纳州
SD South Dakota 南达科他州
TN Tennessee 田纳西州
TX Texas 得克萨斯州
UT Utah 犹他州
VT Vermont 佛蒙特州
VA Virginia 弗吉尼亚州
WA Washington 华盛顿州
WV West Virginia 西弗吉尼亚州
WI Wisconsin 威斯康星州
WY Wyoming 怀俄明州""",
    "CA": """
AB Alberta 艾伯塔省
BC British Columbia 不列颠哥伦比亚省
MB Manitoba 曼尼托巴省
NB New Brunswick 新不伦瑞克省
NL Newfoundland and Labrador 纽芬兰与拉布拉多省
NS Nova Scotia 新斯科舍省
NT Northwest Territories 西北地区
NU Nunavut 努纳武特地区
ON Ontario 安大略省
PE Prince Edward Island 爱德华王子岛省
QC Quebec 魁北克省
SK Saskatchewan 萨斯喀彻温省
YT Yukon 育空地区""",
    "AU": """
NSW New South Wales 新南威尔士州
QLD Queensland 昆士兰州
VIC Victoria 维多利亚州
WA Western Australia 西澳大利亚州
ACT Australian Capital Territory 首都领地
SA South Australia 南澳大利亚州
TAS Tasmania 塔斯马尼亚州
NT Northern Territory 北领地""",
    "GB": """
ENG England 英格兰
SCT Scotland 苏格兰
WLS Wales 威尔士
NIR Northern Ireland 北爱尔兰""",
    "CN": """
BJ Beijing 北京
TJ Tianjin 天津
SH Shanghai 上海
CQ Chongqing 重庆
GD Guangdong 广东省
JS Jiangsu 江苏省
ZJ Zhejiang 浙江省
SC Sichuan 四川省
FJ Fujian 福建省
SN Shaanxi 陕西省
SX Shanxi 山西省
HB Hubei 湖北省
HN Hunan 湖南省
HE Hebei 河北省
HA Henan 河南省
SD Shandong 山东省
AH Anhui 安徽省
HI Hainan 海南省
GX Guangxi 广西
GZ Guizhou 贵州省
YN Yunnan 云南省
JX Jiangxi 江西省
LN Liaoning 辽宁省
JL Jilin 吉林省
HL Heilongjiang 黑龙江省
GS Gansu 甘肃省
NM Inner Mongolia 内蒙古
NX Ningxia 宁夏
QH Qinghai 青海省
XZ Tibet 西藏
XJ Xinjiang 新疆""",
    "JP": """
TOK Tokyo 东京都
OSA Osaka 大阪府
KAN Kanagawa 神奈川县
SAI Saitama 埼玉县
CHI Chiba 千叶县
HOK Hokkaido 北海道
FUK Fukuoka 福冈县
AIC Aichi 爱知县""",
    "DE": "HE Hesse 黑森州\nBE Berlin 柏林\nBY Bavaria 巴伐利亚州\nHH Hamburg 汉堡",
    "NL": "NH North Holland 北荷兰省\nZH South Holland 南荷兰省",
    "FR": "IDF Île-de-France 法兰西岛大区",
    "TW": "TPE Taipei 台北\nNWT New Taipei 新北\nTYN Taoyuan 桃园",
}

CITY_NAMES = {
    "US": """Los Angeles 洛杉矶|San Francisco 旧金山|San Jose 圣何塞|San Diego 圣迭戈|Sacramento 萨克拉门托|
Santa Clara 圣克拉拉|Sunnyvale 森尼韦尔|Mountain View 山景城|Fremont 弗里蒙特|Oakland 奥克兰|Irvine 尔湾|
Palo Alto 帕洛阿尔托|Pasadena 帕萨迪纳|Burbank 伯班克|El Segundo 埃尔塞贡多|Anaheim 阿纳海姆|
Long Beach 长滩|Santa Monica 圣莫尼卡|Beverly Hills 比弗利山庄|San Mateo 圣马特奥|Cupertino 库比蒂诺|
San Bernardino 圣贝纳迪诺|Ontario 安大略市|Walnut 沃尔纳特|New York 纽约|Newark 纽瓦克|Secaucus 锡考克斯|
Jersey City 泽西城|Seattle 西雅图|Bellevue 贝尔维尤|Portland 波特兰|Hillsboro 希尔斯伯勒|Las Vegas 拉斯维加斯|
Phoenix 菲尼克斯|Denver 丹佛|Salt Lake City 盐湖城|Dallas 达拉斯|Houston 休斯敦|Austin 奥斯汀|San Antonio 圣安东尼奥|
Chicago 芝加哥|Kansas City 堪萨斯城|St. Louis 圣路易斯|Atlanta 亚特兰大|Miami 迈阿密|Orlando 奥兰多|Tampa 坦帕|
Washington 华盛顿|Ashburn 阿什本|Reston 雷斯顿|Herndon 赫恩登|Boston 波士顿|Cambridge 剑桥|Philadelphia 费城|
Pittsburgh 匹兹堡|Buffalo 布法罗|Columbus 哥伦布|Detroit 底特律|Charlotte 夏洛特|Honolulu 檀香山|Minneapolis 明尼阿波利斯""",
    "CA": "Toronto 多伦多|Mississauga 密西沙加|Montreal 蒙特利尔|Vancouver 温哥华|Ottawa 渥太华|Calgary 卡尔加里|Edmonton 埃德蒙顿|Quebec City 魁北克市|Winnipeg 温尼伯|Burnaby 本拿比|Richmond 列治文|Markham 万锦|Waterloo 滑铁卢",
    "AU": "Sydney 悉尼|Melbourne 墨尔本|Brisbane 布里斯班|South Brisbane 南布里斯班|Perth 珀斯|Adelaide 阿德莱德|Canberra 堪培拉",
    "GB": "London 伦敦|Manchester 曼彻斯特|Birmingham 伯明翰|Edinburgh 爱丁堡|Glasgow 格拉斯哥|Slough 斯劳",
    "JP": "Tokyo 东京|Osaka 大阪|Yokohama 横滨|Sapporo 札幌|Nagoya 名古屋|Fukuoka 福冈|Kyoto 京都|Kobe 神户|Chiyoda 千代田区|Shinjuku 新宿区|Shibuya 涩谷区|Minato 港区",
    "SG": "Singapore 新加坡",
    "HK": "Hong Kong 香港|Kowloon 九龙|Tsuen Wan 荃湾|Central 中环|Sha Tin 沙田|Kwai Chung 葵涌|Tseung Kwan O 将军澳",
    "TW": "Taipei 台北|New Taipei 新北|Kaohsiung 高雄|Taichung 台中|Taoyuan 桃园|Hsinchu 新竹|Tainan 台南",
    "KR": "Seoul 首尔|Busan 釜山|Incheon 仁川|Daejeon 大田",
    "CN": """Shanghai 上海|Beijing 北京|Guangzhou 广州|Shenzhen 深圳|Hangzhou 杭州|Nanjing 南京|Chengdu 成都|
Wuhan 武汉|Chongqing 重庆|Tianjin 天津|Suzhou 苏州|Xiamen 厦门|Fuzhou 福州|Xi'an 西安|Qingdao 青岛|
Changsha 长沙|Jinan 济南|Zhengzhou 郑州|Ningbo 宁波|Foshan 佛山|Dongguan 东莞|Zhuhai 珠海|Wuxi 无锡|
Dalian 大连|Shenyang 沈阳|Hefei 合肥|Nanchang 南昌|Kunming 昆明|Guiyang 贵阳|Shijiazhuang 石家庄|Harbin 哈尔滨""",
    "DE": "Frankfurt am Main 法兰克福|Berlin 柏林|Munich 慕尼黑|Düsseldorf 杜塞尔多夫|Hamburg 汉堡|Nuremberg 纽伦堡",
    "FR": "Paris 巴黎|Marseille 马赛|Lyon 里昂|Roubaix 鲁贝|Strasbourg 斯特拉斯堡",
    "NL": "Amsterdam 阿姆斯特丹|Rotterdam 鹿特丹|The Hague 海牙|Haarlem 哈勒姆",
    "IT": "Rome 罗马|Milan 米兰", "ES": "Madrid 马德里|Barcelona 巴塞罗那",
    "IE": "Dublin 都柏林", "SE": "Stockholm 斯德哥尔摩", "FI": "Helsinki 赫尔辛基",
    "CH": "Zurich 苏黎世|Geneva 日内瓦", "PL": "Warsaw 华沙", "TR": "Istanbul 伊斯坦布尔",
    "IN": "Mumbai 孟买|Chennai 金奈|New Delhi 新德里|Bengaluru 班加罗尔|Hyderabad 海得拉巴",
    "TH": "Bangkok 曼谷", "MY": "Kuala Lumpur 吉隆坡|Johor Bahru 新山", "ID": "Jakarta 雅加达",
    "PH": "Manila 马尼拉", "VN": "Hanoi 河内|Ho Chi Minh City 胡志明市",
    "BR": "São Paulo 圣保罗|Rio de Janeiro 里约热内卢", "AE": "Dubai 迪拜|Abu Dhabi 阿布扎比",
    "MX": "Mexico City 墨西哥城", "NZ": "Auckland 奥克兰", "ZA": "Johannesburg 约翰内斯堡|Cape Town 开普敦",
    "RU": "Moscow 莫斯科|Saint Petersburg 圣彼得堡",
}


def place_key(label):
    if not label:
        return ""
    normalized = unicodedata.normalize("NFKD", label.casefold())
    return "".join(c for c in normalized if c.isalnum())


def place_indexes():
    regions, cities = {}, {}
    for cc, block in REGION_NAMES.items():
        for line in block.strip().splitlines():
            short, rest = line.split(" ", 1)
            en, zh = rest.rsplit(" ", 1)
            for spelling in (short, cc + "-" + short, en, zh):
                regions[cc, place_key(spelling)] = (en, zh)
    for cc, block in CITY_NAMES.items():
        for line in block.split("|"):
            en, zh = line.strip().rsplit(" ", 1)
            for spelling in (en, zh, zh + "市"):
                cities[cc, place_key(spelling)] = (en, zh)
    for cc, alias, canonical in (
            ("US", "加州", "California"), ("US", "德克萨斯州", "Texas"), ("US", "德州", "Texas"),
            ("CA", "卑诗省", "British Columbia"), ("DE", "Hessen", "Hesse"),
            ("JP", "Tokyo-to", "Tokyo"), ("JP", "Osaka-fu", "Osaka")):
        regions[cc, place_key(alias)] = regions[cc, place_key(canonical)]
    for cc, alias, canonical in (
            ("US", "洛杉磯", "Los Angeles"), ("US", "紐約", "New York"), ("US", "New York City", "New York"),
            ("US", "San José", "San Jose"), ("US", "三藩市", "San Francisco"), ("US", "Washington DC", "Washington"),
            ("CA", "溫哥華", "Vancouver"), ("DE", "Frankfurt", "Frankfurt am Main"), ("DE", "München", "Munich"),
            ("TW", "臺北", "Taipei"), ("TW", "Taipei City", "Taipei"), ("IN", "Bangalore", "Bengaluru")):
        cities[cc, place_key(alias)] = cities[cc, place_key(canonical)]
    return regions, cities


REGION_INDEX, CITY_INDEX = place_indexes()


def clean_location(value):
    # Some APIs return {name: "..."}; ignore all other members, including coordinates.
    if isinstance(value, dict):
        value = value.get("name")
    if not isinstance(value, str):
        return None
    # Permit common abbreviated place names without accepting URL-like inputs.
    value = re.sub(r"(?i)^(St|Mt|Ft|Ste)\. ", r"\1 ", value)
    if value.casefold() in ("washington, d.c.", "washington, dc", "washington d.c."):
        value = "Washington DC"
    label = safe_place(value)
    if not label or place_key(label) in ("na", "none", "null", "unknown", "undefined", "notavailable", "unspecified", "未知"):
        return None
    return label


def normalize_place(cc, area, city):
    area, city = clean_location(area), clean_location(city)
    region, region_zh = REGION_INDEX.get((cc, place_key(area)), (area, None))
    name, city_zh = CITY_INDEX.get((cc, place_key(city)), (city, None))
    # A code-like city such as "LA" is ambiguous. Never turn it into Los Angeles.
    if name and len(name) <= 2 and name.isascii() and name.isupper():
        name, city_zh = None, None
    return dict(region=region, city=name, region_zh=region_zh, city_zh=city_zh)


def database_place(value, provider, country):
    if provider == "ipquery":
        source = obj(value.get("location"))
    elif provider == "ipfast":
        source = obj(value.get("geo"))
    else:
        source = value
    area = (source.get("region_name") or source.get("region") or source.get("state")
            or source.get("regionCode") or source.get("region_code"))
    town = source.get("city_name") or source.get("city") or source.get("cityName")
    return normalize_place(country, area, town)


def location_result(checks, bundle):
    # One vote per source, per address. Select a city before its state, so a
    # conflicting pair of results cannot manufacture a city/state combination.
    entries = [v for v in checks if v.get("provider") and "error" not in v]
    entries += [s for s in (bundle or {}).get("sources", []) if s.get("state") in ("ok", "partial")]
    names = {}
    for entry in entries:
        name = entry.get("provider") or entry.get("name")
        if name and name not in names:
            names[name] = entry
    countries = [v["country_code"] for v in names.values() if v.get("country_code")]
    selected = majority([v["country_code"] for v in checks if v.get("country_code")]) or majority(countries)
    empty = dict(country_code=selected, city=None, city_zh=None, region=None, region_zh=None,
                 status="unknown", agreeing=0, total=0)
    if len(set(countries)) > 1 and selected is None:
        return dict(empty, status="conflict")
    usable = []
    for item in names.values():
        code = item.get("country_code")
        if code and selected and code != selected:
            continue
        if not code and item.get("country") and selected in COUNTRY_DATA:
            if place_key(item["country"]) not in {place_key(x) for x in COUNTRY_DATA[selected][:2]}:
                continue
        record = normalize_place(code or selected, item.get("region"), item.get("city"))
        if record["city"] or record["region"]:
            usable.append(record)
    if not usable:
        return empty
    towns = [entry for entry in usable if entry["city"]]
    winner = majority([place_key(entry["city"]) for entry in towns])
    supported = [entry for entry in towns if place_key(entry["city"]) == winner] if winner else []
    records = supported if supported else usable
    areas = [place_key(entry["region"]) for entry in records if entry["region"]]
    chosen_area = majority(areas)
    if winner and len(set(areas)) > 1 and not chosen_area:
        return dict(empty, status="conflict", total=len(towns))
    if chosen_area:
        state = next(v for v in records if place_key(v["region"]) == chosen_area)
        empty.update(region=state["region"], region_zh=state["region_zh"])
    if not towns:
        return dict(empty, status="region" if chosen_area else "conflict",
                    agreeing=areas.count(chosen_area), total=len(areas))
    if not winner:
        return dict(empty, status="conflict", total=len(towns))
    consistent = [entry for entry in supported if not chosen_area or not entry["region"]
                  or place_key(entry["region"]) == chosen_area]
    if len(consistent) * 2 <= len(towns):
        return dict(empty, status="conflict", total=len(towns))
    n = len(consistent)
    status = "single" if len(towns) == 1 else "consistent" if n == len(towns) else "majority"
    return dict(empty, city=consistent[0]["city"], city_zh=consistent[0]["city_zh"],
                status=status, agreeing=n, total=len(towns))


def project_locations(report, enabled):
    for row in report["results"]:
        bundles = {b["exit_id"]: b for b in row.get("intel", [])}
        for source in [*row["checks"], *(entry for b in bundles.values() for entry in b["sources"])]:
            if not enabled:
                for key in ("region", "city", "region_zh", "city_zh"):
                    source.pop(key, None)
            elif source.get("region") or source.get("city"):
                source.update(normalize_place(source.get("country_code"), source.get("region"), source.get("city")))
        if enabled:
            locations = {}
            for tag in dict.fromkeys(x["exit_id"] for x in row["checks"] if "error" not in x):
                local = [x for x in row["checks"] if x.get("exit_id") == tag and "error" not in x]
                locations[tag] = location_result(local, bundles.get(tag))
            if locations:
                row["locations"] = locations
        else:
            row.pop("locations", None)
    return report


def location_caption(location):
    if not location:
        return ""
    state = location["status"]
    if state == "conflict":
        return "来源有分歧"
    if state == "region":
        return "仅省州"
    if state == "unknown":
        return "未提供位置"
    if state == "single":
        return "单一来源"
    return "%d / %d 来源一致" % (location["agreeing"], location["total"])


def place_label(item, bilingual=True):
    if not item:
        return ""
    region, town = item.get("region"), item.get("city")
    labels = [item.get("region_zh") or region, item.get("city_zh") or town]
    if region and town and place_key(region) == place_key(town):
        labels = labels[1:]
    if item.get("status") == "conflict":
        labels.append("城市待确认")
    elif item.get("status") == "unknown":
        return "未提供城市"
    displayed = " · ".join(dict.fromkeys(part for part in labels if part))
    originals = list(dict.fromkeys(x for x in (town, region) if x and x not in labels))
    return (displayed + "  /  " + ", ".join(originals)) if bilingual and originals else displayed


def signal_count(raw):
    return raw if type(raw) is int and 0 <= raw <= 10**9 else None


def ip_flags(values, **mapping):
    return {"is_" + key: yes_no(values.get(name)) for key, name in mapping.items()}


def intel_stub(source, state):
    return dict(id=source, name=INTEL_NAMES[source], state=state, country_code=None,
                asn=None, flags={}, usage=None, company=None, score=None, metric=None)


def behavior_labels(items):
    if not isinstance(items, list):
        return []
    found = set()
    for behavior in items[:64]:
        name = obj(behavior).get("name")
        if not isinstance(name, str):
            continue
        tokens = set(re.split("[^a-z0-9]+", name.lower()[:160]))
        for code, terms in (("扫描", {"scan", "scanner", "scanning"}),
                            ("暴力尝试", {"bruteforce", "brute", "bf"}),
                            ("滥用", {"abuse", "spam"}), ("恶意软件", {"malware", "botnet"}),
                            ("探测", {"probing", "probe"})):
            if tokens & terms:
                found.add(code)
    return sorted(found)


def parse_intel(data, name, expected):
    if not 0 < len(data) <= INTEL_LIMIT:
        raise ValueError
    root = obj(json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicates,
                          parse_constant=invalid_number))
    if root.get("error") or root.get("success") is False:
        raise ValueError
    item = intel_stub(name, "ok")
    addr, cc, asn, usage, company, city, region, country = (None,) * 8
    flags = {}
    if name == "technik":
        if root.get("status") != "success":
            raise ValueError
        addr = root.get("ip") or root.get("query")
        cc, city, region = root.get("countryCode"), root.get("city"), root.get("regionName")
        raw_as = root.get("as")
        asn = raw_as.split(" ", 1)[0] if isinstance(raw_as, str) else None
        flags = ip_flags(root, proxy="proxy", datacenter="hosting", mobile="mobile")
    elif name == "freegeo":
        addr = root.get("ipAddress")
        cc, city, region = root.get("countryCode"), root.get("cityName"), root.get("regionName")
        asn = root.get("asn")
    elif name == "ipapi":
        addr = root.get("ip")
        location = obj(root.get("location"))
        city = location.get("city") or root.get("city")
        region = location.get("state") or location.get("region") or root.get("region")
        country = location.get("country") or root.get("country")
        cc = location.get("country_code") or root.get("country_code")
        asdata = root.get("asn")
        asn = asdata.split(" ", 1)[0] if isinstance(asdata, str) else obj(asdata).get("asn")
        usage = obj(asdata).get("type")
        company = obj(root.get("company")).get("type")
        flags = ip_flags(root, proxy="is_proxy", vpn="is_vpn", tor="is_tor",
                         datacenter="is_datacenter", abuse="is_abuser", bot="is_crawler", mobile="is_mobile")
        if not any(v is not None for v in flags.values()):
            item["state"] = "partial"
    elif name == "proxycheck":
        if root.get("status") not in ("ok", "warning"):
            raise ValueError
        entries = []
        for key in root:
            try:
                ip = public_address(key)
            except ValueError:
                continue
            entries.append((str(ip), obj(root[key])))
        if len(entries) != 1:
            raise ValueError
        addr, entry = entries[0]
        net, loc, det = (obj(entry.get(k)) for k in ("network", "location", "detections"))
        cc, city, region = loc.get("country_code"), loc.get("city_name"), loc.get("region_name")
        asn, usage = net.get("asn"), net.get("type")
        flags = ip_flags(det, proxy="proxy", vpn="vpn", tor="tor", datacenter="hosting",
                         compromised="compromised", bot="scraper", anonymous="anonymous")
        item.update(score=score(det.get("risk")), metric="risk", confidence=score(det.get("confidence")))
        if item["score"] is None and all(v is None for v in flags.values()):
            raise ValueError
    elif name == "abuse":
        value = obj(root.get("data"))
        addr, cc, usage = value.get("ipAddress"), value.get("countryCode"), value.get("usageType")
        flags = ip_flags(value, tor="isTor")
        item.update(score=score(value.get("abuseConfidenceScore")), metric="abuseConfidenceScore",
                    reports_90d=signal_count(value.get("totalReports")),
                    reporters=signal_count(value.get("numDistinctUsers")))
        if item["score"] is None:
            raise ValueError
    elif name == "crowd":
        addr = root.get("ip")
        cc, asn = root.get("country_code"), root.get("as_num")
        rep = root.get("reputation")
        if rep not in ("safe", "benign", "suspicious", "malicious", "known", "unknown", "neutral"):
            raise ValueError
        item.update(reputation=rep, behaviors=behavior_labels(root.get("behaviors")))
    elif name == "vt":
        record = obj(root.get("data"))
        if record.get("type") != "ip_address":
            raise ValueError
        info, addr = obj(record.get("attributes")), record.get("id")
        cc, asn = info.get("country"), info.get("asn")
        counts = obj(info.get("last_analysis_stats"))
        votes = {k: signal_count(counts.get(k)) for k in ("malicious", "suspicious", "harmless", "undetected", "timeout")}
        if votes["malicious"] is None or sum(v or 0 for k, v in votes.items() if k != "timeout") < 1:
            raise ValueError
        item.update(votes=votes)
    else:
        raise ValueError
    if public_address(addr) != expected:
        return intel_stub(name, "mismatch")
    item.update(country_code=cc_code(cc), asn=as_number(asn), flags=flags, usage=network_label(usage),
                company=network_label(company), city=clean_location(city), region=clean_location(region),
                country=safe_place(country))
    if not item["usage"] and flags.get("is_datacenter") is True:
        item["usage"] = "托管"
    return item


def lookup_intel(name, address, opt, fetch, allow_share):
    if opt.offline:
        return intel_stub(name, "offline")
    if name in NEEDS_ADDRESS:
        if not os.environ.get(INTEL_KEYS[name][0]):
            return intel_stub(name, "missing_key")
        if not allow_share:
            return intel_stub(name, "needs_ip")
    query = IntelQuery(name, str(address) if allow_share else "")
    try:
        http, data, elapsed = fetch(query, "intel", None if allow_share else address.version, opt.route)
        if http != 200:
            state = ("redirect" if 300 <= http < 400 else
                     {401: "denied", 403: "denied", 429: "quota"}.get(http, "unavailable"))
            item = intel_stub(name, state)
        else:
            item = parse_intel(data, name, address)
        item.update(http=http, elapsed_ms=elapsed)
        return item
    except (ValueError, RecursionError, OverflowError, ContentFailure):
        return intel_stub(name, "invalid")
    except Failure as error:
        if opt.route:
            raise
        item = intel_stub(name, "transport")
        # Only fixed local classifications; do not retain the original message.
        code = re.search(r"curl ([0-9]{1,3})", str(error))
        if code:
            item["curl_code"] = int(code[1])
        return item


# Small local hints, intentionally not a complete registry. Common shared
# networks are not proofs of how an individual address is being used.
ASN_HINTS = {
    "CDN": {13335, 20940, 54113, 16625},
    "数据中心": {16509, 14618, 8075, 396982, 45102, 31898},
    "托管": {14061, 16276, 24940, 20473, 63949, 51167},
    "骨干网": {174, 1299, 3356, 2914, 3257, 6453},
    "教育": {4538, 7497, 786, 11537},
}
PUBLIC_DNS = {"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
              "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
              "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"}


def network_label(value):
    if not isinstance(value, str):
        return None
    kind = value.lower().strip().replace(" ", "_").replace("-", "_")
    for label, options in (
        ("住宅", ("家宽", "residential", "residential_isp", "home", "broadband")),
        ("企业", ("商业", "corporate", "business", "company", "commercial", "enterprise")),
        ("移动", ("移动", "mobile", "mobile_network", "wireless", "cellular", "mobile_isp")),
        ("数据中心", ("机房", "datacenter", "data_center", "dch", "cloud", "hyperscaler")),
        ("托管", ("hosting", "hosting_provider", "web_hosting", "data_center/web_hosting/transit")),
        ("CDN", ("cdn", "content_delivery_network")),
        ("公共 DNS", ("dns", "public_dns", "resolver")),
        ("搜索引擎", ("search", "search_engine")),
        ("骨干网", ("backbone", "transit", "network_transit")),
        ("教育", ("教育", "education", "educational", "university")),
        ("政府", ("政务", "government", "gov")),
    ):
        if kind in options:
            return label
    return None


def classify_network(addr, asn, checks):
    if str(addr) in PUBLIC_DNS:
        return "公共 DNS", "已知解析器地址"
    votes = []
    for check in checks:
        kind = check.get("usage") or check.get("company")
        if kind not in ("CDN", "公共 DNS", "搜索引擎", "住宅", "托管", "数据中心", "企业",
                        "移动", "骨干网", "教育", "政府"):
            kind = network_label(kind)
        flags = check.get("flags", {})
        if not kind:
            if flags.get("is_residential") is True:
                kind = "住宅"
            elif flags.get("is_mobile") is True:
                kind = "移动"
            elif flags.get("is_datacenter") is True:
                kind = "托管"
        if kind:
            votes.append(kind)
    main = majority(votes)
    if len(votes) >= 2 and main:
        return main, "数据源多数"
    if asn:
        for label, systems in ASN_HINTS.items():
            if int(asn[2:]) in systems:
                return label, "本地 ASN 参考"
    if main:
        return main, "单一来源"
    return "未知", "信息不一致" if votes else "证据不足"


CATEGORIES = (("threat", "威胁库", 90), ("anonymous", "匿名网络", 65),
              ("reputation", "第三方声誉", 80), ("network", "网络类型", 25),
              ("behavior", "攻击行为", 35))
RISK_BANDS = ("较低", "低", "中", "高")


def rating(n):
    return 0 if n <= 15 else 1 if n <= 39 else 2 if n <= 69 else 3


def assessment(services, lists, net, base=()):
    # A local, documented model. Never sum duplicate reports from one category.
    evidence = {key: {} for key, _, _ in CATEGORIES}
    known = set()

    def mark(group, points, label):
        known.add(group)
        if points:
            evidence[group][label] = max(evidence[group].get(label, 0), points)

    for row in lists:
        if row["hit"] is None:
            continue
        if row["id"] == "tor":
            mark("anonymous", 65 if row["hit"] else 0, "Tor 出口名单")
        else:
            weight = {"drop4": 90, "drop6": 90, "asndrop": 90, "et": 85, "cins": 75, "blocklist": 70}
            mark("threat", weight[row["id"]] if row["hit"] else 0, row["name"])
    for check in [*base, *services]:
        flags = check.get("flags", {})
        for k, pts, label in (("is_tor", 65, "Tor"), ("is_proxy", 50, "代理"), ("is_vpn", 45, "VPN")):
            if flags.get(k) is not None:
                mark("anonymous", pts if flags[k] else 0, label)
        if flags.get("is_anonymous", False) and not any(flags.get(k) for k in ("is_tor", "is_proxy", "is_vpn")):
            mark("anonymous", 45, "匿名出口")
        for name, label in (("is_abuse", "滥用源"), ("is_compromised", "失陷标记")):
            if flags.get(name) is not None:
                mark("behavior", 25 if flags[name] else 0, label)
        if flags.get("is_datacenter") is not None:
            mark("network", 25 if flags["is_datacenter"] else 0, "数据中心 / 托管")
        if flags.get("is_bot") is True:
            mark("network", 8, "自动化流量标记")
        kind = check.get("id")
        n = check.get("score")
        if kind == "abuse" and n is not None:
            mark("reputation", 80 if n >= 75 else int(n), "AbuseIPDB %g" % n)
        if kind == "proxycheck" and n is not None:
            mark("reputation", min(80, int(n)), "proxycheck %g" % n)
        if kind == "vt" and check.get("votes"):
            votes = check["votes"]
            bad, suspect = votes["malicious"], votes.get("suspicious") or 0
            mark("reputation", 80 if bad >= 3 else (50 if bad == 2 else 25 if bad else 0),
                 "VirusTotal %d 个恶意" % bad)
            if suspect:
                mark("reputation", min(30, 10 * suspect), "VirusTotal %d 个可疑" % suspect)
        if kind == "crowd":
            rep = check.get("reputation")
            if rep in ("safe", "benign", "suspicious", "malicious"):
                mark("reputation", {"malicious": 80, "suspicious": 45}.get(rep, 0), "CrowdSec " + rep)
            for behavior in check.get("behaviors", []):
                mark("behavior", 35 if behavior in ("扫描", "暴力尝试") else 25, behavior)
    if net != "未知":
        weight = {"托管": 25, "数据中心": 25, "CDN": 12, "公共 DNS": 12, "骨干网": 12, "搜索引擎": 8}
        mark("network", weight.get(net, 0), net)
    parts = []
    for key, label, limit in CATEGORIES:
        matches = sorted(evidence[key].items(), key=lambda pair: (-pair[1], pair[0]))
        points = max(evidence[key].values(), default=0) if key in known else None
        parts.append(dict(id=key, label=label, cap=limit, points=points,
                          evidence=[{"reason": name, "weight": weight} for name, weight in matches]))
    values = [x["points"] for x in parts if x["points"] is not None]
    available = sum(x.get("state") == "ok" for x in services if x.get("id") != "freegeo")
    checked = sum(x["hit"] is not None for x in lists)
    limited = available < 4 or checked < 4 or len(values) < 3
    total = None
    if values and (max(values) or (available >= 2 and checked >= 3 and len(values) >= 3)):
        peak = max(values)
        total = min(100, peak + (sum(values) - peak + 5) // 10)
    return dict(score=total, rating=RISK_BANDS[rating(total)] if total is not None else "证据不足",
                limited=limited, sources_used=available, lists_checked=checked,
                matches=sum(x["hit"] is True for x in lists), categories=parts, model="signal-max-v1")


def intel_session(address, tag, opt, base, snapshot, fetch, share, directory):
    # One independent assessment per observed address. A split route never
    # submits multiple learned addresses to third parties.
    sources = []
    stopped = False

    def lookup(name):
        return lookup_intel(name, address, opt, fetch, share)

    if tag != "A" and not opt.ip:
        sources = [intel_stub(k, "disabled") for k in INTEL_NAMES]
    else:
        for name, value, err in request_group(list(INTEL_NAMES), lookup, opt, "声誉情报"):
            if err:
                stopped = True
                value = intel_stub(name, "transport")
            sources.append(value)
            if stopped:
                break
    sources.extend(intel_stub(k, "disabled") for k in list(INTEL_NAMES)[len(sources):])
    trusted = [s for s in sources if s["state"] in ("ok", "partial")]
    all_checks = [*base, *trusted]
    asns = [s["asn"] for s in all_checks if s.get("asn")]
    asn = opt.asn or majority(asns)
    country = majority([s["country_code"] for s in all_checks if s.get("country_code")])
    net, basis = classify_network(address, asn, all_checks)
    keys = [k for k in FEEDS if k not in snapshot and k != ("drop6" if address.version == 4 else "drop4")]

    def load(name):
        return get_feed(name, opt, fetch, directory)

    if not stopped:
        for key, value, err in request_group(keys, load, opt, "本地名单"):
            if err:
                stopped = True
                snapshot[key] = {"state": "error"}
                break
            snapshot[key] = value
    entries = list_results(address, asn, snapshot)
    rating_info = assessment(sources, entries, net, base)
    return {"ip": str(address) if opt.full_ip else mask(address), "version": address.version, "exit_id": tag,
            "asn": asn, "asn_input": bool(opt.asn), "asn_conflict": len(set(asns)) > 1,
            "country_code": country, "network": net, "network_basis": basis, "submitted": share,
            "sources": sources, "lists": entries, "summary": rating_info, "stopped": stopped}


def add_intelligence(report, row, addresses, opt, snapshot, fetch, directory):
    row["intel"] = []
    for i, address in enumerate(addresses):
        tag = chr(65 + i)
        checks = [v for v in row["checks"] if v.get("exit_id") == tag]
        share = bool(opt.share_ip and len(addresses) == 1)
        bundle = intel_session(address, tag, opt, checks, snapshot, fetch, share, directory)
        row["intel"].append(bundle)
        if bundle["stopped"]:
            report.update(stopped=True, complete=False)
            break
        if any(r["state"] in ("invalid", "transport", "quota", "denied", "unavailable", "redirect", "mismatch")
               for r in bundle["sources"]):
            report["complete"] = False
        if any(r["state"] not in ("cache", "fresh", "unsupported", "no_asn") for r in bundle["lists"]):
            report["complete"] = False


def inspect_target(opt, fetch, directory):
    report = {"version": VERSION, "time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "route": "offline" if opt.offline else opt.route.url.split(":")[0] if opt.route else "direct",
              "full": False, "masked": not opt.full_ip, "complete": True, "target_lookup": True,
              "demo": False, "results": []}
    row = {"requested_family": opt.ip.version, "checks": [], "sites": [],
           "region": "none", "same_egress": None}
    report["results"].append(row)
    add_intelligence(report, row, [opt.ip], opt, {}, fetch, directory)
    result = row["intel"][0]
    row["country_code"] = result["country_code"]
    row["checks"] = [{k: result[k] for k in ("ip", "version", "exit_id", "asn", "country_code")}]
    return report


def add_demo_intel(row):
    services = [intel_stub(k, "ok") for k in INTEL_NAMES]
    for service in services:
        service.update(country_code="CA", asn="AS64512")
    by_name = {s["id"]: s for s in services}
    for name, city in (("technik", "Toronto"), ("ipapi", "Toronto"), ("freegeo", "Mississauga"), ("proxycheck", "Toronto")):
        by_name[name].update(region="Ontario", city=city)
    by_name["technik"]["flags"] = {"is_proxy": False, "is_datacenter": False}
    by_name["ipapi"]["flags"] = {"is_proxy": False, "is_tor": False, "is_vpn": False,
                                   "is_datacenter": False, "is_abuse": False}
    by_name["proxycheck"].update(score=22, confidence=78, flags={"is_proxy": False, "is_tor": False, "is_vpn": False})
    by_name["abuse"].update(score=6, reports_90d=2, reporters=2)
    by_name["vt"].update(votes={"malicious": 0, "suspicious": 1, "harmless": 61, "undetected": 32, "timeout": 0})
    by_name["crowd"].update(reputation="neutral", behaviors=[])
    entries = [dict(id=key, name=LIST_NAMES[key], hit=False, state="cache", records=None, fetched=None)
               for key in LIST_NAMES if key != "drop6"]
    for entry, count in zip(entries, (1680, 480, 1900, 15000, 21000, 1400)):
        entry["records"] = count
    row["intel"] = [dict(ip="192.0.*.*", version=4, exit_id="A", country_code="CA", asn="AS64512",
                         asn_input=False, asn_conflict=False, network="未知", network_basis="来源有分歧",
                         submitted=False, sources=services, lists=entries, stopped=False,
                         summary=assessment(services, entries, "未知", row["checks"]))]


def collect(opt, fetch=request, cache=None):
    return project_locations(collect_raw(opt, fetch, cache), opt.city)


def collect_raw(opt, fetch, cache):
    snapshot = {}
    directory = Path(cache) if cache is not None else feed_cache() if opt.intel else None
    if opt.ip:
        return inspect_target(opt, fetch, directory)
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
                addr, result = parse_source(payload, source, family, opt.full_ip, include_place=opt.city)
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
        if opt.intel:
            add_intelligence(report, row, addresses, opt, snapshot, fetch, directory)
            if report.get("stopped"):
                return report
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


def demo_report(los_angeles=False, include_place=True):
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
    add_demo_intel(row)
    # Synthetic only. Neither demo is a fallback for a real or incomplete report.
    for i, entry in enumerate(db):
        entry.update(region="Ontario", city="Mississauga" if i == 2 else "Toronto")
    if los_angeles:
        bundle = row["intel"][0]
        for item in [row, bundle, *db, *bundle["sources"], *sites]:
            if item.get("country_code"):
                item["country_code"] = "US"
            if item.get("city"):
                item.update(region="California", city="Santa Monica" if item["city"] == "Mississauga" else "Los Angeles")
    report = dict(version=VERSION, time_utc="DEMO", route="demo", masked=True, complete=True,
                  full=True, demo=True, results=[row])
    return project_locations(report, include_place)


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


# Offline ISO 3166-1 labels and sanitized vector primitives. No remote assets.
# Canada uses the Canadian 2:1 design from hampusborgos/country-flags.
# Other small icons are from country-flag-icons 1.6.20 (MIT).
# (The MIT License)
#
# Copyright (c) 2020 @catamphetamine <purecatamphetamine@gmail.com>
#
# Permission is hereby granted, free of charge, to any person obtaining
# a copy of this software and associated documentation files (the
# 'Software'), to deal in the Software without restriction, including
# without limitation the rights to use, copy, modify, merge, publish,
# distribute, sublicense, and/or sell copies of the Software, and to
# permit persons to whom the Software is furnished to do so, subject to
# the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED 'AS IS', WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
# IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
# CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
# TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
# SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
COUNTRY_DATA = {
    'AD': ('安道尔', 'Andorra', '0 0 513 342', '<path fill="#fedd00" d="M0 0h513v342H0z"/><path fill="#10069f" d="M0 0h171v342H0z"/><path fill="#d50032" d="M342 0h171v342H342z"/><path fill="#D80027" d="M198.9 113.6H256v64.8h-57.1z"/><g stroke="#D80027" stroke-width="7"><path d="M267.6 113.6v64.7M284.2 113.6v64.7M300.8 113.6v64.7"/></g><g stroke="#D80027" stroke-width="5"><path d="M247.4 178.4v64.7M234.1 178.4v64.7M220.8 178.5v53.9M207.1 178.5v47.1"/></g><path fill="#FFDA44" d="m199.9 146 27.6-32.4 28.5 32.3-28.1 32.4z"/><path fill="#BC8B00" d="M182.2 95.9v92.2c0 34.3 27.3 54.2 48.6 64.5-.8 1.4 25.1 8.3 25.1 8.3s25.9-6.9 25.1-8.3c21.4-10.3 48.6-30.1 48.6-64.5V95.9H182.2zm129.9 92.2c0 16.9-10 29.4-32.8 43.9-8.6 5.5-17.5 9-23.3 11-5.8-2-14.7-5.5-23.3-11-22.8-14.5-32.8-28-32.8-43.9v-74.5h112.2v74.5z"/><path fill="#D80027" d="M264.4 188.9h29.5v8.6h-29.5zM264.4 206.5h29.5v8.6h-29.5z"/>'),
    'AE': ('阿拉伯联合酋长国', 'United Arab Emirates', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#00843d" d="M0 0h513v114H0z"/><path d="M0 228h513v114H0z"/><path fill="#c8102e" d="M0 0h171v342H0z"/>'),
    'AF': ('阿富汗', 'Afghanistan', '0 0 513 342', '<path fill="#D32011" d="M0 0h513v342H0z"/><path fill="#007A36" d="M342 0h171v342H342z"/><path d="M0 0h171v342H0z"/><path fill="#FFF" d="M256.5 131.3c-17.5 0-31.8 14.3-31.8 31.8v47.7h63.6v-47.7c0-17.7-14.3-31.8-31.8-31.8z"/><path fill="#FFF" d="M256.5 93c-43.1 0-78 34.9-78 78s34.9 77.9 78 77.9 78-34.9 78-78-34.9-77.9-78-77.9zm0 142.4c-35.6 0-64.5-28.9-64.5-64.5s28.9-64.5 64.5-64.5 64.5 29 64.5 64.6c0 35.6-28.9 64.4-64.5 64.4z"/>'),
    'AG': ('安提瓜和巴布达', 'Antigua & Barbuda', '0 0 513 342', '<path d="M0 0h513v342H0z"/><path fill="#0072c6" d="M88.8 136.5c-2.2 12.9-3.4 26.2-3.4 39.8 0 13.6 1.2 27 3.4 39.8L256 228.3l167.2-12.1c2.2-12.9 3.4-26.2 3.4-39.8s-1.2-27-3.4-39.8"/><path fill="#FFF" d="M423.2 219H88.8c15.8 69.8 84.7 122.3 167.2 122.3S407.4 288.8 423.2 219z"/><path fill="#FFDA44" d="M365.9 136.5H146.1l44.9-21.1-23.9-43.5 48.8 9.4L222 32l34 36.2L290 32l6.1 49.3 48.8-9.4-23.9 43.5z"/><g fill="#ce1126"><path d="M256.5 342 0 0v342z"/><path d="M513 342V0L256 342z"/></g>'),
    'AI': ('安圭拉', 'Anguilla', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><path fill="#FFF" d="M454.8 265.38c7.94-10.93 13.24-24.27 13.24-40.42V104.89a59.754 59.754 0 0 1-36.02 12.01c-19.64 0-37.07-9.43-48.03-24.01-10.95 14.58-28.39 24.01-48.03 24.01-13.52 0-25.99-4.47-36.02-12v120.06c0 16.16 5.3 29.5 13.24 40.42H454.8z"/><path fill="#9cf" d="M310.23 260.98C332.65 296.96 384 309 384 309s51.35-12.04 73.77-48.02H310.23z"/><g fill="#f90"><path d="M396.66 172.21c.32 1.42 8.72 10.17 17.56 20.15 1.39 1.57-8.74 12.63-6.91 12.59 4.75-.12 19.27-17.26 19.34 6.65.05 15.94-30 27.51-30 27.51h17.47l.65 14.96s4.97-13.34 7.59-16.57c8.1-9.97 20.18-30.07 34.59-27.1 14.41 2.97-13.66-13.92-13.66-13.92s-5.2-15.19-16.63-16.97c-10.06-1.57-14.29-2.51-26.64-7.3-1.68-.65-3.88-2.32-3.36 0z"/><path d="M359.69 198.69c1.07-.99 4.46-12.63 8.69-25.28.67-1.99 15.31 1.27 14.35-.3-2.47-4.06-24.58-8.08-3.9-20.08 13.79-8 38.82 12.27 38.82 12.27l-8.72-15.14 12.64-8.03s-14.05 2.35-18.14 1.69c-12.68-2.04-36.13-2.48-40.75-16.45-4.62-13.97-5.25 18.79-5.25 18.79s-10.56 12.08-6.4 22.88c3.66 9.5 4.96 13.64 6.97 26.73.29 1.79-.06 4.53 1.69 2.92z"/><path d="M395.67 219.87c-1.39-.43-13.16 2.49-26.22 5.18-2.06.42-6.59-13.88-7.47-12.26-2.27 4.17 5.36 25.31-15.41 13.45-13.84-7.91-8.89-39.73-8.89-39.73l-8.71 15.14-13.29-6.9s9.09 10.96 10.57 14.84c4.6 11.99 16 32.49 6.24 43.49-9.76 11.01 18.88-4.9 18.88-4.9s15.76 3.07 23-5.96c6.38-7.94 9.3-11.14 19.61-19.45 1.43-1.12 3.97-2.19 1.69-2.9z"/></g><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'AL': ('阿尔巴尼亚', 'Albania', '0 0 90 60', '<path fill="#ED2024" d="M0 0h90v60H0z"/><path fill="#212121" d="M32.5 12.2v16l7.1 2.5-5 4.9 2.4 3 5.3-5.5 1.2 2.3-3 4.9 3.6 5.6-1.8 2.6 2.8 3.6 2.7-3.7-1.5-2.6 3-5.8-2.7-4.6 1.2-2.3 5.2 5.5 2.5-2.9-5.2-5.1 7.2-2.6V12.2l-5.2 1.9-.1 3.8-3.3.3v-2.6l1.7-2.3 5.6-2.2-2.3-.4 1.4-1.2.9.4-.8-1.4L54 9l-1-1.1L47.5 9l1.4 1.1-3.8 4.9-3.8-4.8 1.3-1.1-5-1.2L36.2 9l-1.5-.4-.8 1.4.9-.6 1.6 1.1-2.3.5 5.5 2 1.6 2.3v2.9l-3.3-.3v-3.6z"/><g fill="#212121"><path d="M26.2 25h6.4v2.5h-6.4zM26.2 20.9h6.4v2.7h-6.4zM26.2 16.7h6.4v2.6h-6.4zM26.2 12.7h6.4v2.5h-6.4z"/></g><g fill="#212121"><path d="M57.4 25h6.4v2.5h-6.4zM57.4 20.9h6.4v2.7h-6.4zM57.4 16.7h6.4v2.6h-6.4zM57.4 12.7h6.4v2.5h-6.4z"/></g><path fill="#212121" d="M53.4 36.1h6.4V38h-6.4zM30.2 36.1h6.4V38h-6.4z"/>'),
    'AM': ('亚美尼亚', 'Armenia', '0 0 513 342', '<path fill="#0052B4" d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 0h513v114H0z"/><path fill="#FF9811" d="M0 228h513v114H0z"/>'),
    'AO': ('安哥拉', 'Angola', '0 0 513 342', '<path d="M0 171h513v171H0z"/><path fill="#D80027" d="M0 0h513v171H0z"/><g fill="#FFDA44"><path d="m332.7 135.6 17.5-8.6-7.4-19-18.7 6.2zM287.1 79.6l5.5-18.8-19.1-7.2-8 18zM316.5 102.8l12.2-15.3-14.9-13.9-14.2 13.6zM335.9 171.7l19.5-.8v-21.3l-22.9.2zM323.3 209.8l18.8 5.5 7.3-19-18-8zM294.3 242.2l14.9 12.7 14.4-14.4-13.1-14.7zM247.3 94.5l9.8 19.9 21.9 3.3-15.9 15.5 3.6 21.9-19.6-10.4-19.7 10.2 3.8-21.9-15.8-15.5 22-3.1z"/><path d="m250.8 61.3-2.7 18.3c43.1 3.2 77 39.2 77 83.1 0 46-37.3 82.9-83.4 83.4-29.2.3-51.3-14.8-67-33.7l-13.9 12.3c15 19 40.8 39.9 80.9 39.9 56.3 0 101.9-45.6 101.9-101.9.1-53.2-40.7-96.9-92.8-101.4z"/><path fill="#000" d="m291.9 223.4-11.8 14s51.9 38.9 53.6 40.4c1.7 1.5 5.2 2 9.1-2.7 3.7-4.5 2.8-8.1.9-9.7-2-1.5-51.8-42-51.8-42z"/><path d="M206.1 157.2c-7.7 10.3-7.5 23.1 2.8 30.9 0 0 135.2 101.5 136.9 103 1.7 1.5 5.2 2 9.1-2.7 3.7-4.5 2.8-8.1.9-9.7-1.9-1.5-149.7-121.5-149.7-121.5zM253.8 256.3l7.3 18.2 19.5-6-4.8-19.1zM213.4 252.6l-2 19.5 20.1 3.6 4.5-19.1zM177.7 231.4 167.4 248l16.4 12.1 12.5-15.2z"/></g>'),
    'AQ': ('南极洲', 'Antarctica', '0 0 744 496', '<path fill="#3A7DCE" d="M0 0h744v496H0V0z"/><path fill="#fff" d="m120 125 90 63 54-14 23-81 61-36 92 14 105 55 6 90 34 12v92l-65 115-78 24-72-17 18-30-8-32-10 9-162-25-49-85 20-46-49-62z"/>'),
    'AR': ('阿根廷', 'Argentina', '0 0 513 342', '<path fill="#FFF" d="M0 0h512v342H0z"/><path fill="#338AF3" d="M0 0h512v114H0zM0 228h512v114H0z"/><circle fill="#FFDA44" stroke="#d6ab00" stroke-width="5" cx="256.5" cy="171" r="40"/>'),
    'AS': ('美属萨摩亚', 'American Samoa', '0 0 513 342', '<path fill="#10338c" d="M0 0h513v342H0z"/><path fill="#D80027" d="M513 33 95.3 171 513 310.76V342L0 171 513 0z"/><path fill="#FFF" d="M513 287.18v24.58L81.72 171 513 30v24.16"/><path fill="#A2001D" d="m476.98 140.21-21.89 10.68-3.18-15.32 31.19-29.77s-9.42-40.65-13.75-44.98l-112.32 55.82-6.84 36.76-31.9 28.59-.4 34.2 34.29-22.76 67.23-2.66-1.51 38.11h22.23l11.9-44.64 31.55-24.61-6.6-19.42z"/><path fill="#EFC100" stroke="#231F20" stroke-miterlimit="10" d="m317.89 238.41-22.24-11.11 22.24-11.11h144.46v22.22z"/>'),
    'AT': ('奥地利', 'Austria', '0 0 513 342', '<path fill="#FFF" d="M0 114h513v114H0z"/><path fill="#D80027" d="M0 0h513v114H0zM0 228h513v114H0z"/>'),
    'AU': ('澳大利亚', 'Australia', '0 0 513 342', '<path fill="#00008b" d="M0 0h513v342H0z"/><g fill="#FFF"><path d="m188 212.6 11 22.9 24.7-5.7-11 22.8 19.9 15.8-24.8 5.6.1 25.4-19.9-15.9-19.8 15.9.1-25.4-24.8-5.6 19.9-15.8-11.1-22.8 24.8 5.7zM385.9 241.1l5.2 10.9 11.8-2.7-5.3 10.9 9.5 7.5-11.8 2.6v12.2l-9.4-7.6-9.5 7.6.1-12.2-11.8-2.6 9.5-7.5-5.3-10.9 11.8 2.7zM337.3 125.1l5.2 10.9 11.8-2.7-5.3 10.9 9.5 7.5-11.8 2.7v12.1l-9.4-7.6-9.5 7.6.1-12.1-11.9-2.7 9.5-7.5-5.3-10.9L332 136zM385.9 58.9l5.2 10.9 11.8-2.7-5.3 10.9 9.5 7.5-11.8 2.7v12.1l-9.4-7.6-9.5 7.6.1-12.1-11.8-2.7 9.5-7.5-5.3-10.9 11.8 2.7zM428.4 108.6l5.2 10.9 11.8-2.7-5.3 10.9 9.5 7.5-11.8 2.6V150l-9.4-7.6-9.5 7.6v-12.2l-11.8-2.6 9.5-7.5-5.3-10.9 11.8 2.7zM398 166.5l4.1 12.7h13.3l-10.8 7.8 4.2 12.7-10.8-7.9-10.8 7.9 4.1-12.7-10.7-7.8h13.3z"/></g><path fill="#00008b" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="red"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'AW': ('阿鲁巴', 'Aruba', '0 0 363 242', '<path fill="#338AF3" d="M0 0h363v242H0z"/><path fill="#FFF" d="M57 96.9 14.7 78.2 57 59.6l18.6-42.2 18.6 42.2 42.3 18.6-42.3 18.7-18.6 42.2z"/><path fill="#f30028" d="m75.6 40.6 11.5 26.1 26.1 11.5-26.1 11.5-11.5 26.1-11.5-26.1L38 78.2l26.1-11.5z"/><g fill="#FFDA44"><path d="M0 152.2h363v15.7H0zM0 183.6h363v15.7H0z"/></g>'),
    'AX': ('奥兰群岛', 'Åland Islands', '0 0 513 342', '<path fill="#0052B4" d="M0 0h513v342H0z"/><path fill="#FFDA44" d="M513 210.9H202.2V342h-79.8V210.9H0V131.1h122.4V0h79.8v131.1H513v61.2z"/><path fill="#D80027" d="M513 149.7v42.6H183.7V342H141V192.3H0v-42.6h141V0h42.7v149.7z"/>'),
    'AZ': ('阿塞拜疆', 'Azerbaijan', '0 0 513 342', '<path fill="#ef3340" d="M0 0h513v342H0z"/><path fill="#00b5e2" d="M0 0h513v114H0z"/><path fill="#509e2f" d="M0 228h513v114H0z"/><g fill="#FFF"><path d="M265.6 212.6c-23 0-41.6-18.6-41.6-41.6s18.6-41.6 41.6-41.6c7.2 0 13.9 1.8 19.8 5-9.2-9-21.9-14.6-35.8-14.6-28.3 0-51.2 22.9-51.2 51.2s22.9 51.2 51.2 51.2c13.9 0 26.6-5.6 35.8-14.6-5.9 3.2-12.6 5-19.8 5z"/><path d="m297.6 142.2 5.5 15.5 14.9-7.1-7.1 14.9 15.5 5.5-15.5 5.5 7.1 14.9-14.9-7.1-5.5 15.5-5.5-15.5-14.9 7.1 7.1-14.9-15.5-5.5 15.5-5.5-7.1-14.9 14.9 7.1z"/></g>'),
    'BA': ('波斯尼亚和黑塞哥维那', 'Bosnia & Herzegovina', '0 0 513 342', '<path fill="#10338C" d="M0 0h513v342H0z"/><path fill="#F6C500" d="M99.9 0h342v342"/><g fill="#FFF"><path d="M19.9 21.1 40.3 6.2 60.9 21 54 0H26.7z"/><path d="M92.3 25.5 84.4 1.3l-7.8 24.2H51.3l20.5 14.8-7.8 24 20.4-14.8L105 64.3l-7.9-24 20.5-14.9z"/><path d="m136.3 69.2-7.8-24-7.8 24H95.5l20.4 14.9-7.8 24 20.4-14.8 20.6 14.8-7.8-24 20.4-14.9z"/><path d="m179.4 112.3-7.8-24.1-7.8 24.1h-25.3l20.5 14.9-7.8 24 20.4-14.8 20.6 14.8-7.9-24 20.5-15z"/><path d="m222.5 155.3-7.8-24-7.8 24h-25.4l20.6 15-7.8 24 20.4-14.9 20.4 14.9-7.8-24 20.6-15z"/><path d="m265.6 198.4-7.8-24-7.8 24h-25.4l20.6 14.9-7.8 24.1 20.4-14.9 20.4 14.9-7.8-24.2 20.5-14.8z"/><path d="m308.7 241.5-7.9-24-7.8 24h-25.3l20.5 14.8-7.9 24.2 20.6-14.9 20.4 14.8-7.8-24.1 20.5-14.8z"/><path d="m351.7 284.6-7.8-24.2-7.8 24.2h-25.3l20.4 14.8-7.8 24.1 20.5-14.9 20.5 14.9-7.8-24.1 20.4-14.8z"/><path d="m387 303.5-7.9 24.1-25.3.1 19.8 14.3h26.6l19.9-14.4h-25.3z"/></g>'),
    'BB': ('巴巴多斯', 'Barbados', '0 0 513 342', '<path fill="#ffc726" d="M0 0h513v342H0z"/><g fill="#00267f"><path d="M0 0h171v342H0zM342 0h171v342H342z"/></g><path d="m325.74 101.02-31.97 12.4c-.68 1.35-5.79 7.54-8.18 53.06h-17.05v-60.42L256 78.68l-12.54 27v60.8H226.4c-2.39-45.53-7.8-52.48-8.47-53.84l-31.68-11.63c.15.31 15.4 31.34 15.4 78.01v12.54h41.81v71.07h25.08v-71.07h41.81v-12.54c0-24.13 4.17-44.02 7.68-56.46 3.82-13.57 7.7-21.49 7.74-21.57l-.03.03z"/>'),
    'BD': ('孟加拉国', 'Bangladesh', '0 85.333 513 342', '<path fill="#2d6e41" d="M0 85.331h513v342H0z"/><circle fill="#F40B32" cx="218.902" cy="256.5" r="115"/>'),
    'BE': ('比利时', 'Belgium', '0 0 513 342', '<path fill="#fdda25" d="M0 0h513v342H0z"/><path d="M0 0h171v342H0z"/><path fill="#ef3340" d="M342 0h171v342H342z"/>'),
    'BF': ('布基纳法索', 'Burkina Faso', '0 0 513 342', '<path fill="#3d944f" d="M0 0h513v342H0z"/><path fill="#ef2b2d" d="M0 0h513v171H0z"/><path fill="#FFDA44" d="m256 102.6 16.9 52h54.7l-44.2 32.2 16.8 52-44.2-32.1-44.2 32.1 16.8-52-44.2-32.2h54.7z"/>'),
    'BG': ('保加利亚', 'Bulgaria', '0 0 513 342', '<path fill="#00966e" d="M0 0h513v342H0z"/><path fill="#FFF" d="M0 0h513v114H0z"/><path fill="#d62612" d="M0 228h513v114H0z"/>'),
    'BH': ('巴林', 'Bahrain', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><path fill="#FFF" d="m222.8 34.3-85.2 34.2 85.2 34.1-85.2 34.1 85.2 34.1-85.2 34.1 85.2 34.1-85.2 34.1 85.2 34.1-85.2 34.8H0V0h137.6z"/>'),
    'BI': ('布隆迪', 'Burundi', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><g fill="#47a644"><path d="M215.9 170.7 0 314.6V26.8zM513 26.8v287.8L297.1 170.7z"/></g><path fill="#0052B4" d="M513 26.8 296.1 170.7 513 314.6V342h-41.1L256 197.4 40.1 342H0v-27.4l215.9-143.9L0 26.8V0h40.1L256 143.9 471.9 0H513z"/><path fill="#FFF" d="M513 26.8 297.1 170.7 513 314.6V342h-40L256 197.4 39 342H0v-27.4l215.9-143.9L0 26.8V0h40.1L256 143.9 471.9 0H513z"/><circle fill="#FFF" cx="251.6" cy="170.7" r="100.2"/><g fill="#D80027" stroke="#47a644" stroke-width="3"><path d="m251.4 103.6 7.4 12.9h14.8l-7.4 12.8 7.4 12.8h-14.8l-7.4 12.9-7.4-12.9h-14.8l7.4-12.8-7.4-12.8H244zM290.2 170.3l7.4 12.9h14.8L305 196l7.4 12.8h-14.8l-7.4 12.9-7.4-12.9h-14.9l7.4-12.8-7.4-12.8h14.9zM213 170.3l7.4 12.9h14.9l-7.4 12.8 7.4 12.8h-14.9l-7.4 12.9-7.4-12.9h-14.8l7.4-12.8-7.4-12.8h14.8z"/></g>'),
    'BJ': ('贝宁', 'Benin', '0 0 513 342', '<path fill="#008751" d="M0 0h513v342H0z"/><path fill="#fcd116" d="M197 0h316v171H197z"/><path fill="#e8112d" d="M197 171h316v171H197z"/>'),
    'BL': ('圣巴泰勒米', 'St. Barthélemy', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#E6BC00"><path d="M157.3 199.8s-9 43.9-19.3 40.4c-10.6-3.5-17.5-18.8-17.5-18.8L106 242.6s38.2 8.5 41 5.5c1.2-1.1 8.2-15.1 10.3-26.1v-22.2zm-56.1 60.5s-2.5 20.2-1.1 22.7c1.2 2.3 39.5 11.3 39.5 11.3s-25 16.5-29.7 20.5l-18.1-29.9-.7-24.6h10.1zM112.5 94.6s39.7 41.6 40.4 45.5c.7 3.7-4.2 3.2-4.2 3.2s-44.8-37.5-49.9-41.1c-5.4-3.5 13.7-7.6 13.7-7.6zM359.2 201.3s9 42.4 19.2 38.9c10.6-3.5 17.5-18.8 17.5-18.8l14.5 21.2s-37 8.5-39.8 5.5c-1.2-1.1-9.3-13.8-11.5-24.7l.1-22.1zm56 59s2.5 20.2 1.1 22.7c-1.2 2.3-39.5 11.3-39.5 11.3s25 16.5 29.7 20.5l18.1-29.9.7-24.6h-10.1zM403.9 94.6s-39.6 41.6-40.4 45.5c-.7 3.7 4.2 3.2 4.2 3.2s44.8-37.5 49.9-41.1c5.2-3.5-13.7-7.6-13.7-7.6z"/></g><g fill="#ADADAD"><path d="M99.4 104.7s17-.7 16.6-11.5c-.4-10.6-11.2-14.9-19.1-12.4-8 2.3-23 13.4-13.6 35.1 9.4 21.4 23.4 29.4 26.2 47.8 0 0-5.5 9.9-19.1.4-16.9-11.8-6.2-38.2-10.4-45-4.2-7.1-41-38.9-41-38.9s-30.2 39.4-18 74.9c17 49.2 51.7 32 64.6 36.8 0 0-42.1 62-49.6 67.1 0 0 24.1 8.3 47.8-18.8 0 0 5.8 9.7 7.1 20.2h10.3c4.8-26.2 51.5-64.3 49.9-82.3-1.8-21.3-49.2-49.5-51.7-73.4zM365.1 178c-1.6 18.1 45.1 56.1 49.9 82.3h10.3c1.2-10.4 7.1-20.2 7.1-20.2 23.7 27.1 47.8 18.8 47.8 18.8-7.4-5.1-49.6-67.1-49.6-67.1 12.9-4.8 47.7 12.4 64.6-36.8 12.2-35.6-18-74.9-18-74.9s-36.7 31.8-41 38.9c-4.2 6.7 6.5 33.2-10.4 45-13.7 9.5-19.1-.4-19.1-.4 2.8-18.4 16.8-26.4 26.2-47.8 9.4-21.6-5.7-32.8-13.6-35.1-8-2.5-18.8 1.8-19.1 12.4-.4 10.8 16.6 11.5 16.6 11.5-2.5 24-49.9 52.2-51.7 73.4z"/></g><path fill="#125ECC" d="M157.3 87.1h201.8v145.5c0 16.1-9.7 21.4-21.9 31.8l-45.9 39.4c-18.2 15.6-47.9 15.6-66.1 0l-46-39.4c-12.1-10.4-21.9-15.7-21.9-31.8V87.1z"/><path fill="#FFE600" d="M200.6 147.7c-8 0-14.4-6.4-14.4-14.4s6.4-14.4 14.4-14.4 14.4 6.4 14.4 14.4-6.5 14.4-14.4 14.4zm57.6-3c-8 0-14.4-6.4-14.4-14.4s6.4-14.4 14.4-14.4 14.4 6.4 14.4 14.4-6.4 14.4-14.4 14.4zm57.7 3c-8 0-14.4-6.4-14.4-14.4s6.5-14.4 14.4-14.4 14.4 6.4 14.4 14.4-6.5 14.4-14.4 14.4zM215 274.4c-8 0-14.4-6.5-14.4-14.4 0-8 6.4-14.4 14.4-14.4s14.4 6.4 14.4 14.4-6.5 14.4-14.4 14.4zm43.2 14.5c-8 0-14.4-6.5-14.4-14.4s6.4-14.4 14.4-14.4 14.4 6.5 14.4 14.4-6.4 14.4-14.4 14.4zm43.2-14.5c-8 0-14.4-6.5-14.4-14.4 0-8 6.5-14.4 14.4-14.4s14.4 6.4 14.4 14.4c.1 8-6.4 14.4-14.4 14.4z"/><path fill="#D60537" d="M157.3 175.4h201.8V233H157.3v-57.6z"/><path fill="#EACE00" d="M142.9 43.8s57.6-14.4 115.3-14.4 115.3 14.4 115.3 14.4l-14.4 57.7s-50.5-14.4-100.9-14.4-100.9 14.4-100.9 14.4l-14.4-57.7z"/><path fill="#7A6920" d="M258.2 72.7c-8 0-14.4-6.4-14.4-14.4s6.4-14.4 14.4-14.4 14.4 6.5 14.4 14.4-6.4 14.4-14.4 14.4zm57.7 5c-8 0-14.4-6.4-14.4-14.4s6.5-14.4 14.4-14.4 14.4 6.5 14.4 14.4-6.5 14.4-14.4 14.4zm-115.3 0c-8 0-14.4-6.4-14.4-14.4s6.4-14.4 14.4-14.4S215 55.3 215 63.2s-6.5 14.5-14.4 14.5z"/><circle fill="#FFF" cx="258.2" cy="204.2" r="16.9"/>'),
    'BM': ('百慕大', 'Bermuda', '0 0 513 342', '<path fill="#c8102e" d="M0 0h513v342H0z"/><path fill="#fff" stroke="#000" stroke-width="2" d="M303.9 94.94v99.69c0 59.81 79.75 99.69 79.75 99.69s79.75-39.88 79.75-99.69V94.94H303.9z"/><path fill="#2F8F22" d="M436.37 254.44H330.93c23.13 25.08 52.72 39.88 52.72 39.88s29.59-14.8 52.72-39.88z"/><circle fill="#65B5D2" cx="383.65" cy="214.56" r="39.88"/><circle fill="#c8102e" cx="343.77" cy="194.63" r="19.94"/><circle fill="#c8102e" cx="423.52" cy="194.63" r="19.94"/><circle fill="#c8102e" cx="383.65" cy="154.75" r="19.94"/><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#c8102e"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'BN': ('文莱', 'Brunei', '0 0 513 342', '<path fill="#FFDA44" d="M0 0h513v342H0z"/><path d="m0 193.74 513 127.19V214.26L0 97.08z"/><path fill="#FFF" d="M513 234.26v-86.67L0 20.41v86.67"/><g fill="#D80027" stroke="#231F20" stroke-width="3" stroke-miterlimit="10"><path d="M306.4 134.01a50.28 50.28 0 0 1 6.07 24.02c0 21.55-13.51 39.94-32.52 47.19v-59.51c5.7-1.19 10-6.37 10-12.59 6.9 0 12.5-5.75 12.5-12.85h-.42c6.9 0 12.91-5.75 12.91-12.85h-34.99V76.58l-14.99-27.71-15 27.71v30.84h-34.99c0 7.1 6.01 12.85 12.91 12.85h-.42c0 7.1 5.6 12.85 12.5 12.85 0 6.22 4.29 11.4 9.99 12.59v61.37c-22.09-5.39-38.48-25.3-38.48-49.05 0-8.7 2.2-16.88 6.07-24.02-10.96 11.21-17.72 26.53-17.72 43.44 0 34.32 27.82 62.15 62.15 62.15s62.15-27.83 62.15-62.15c0-16.91-6.77-32.24-17.72-43.44z"/><path d="M198.46 226.81s20.69 27.71 66.5 27.71 66.5-27.71 66.5-27.71l13.47 28.37s-21.03 27.71-79.97 27.71-79.97-27.71-79.97-27.71l13.47-28.37zM129.24 133.18h20.88l24.93 27.26v73.45h-26.28v-68.37zM400 133.18h-20.88l-24.93 27.26v73.45h26.27v-68.37z"/></g>'),
    'BO': ('玻利维亚', 'Bolivia', '0 0 513 342', '<path fill="#d52b1e" d="M0 0h513v114H0z"/><path fill="#f9e300" d="M0 114h513v114H0z"/><path fill="#007934" d="M0 228h513v114H0z"/>'),
    'BQ': ('荷属加勒比区', 'Caribbean Netherlands', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#012a87" d="M0 342h513V0z"/><path fill="#f9d90f" d="M250.4 0H0v166.9z"/><path fill="#dc171d" d="m140.4 118.3 12.2 21.2h24.5l-12.3 21.1 12.3 21.2h-24.5L140.4 203l-12.2-21.2h-24.5l12.3-21.2-12.3-21.1h24.5z"/><circle fill="none" stroke="#000" stroke-width="9" stroke-miterlimit="10" cx="140.4" cy="160.6" r="57.7"/>'),
    'BR': ('巴西', 'Brazil', '0 0 513 342', '<path fill="#009b3a" d="M0 0h513v342H0z"/><path fill="#fedf00" d="m256.5 19.3 204.9 151.4L256.5 322 50.6 170.7z"/><circle fill="#FFF" cx="256.5" cy="171" r="80.4"/><path fill="#002776" d="M215.9 165.7c-13.9 0-27.4 2.1-40.1 6 .6 43.9 36.3 79.3 80.3 79.3 27.2 0 51.3-13.6 65.8-34.3-24.9-31-63.2-51-106-51zM334.9 186c.9-5 1.5-10.1 1.5-15.4 0-44.4-36-80.4-80.4-80.4-33.1 0-61.5 20.1-73.9 48.6 10.9-2.2 22.1-3.4 33.6-3.4 46.8.1 89 19.5 119.2 50.6z"/>'),
    'BS': ('巴哈马', 'Bahamas', '0 0 513 342', '<path fill="#ffc72c" d="M0 0h513v342H0z"/><g fill="#00778b"><path d="M0 0h513v114H0zM0 228h513v114H0z"/></g><path d="M256 171 0 342V0z"/>'),
    'BT': ('不丹', 'Bhutan', '0 0 513 342', '<path fill="#FF7415" d="M0 0h513v342H0z"/><path fill="#FFDA44" d="M513 0H0v342"/><path fill="none" stroke="#FFF" stroke-width="42" stroke-miterlimit="10" d="M128.7 255.5s35 54 67.3 32.4c56.9-37.9-68.9-108.6-2.9-152.6 58.3-38.8 76.6 103.5 137.6 62.8 59-39.3-64.7-111.4-9.2-148.4 33.4-22.2 67.1 32.6 67.1 32.6"/>'),
    'BV': ('布韦岛', 'Bouvet Island', '0 0 513 342', '<path fill="#EF2B2D" d="M0 0h513v342H0z"/><path fill="#FFF" d="M139.9 0h93.3v342h-93.3z"/><path fill="#FFF" d="M0 119h513v104.1H0z"/><path fill="#002868" d="M163.2 0h46.6v342h-46.6z"/><path fill="#002868" d="M0 145h513v52H0z"/>'),
    'BW': ('博茨瓦纳', 'Botswana', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#6da9d2"><path d="M0 238h513v104H0zM0 0h513v104H0z"/></g><path d="M0 125.5h513v89.656H0z"/>'),
    'BY': ('白俄罗斯', 'Belarus', '0 0 513 342', '<path fill="#007C30" d="M0 0h513v342H0z"/><path fill="#CE1720" d="M0 230h513V0H0"/><path fill="#FFF" d="M100 230V0H0v342h513-413z"/><g fill="#CE1720"><path d="M28 159.6 8.6 128.2 28 97.4l19.3 30.8zM72.6 159.6l-19.3-31.4 19.3-30.8L92 128.2zM28 241.2 8.6 209.8 28 179l19.3 30.8zM72.6 241.2l-19.3-31.4L72.6 179 92 209.8z"/></g><g fill="none" stroke="#CE1720" stroke-width="7"><path d="m28 73.8-16.1-26L28 22.2l16 25.6zM72.6 73.8l-16-26 16-25.6 16.1 25.6zM28 318l-16.1-26.1L28 266.3l16 25.6zM72.6 318l-16-26.1 16-25.6 16.1 25.6z"/></g>'),
    'BZ': ('伯利兹', 'Belize', '0 0 513 342', '<path fill="#003e87" d="M0 0h513v342H0z"/><circle fill="#FFF" cx="260.9" cy="170.9" r="118.9"/><circle fill="none" stroke="#6DA544" stroke-width="18" stroke-miterlimit="10" cx="261.9" cy="173.1" r="94.5"/><g stroke="#000"><path fill="#003e87" d="m261.9 151.5-50.6 23.4v20c0 11.8 6.1 22.8 16.2 28.9L262 239l34.5-15.2c10-6.2 16.2-17.1 16.2-28.9v-20l-50.8-23.4z"/><path fill="#FFDA44" d="M211.3 128.1h101.3v46.7H211.3z"/></g><g fill="#ce1127"><path d="M0 0h513v35H0zM0 306h513v35H0z"/></g>'),
    'CA': ('加拿大', 'Canada', '0 0 9600 4800', '<path fill="#d52b1e" d="M0 0h2400l99 99h4602l99-99h2400v4800H7200l-99-99H2499l-99 99H0z"/><path fill="#fff" d="M2400 0h4800v4800H2400zm2490 4430l-45-863a95 95 0 01111-98l859 151-116-320a65 65 0 0120-73l941-762-212-99a65 65 0 01-34-79l186-572-542 115a65 65 0 01-73-38l-105-247-423 454a65 65 0 01-111-57l204-1052-327 189a65 65 0 01-91-27l-332-652-332 652a65 65 0 01-91 27l-327-189 204 1052a65 65 0 01-111 57l-423-454-105 247a65 65 0 01-73 38l-542-115 186 572a65 65 0 01-34 79l-212 99 941 762a65 65 0 0120 73l-116 320 859-151a95 95 0 01111 98l-45 863z"/>'),
    'CC': ('科科斯（基林）群岛', 'Cocos (Keeling) Islands', '0 0 513 342', '<path fill="green" d="M0 0h513v342H0z"/><g fill="#FFDA44"><path d="m422.7 252.4 6.2 12.8 13.8-3.2-6.2 12.8 11.2 8.8-13.9 3.2V301l-11.1-8.9-11.1 8.9v-14.2l-13.8-3.2 11.1-8.8-6.2-12.8 13.9 3.2zM376.1 116.1l6.2 12.9 13.8-3.2-6.2 12.8 11.2 8.8-13.9 3.1v14.3l-11.1-8.9-11.1 8.9.1-14.3-13.9-3.1 11.1-8.8-6.2-12.8L370 129zM413.1 38.3l6.2 12.8 13.8-3.2-6.2 12.8 11.2 8.9-13.9 3.1v14.2L413.1 78 402 86.9l.1-14.2-13.9-3.1 11.1-8.9-6.2-12.8 13.9 3.2zM464.9 96.7l6.2 12.8 13.9-3.2-6.3 12.8 11.2 8.9-13.9 3.1.1 14.2-11.2-8.9-11.1 8.9.1-14.2L440 128l11.2-8.9-6.3-12.8 13.9 3.2zM436.9 164.8l4.9 14.8h15.6l-12.6 9.2 4.8 14.9-12.7-9.2-12.6 9.2 4.8-14.9-12.6-9.2h15.6z"/></g><path fill="#FFDA44" d="M306.8 254.7c-49.2 0-89.1-39.9-89.1-89.1s39.9-89.1 89.1-89.1c15.3 0 29.8 3.9 42.4 10.7C329.4 67.9 302.3 56 272.5 56c-60.5 0-109.6 49.1-109.6 109.6S212 275.3 272.5 275.3c29.8 0 56.9-11.9 76.6-31.3-12.6 6.8-27 10.7-42.3 10.7zM140.4 59.5C129.7 41 109.7 28.6 86.8 28.6S44 41 33.3 59.5h107.1zM140.6 59.9l-53.8 53.8-53.7-53.8C28 68.9 25 79.3 25 90.5c0 34.2 27.7 61.9 61.9 61.9s61.9-27.7 61.9-61.9c-.1-11.2-3.1-21.6-8.2-30.6z"/><path fill="#A2001D" d="M71.4 98.2v52.2c4.9 1.3 10.1 1.9 15.5 1.9s10.5-.7 15.5-1.9V98.2h-31z"/>'),
    'CD': ('刚果（金）', 'Congo - Kinshasa', '0 0 513 342', '<path fill="#338AF3" d="M0 0h513v342H0z"/><path fill="#FFDA44" d="M513 66.9V0H411.7L0 274.4V342h100.3z"/><path fill="#D80027" d="M513 0v40.1L60.2 342H0v-40.8L451.8 0z"/><path fill="#FFDA44" d="m93.6 31.2 16.3 50.4H163l-42.9 31.2 16.4 50.5-42.9-31.2-43 31.2L67 112.8 24.1 81.6h53.1z"/>'),
    'CF': ('中非共和国', 'Central African Republic', '0 0 513 342', '<path fill="#d21034" d="M0 0h513v342H0z"/><g fill="#3a9927"><path d="M0 171h211.5v85.3H0zM300.5 171H512v85.3H300.5z"/></g><path fill="#003082" d="M0 0v85.3h211.5V0h89v85.3H513V0z"/><g fill="#FFF"><path d="M300.5 85.3H512v85.3H300.5zM0 85.3h211.5v85.3H0z"/></g><g fill="#ffce00"><path d="M300.5 342h-89v-86H0v86h513v-86H300.5zM105.7 8.6l8.6 26.2h27.5L119.5 51l8.6 26.2L105.7 61 83.4 77.2 91.9 51 69.6 34.8h27.6z"/></g>'),
    'CG': ('刚果（布）', 'Congo - Brazzaville', '0 0 900 600', '<path fill="#009739" d="M0 0h900v600H0z"/><path d="M0 600 600 0h300v600z" fill="#ffd100"/><path d="M900 0v600H300z" fill="#dc241f"/>'),
    'CH': ('瑞士', 'Switzerland', '0 0 768 512', '<path fill="red" d="M0 0h768v512H0V0z"/><path fill="#FFF" d="M336 96h96v112h112v96H432v112h-96V304H224v-96h112V96z"/>'),
    'CI': ('科特迪瓦', 'Côte d’Ivoire', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#009e60" d="M342 0h171v342H342z"/><path fill="#f77f00" d="M0 0h171v342H0z"/>'),
    'CK': ('库克群岛', 'Cook Islands', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><g fill="#FFF"><path d="m384 71.4 5.3 16.2h17.1l-13.9 10.1 5.3 16.2-13.8-10-13.8 10 5.3-16.2-13.9-10.1h17.1zM313.8 100.5l15.2 7.7 12.1-12.1-2.7 16.9 15.3 7.8-16.9 2.6-2.7 16.9-7.8-15.2-16.8 2.7 12.1-12.1zM284.7 170.7l16.3-5.3v-17.1l10 13.8 16.3-5.3-10.1 13.9 10.1 13.8-16.3-5.3-10 13.8v-17.1zM313.8 240.9l7.7-15.3-12-12 16.8 2.6 7.8-15.2 2.7 16.9 16.9 2.7-15.3 7.7 2.7 16.9-12.1-12.1zM384 270l-5.3-16.3h-17.1l13.9-10-5.3-16.3 13.8 10 13.8-10-5.3 16.3 13.9 10h-17.1zM454.2 240.9l-15.2-7.8-12.1 12.1 2.7-16.9-15.3-7.7 16.9-2.7 2.7-16.9 7.8 15.2 16.8-2.6-12.1 12zM483.3 170.7l-16.3 5.2V193l-10-13.8-16.3 5.3 10.1-13.8-10.1-13.9 16.3 5.3 10-13.8v17.1zM454.2 100.5l-7.7 15.2 12 12.1-16.8-2.7-7.8 15.2-2.7-16.9-16.9-2.6 15.3-7.8-2.7-16.9 12.1 12.1z"/></g><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'CL': ('智利', 'Chile', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><path fill="#FFF" d="M196 0h317v171H196z"/><path fill="#0037A1" d="M0 0h196v171H0z"/><path fill="#FFF" d="M98 24.5 113.1 71H162l-39.6 28.7 15.2 46.5L98 117.5l-39.6 28.7 15.2-46.5L34 71h48.9z"/>'),
    'CM': ('喀麦隆', 'Cameroon', '0 0 513 342', '<path fill="#ce1126" d="M0 0h513v342H0z"/><path fill="#007a5e" d="M0 0h171v342H0z"/><g fill="#fcd116"><path d="M342 0h171v342H342zM256 102.2l17.2 53H329L283.9 188l17.2 53-45.1-32.7-45.1 32.7 17.2-53-45.1-32.8h55.8z"/></g>'),
    'CN': ('中国大陆', 'China', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><g fill="#FFDA44"><path d="m226.8 239.2-9.7-15.6-17.9 4.4 11.9-14.1-9.7-15.6 17.1 6.9 11.8-14.1-1.3 18.4 17.1 6.9-17.9 4.4zM290.6 82l-10.1 15.4 11.6 14.3-17.7-4.8-10.1 15.5-1-18.4-17.7-4.8 17.2-6.6-1-18.4 11.6 14.3zM236.2 25.4l-2 18.3 16.8 7.6-18 3.8-2 18.3-9.2-16-17.9 3.8 12.3-13.7-9.2-15.9 16.8 7.5zM292.8 161.8l-14.9 10.9 5.8 17.5-14.9-10.8-14.9 11 5.6-17.6-14.9-10.7 18.4-.1 5.6-17.6 5.8 17.5zM115 46.3l17.3 53.5h56.2l-45.4 32.9 17.3 53.5-45.4-33-45.5 33 17.4-53.5-45.5-32.9h56.3z"/></g>'),
    'CO': ('哥伦比亚', 'Colombia', '0 0 513 342', '<path fill="#FFDA44" d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 256.5h513V342H0z"/><path fill="#0052B4" d="M0 171h513v85.5H0z"/>'),
    'CR': ('哥斯达黎加', 'Costa Rica', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 114h513v114H0z"/><path fill="#0052B4" d="M0 285h513v57H0zM0 0h513v57H0z"/>'),
    'CU': ('古巴', 'Cuba', '0 0 513 342', '<path fill="#FF9811" d="M0-40.8v422.9-211.4z"/><path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#0052B4"><path d="M0 0h513v68.3H0zM0 136.5h513v68.3H0zM0 273.1h513v68.3H0z"/></g><path fill="#D80027" d="M256 170.7 0 342V0z"/><path fill="#FFF" d="m86.5 111.4 12.7 39.2h41.3l-33.4 24.2 12.8 39.3-33.4-24.2-33.4 24.2 12.8-39.3-33.4-24.2h41.2z"/>'),
    'CV': ('佛得角', 'Cape Verde', '0 0 513 342', '<path fill="#003893" d="M0 0h513v342H0z"/><path fill="#cf2027" d="M0 182.2h513v41.4H0z"/><path fill="#FFF" d="M0 140.8h513v41.4H0zM0 223.6h513V265H0z"/><g fill="#f7d116" stroke="#000"><path d="m150.4 70 6.9 21.1h22.2l-18 13.1 6.9 21.1-18-13.1-17.9 13.1 6.8-21.1-17.9-13.1h22.2zM150.4 279.7l6.9 21.1h22.2l-18 13 6.9 21.2-18-13.1-17.9 13.1 6.8-21.2-17.9-13h22.2zM52.8 208.8l6.9 21.1h22.2l-18 13 6.9 21.2-18-13.1-17.9 13.1 6.8-21.2-17.9-13H46zM90.1 91l6.9 21.1h22.2l-18 13 6.9 21.2-18-13.1-17.9 13.1 6.8-21.2-18-13h22.3zM23.8 162H46l6.8-21.1 6.9 21.1h22.2l-18 13.1 6.9 21.1-18-13-17.9 13 6.8-21.1zM72.2 310.9l6.8-21.1-18-13h22.3l6.8-21.2 6.9 21.2h22.2l-18 13 6.9 21.1-18-13zM248 208.8l-6.9 21.1h-22.2l18 13-6.9 21.2 18-13.1 18 13.1-6.9-21.2 18-13h-22.2zM210.7 91l-6.8 21.1h-22.2l17.9 13-6.8 21.2 17.9-13.1 18 13.1-6.9-21.2 18-13h-22.2zM277.1 162h-22.2l-6.9-21.1-6.9 21.1h-22.2l18 13.1-6.9 21.1 18-13 18 13-6.9-21.1zM228.7 310.9l-6.9-21.1 18-13h-22.2l-6.9-21.2-6.8 21.2h-22.2l17.9 13-6.8 21.1 17.9-13z"/></g>'),
    'CW': ('库拉索', 'Curaçao', '0 0 513 342', '<path fill="#002b7f" d="M0 0h513v342H0z"/><path fill="#f9e814" d="M0 233.5h513v51H0z"/><g fill="#FFF"><path d="m168.7 86.5 12.9 39.8h41.8l-33.8 24.5 12.9 39.7-33.8-24.5-33.8 24.5 12.9-39.7-33.8-24.5h41.8zM85.4 32.5l7.8 23.9h25L97.9 71.1l7.8 23.8-20.3-14.7-20.3 14.7 7.8-23.8-20.3-14.7h25.1z"/></g>'),
    'CX': ('圣诞岛', 'Christmas Island', '0 0 513 342', '<path fill="#0021ad" d="M0 0h513v342H0z"/><path fill="#1c8a42" d="M0 0h513v342"/><g fill="#FFF"><path d="m77.6 272 5.7 11.9 12.8-3-5.7 11.9 10.3 8.1-12.8 2.9V317l-10.3-8.3-10.2 8.3v-13.2l-12.8-2.9 10.3-8.1-5.8-11.9 12.9 3zM40.5 173.1l5.7 11.9 12.8-3-5.7 11.8 10.3 8.2-12.9 2.9.1 13.2-10.3-8.3-10.3 8.3.1-13.2-12.9-2.9 10.4-8.2L22 182l12.8 3zM77.6 92.2l5.7 11.8 12.8-2.9-5.7 11.8 10.3 8.2-12.8 2.9v13.1l-10.3-8.2-10.2 8.2V124l-12.8-2.9 10.3-8.2-5.8-11.8L72 104zM123.7 155.1l5.7 11.9 12.8-3-5.7 11.9 10.3 8.1-12.8 2.9v13.2l-10.3-8.2-10.2 8.2v-13.2l-12.8-2.9 10.3-8.1-5.7-11.9 12.8 3zM90.8 209.1l4.4 13.7h14.5L98 231.3l4.5 13.7-11.7-8.4-11.7 8.4 4.5-13.7-11.7-8.5h14.4z"/></g><circle fill="#ffc639" cx="267.1" cy="170.7" r="74.5"/><path fill="#1c8a42" d="M267.1 220.3h24.8s10.8-19 0-37.2l24.8-24.8-12.4-24.8h-12.4s-6.2 18.6-31 18.6-31-18.6-31-18.6h-12.4l12.4 24.8-12.4 24.8 12.4 12.4s12.4-24.8 37.2-12.4c0 0 10.5 15.5 0 37.2z"/><path fill="#ffc639" d="M464.4 92.2c.6-2.9-.2-17.6-.2-20.7 0-21.3-13.9-39.4-33.2-45.7 5.9 12 9.2 25.4 9.2 39.7 0 4.8-.4 9.5-1.1 14.1-2.9-4.7-6.6-8.9-11.2-12.6-17.1-13.6-40.6-14-57.9-2.5 13.4 2.9 26.3 8.9 37.7 18 9 7.1 16.2 16.8 21.7 26.1 0 0-17.8 10.9-31 15.1s-42.3 7.9-42.3 7.9c72 12 132-36 132-36-6.5-13.4-15.8-4-23.7-3.4z"/>'),
    'CY': ('塞浦路斯', 'Cyprus', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#DB7D00" d="M141.7 154.7s.2 67.1 74.7 65.3l4.5 13.9h8.9s-7.4-41.1 60.1-41.5c0 0 0-27.6 27.6-27.6H359s-66-51.8 58.9-118l1.8-13.1s-129.9 71-198.9 57.2c0 0 10.7 42.5-10.8 42.5-10.8 0-9.7-8.1-32.3-8.1-18.7 0-17.3 19.7-26.3 19.5-8.9-.2-18.8-12.3-19.6-10.2-.7 2.1 9.9 20.1 9.9 20.1z"/><g fill="#006651"><path d="M237.2 308.1c6.9-5 13-6.6 22.4-8.3s19.4-4.4 24.6-5.8-17.7 6.6-23.5 8.3c-5.8 1.6-23.5 5.8-23.5 5.8zM275.1 293.4c-1.9-11.9 2.8-24.3 13.5-29.3 2.5 8.6-5.2 23.2-13.5 29.3zM293.3 287.2c-5.8-9.8 4-22.6 11.1-28.8 3.3 6-2.5 23.7-11.1 28.8zM310.2 279.6c-6.2-8.4 1.1-23.2 8.8-29 3.1 8.2.1 23.2-8.8 29zM327.1 269c-5.6-8-1.7-20.4 6.3-28.4 5.8 6.6.9 21-6.3 28.4zM340.6 258.3c-4.7-7.5 1.1-25.4 8.6-30.4 3.3 6.6.8 25.4-8.6 30.4zM351.4 255.5c-1.4-10.8 17.4-22.7 25.2-22.4-.9 8.9-8.9 18.6-25.2 22.4zM340.9 267.7c8.8-9.1 26-9.1 32.1-7.2-1.7 5.3-21.9 16.9-32.1 7.2z"/><path d="M328.7 276.8c12.4-3.3 20.5-6.1 27.9 1.7-5.2 6.6-25.4 4.7-27.9-1.7zM311 284.8c11.9-6.4 26.3 3 28.5 8.6-13.3 5.5-28.7-7.2-28.5-8.6zM294.7 294c10.8-4.1 23.2 1.4 28.2 7.5-5.8 2.7-21 5.7-28.2-7.5zM279.8 298.7c12.4-1.4 24.4 8 27 13.4-15.9 1.5-22-3.2-27-13.4zM275.8 308.1c-6.9-5-13-6.6-22.4-8.3-9.4-1.7-19.4-4.4-24.6-5.8-5.3-1.4 17.7 6.6 23.5 8.3 5.8 1.6 23.5 5.8 23.5 5.8zM237.9 293.4c1.9-11.9-2.8-24.3-13.5-29.3-2.5 8.6 5.2 23.2 13.5 29.3zM219.7 287.2c5.8-9.8-4-22.6-11.1-28.8-3.3 6 2.5 23.7 11.1 28.8zM202.8 279.6c6.2-8.4-1.1-23.2-8.8-29-3.1 8.2-.1 23.2 8.8 29zM185.9 269c5.6-8 1.7-20.4-6.3-28.4-5.8 6.6-.9 21 6.3 28.4zM172.4 258.3c4.7-7.5-1.1-25.4-8.6-30.4-3.3 6.6-.8 25.4 8.6 30.4zM161.6 255.5c1.4-10.8-17.4-22.7-25.2-22.4.9 8.9 8.9 18.6 25.2 22.4zM172.1 267.7c-8.8-9.1-26-9.1-32.1-7.2 1.7 5.3 21.9 16.9 32.1 7.2z"/><path d="M184.3 276.8c-12.4-3.3-20.5-6.1-27.9 1.7 5.2 6.6 25.4 4.7 27.9-1.7zM202 284.8c-11.9-6.4-26.3 3-28.5 8.6 13.3 5.5 28.7-7.2 28.5-8.6zM218.3 294c-10.8-4.1-23.2 1.4-28.2 7.5 5.8 2.7 21 5.7 28.2-7.5zM233.2 298.7c-12.4-1.4-24.4 8-27 13.4 15.9 1.5 22-3.2 27-13.4z"/></g>'),
    'CZ': ('捷克', 'Czechia', '0 0 513 342', '<path fill="#11457e" d="M0 0h513v342H0z"/><path fill="#d7141a" d="M513 171v171H0l256.5-171z"/><path fill="#FFF" d="M513 0v171H256.5L0 0z"/>'),
    'DE': ('德国', 'Germany', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><path d="M0 0h513v114H0z"/><path fill="#FFDA44" d="M0 228h513v114H0z"/>'),
    'DJ': ('吉布提', 'Djibouti', '0 0 513 342', '<path fill="#12ad2b" d="M0 0h513v342H0z"/><path fill="#6ab2e7" d="M513 0v166.7L0 170.8V0z"/><path fill="#FFF" d="M256 170.7 0 342V0z"/><path fill="#d7141a" d="m89.8 92.5 17 52.4H162l-44.6 32.5 17 52.4-44.6-32.4-44.6 32.4 17-52.4-44.6-32.5h55.2z"/>'),
    'DK': ('丹麦', 'Denmark', '0 0 513 342', '<path fill="#c60c30" d="M0 0h513v342H0z"/><path fill="#FFF" d="M190 0h-60v140H0v60h130v142h60V200h323v-60H190z"/>'),
    'DM': ('多米尼克', 'Dominica', '0 0 513 342', '<path fill="#496E2D" d="M0 0h513v342H0z"/><path d="M0 110.7v120h513v-120z"/><path fill="#FFDA44" d="M0 110.7h513v40H0z"/><path fill="#FFF" d="M0 190.7h513v40H0z"/><path d="M196 0h120v342H196z"/><path fill="#FFDA44" d="M196 0h40v342h-40z"/><path fill="#FFF" d="M274.7 0h40v342h-40z"/><circle fill="#D80027" cx="256" cy="170.7" r="123.1"/><g fill="#496E2D"><path d="m256 58.6 4.6 14.2h15l-12.1 8.9 4.6 14.2-12.1-8.8-12.1 8.8 4.6-14.2-12.1-8.9h15zM190.1 80l12.2 8.8 12.1-8.8-4.6 14.3 12.1 8.8h-15l-4.6 14.2-4.7-14.2h-15l12.1-8.8zM149.4 136h15l4.6-14.2 4.7 14.2h15l-12.2 8.8 4.7 14.3-12.2-8.8-12.1 8.8 4.6-14.3zM149.4 205.3l12.1-8.8-4.6-14.3L169 191l12.2-8.8-4.7 14.3 12.2 8.8h-15l-4.7 14.3-4.6-14.3zM190.1 261.4l4.6-14.3-12.1-8.8h15l4.7-14.3 4.6 14.3h15l-12.1 8.8 4.6 14.3-12.1-8.9zM256 282.8l-4.6-14.3h-15l12.1-8.8-4.6-14.3 12.1 8.8 12.1-8.8-4.6 14.3 12.1 8.8h-15zM321.9 261.4l-12.2-8.9-12.1 8.9 4.6-14.3-12.1-8.8h15l4.6-14.3 4.7 14.3h15l-12.1 8.8zM362.6 205.3h-15l-4.6 14.3-4.7-14.3h-15l12.2-8.8-4.7-14.3L343 191l12.1-8.8-4.6 14.3zM362.6 136l-12.1 8.8 4.6 14.3-12.1-8.8-12.2 8.8 4.7-14.3-12.2-8.8h15l4.7-14.2 4.6 14.2zM321.9 80l-4.6 14.3 12.1 8.8h-15l-4.7 14.2-4.6-14.2h-15l12.1-8.8-4.6-14.3 12.1 8.8z"/></g><path fill="#496E2D" d="M279.3 168.7c-11-21.1-14.5-25.1-14.5-25.1s.4-9.7.4-15.6c0-8.8-7.4-15.8-16.5-15.8-8.6 0-15.7 2.9-16.5 11-4.2.9-8.6 4.1-8.6 10.7 0 4.8 1 7.3 5.2 9.3 2.1-4.6 4.3-4.8 9.3-6.4.8.6 1.7 3 2.6 3.4l.3 1s-13.3 6.6-13.3 30.9c0 29.5 22 45.4 22 45.4l-1.8.3-1.9 7.1h22v-7.2l11 17.5c.3-.3 10.2-47.6.3-66.5z"/>'),
    'DO': ('多米尼加共和国', 'Dominican Republic', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 216h211v126H0z"/><path fill="#0052B4" d="M0 0h211v126H0z"/><path fill="#D80027" d="M302 0h211v126H302z"/><path fill="#0052B4" d="M302 216h211v126H302z"/><g stroke="#FFF" stroke-width="5" stroke-miterlimit="10"><path fill="#0052B4" d="M256 130h-49.9v49.4s19.5 6 49.9 6V130z"/><path fill="#D80027" d="M206.1 179.4v6c0 27.5 22.3 49.9 49.9 49.9v-49.9c-30.4 0-49.9-6-49.9-6z"/><path fill="#0052B4" d="M256 235.3c27.5 0 49.9-22.3 49.9-49.9v-6s-19.5 6-49.9 6v49.9z"/><path fill="#D80027" d="M256 130v55.4c30.4 0 49.9-6 49.9-6V130H256z"/></g>'),
    'DZ': ('阿尔及利亚', 'Algeria', '0 0 513 342', '<path fill="#41662E" d="M0 0h513v342H0z"/><path fill="#FFF" d="M256.5 0H513v342H256.5z"/><g fill="#D80027"><path d="m341.5 105.3-29.4 40.4-47.5-15.4 29.4 40.4-29.4 40.4 47.5-15.4 29.4 40.4v-50l47.5-15.5-47.5-15.4z"/><path d="M309.9 276.7c-58.5 0-106-47.5-106-106s47.5-106 106-106c18.3 0 35.4 4.6 50.4 12.7-23.5-23-55.7-37.2-91.2-37.2-72 0-130.4 58.4-130.4 130.4S197.1 301 269.1 301c35.5 0 67.7-14.2 91.2-37.2-14.9 8.2-32.1 12.9-50.4 12.9z"/></g>'),
    'EC': ('厄瓜多尔', 'Ecuador', '0 0 513 342', '<path fill="#FFDA44" d="M0 0h513v342H0z"/><path fill="#0052B4" d="M0 170.7h513V256H0z"/><path fill="#D80027" d="M0 256h513v85.3H0z"/><circle fill="#FFDA44" cx="256" cy="171" r="60"/><path fill="#4C1F00" d="M369.2 79.9s-27.2-13.8-33.9-16c-6.7-2.2-49.1-13.2-49.1-7 0 10.3-13.5 12-15.5 12s-2-5.3-14.8-5.3-13.7 4.8-15.8 4.8c-2.2 0-14.5-1-14.5-11.5 0-5.2-42.9 4-49.1 7-6.1 3.1-33.9 16-33.9 16s45.8 2.7 53.9 6.2 43.8 16.5 43.8 16.5l-2.8 13.3h37.8l-3.8-13.3s35.1-12.7 43.8-16.5 53.9-6.2 53.9-6.2z"/><path fill="#57BA17" d="M217.7 171.7c0 21.1 17.2 38.3 38.3 38.3 21.1 0 38.3-17.2 38.3-38.3v-11.5h-76.5v11.5z"/><path fill="#338AF3" d="M256 110.5c-21.1 0-38.3 17.2-38.3 38.3v11.5h76.5v-11.5c.1-21.1-17.1-38.3-38.2-38.3z"/>'),
    'EE': ('爱沙尼亚', 'Estonia', '0 0 513 342', '<path fill="#111" d="M0 0h513v342H0z"/><path fill="#368FD8" d="M0 0h513v114H0z"/><path fill="#FFF" d="M0 228h513v114H0z"/>'),
    'EG': ('埃及', 'Egypt', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 0h513v114H0z"/><path d="M0 228h513v114H0z"/><path fill="#C09300" d="M220.3 204.4s0-58.4 4.5-64.7c3.1-4.3 16.8 5.2 22.7 4.5 0 0 4.2-7.5 4.5-12 .3-4.6-1.1-7.6-4.9-6.2 0 0-1.2-2.1.5-3.3 1.6-1.2 5.6.1 5.6.1s-.5-1 1.6-.9c2.9.2 7.2 1.4 7.4 5.6.2 3.1.3 7.7.4 8.7.7 6.8 2.7 8.7 2.7 8.7s18.4-9.2 22-5.2c3.3 3.8 4.5 64.7 4.5 64.7l-18.1-16.8 12.1 29.5s-14.4 2.4-28.9 2.4c-14.5 0-31.1-4.2-31.1-4.2l13.8-28.2-19.3 17.3z"/>'),
    'EH': ('西撒哈拉', 'Western Sahara', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path d="M0 0h513v114H0z"/><path fill="#428823" d="M0 228h513v114H0z"/><g fill="#D80027"><path d="M256 171 0 342V0zM309.1 171c0-22.9 13.1-42.1 34.6-46.8-3.3-.7-6.7-1.1-10.3-1.1-26.4 0-47.9 21.4-47.9 47.9s21.4 47.9 47.9 47.9c3.5 0 7-.4 10.3-1.1-21.5-5.1-34.6-24.2-34.6-46.8z"/><path d="m365 129.2 10.3 31.7h33.3l-27 19.6 10.3 31.7-26.9-19.6-27 19.6 10.3-31.7-27-19.6h33.4z"/></g>'),
    'ER': ('厄立特里亚', 'Eritrea', '0 0 513 342', '<path fill="#338AF3" d="M0 0h513v342H0z"/><path fill="#56AF35" d="M0 0h513v171H0z"/><path fill="#D80027" d="m0 342 513-171L0 0v342z"/><g fill="#ffc945"><path d="M134.7 231.5c33.6 0 60.8-27.2 60.8-60.8s-27.2-60.8-60.8-60.8-60.8 27.2-60.8 60.8 27.2 60.8 60.8 60.8zm0 24.3c-47 0-85.2-38.1-85.2-85.2s38.1-85.2 85.2-85.2 85.2 38.1 85.2 85.2-38.2 85.2-85.2 85.2z"/><circle cx="119.5" cy="148.3" r="17.5"/><circle cx="148.9" cy="158.5" r="17.5"/><circle cx="134.7" cy="135.2" r="17.5"/><circle cx="119.5" cy="172.7" r="17.5"/><circle cx="149.9" cy="182.8" r="17.5"/><circle cx="122.5" cy="198" r="17.5"/><circle cx="145.9" cy="205.2" r="17.5"/></g>'),
    'ES': ('西班牙', 'Spain', '0 0 22.5 15', '<path fill="#FFF" d="M0 0h22.5v15H0V0z"/><path fill="#D03433" d="M0 0h22.5v4H0V0zm0 11h22.5v4H0v-4z"/><path fill="#FBCA46" d="M0 4h22.5v7H0V4z"/><path fill="#FFF" d="M7.8 7h1v.5h-1V7z"/><path fill="#A41517" d="M7.2 8.5c0 .3.3.5.6.5s.6-.2.6-.5L8.5 7H7.1l.1 1.5zM6.6 7c0-.3.2-.5.4-.5h1.5c.3 0 .5.2.5.4V7l-.1 1.5c-.1.6-.5 1-1.1 1-.6 0-1-.4-1.1-1L6.6 7z"/><path fill="#A41517" d="M6.8 7.5h2V8h-.5l-.5 1-.5-1h-.5v-.5zM5.3 6h1v3.5h-1V6zm4 0h1v3.5h-1V6zm-2.5-.5c0-.3.2-.5.5-.5h1c.3 0 .5.2.5.5v.2c0 .2-.1.3-.3.3H7c-.1 0-.2-.1-.2-.2v-.3z"/>'),
    'ET': ('埃塞俄比亚', 'Ethiopia', '0 0 22.5 15', '<path fill="#20AA46" d="M0 0h22.5v5H0V0z"/><path fill="#E92F3B" d="M0 10h22.5v5H0v-5z"/><path fill="#FADF50" d="M0 5h22.5v5H0V5z"/><circle fill="#205CCA" cx="11.3" cy="7.5" r="5.2"/><g stroke="#FFDB3D" fill="none"><g stroke-width=".5"><path d="m11.3 8.8-2.1 1.5.8-2.4-2-1.5h2.5l.8-2.3.8 2.3h2.6l-2.1 1.5.8 2.4-2.1-1.5zM10.3 6.4h1.9M9.9 7.8l1.3 1M12 6.2l.7 1.8M10 7.9l.6-1.8M11 9l1.6-1.1"/></g><g stroke-width=".25"><path d="m8.7 3.9 1.1 1.6M13.8 3.8l-1 1.6M11.3 10.1V12M8.9 8.3 7.1 9M15.5 9l-1.8-.7"/></g></g>'),
    'FI': ('芬兰', 'Finland', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#2E52B2" d="M513 129.3V212H203.7v130H121V212H0v-82.7h121V0h82.7v129.3z"/>'),
    'FJ': ('斐济', 'Fiji', '0 0 513 342', '<path fill="#62B5E5" d="M0 0h513v342H0z"/><path fill="#F3F3F3" d="M307.1 127.1v92c0 61.6 80.5 80.5 80.5 80.5s80.4-19 80.4-80.6v-92l-80.5-23-80.4 23.1z"/><path fill="#c8102e" d="M468 132.8V98.3H307.1v34.5h69v69h-69v23h69V296c6.9 2.5 11.5 3.5 11.5 3.5s4.6-1.1 11.5-3.5v-71.2h69v-23h-69v-69H468z"/><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'FK': ('福克兰群岛', 'Falkland Islands', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g><path fill="#2a7fff" d="M311.2 190.2v-90c0-8.5 6.5-15.3 15-15.3h120.5c8.3 0 15 6.8 15 15.3v90c0 75.2-75.2 105.3-75.2 105.3s-75.3-30.1-75.3-105.3z"/><path fill="#FFF" d="M311.2 190.2v-90c0-8.5 6.5-15.3 15-15.3h120.5c8.3 0 15 6.8 15 15.3v90c0 75.2-75.2 105.3-75.2 105.3s-75.3-30.1-75.3-105.3zm79.6 86.3c7.9-4.5 15.9-10 23.2-16.7 20.5-18.5 32.6-41.4 32.6-69.7v-90c0-.3-120.4-.3-120.4-.3v90.3c0 28.3 12.1 51.2 32.6 69.7 8.3 7.5 17.6 13.9 27.6 19 1.4-.6 2.8-1.4 4.4-2.3z"/><path fill="#3e6d1e" d="M346.1 189.4c-2.6-7.9 1.7-14.3 10.1-14.3h60.5c8.2 0 12.8 6.3 10.1 14.3l-5.5 16.5c-2.6 7.9-8.9 9.2-15.8 4 0 0 2.6-4.8-19.1-4.8s-19.1 4.8-19.1 4.8c-6.1 5.7-13.1 4-15.8-4 .1.1-5.4-16.5-5.4-16.5z"/><path fill="#e5e5e5" d="M356.4 175.1c8.1 1.6 17.8-15 30.1-15 13.1 0 21.8 17.1 30.1 15 7.4-1.8 15-22.2 15-30.1 0-16.6-20.2-30.1-45.1-30.1s-45.1 13.5-45.1 30.1c-.1 8.5 6.6 28.5 15 30.1z"/><path fill="#FFF" d="M355 266.7c6.2.4 12.5-1.8 17.2-6.5l9-9c2.9-2.9 7.5-2.9 10.4 0l9 9c4.7 4.7 11 6.9 17.1 6.5 5.3-.3 32.5-33.5 25.7-32.6-4.6.6-9.1 2.8-12.7 6.3l-.1.1-9 9c-2.9 2.9-7.5 2.9-10.4 0l-9-9c-8.7-8.8-22.9-8.8-31.7-.1l-.1.1-9 9c-2.9 2.9-7.5 2.9-10.4 0l-9-9c-3.5-3.5-7.8-5.6-12.3-6.3-6.7-1.1 20.1 32.2 25.3 32.5zM321.1 206c2.9-2.9 7.5-2.9 10.4 0l9 9c8.8 8.7 22.9 8.7 31.7 0l9-9c2.9-2.9 7.5-2.9 10.4 0l9 9c8.8 8.7 22.9 8.7 31.7 0l9-9c2.9-2.9 7.5-2.9 10.4 0 0 0 5.5-14.8 2.5-15.9-7.9-2.9-17.2-1.2-23.5 5.2l-.1.1-9 9c-2.9 2.9-7.5 2.9-10.4 0l-9-9c-8.7-8.8-22.9-8.8-31.7-.1l-.1.1-9 9c-2.9 2.9-7.5 2.9-10.4 0l-9-9c-6.2-6.2-15.1-8-22.8-5.5-3.1 1.1 1.9 16.1 1.9 16.1z"/>'),
    'FM': ('密克罗尼西亚', 'Micronesia', '0 0 513 342', '<path fill="#338AF3" d="M0 0h513v342H0z"/><g fill="#FFF"><path d="m256 37.9 10.1 31.2H299l-26.6 19.3 10.2 31.2-26.6-19.3-26.6 19.3 10.2-31.2L213 69.1h32.9zM123.2 170.7l31.2-10.2v-32.8l19.3 26.6 31.2-10.2-19.3 26.6 19.3 26.5-31.2-10.1-19.3 26.5v-32.8zM256 303.5l-10.1-31.2H213l26.6-19.3-10.2-31.3L256 241l26.6-19.3-10.2 31.3 26.6 19.3h-32.9zM388.8 170.7l-31.2 10.1v32.8l-19.3-26.5-31.2 10.1 19.3-26.5-19.3-26.6 31.2 10.2 19.3-26.6v32.8z"/></g>'),
    'FO': ('法罗群岛', 'Faroe Islands', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#0F61A5" d="M513 214.5H206.2V342H118.4V214.5H0v-87.7h118.4V0H206.2v126.8H513V192z"/><path fill="#E50E3D" d="M513 149.3V192H183.7v150H141V192H0v-42.7h141V0h42.7v149.3z"/>'),
    'FR': ('法国', 'France', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#00318A" d="M0 0h171v342H0z"/><path fill="#D80027" d="M342 0h171v342H342z"/>'),
    'GA': ('加蓬', 'Gabon', '0 0 513 342', '<path fill="#FFDA44" d="M0 0h513v342H0z"/><path fill="#6DA544" d="M0 0h513v114H0z"/><path fill="#0052B4" d="M0 228h513v114H0z"/>'),
    'GB': ('英国', 'United Kingdom', '0 0 513 342', '<g fill="#FFF"><path d="M0 0h513v341.3H0V0z"/><path d="M311.7 230 513 341.3v-31.5L369.3 230h-57.6zM200.3 111.3 0 0v31.5l143.7 79.8h56.6z"/></g><g fill="#012169"><path d="M393.8 230 513 295.7V230H393.8zm-82.1 0L513 341.3v-31.5L369.3 230h-57.6zm146.9 111.3-147-81.7v81.7h147zM90.3 230 0 280.2V230h90.3zm110 14.2v97.2H25.5l174.8-97.2zM118.2 111.3 0 45.6v65.7h118.2zm82.1 0L0 0v31.5l143.7 79.8h56.6zM53.4 0l147 81.7V0h-147zM421.7 111.3 513 61.1v50.2h-91.3zm-110-14.2V0h174.9L311.7 97.1z"/></g><g fill="#c8102e"><path d="M288 0h-64v138.7H0v64h224v138.7h64V202.7h224v-64H288V0z"/><path d="M311.7 230 513 341.3v-31.5L369.3 230h-57.6zM143.7 230 0 309.9v31.5L200.3 230h-56.6zM200.3 111.3 0 0v31.5l143.7 79.8h56.6zM368.3 111.3 513 31.5V0L311.7 111.3h56.6z"/></g>'),
    'GD': ('格林纳达', 'Grenada', '0 0 513 342', '<path fill="#c60a0a" d="M0 0h513v342H0z"/><path fill="#3E8446" d="m256.5 170.7-212 126.1V44.5z"/><g fill="#FFDA44"><path d="m256.5 170.7 211 126.1h-423zM467.5 44.5l-211 126.2-212-126.2z"/></g><path fill="#3E8446" d="M467.5 44.5v252.3l-211-126.1z"/><g fill="#FFDA44"><path d="m256.5 10.4 2.8 10.2H270l-8.6 6.3 3.3 10.2-8.2-6.3-9.2 6.3 3.3-10.2-8.6-6.3h10.7zM170.1 10.4l3.3 10.2h10.7l-8.6 6.3 3.3 10.2-8.7-6.3-8.7 6.3 3.3-10.2-8.6-6.3h10.7zM341.9 10.4l3.3 10.2H356l-8.7 6.3 3.3 10.2-8.7-6.3-8.7 6.3 3.3-10.2-8.6-6.3h10.7zM256.5 304.2l2.8 10.2H270l-8.6 6.3 3.3 10.2-8.2-6.3-9.2 6.3 3.3-10.2-8.6-6.3h10.7zM170.1 304.2l3.3 10.2h10.7l-8.6 6.3 3.3 10.2-8.7-6.3-8.7 6.3 3.3-10.2-8.6-6.3h10.7zM341.9 304.2l3.3 10.2H356l-8.7 6.3 3.3 10.2-8.7-6.3-8.7 6.3 3.3-10.2-8.6-6.3h10.7z"/></g><circle fill="#c60a0a" cx="244.5" cy="170.7" r="76.2"/><path fill="#FFDA44" d="m244.5 110.1 13.6 41.8h44l-35.6 25.8 13.6 41.8-35.6-25.8-35.5 25.8 13.6-41.8-35.6-25.8h44zM107.7 167.8c4.4 6.9 2.3 16.1-4.6 20.5s-16.1 2.3-20.5-4.6c-7.9-12.5-3.3-33-3.3-33s20.4 4.6 28.4 17.1z"/><circle fill="#A2001D" cx="99.1" cy="182.1" r="7.4"/>'),
    'GE': ('格鲁吉亚', 'Georgia', '0 0 22.5 15', '<path fill="#fff" d="M0 0h22.5v15H0z"/><path fill="#eb000e" d="M9.8 6H0v3h9.8v6h3V9h9.8V6h-9.8V0h-3v6z"/><path fill="#eb000e" d="m17.3 2.7-.2-1.2h1l-.2 1.2 1.2-.2v1l-1.2-.2.2 1.2h-1l.2-1.2-1.2.2v-1l1.2.2zm-12.7 0-.2-1.2h1l-.2 1.2 1.2-.2v1l-1.2-.2.2 1.2h-1l.2-1.2-1.2.2v-1l1.2.2zm0 9-.2-1.2h1l-.2 1.2 1.2-.2v1l-1.2-.2.2 1.2h-1l.2-1.2-1.2.2v-1l1.2.2zm12.7 0-.2-1.2h1l-.2 1.2 1.2-.2v1l-1.2-.2.2 1.2h-1l.2-1.2-1.2.2v-1l1.2.2z"/>'),
    'GF': ('法属圭亚那', 'French Guiana', '0 0 90 60', '<path fill="#FDEB01" d="m0 0 90 60H0z"/><path fill="#58A846" d="M90 0v60L0 0z"/><path fill="#ED3D24" d="m50.7 33.3 9.3-6.7H48.5L45 15.7l-3.5 10.9H30l9.3 6.7-3.6 11 9.3-6.7 9.3 6.7z"/>'),
    'GG': ('根西岛', 'Guernsey', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#D80027" d="M308 0H204v118.7H0v104h204V342h104V222.7h205v-104H308z"/><path fill="#FFDA44" d="m368.6 188 26 17.3V136l-26 17.3h-95.3V58.1l17.3-26h-69.2l17.3 26v95.2h-95.3l-26-17.3v69.3l26-17.3h95.3v95.2l-17.3 26h69.2l-17.3-26V188z"/>'),
    'GH': ('加纳', 'Ghana', '0 0 513 342', '<path fill="#FFDA44" d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 0h513v114H0z"/><path fill="#496E2D" d="M0 228h513v114H0z"/><path d="m255.9 113.8 14.1 43.4 40.4 3.2-37 26.9 19.5 40.3-37-26.9-37 26.9 14.1-43.5-36.9-26.9h45.7z"/>'),
    'GI': ('直布罗陀', 'Gibraltar', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 230h513v112H0z"/><path fill="#D80027" stroke="#000" stroke-miterlimit="10" d="M363.1 131.8V99.1H374V77.3h-21.9v10.9h-21.8V77.3h-21.8v21.8h10.9v32.7h-21.8V55.5h10.9V33.7h-21.8v10.9h-10.9V33.7H254v10.9h-10.9V33.7h-21.8v21.8h10.9v76.3h-21.8V99.1h10.9V77.3h-21.8v10.9h-21.8V77.3h-21.8v21.8h10.9v32.7H145V219h239.9v-87.2z"/><path fill="#FFDA44" stroke="#000" stroke-miterlimit="10" d="m264.9 235.5-24.2 18.2 19.1 14.3v31.3h-23.2v9h23v7.9h-23v9.3H270V268l19.1-14.3-24.2-18.2zm0 25.3-10.1-7.1 10.1-7.1 10.1 7.1-10.1 7.1z"/><path d="M239.6 209.7v-27.9s.1-22.3 25-22.3c24.8 0 25.7 22 25.7 22v28.2h-50.7zM170.5 209.7v-24.3s.1-18.7 19.6-18.7 20.2 18.4 20.2 18.4v24.5h-39.8z"/><path d="M169.1 209.7v-24.3s.1-18.7 19.6-18.7 20.2 18.4 20.2 18.4v24.5h-39.8zM320.9 209.7v-24.3s.1-18.7 19.6-18.7 20.2 18.4 20.2 18.4v24.5h-39.8zM329.3 132v-15.7s.1-12.1 11.3-12.1c11.3 0 11.7 11.9 11.7 11.9V132h-23zM250.5 132v-23.7s.1-18.3 14.3-18.3c14.2 0 14.7 18 14.7 18v24h-29zM177.5 132v-15.7s.1-12.1 11.3-12.1 11.7 11.9 11.7 11.9V132h-23z"/>'),
    'GL': ('格陵兰', 'Greenland', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><path fill="#FFF" d="M513 0v171H0V0z"/><circle fill="#FFF" cx="185.8" cy="171.2" r="117.8"/><path fill="#D80027" d="M68 171c0-65.1 52.8-117.8 117.8-117.8 65.1 0 117.8 52.8 117.8 117.8"/>'),
    'GM': ('冈比亚', 'Gambia', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#cf0d19" d="M0 0h513v100H0z"/><path fill="#0052B4" d="M0 121h513v100H0z"/><path fill="#1a7e25" d="M0 242h513v100H0z"/>'),
    'GN': ('几内亚', 'Guinea', '0 0 513 342', '<path fill="#FFDA44" d="M0 0h512v342H0z"/><path fill="#6DA544" d="M342 0h171v342H342z"/><path fill="#D80027" d="M0 0h171v342H0z"/>'),
    'GP': ('瓜德罗普', 'Guadeloupe', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#00318A" d="M0 0h171v342H0z"/><path fill="#D80027" d="M342 0h171v342H342z"/>'),
    'GQ': ('赤道几内亚', 'Equatorial Guinea', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#6DA544" d="M0 0h513v113.8H0z"/><path fill="#D80027" d="M0 227.6h513V342H0z"/><path fill="#0070C8" d="M126 171 0 342V0z"/><path fill="none" stroke="#000" stroke-miterlimit="10" d="M233.8 139.4v40.4c0 35.6 35.6 35.6 35.6 35.6s35.6 0 35.6-35.6v-40.4h-71.2z"/><path fill="#786145" d="M264.5 179.8h9.8l4 25.8h-17.8z"/><path fill="#6DA544" d="M287.2 162c0-9.8-8-14.8-17.8-14.8s-17.8 5-17.8 14.8c-4.9 0-8.9 4-8.9 8.9s4 8.9 8.9 8.9h35.6c4.9 0 8.9-4 8.9-8.9s-4-8.9-8.9-8.9z"/><g fill="#FFDA00" stroke="#000" stroke-miterlimit="10"><path d="m230.7 120 1.9 3.3h3.8l-1.9 3.3 1.9 3.2h-3.8l-1.9 3.3-1.9-3.3H225l1.9-3.2-1.9-3.3h3.8zM246 120l1.9 3.3h3.7l-1.9 3.3 1.9 3.2h-3.7l-1.9 3.3-1.9-3.3h-3.8l1.9-3.2-1.9-3.3h3.8zM261.3 120l1.9 3.3h3.7l-1.9 3.3 1.9 3.2h-3.7l-1.9 3.3-1.9-3.3h-3.8l1.9-3.2-1.9-3.3h3.8zM277.1 120l1.9 3.3h3.8l-1.9 3.3 1.9 3.2H279l-1.9 3.3-1.9-3.3h-3.7l1.8-3.2-1.8-3.3h3.7zM293.1 120l1.9 3.3h3.8l-1.9 3.3 1.9 3.2H295l-1.9 3.3-1.9-3.3h-3.7l1.8-3.2-1.8-3.3h3.7zM308.1 120l1.9 3.3h3.7l-1.9 3.3 1.9 3.2H310l-1.9 3.3-1.9-3.3h-3.8l1.9-3.2-1.9-3.3h3.8z"/></g>'),
    'GR': ('希腊', 'Greece', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#0d5eaf"><path d="M0 0h513v38H0zM0 76h513v38H0zM0 152h513v38H0zM0 228h513v38H0zM0 304h513v38H0z"/><path d="M0 0h190v190H0z"/></g><g fill="#FFF"><path d="M0 76h190v38H0z"/><path d="M76 0h38v190H76z"/></g>'),
    'GS': ('南乔治亚和南桑威奇群岛', 'So. Georgia & So. Sandwich Isl.', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g><ellipse fill="#FFF" cx="443.4" cy="233.6" rx="29" ry="43.5"/><ellipse fill="#FFCE00" cx="406.9" cy="317.7" rx="22" ry="9.3"/><ellipse fill="#FFCE00" cx="364" cy="317.7" rx="22" ry="9.3"/><path fill="#39B200" d="m342 190.1 43.4 86.9 43.5-86.9z"/><ellipse fill="#9B9B9B" cx="327.5" cy="233.6" rx="29" ry="43.5"/><path fill="#757575" d="m371 175.6-14.5 14.5h57.9l-14.5-14.5 14.5-43.5s-13-29-29-29-29 29-29 29l14.6 43.5z"/><circle fill="#C6B56F" cx="385.4" cy="67" r="29"/><circle fill="#923f00" cx="386" cy="88.7" r="29"/><circle fill="#FFF" cx="443.4" cy="117.7" r="29"/><circle fill="#0049FF" cx="342.2" cy="146.7" r="29"/><circle fill="#0041F9" cx="429.8" cy="146.7" r="29"/><circle fill="#F7D71E" cx="386" cy="233.6" r="29"/><circle fill="#CEC851" cx="457.9" cy="190.1" r="29"/><circle fill="#FFF" cx="385.4" cy="289.5" r="29"/><path fill="#7C0B29" d="m371 135.7 14.5-3.5 14.5 3.5c0 7.5-14.5 11-14.5 11s-14.5-3.5-14.5-11z"/><circle fill="#FFF" cx="327.5" cy="117.4" r="29"/>'),
    'GT': ('危地马拉', 'Guatemala', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#338AF3"><path d="M0 0h171v342H0zM342 0h171v342H342z"/></g><circle fill="#DCC26D" cx="256" cy="155.8" r="25.5"/><path fill="#628A40" d="M194.2 155.9c0 22.1 11.8 42.5 30.8 53.5 5.9 3.4 13.5 1.4 16.9-4.5 3.4-5.9 1.4-13.5-4.5-16.9-11.5-6.6-18.5-18.9-18.5-32.1 0-6.8-5.5-12.4-12.4-12.4s-12.3 5.5-12.3 12.4zm95.1 52.1c17.8-11.4 28.6-31 28.5-52.1 0-6.8-5.5-12.4-12.4-12.4-6.8 0-12.4 5.5-12.4 12.4 0 12.7-6.5 24.5-17.1 31.3-5.8 3.6-7.7 11.2-4.1 17 3.6 5.8 11.2 7.7 17 4.1.2-.1.3-.2.5-.3z"/>'),
    'GU': ('关岛', 'Guam', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><path fill="#0052B4" d="M11.1 11.1h489.7v319.1H11.1z"/><path fill="#7DBEF1" d="M256 285.3s76.4-51.3 76.4-114.6S256 56 256 56s-76.4 51.3-76.4 114.6S256 285.3 256 285.3z"/><path fill="#1C8AE6" d="M179.8 180.7h152.6l-29.3 64.9h-95.2z"/><path fill="#FFF042" d="M192.3 205.9s40.5 38.2 51 38.2c12.4 0 12.6-18.4 25.5-25.5 20.2-11.1 51-12.7 51-12.7L297 248.7l-41 36.6-46.8-39.7-16.9-39.7z"/><path fill="#259C7B" d="m256 157.5-22.5 15.6 7.9-26.2-21.8-16.5 27.4-.5 9-25.9 9 25.9 27.4.5-21.8 16.6 7.9 26.2-22.5-15.7z"/><path fill="#8E5715" d="M249.7 144.6c-.9 9.2-1.5 18.4-1.7 27.6-.3 11.9.3 20.7 2 26 2.2 6.6 7.2 12.9 14.2 18.9 5.3 4.6 10.6 8.1 14.2 10.1 3.1 1.7 7 .6 8.7-2.4 1.7-3.1.6-7-2.4-8.7-4.3-2.5-8.4-5.4-12.2-8.7-5.4-4.6-9.1-9.2-10.4-13.3-1.1-3.4-1.6-11.3-1.4-21.7.2-8.9.8-17.8 1.7-26.6.4-3.5-2.2-6.6-5.7-7-3.6-.3-6.7 2.3-7 5.8z"/><path fill="#FFF" d="m217.8 170.7 25.5 38.2h-25.5v-38.2z"/><path fill="none" stroke="#D80027" stroke-width="12" stroke-miterlimit="10" d="M256 285.3s76.4-51.3 76.4-114.6S256 56 256 56s-76.4 51.3-76.4 114.6S256 285.3 256 285.3z"/>'),
    'GW': ('几内亚比绍', 'Guinea-Bissau', '0 0 513 342', '<path fill="#6DA544" d="M0 0h512v342H0z"/><path fill="#FFDA44" d="M0 0h512v171H0z"/><path fill="#D80027" d="M0 0h182v342H0z"/><path d="m98.3 109.8 15.1 46.5h48.9L122.8 185l15.1 46.5-39.6-28.7-39.5 28.7L73.9 185l-39.6-28.7h48.9z"/>'),
    'GY': ('圭亚那', 'Guyana', '0 0 900 600', '<path fill="#009E49" d="M0 0h900v600H0V0z"/><path fill="#FFF" d="m0 0 947 300L0 600V0z"/><path fill="#FFD00D" d="M0 26.1 870 300 0 573.9V26.1z"/><path fill="#2D2D2D" d="m0 0 450 300L0 600V0z"/><path fill="#D3132F" d="m0 35 397.5 265L0 565V35z"/>'),
    'HK': ('香港', 'Hong Kong', '0 0 21 14', '<path fill="#FFF" d="M0 0h21v14H0V0z"/><path fill="#EE1C25" d="M0 0h21v14H0V0z"/><path fill="#FFF" d="M12 6.7c-.8-.5-1 .4-1 0 0-.8.9-1.5 2-1.5s2 .7 2 1.5c-.9 0-1 .5-1.5.5-.6 0-.7 0-1.5-.5zm1.2-.2c.1 0 .2-.1.2-.2s0-.3-.2-.3-.2.1-.2.2.1.3.2.3zm-1.8 2c.2-.9-.7-.8-.3-.9.8-.3 1.7.4 2 1.4.3 1.1 0 2.1-.8 2.4-.3-.9-.8-.8-.9-1.3-.1-.6-.2-.7 0-1.6zm.6 1.1c0 .1.2.2.3.2.1 0 .2-.2.2-.3s-.2-.2-.3-.2c-.2 0-.2.2-.2.3zM9.6 8.5c.9-.1.6-.9.8-.6.5.7.2 1.7-.7 2.4-.9.6-2 .6-2.5 0 .8-.6.6-1 .9-1.3.4-.4.5-.5 1.5-.5zm-.9.9c-.1 0-.2.2-.1.3s.3.2.4.1.1-.3 0-.4-.2-.1-.3 0zM9 6.7c.3.9 1 .3.8.6-.5.7-1.6.7-2.5 0-.9-.6-1.2-1.7-.7-2.4.8.6 1.1.2 1.5.5.4.4.5.4.9 1.3zm-1.1-.6c-.1-.1-.3 0-.4.1s-.1.3 0 .4c.1.1.3 0 .3-.1.2-.1.2-.3.1-.4zm2.6-.5c-.7.6.1 1.1-.3 1-.8-.3-1.2-1.4-.8-2.4.3-1 1.3-1.7 2-1.4-.3.9.2 1.1 0 1.6-.1.5-.2.6-.9 1.2zm.2-1.2c0-.1 0-.3-.1-.3s-.3 0-.3.1 0 .3.2.3c0 .1.1 0 .2-.1z"/>'),
    'HM': ('赫德岛和麦克唐纳群岛', 'Heard & McDonald Islands', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g><g fill="#FFF"><path d="m189.2 212.6 11 22.9 24.7-5.7-11.1 22.8 19.9 15.8L209 274v25.4l-19.8-15.9-19.8 15.9.1-25.4-24.8-5.6 19.9-15.8-11.1-22.8 24.8 5.7zM387.1 241.1l5.2 10.9 11.8-2.7-5.3 10.9 9.5 7.5-11.8 2.6v12.2l-9.4-7.6-9.5 7.6.1-12.2-11.9-2.6 9.5-7.5-5.3-10.9 11.9 2.7zM338.5 125.1l5.2 10.9 11.8-2.7-5.3 10.9 9.5 7.5-11.8 2.7v12.1l-9.4-7.6-9.5 7.6v-12.1l-11.8-2.7 9.5-7.5-5.3-10.9 11.8 2.7zM387.1 58.9l5.2 10.9 11.8-2.7-5.3 10.9 9.5 7.5-11.8 2.7v12.1l-9.4-7.6-9.5 7.6.1-12.1-11.9-2.7 9.5-7.5-5.3-10.9 11.9 2.7zM429.5 108.6l5.3 10.9 11.8-2.7-5.3 10.9 9.5 7.5-11.8 2.6V150l-9.5-7.6-9.4 7.6v-12.2l-11.8-2.6 9.5-7.5-5.3-10.9 11.8 2.7zM399.2 166.5l4.1 12.7h13.3l-10.8 7.8 4.1 12.6-10.7-7.8-10.8 7.8 4.1-12.6-10.7-7.8h13.3z"/></g>'),
    'HN': ('洪都拉斯', 'Honduras', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#338AF3"><path d="M0 0h513v114H0zM0 228h513v114H0zM203.5 117.9l6.7 16.6 17.6 1-14 10.9 4.7 17.7-15-9.9-15 9.9 4.7-17.7-14-10.9 17.6-1zM308.5 117.9l6.7 16.6 17.6 1-14 10.9 4.7 17.7-15-9.9-15 9.9 4.7-17.7-14-10.9 17.6-1zM256 147.6l6.7 16.6 17.6 1-14 10.9 4.7 17.7-15-9.9-15 9.9 4.7-17.7-14-10.9 17.6-1zM203.5 177.3l6.7 16.6 17.6 1-14 10.9 4.7 17.6-15-9.9-15 9.9 4.7-17.6-14-10.9 17.6-1zM308.5 177.3l6.7 16.6 17.6 1-14 10.9 4.7 17.6-15-9.9-15 9.9 4.7-17.6-14-10.9 17.6-1z"/></g>'),
    'HR': ('克罗地亚', 'Croatia', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 0h513v114H0z"/><path fill="#0052B4" d="M0 228h513v114H0z"/><g fill="#338AF3"><path d="M309.3 113.2v-44l17.5-14.4 17.7 14.4v44zM203.7 113.2v-44l-17.3-14.4-17.9 14.4v44zM238.9 113.2v-44l17.6-14.4 17.6 14.4v44z"/></g><g fill="#0052B4"><path d="M309.3 113.2h-35.2v-44l17.5-14.4 17.7 14.4zM238.9 113.2h-35.2v-44l17.5-14.4 17.7 14.4z"/></g><path stroke="#D80027" fill="#FFF" d="M168.5 113.2v101.9c0 24.3 14.4 46.2 35.4 59.4 21.3 13.4 42.1 14.7 52.6 14.7s31.4-1.7 52.6-14.8c21-13 35.4-35.1 35.4-59.3V113.2h-176z"/><g fill="#D80027"><path d="M168.5 113.2h35.2v35.2h-35.2zM238.9 113.2h35.2v35.2h-35.2zM309.3 113.2h35.2v35.2h-35.2zM203.7 148.4h35.2v35.2h-35.2zM274.1 148.4h35.2v35.2h-35.2zM168.5 183.6h35.2v35.2h-35.2zM203.7 218.8h35.2V254h-35.2zM238.9 183.6h35.2v35.2h-35.2zM309.3 183.6h35.2v35.2h-35.2zM274.1 218.8h35.2V254h-35.2zM309.3 274.3c8.6-5.4 16.2-12.3 22-20.3h-22v20.3zM181.7 254c5.8 8 13.3 14.9 22 20.4V254h-22zM238.9 254v33.7c7.2 1.2 13.3 1.5 17.6 1.5 4.3 0 10.4-.3 17.6-1.6V254h-35.2z"/></g>'),
    'HT': ('海地', 'Haiti', '0 0 513 342', '<path fill="#00209f" d="M0 0h513v171H0z"/><path fill="#d21034" d="M0 171h513v171H0z"/><path fill="#FFF" d="m381.4 251.5-110.7-13.8-110.8 13.8V85.4h221.5z"/><circle fill="#00209f" cx="270.7" cy="182.3" r="55.4"/><circle fill="#d21034" cx="270.7" cy="182.3" r="27.7"/><path fill="#016a16" d="M229.1 100h83.1l-41.5 54.6z"/><path fill="#f1b517" d="M265.5 140.8h10v83h-10z"/><path fill="#016a16" d="M314.9 215.5h-88.5l-66.5 36h221.5z"/>'),
    'HU': ('匈牙利', 'Hungary', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 0h513v114H0z"/><path fill="#6DA544" d="M0 228h513v114H0z"/>'),
    'ID': ('印度尼西亚', 'Indonesia', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#E00" d="M0 0h513v171H0z"/>'),
    'IE': ('爱尔兰', 'Ireland', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#6DA544" d="M0 0h171v342H0z"/><path fill="#FF9811" d="M342 0h171v342H342z"/>'),
    'IL': ('以色列', 'Israel', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#2E52B2"><path d="M340.6 122.4h-56.1l-28-48.6-28 48.6h-56.1l28 48.6-28 48.6h56.1l28 48.6 28-48.6h56.1l-28-48.6 28-48.6zM293.2 171 276 204.2h-38.9L219.8 171l17.2-33.2h38.9l17.3 33.2zm-36.7-71.8 11.9 23.3h-23.9l12-23.3zm-58.3 38.6h23.9l-10.8 21-13.1-21zm0 66.4 13-22.1 11.9 22.1h-24.9zm58.3 37.5-11.9-22.1h23.9l-12 22.1zm59.4-37.5h-25l11.9-22.1 13.1 22.1zm-26.1-66.4h26.1l-13 22.1-13.1-22.1zM0 21.3h512V64H0zM0 277.3h512V320H0z"/></g>'),
    'IM': ('马恩岛', 'Isle of Man', '0 0 513 342', '<path fill="#E52D42" d="M0 0h513v342H0z"/><path fill="#FFF" d="M393.3 68.2h-45.8l-33.8 80.2-34.4-22.9s-24.7-59.1-34.4-68.2c-9.7-9.7-18.7-.6-48.9 7.8-29.6 8.4-30.8 18.7-42.2 18.7-4.8 0-19.9-17.5-27.7-22.3-12.1-7.8-16.9-4.2-13.9 7.2 1.2 4.8 10.9 10.9 16.9 19.9 7.8 11.5 12.7 25.9 12.7 25.9s10.9-10.3 16.9-12.1c9-2.4 19.3 1.8 31.4 0 15.1-2.4 31.4-10.9 31.4-10.9l4.2 43.4s-54.3 50.7-49.5 70.6 56.1 44.6 68.2 62.7c12.1 17.5-7.2 24.1-7.2 32.6s-1.8 19.9 7.2 16.3c9-3.6 10.3-18.1 18.7-31.4 6-9 10.3-13.9 11.5-17.5 1.8-9-23.5-32-37.4-48.9-6.6-7.8-19.9-18.7-19.9-18.7l39.2-29.6s67.6 27.7 82.6 18.7c15.1-9 19.3-98.3 19.3-98.3l47-11.5-12.1-11.7z"/><path fill="#F8DD4E" d="M279.3 262.4c-6 0-11.5-4.8-11.5-11.5s4.8-11.5 11.5-11.5c6 0 11.5 4.8 11.5 11.5s-5.5 11.5-11.5 11.5zm45.8-182.8c-6 0-11.5-4.8-11.5-11.5s4.8-11.5 11.5-11.5c6 0 11.5 4.8 11.5 11.5s-5.5 11.5-11.5 11.5zm0 91.1c-6 0-11.5-4.8-11.5-11.5 0-6 4.8-11.5 11.5-11.5 6 0 11.5 4.8 11.5 11.5-.6 6.7-5.5 11.5-11.5 11.5zm-136.9 45.8c-6 0-11.5-4.8-11.5-11.5 0-6 4.8-11.5 11.5-11.5 6.6 0 11.5 4.8 11.5 11.5s-5.5 11.5-11.5 11.5zm45.2-136.9c-6 0-11.5-4.8-11.5-11.5s4.8-11.5 11.5-11.5c6 0 11.5 4.8 11.5 11.5s-4.8 11.5-11.5 11.5zm22.9 91.1c-6 0-11.5-10.3-11.5-22.9s4.8-22.9 11.5-22.9c6 0 11.5 10.3 11.5 22.9s-4.8 22.9-11.5 22.9zm-114-45.2c-6 0-11.5-4.8-11.5-11.5 0-6.6 4.8-11.5 11.5-11.5 6.6 0 11.5 4.8 11.5 11.5 0 6.6-4.8 11.5-11.5 11.5z"/>'),
    'IN': ('印度', 'India', '0 0 513 342', '<path fill="#ff6820" d="M0 0h513v114H0V0z"/><path fill="#FFF" d="M0 114h513v114H0V114z"/><path fill="#046a38" d="M0 228h513v114H0V228z"/><path fill="none" stroke="#07038d" stroke-width="4" d="M256.5 136.8c18.9 0 34.2 15.3 34.2 34.2s-15.3 34.2-34.2 34.2-34.2-15.3-34.2-34.2 15.3-34.2 34.2-34.2z"/><g stroke="#07038d" stroke-width="2"><path d="m265.3 138.2-17.6 65.7m17.6-65.7-17.6 65.7M273.5 141.6l-34 58.9M280.5 147l-48 48M285.9 154 227 188M289.3 162.2l-65.7 17.6M290.5 171h-68M289.3 179.8l-65.7-17.6M285.9 188 227 154M280.5 195l-48-48M273.5 200.4l-34-58.9M265.3 203.8l-17.6-65.7M256.5 205v-68M247.7 203.8l17.6-65.7M239.5 200.4l34-58.9M232.5 195l48.1-48.1M227.1 188l58.9-34M223.7 179.8l65.7-17.6M222.5 171h68M223.7 162.2l65.7 17.6M227.1 154l58.9 34M232.5 147l48.1 48.1M239.5 141.6l34 58.9M247.7 138.2l17.6 65.7"/></g>'),
    'IO': ('查戈斯群岛', 'Chagos Archipelago', '0 0 513 342', '<path fill="#FFF" d="M0-.3h513V342H0V-.3z"/><path fill="#012169" d="M462.9 198.1c-4 0-14-5-21-9-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-16 9-20 9s-14-5-20-9c-11-6-22-12-32.1-12-9 0-20 6-31.1 12-7 4-16 9-20 9s-13-5-20-9c-11-6-22-12-31.1-12-10 0-21 6-32.1 12-6 4-16 9-20 9s-13-5-20-9c-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-17 9-21 9s-13-5-20-9c-10-6-20-12-30.1-12v22l19 10c11 6 21 12 31.1 12s21-6 32.1-12c6-4 16-10 20-10s13 6 20 10c11 6 21 12 31.1 12s20-6 31.1-12c7-4 17-10 21-10s13 6 20 10c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-10 20-10s14 6 21 10c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-10 20-10s14 6 20 10c11 6 22 12 32.1 12s20-6 31.1-12l19-10v-22c-10 0-20 6-30.1 12-7 4-16 9-20 9zM0 31.7l19 10c11 6 21 12 31.1 12s21-6 32.1-12c6-4 16-10 20-10s13 6 20 10c11 6 21 12 31.1 12s20-6 31.1-12c7-4 17-10 21-10s13 6 20 10c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-10 20-10s14 6 21 10c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-10 20-10s14 6 20 10c11 6 22 12 32.1 12s20-6 31.1-12l19-10v-22c-10 1-20 6-30.1 12-7 4-16 9-20 9s-14-5-21-9c-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-16 9-20 9s-14-5-20-9c-11-6-22-12-32.1-12s-20 6-31.1 12c-7 4-16 9-20 9s-13-5-20-9c-11-6-22-12-31.1-12s-21 6-32.1 12c-6 4-16 9-20 9s-13-5-20-9c-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-17 9-21 9s-13-5-20-9c-10-6-20-11-30.1-12v22zm462.9 55.2c-4 0-14-5-21-9-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-16 9-20 9s-14-5-20-9c-11-6-22-12-32.1-12-9 0-20 6-31.1 12-7 4-16 9-20 9s-13-5-20-9c-11-6-22-12-31.1-12-10 0-21 6-32.1 12-6 4-16 9-20 9s-13-5-20-9c-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-17 9-21 9s-13-5-20-9c-10-6-20-12-30.1-12v22l19 9c11 6 21 12 31.1 12s21-6 32.1-12c6-4 16-9 20-9s13 5 20 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 17-9 21-9s13 5 20 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-9 20-9s14 5 21 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-9 20-9s14 5 20 9c11 6 22 12 32.1 12s20-6 31.1-12l19-9v-22c-10 0-20 6-30.1 12-7 3.9-16 9-20 9zm50.1 34c-10 1-20 6-30.1 12-7 4-16 10-20 10s-14-6-21-10c-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-16 10-20 10s-14-6-20-10c-11-6-22-12-32.1-12s-20 6-31.1 12c-7 4-16 10-20 10s-13-6-20-10c-11-6-22-12-31.1-12s-21 6-32.1 12c-6 4-16 10-20 10s-13-6-20-10c-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-17 10-21 10s-13-6-20-10c-10-6-20-11-30.1-12v23c4 1 13 5 19 9 11 6 21 12 31.1 12s21-6 32.1-12c6-4 16-9 20-9s13 5 20 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 17-9 21-9s13 5 20 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-9 20-9s14 5 21 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-9 20-9s14 5 20 9c11 6 22 12 32.1 12s20-6 31.1-12c6-4 15-8 19-9v-23zm-50.1 133.3c-4 0-14-5-21-9-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-16 9-20 9s-14-5-20-9c-11-6-22-12-32.1-12-9 0-20 6-31.1 12-7 4-16 9-20 9s-13-5-20-9c-11-6-22-12-31.1-12-10 0-21 6-32.1 12-6 4-16 9-20 9s-13-5-20-9c-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-17 9-21 9s-13-5-20-9c-10-6-20-12-30.1-12v22l19 9c11 6 21 12 31.1 12s21-6 32.1-12c6-4 16-9 20-9s13 5 20 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 17-9 21-9s13 5 20 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-9 20-9s14 5 21 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-9 20-9s14 5 20 9c11 6 22 12 32.1 12s20-6 31.1-12l19-9v-22c-10 0-20 6-30.1 12-7 4-16 9-20 9zm50.1 34c-10 1-20 6-30.1 12-7 4-16 10-20 10s-14-6-21-10c-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-16 10-20 10s-14-6-20-10c-11-6-22-12-32.1-12s-20 6-31.1 12c-7 4-16 10-20 10s-13-6-20-10c-11-6-22-12-31.1-12s-21 6-32.1 12c-6 4-16 10-20 10s-13-6-20-10c-11-6-21-12-31.1-12s-20 6-31.1 12c-7 4-17 10-21 10s-13-6-20-10c-10-6-20-11-30.1-12v23c4 0 13 5 19 9 11 6 21 12 31.1 12s21-6 32.1-12c6-4 16-9 20-9s13 5 20 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 17-9 21-9s13 5 20 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-9 20-9s14 5 21 9c11 6 21 12 31.1 12s20-6 31.1-12c7-4 16-9 20-9s14 5 20 9c11 6 22 12 32.1 12s20-6 31.1-12c6-4 15-9 19-9v-23z"/><g stroke-width="2" stroke-miterlimit="10"><path d="M389.8 119.9H408v78.8h-18.3l.1-78.8zm0 117.8H408v75.1h-18.3l.1-75.1z" fill="#a24300" stroke="#000"/><path fill="#006d00" stroke="#004100" d="M462.8 91.5h-29.1l25.7-25.7c4.5-4.4 4.5-11.4 0-15.8l-3.4-3.4c-4.4-4.4-11.4-4.4-15.8 0l-25.9 25.9V37.4c0-6.2-5.1-11.3-11.3-11.3h-4.7c-6.2 0-11.3 5.1-11.3 11.3v31.7l-23.5-23.8c-4.7-4.7-12.2-4.7-16.9 0l-3.6 3.6c-4.7 4.7-4.7 12.4 0 17.2l25 25.4h-30.6c-6 0-10.9 4.9-10.9 10.9v4.6c0 6 4.9 10.9 10.9 10.9H369l-20.7 20.7c-4.4 4.4-4.4 11.4 0 15.8l3.4 3.4c4.4 4.4 11.4 4.4 15.8 0l19.6-19.6V167c0 6.1 5.1 11.1 11.3 11.3h4.7c6.2 0 11.3-5.1 11.3-11.3v-28.3l22.2 22.6c4.7 4.7 12.4 4.7 17.1 0l3.6-3.6c4.7-4.7 4.7-12.4 0-17.2L435.2 118h27.6c5.9 0 10.7-4.9 10.9-10.9v-4.6c0-6.1-4.9-11-10.9-11z"/><path fill="#fed100" stroke="#525625" d="M439.2 249.1h-79.8s-.9-13.4-6-21.8c-6.2-10.4-13.9-28.1-1.4-36.7 15.9-10.9 33.7.8 48.2.8 11.8.1 26.9-14 45-.8 12.2 8.9 3.9 28.2-1.3 36.7-7 11.5-4.7 21.8-4.7 21.8z"/></g><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'IQ': ('伊拉克', 'Iraq', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#CE1126" d="M0 0h513v114H0z"/><path d="M0 228h513v114H0z"/><g fill="#547C31"><path d="M219.2 160.7h-29.3c1.5-5.7 6.6-9.9 12.8-9.9v-19.9c-18.3 0-33.1 14.9-33.1 33.1v16.5h49.6c1.8 0 3.3 1.5 3.3 3.3v6.6h-66.2v19.9h86.1v-26.5c0-12.7-10.4-23.1-23.2-23.1zM268.8 190.5v-59.6H249v79.5h33.1v-19.9zM335 190.5v-59.6h-19.8v59.6h-6.6v-19.8h-19.9v39.7h59.6v-19.9z"/></g>'),
    'IR': ('伊朗', 'Iran', '0 0 513 342', '<path fill="#FFF" d="M0 0h512v342H0z"/><path fill="#6DA544" d="M0 0h513v114H0z"/><g fill="#D80027"><path d="M0 227.9h513v114H0zM278.8 134.8c.1 2 8.7 26.2 4.4 39.4-6.6 20.3-15.8 21.8-19.8 24.5V134l-6.9-4.2-6.9 4.2v64.7c-4-2.7-12.4-2.4-19.8-24.5-4.3-12.7 5.7-37.3 5.8-39.2 0 0-9.5 8.1-15.8 24-5.9 14.8 1.9 49.6 29.5 54.8 2.3.4 4.7 5.6 7.2 5.6 2.1 0 4.1-5.2 6-5.5 28.4-4.6 35-41.7 29.9-55.6-5.4-14.6-13.6-23.5-13.6-23.5z"/></g><g fill="#FFF" opacity=".5"><path d="M44.6 98.9h22.3v24.4H44.6zM0 98.9h22.3v24.4H0zM89.2 98.9h22.3v24.4H89.2zM133.8 98.9h22.3v24.4h-22.3zM178.4 98.9h22.3v24.4h-22.3zM223 98.9h22.3v24.4H223zM267.7 98.9H290v24.4h-22.3zM312.3 98.9h22.3v24.4h-22.3zM356.9 98.9h22.3v24.4h-22.3zM401.5 98.9h22.3v24.4h-22.3zM446.1 98.9h22.3v24.4h-22.3zM490.7 98.9H513v24.4h-22.3zM44.6 216.9h22.3v25.5H44.6zM0 216.9h22.3v25.5H0zM89.2 216.9h22.3v25.5H89.2zM133.8 216.9h22.3v25.5h-22.3zM178.4 216.9h22.3v25.5h-22.3zM223 216.9h22.3v25.5H223zM267.7 216.9H290v25.5h-22.3zM312.3 216.9h22.3v25.5h-22.3zM356.9 216.9h22.3v25.5h-22.3zM401.5 216.9h22.3v25.5h-22.3zM446.1 216.9h22.3v25.5h-22.3zM490.7 216.9H513v25.5h-22.3z"/></g>'),
    'IS': ('冰岛', 'Iceland', '0 0 513 342', '<path fill="#0052B4" d="M0 0h513v342H0z"/><path fill="#FFF" d="M513 210.6H202.2v130.7H122.4V210.6H0V130.8h122.4V0H202.2v130.8H513v18.5l-1 42.7z"/><path fill="#D80027" d="M513 149.3V192H183.7v149.3H141V192H0v-42.7h141V0h42.7v149.3z"/>'),
    'IT': ('意大利', 'Italy', '0 0 513 342', '<path fill="#F4F5F0" d="M342 0H0v341.3h512V0z"/><path fill="#008C45" d="M0 0h171v342H0z"/><path fill="#CD212A" d="M342 0h171v342H342z"/>'),
    'JE': ('泽西岛', 'Jersey', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#D80027" d="M301.8 171 513 30.2V0h-45.3L256.5 140.8 45.3 0H0v30.2L211.2 171 0 311.8V342h45.3l211.2-140.8L467.7 342H513v-30.2z"/><path fill="#FFDA44" d="m233.7 44.6 22.3 5.6 22.3-5.6 4-20.9-14.9 6.5L256 14.8l-11.4 15.4-14.9-6.5z"/><path fill="#D80027" d="M233.7 44.6s-4 12.9-4 29.9c0 27.9 26.3 41.3 26.3 41.3s26.3-15.5 26.3-41.3c0-15.4-4-29.9-4-29.9s-8.1-5-22.3-5-22.3 5-22.3 5z"/>'),
    'JM': ('牙买加', 'Jamaica', '0 0 513 342', '<path fill="#6DA544" d="M0 0h513v342H0z"/><path d="M215.9 171 0 314.6V26.8zM513 26.8v287.8L296.1 171z"/><path fill="#0052B4" d="M513 26.8 296.1 171 513 314.6V342h-41.1L256 197.4 40.1 342H0v-27.4L215.9 171 0 26.8V0h40.1L256 143.9 471.9 0H513z"/><path fill="#FFDA44" d="M513 26.8 296.1 171 513 314.6V342h-41.1L256 197.4 40.1 342H0v-27.4L215.9 171 0 26.8V0h40.1L256 143.9 471.9 0H513z"/>'),
    'JO': ('约旦', 'Jordan', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path d="M0 0h513v114H0z"/><path fill="#6DA544" d="M0 228h513v114H0z"/><path fill="#D80027" d="M256.5 170.7 0 341.3V0z"/><path fill="#FFF" d="m77.9 139.5 7.9 16.4 17.8-4.1-8 16.5 14.3 11.3-17.8 4 .1 18.3-14.3-11.5-14.2 11.5v-18.3l-17.8-4 14.3-11.3-7.9-16.5 17.7 4.1z"/>'),
    'JP': ('日本', 'Japan', '0 0 513 342', '<path fill="#FFF" d="M0 0h512v342H0z"/><circle fill="#D80027" cx="256.5" cy="171" r="96"/>'),
    'KE': ('肯尼亚', 'Kenya', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path d="M0 0h512v90.579H0z"/><path fill="#496E2D" d="M0 251h513v91H0z"/><path fill="#A2001D" d="M0 114h513v114H0z"/><g fill="#FFF"><path d="m323.3 54.5-25.6-11.8L256 137l-41.7-94.3-25.6 11.8 51.8 116.2-51.8 116.2 25.6 11.8 41.7-94.4 41.7 94.4 25.6-11.8-51.8-116.2z"/><path d="M273.4 65.6c-9.9-10.8-17.4-17-17.4-17s-7.5 6.2-17.4 17v210.1c9.9 10.8 17.4 17 17.4 17s7.5-6.2 17.4-17V65.6z"/></g><g fill="#A2001D"><path d="M209 105.9v129.5c10.5 18.5 23.3 33.7 32.9 43.8V62.1c-9.6 10.1-22.4 25.3-32.9 43.8zM303 105.9c-10.5-18.5-23.3-33.7-32.9-43.8v217.2c9.6-10.1 22.4-25.3 32.9-43.8V105.9z"/></g><path d="M303 105.9v129.5c10.6-18.8 18.8-41 18.8-64.8s-8.2-45.9-18.8-64.7zM209 105.9v129.5c-10.6-18.8-18.8-41-18.8-64.8s8.2-45.9 18.8-64.7z"/>'),
    'KG': ('吉尔吉斯斯坦', 'Kyrgyzstan', '0 0 513 342', '<g fill="#D80027"><path d="M0 0h513v342H0z"/><circle cx="256" cy="171" r="171"/></g><path fill="#FFDA44" d="M382.4 170.7 330.8 195l27.5 50-56.1-10.7-7.1 56.6-39.1-41.7-39.1 41.7-7.1-56.6-56.1 10.7 27.5-50-51.6-24.3 51.6-24.3-27.5-50.1 56.1 10.8 7.1-56.7L256 92.1l39.1-41.7 7.1 56.7 56.1-10.8-27.5 50.1z"/><circle fill="#D80027" cx="257.4" cy="170.7" r="71.6"/><g fill="#FFDA44"><path d="M214.2 170.7c-2.1 0-4.1.1-6.2.3.1 12 4.4 22.9 11.6 31.5 3.8-10.3 9.5-19.6 16.7-27.7-6.9-2.7-14.3-4.1-22.1-4.1zM240.8 217.2c5.2 1.9 10.8 2.9 16.6 2.9 5.8 0 11.4-1 16.6-2.9-2.8-11.1-8.7-21-16.6-28.8-7.9 7.8-13.8 17.7-16.6 28.8zM300.2 146c-8.5-14.8-24.5-24.7-42.8-24.7-18.3 0-34.2 9.9-42.8 24.7 15.6.1 30.2 4.3 42.8 11.6 12.6-7.3 27.2-11.6 42.8-11.6zM278.5 174.8c7.2 8 12.9 17.4 16.7 27.7 7.2-8.5 11.5-19.5 11.6-31.5-2-.2-4.1-.3-6.2-.3-7.7 0-15.2 1.4-22.1 4.1z"/></g>'),
    'KH': ('柬埔寨', 'Cambodia', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><g fill="#0052B4"><path d="M0 0h513v114H0zM0 228h513v114H0z"/></g><path fill="#FFF" d="M303.5 196.6v-17.8h-11.9v-23.7l-11.9-11.9-11.8 11.9v-23.8L256 119.5l-11.9 11.8v23.8l-11.8-11.9-11.9 11.9v23.7h-11.9v17.8h-11.9v17.8h118.8v-17.8z"/>'),
    'KI': ('基里巴斯', 'Kiribati', '0 0 450 300', '<path fill="#CE1126" d="M0 0h450v300H0V0z"/><g fill="#FCD116"><circle cx="227.6" cy="161.2" r="56.2"/><path d="m254.1 73.4-23.7 26 28.6 6.5zM202.6 73.6l-4.8 33.1 28.5-8zM296.9 100.3l-34.7 8.5 20.1 23.7zM158.6 98.5l15.5 32.7 20.2-22.7zM317.6 143.8l-34.4-9.9 5.6 29.5zM135.6 141.2l31.9 19.8 5.2-27.7z"/></g><path fill="#003F87" d="M0 175h450v125H0V175z"/><path fill="#FFF" d="M0 267c15 0 30 13 45 13s30-13 45-13 30 13 45 13 30-13 45-13 30 13 45 13 30-13 45-13 30 13 45 13 30-13 45-13 30 13 45 13 30-13 45-13v-21c-15 0-30 13-45 13s-30-13-45-13-30 13-45 13-30-13-45-13-30 13-45 13-30-13-45-13-30 13-45 13-30-13-45-13-30 13-45 13-30-13-45-13v21zm0-43c15 0 30 13 45 13s30-13 45-13 30 13 45 13 30-13 45-13 30 13 45 13 30-13 45-13 30 13 45 13 30-13 45-13 30 13 45 13 30-13 45-13v-21c-15 0-30 13-45 13s-30-13-45-13-30 13-45 13-30-13-45-13-30 13-45 13-30-13-45-13-30 13-45 13-30-13-45-13-30 13-45 13-30-13-45-13v21zm0-43c15 0 30 13 45 13s30-13 45-13 30 13 45 13 30-13 45-13 30 13 45 13 30-13 45-13 30 13 45 13 30-13 45-13 30 13 45 13 30-13 45-13v-21c-15 0-30 13-45 13s-30-13-45-13-30 13-45 13-30-13-45-13-30 13-45 13-30-13-45-13-30 13-45 13-30-13-45-13-30 13-45 13-30-13-45-13v21z"/><path fill-rule="evenodd" clip-rule="evenodd" fill="#FCD116" d="m183.2 48.3-1.1-5.3 22.4-3.7s-30.1-7.1-40-10.7c-14.3-5.1-16.3-12.1-16.3-12.1s44.7 11 64.8 11c4.3 0 12.8 10.7 12.8 10.7s14.8-14.9 21.9-15.4c32.1-2.3 66.6-6.4 66.6-6.4s-10 6.7-16 8.5c-16.2 4.9-50.6 11.7-50.6 11.7l-4.8 7.5H277l-14.4 4.3 7.4 6.9s-7.8-4.1-18.1-2.1c-7.1 1.3-15.4 6-22.9 8-18.7 4.8-29.9-12.8-29.9-12.8l-15.9-.1z"/>'),
    'KM': ('科摩罗', 'Comoros', '0 0 513 342', '<path fill="#0052B4" d="M0 0h513v342H0z"/><path fill="#FFDA44" d="M0 0h513v85.5H0z"/><path fill="#FFF" d="M0 85.5h513V171H0z"/><path fill="#D80027" d="M0 171h513v85.5H0z"/><path fill="#6DA544" d="M256.5 171 0 342V0z"/><g fill="#FFF"><path d="M68.6 170.7c0-24.9 17.5-45.6 40.8-50.7-3.6-.8-7.3-1.2-11.1-1.2-28.7 0-51.9 23.3-51.9 51.9s23.3 51.9 51.9 51.9c3.8 0 7.5-.4 11.1-1.2-23.3-5.1-40.8-25.9-40.8-50.7z"/><path d="m108.9 126.1 2.7 8.5h9l-7.3 5.3 2.8 8.5-7.2-5.2-7.3 5.2 2.8-8.5-7.2-5.3h8.9zM108.9 148.4l2.7 8.5h9l-7.3 5.3 2.8 8.5-7.2-5.3-7.3 5.3 2.8-8.5-7.2-5.3h8.9z"/><path d="m108.9 170.7 2.7 8.5h9l-7.3 5.2 2.8 8.5-7.2-5.2-7.3 5.2 2.8-8.5-7.2-5.2h8.9zM108.9 192.9l2.7 8.5h9l-7.3 5.3 2.8 8.5-7.2-5.3-7.3 5.3 2.8-8.5-7.2-5.3h8.9z"/></g>'),
    'KN': ('圣基茨和尼维斯', 'St. Kitts & Nevis', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><path fill="#6DA544" d="M512 0H0v342"/><path fill="#FFDA44" d="M307.7 0 0 194.5V342h206.9L513 148.5V0z"/><path d="M513 0H385.2L0 249.4V341l126.2 1L513 91.6z"/><g fill="#FFF"><path d="m141.1 187 31.2 24 32.3-22.2-13.1 37 31.1 23.9-39.2-1.1-13.2 37-11.1-37.6-39.2-1.1 32.3-22.2zM310.6 70.8l31.2 23.9 32.3-22.2-13.1 37 31.1 23.9-39.2-1.1-13.2 37-11.1-37.6-39.2-1.1 32.4-22.2z"/></g>'),
    'KP': ('朝鲜', 'North Korea', '0 0 513 342', '<path fill="#91DC5A" d="M0 0h513v342H0z"/><path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#0052B4"><path d="M0 0h513v57.188H0zM0 284.1h513v57.177H0z"/></g><path fill="#D80027" d="M0 79.9h513v181.582H0z"/><circle fill="#FFF" cx="190.33" cy="171" r="65.668"/><path fill="#D80027" d="m190.3 105 14.8 45.3h47.7l-38.6 28.1 14.8 45.5-38.7-28.2-38.6 28.1 14.8-45.4-38.6-28.1h47.7z"/>'),
    'KR': ('韩国', 'South Korea', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g stroke="#000" stroke-width="14.25"><path d="M84.6 107.8 132 36.6m-29.7 83 47.4-71.1m-29.6 83 47.4-71.1M345.4 281.7l47.4-71.1m-29.6 82.9 47.4-71.1m-29.6 83 47.4-71.1M132 305.4l-47.4-71.1m65.2 59.2-47.4-71.1m65.2 59.3-47.4-71.1M392.8 131.5l-47.4-71.1m65.2 59.2-47.4-71.1m65.2 59.3L381 36.6"/></g><g stroke="#FFF" stroke-width="12.5"><path d="m357.3 238.2 59.3 39.5M117.2 263.9 135 252m222.3-148.2L378 90m17.8-11.9 17.8-11.9"/></g><circle fill="#CA163A" cx="256.5" cy="171" r="85.5"/><path fill="#0E4896" d="M185.3 123.6c-13.1 19.6-7.8 46.2 11.9 59.3s46.2 7.8 59.3-11.9 39.6-24.9 59.3-11.9c19.6 13.1 24.9 39.6 11.9 59.3-26.2 39.3-79.3 49.9-118.6 23.7s-49.9-79.3-23.8-118.5z"/>'),
    'KW': ('科威特', 'Kuwait', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#6DA544" d="M0 0h513v114H0z"/><path fill="#D80027" d="M0 228h513v114H0z"/><path d="M167 227.6 0 341.3V0l167 113.8z"/>'),
    'KY': ('开曼群岛', 'Cayman Islands', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><g stroke="#fff"><circle fill="#059334" cx="384" cy="96.5" r="29.7"/><path fill="#c8102e" d="M332.1 89H436v44.5H332.1z"/><path fill="#fcea83" d="M332.1 200.3V230h15.6c9.4 9.2 22.2 14.8 36.3 14.8 14.1 0 27-5.7 36.3-14.8H435.9v-29.7H332.1z"/><path fill="#004b9e" d="M332.1 126.1v44.5c0 39.8 51.9 51.9 51.9 51.9s51.9-12.2 51.9-51.9v-44.5H332.1z"/><g fill="#F3F3F3"><path d="M384 149.9c-13 0-13 11.9-26 11.9s-13-11.9-26-11.9v20.8c13 0 13 11.9 26 11.9s13-11.9 26-11.9 13 11.9 26 11.9 13-11.9 26-11.9v-20.8c-13 0-13 11.9-26 11.9s-13-11.9-26-11.9zM384 108.3c-13 0-13 11.9-26 11.9s-13-11.9-26-11.9v20.8c13 0 13 11.9 26 11.9s13-11.9 26-11.9 13 11.9 26 11.9 13-11.9 26-11.9v-20.8c-13 0-13 11.9-26 11.9s-13-11.9-26-11.9z"/></g></g><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'KZ': ('哈萨克斯坦', 'Kazakhstan', '0 0 513 342', '<path fill="#36B6CC" d="M0 0h513v342H0V0z"/><circle fill="#FFD400" cx="256.5" cy="170.9" r="68.4"/><path fill="#FFD400" d="m256.5 251.5-27.9 41.7-7.1-49.7-43.2 25.5 15.2-47.8-50 4.2 34.4-36.5-46.9-18 46.8-18-34.4-36.5 50 4.2-15.2-47.8 43.2 25.4 7.1-49.7 27.9 41.7 27.9-41.7 7.1 49.7 43.2-25.4-15.2 47.8 50-4.2-34.3 36.6 46.8 17.9-46.8 18 34.4 36.5-50-4.2 15.2 47.8-43.2-25.4-7.1 49.7c0-.1-27.9-41.8-27.9-41.8zm0-.8c44.1 0 79.9-35.8 79.9-79.9S300.6 91 256.5 91s-79.9 35.8-79.9 79.9 35.8 79.8 79.9 79.8zM22.8 28.3c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H28.5c-3.1 0-5.7-2.5-5.7-5.6V28.3zm0 45.7c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H28.5c-3.1 0-5.7-2.5-5.7-5.6V74zm0 45.6c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H28.5c-3.1 0-5.7-2.5-5.7-5.6v-11.4zm0 45.6c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H28.5c-3.1 0-5.7-2.5-5.7-5.6v-11.4zm0 45.7c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H28.5c-3.1 0-5.7-2.5-5.7-5.6v-11.4zm0 45.6c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H28.5c-3.1 0-5.7-2.5-5.7-5.6v-11.4zm0 45.6c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H28.5c-3.1 0-5.7-2.5-5.7-5.6v-11.4zm22.8-22.8c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H51.3c-3.1 0-5.7-2.5-5.7-5.6v-11.4zm0-45.6c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7V245c.1 3.1-2.4 5.7-5.6 5.7H51.3c-3.1 0-5.7-2.5-5.7-5.6v-11.4zm0-45.7c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H51.3c-3.1 0-5.7-2.5-5.7-5.6V188zm0-45.6c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H51.3c-3.1 0-5.7-2.5-5.7-5.6v-11.4zm0-45.6c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H51.3c-3.1 0-5.7-2.5-5.7-5.6V96.8zm0-45.6c0-3.2 2.4-5.7 5.7-5.7h11.3c3.2 0 5.7 2.4 5.7 5.7v11.3c.1 3.1-2.4 5.7-5.6 5.7H51.3c-3.1 0-5.7-2.5-5.7-5.6V51.2z"/>'),
    'LA': ('老挝', 'Laos', '0 0 513 342', '<path fill="#0052B4" d="M0 0h513v342H0z"/><g fill="#D80027"><path d="M0 .1h513v90.7H0zM0 251.3h513V342H0z"/></g><circle fill="#FFF" cx="256.5" cy="171" r="65.9"/>'),
    'LB': ('黎巴嫩', 'Lebanon', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#D80027"><path d="M0 .2h513v90.7H0zM.5 251.3H513V342H.5z"/></g><path fill="#6DA544" d="M290.3 193.5 256 130.7l-34.3 62.8h25.7v17.2h17.2v-17.2z"/><path fill="#14AF5A" d="M241.3 213.1c4.4-4.4 4.4-11.6-.1-16l4.7 4.7c-5.2-4.7-12.2-6.6-19.1-5.3l-23.5 5.9c-6.1 1.5-6.8-.4-1.8-4.2l27.1-20.3c5.1-3.8 4.2-6.9-2.3-6.9h-11c-6.4 0-7-2.3-1.5-5.1l25.3-12.7c5.6-2.8 5.1-5.1-1.5-5.1h-11c-6.4 0-7.4-3.1-2.3-6.9l27.1-20.3c5.6-3.8 12.9-3.8 18.5 0l27.1 20.3c5.1 3.8 4.2 6.9-2.3 6.9h-11c-6.4 0-7 2.3-1.5 5.1l25.3 12.7c5.6 2.8 5.1 5.1-1.5 5.1h-11c-6.4 0-7.4 3.1-2.3 6.9l27.1 20.3c5.1 3.8 4.4 5.7-1.8 4.2l-23.5-5.9c-6.8-1.3-13.9.6-19.1 5.3l4.7-4.7c-4.4 4.4-4.5 11.5-.1 16l6.8 6.8c4.4 4.4 3.1 8-3.3 8h-45.8c-6.2 0-7.7-3.6-3.3-8 .1.1 6.9-6.8 6.9-6.8z"/>'),
    'LC': ('圣卢西亚', 'St. Lucia', '0 0 513 342', '<path fill="#55B2FF" d="M0 0h513v342H0z"/><path fill="#F3F3F3" d="M148.5 298.1h216l-108-254.2z"/><path fill="#333" d="m186 272.7 70.5-160.3L327 272.7z"/><path fill="#FFDA44" d="M148.5 298.1h216l-108-101.7z"/>'),
    'LI': ('列支敦士登', 'Liechtenstein', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><path fill="#0052B4" d="M0 0h513v171H0z"/><path fill="#FFDA44" d="M149.3 98.1c0-14-11.3-25.3-25.3-25.3-6.5 0-12.4 2.4-16.9 6.4V64.4h8.4V47.5h-8.4v-8.4H90.3v8.4h-8.4v16.9h8.4v14.9c-4.5-4-10.4-6.4-16.9-6.4-14 0-25.3 11.3-25.3 25.3 0 7.5 3.3 14.2 8.4 18.8v14.9h84.3V117c5.3-4.7 8.5-11.5 8.5-18.9z"/>'),
    'LK': ('斯里兰卡', 'Sri Lanka', '0 0 513 342', '<path fill="#FFDA44" d="M0 0h513v342H0z"/><path fill="#A2001D" d="M222.6 22.3h267.1v296.8H222.6z"/><path fill="#D80027" d="M22.3 22.3h200.3v296.8H22.3z"/><path fill="#FFDA44" d="M200.3 0h22.3v342h-22.3z"/><path fill="#6DA544" d="M22.3 22.3h89v296.8h-89z"/><path fill="#FF9811" d="M111.3 22.3h89v296.8h-89z"/><path fill="#FFDA44" d="M368.2 156.8c-1.4-2 0-37.9 0-37.9.9-7.4.1-8.4 1-11.4.9-2.9 5.4-11.6 5.4-11.6s-6-2.3-10.3-.6c-4.3 1.7-24.7-7.5-31.2 3.4-4.4 7-23.6 16.2-24.6 14-1-2.2-5.9-5-6.9-2.9s-.7 13.9 0 16c.8 2.6 9.8 2 12.3 3.1 3.7 1.8 12.2 8.2 11.9 10.7-.3 2.5-22.5-6-24.2-4.5-1.4 1.2-1.9 13.2-.4 15 1.8 2.1 23.4 5.6 25 7.5 1.6 1.9-13.1 7.4-12.3 25 .7 14.7 8 17.4 8 17.4s-2.4 3.6-7.8 3.1c-6.2-.6-27.4-17.7-27.4-17.7s-3.5-109 3.6-121.4c4.9-8.5-22.7 10.1-22.7 50.8V151c0 6.6-1.4 22.4 2.6 34 0 0-.4 46.9 1.5 49.6s12.7 2.2 14.8 0 0-30 0-30c7.7.2 18.3 17.5 32.5 16.4 20.6-1.6 28.7-9.9 34.3-5 8.1 7.1 5.5 23.2.4 31.5-2.2 3.5-14.3 4.7-15.7 7.6-1.4 2.9.5 5.4.5 5.4h29.7s1.4-20.5 2.7-26.1c1.3-5.7-.6-10.7 5.9-10.4 23.5 1.1 39.8-15.3 45.5-8 3.2 4.1 5.6 29.9 3.3 33.3-2.2 3.4-13.8 2.8-15.2 6.7-1.4 4 .8 4.4.8 4.4h29.7s-.4-21.2 2.5-27.7 4.9-10.4 9.3-17.2c4.4-6.8 11.3-15.7 11.3-36.2 0-14.2-8.1-22.8-8.1-22.8H417c-14.1.2-47.4 2.3-48.8.3zM232.2 32.3c10.7-10.6 20.2-2.7 22.2 2.1 1.9 4.8 2.1 8.2 2.8 13.6.9 6.9 4.9 14 4.9 14s-7.1-3.8-14.7-4.2c-4.7-.3-9-.6-13.6-2.5-5.7-2.3-11.7-12.9-1.6-23zM480.6 32.2c10.7 10.6 2.8 20.2-2 22.2s-8.2 2.1-13.6 2.8c-6.9.9-14 5-14 5s3.7-7.1 4.2-14.7c.3-4.7.6-9.1 2.4-13.6 2.2-5.7 12.8-11.8 23-1.7zM480.7 309.1c-10.7 10.6-20.2 2.6-22.2-2.2-1.9-4.8-2.1-8.2-2.7-13.6-.8-6.9-4.9-14.1-4.9-14.1s7 3.8 14.7 4.3c4.7.3 9 .6 13.6 2.5 5.7 2.4 11.7 13.1 1.5 23.1zM232.5 309c-10.6-10.7-2.7-20.2 2.1-22.2 4.8-1.9 8.2-2.1 13.6-2.8 6.9-.9 14-4.9 14-4.9s-3.8 7.1-4.2 14.7c-.3 4.7-.6 9-2.5 13.6-2.3 5.7-12.9 11.8-23 1.6z"/><path fill="none" stroke="#FFDA44" stroke-width="6" stroke-miterlimit="10" d="M446.9 162.4s7.5-2.6 8.4-16.1c.6-8.6-19.8-16-39-11.5-19.7 4.6-34-3.1-34-14.6 0-22.9 29.7-16.2 38.9-11.3 9.1 4.9 29.7 23.5 35.1 9.4"/>'),
    'LR': ('利比里亚', 'Liberia', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#bf0a30"><path d="M0 0h513v31.1H0zM0 62.2h513v31.1H0zM0 124.5h513v31.1H0zM0 186.8h513v31.1H0zM0 249.3h513v31.1H0zM0 310.9h513V342H0z"/></g><path fill="#002868" d="M0 0h155.6v155.6H0z"/><path fill="#FFF" d="m77.8 30.2 10.7 32.9h34.6l-28 20.4 10.7 32.9-28-20.3-28 20.3 10.7-32.9-28-20.4h34.6z"/>'),
    'LS': ('莱索托', 'Lesotho', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#0052B4" d="M0 0h513v114H0z"/><path fill="#6DA544" d="M0 227.6h513v114H0z"/><path d="m245.2 171 7.7-23.1c2-5.9 5.1-6 7.1 0l7.7 23.1 19.4 29.1c1.7 2.6 1.3 6.3-1.2 8 0 0-6.9 8-29.5 8s-29.5-8-29.5-8c-2.4-2-2.9-5.4-1.2-8l19.5-29.1z"/><path d="M256.5 171c-12.5 0-22.6-10.1-22.6-22.6 0-12.5 10.1-22.6 22.6-22.6s22.6 10.1 22.6 22.6c0 12.5-10.2 22.6-22.6 22.6zm0 0c6.2 0 11.3-16.3 11.3-22.6 0-6.2-5.1-11.3-11.3-11.3-6.2 0-11.3 5.1-11.3 11.3 0 6.3 5 22.6 11.3 22.6z"/>'),
    'LT': ('立陶宛', 'Lithuania', '0 0 513 342', '<path fill="#6DA544" d="M0 0h513v342H0z"/><path fill="#FFDA44" d="M0 0h513v114H0z"/><path fill="#D80027" d="M0 228h513v114H0z"/>'),
    'LU': ('卢森堡', 'Luxembourg', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 0h513v114H0z"/><path fill="#338AF3" d="M0 228h513v114H0z"/>'),
    'LV': ('拉脱维亚', 'Latvia', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#A2001D"><path d="M0 0h513v127.6H0zM0 214.4h513V342H0z"/></g>'),
    'LY': ('利比亚', 'Libya', '0 0 513 342', '<path d="M0 0h513v342H0z"/><path fill="#D80027" d="M0 0h513v114H0z"/><path fill="#496E2D" d="M0 228h513v114H0z"/><g fill="#FFF"><path d="m281.4 150.7 9 12.3 14.5-4.7-9 12.4 9 12.3-14.5-4.7-9 12.3v-15.2l-14.5-4.7 14.5-4.7z"/><path d="M257 201.5c-17 0-30.9-13.8-30.9-30.9s13.8-30.9 30.9-30.9c5.3 0 10.3 1.3 14.7 3.7-6.9-6.7-16.2-10.8-26.6-10.8-21 0-38 17-38 38s17 38 38 38c10.3 0 19.7-4.1 26.6-10.8-4.4 2.4-9.4 3.7-14.7 3.7z"/></g>'),
    'MA': ('摩洛哥', 'Morocco', '0 0 513 342', '<path fill="#d12a46" d="M0 .3V342h513V.3z"/><path fill="#316525" d="M359.8 148.9h-73.3l-22.7-69.7-22.7 69.7h-73.3l59.3 43.1-22.7 69.7 59.3-43.1 59.3 43.1-22.5-69.7 59.3-43.1zm-116.1 37.7 7.7-23.6h24.8l7.7 23.6-20.1 14.6-20.1-14.6zm27.9-37.7H256l7.8-24 7.8 24zm24.3 29-4.8-14.9h25.3l-20.5 14.9zM236.6 163l-4.8 14.9-20.5-14.9h25.3zm-5.3 61.8 7.8-24 12.6 9.2-20.4 14.8zm44.5-14.9 12.6-9.2 7.8 24-20.4-14.8z"/>'),
    'MC': ('摩纳哥', 'Monaco', '0 0 513 342', '<path fill="#FFF" d="M0 171h513v171H0z"/><path fill="#ce1126" d="M0 0h513v171H0z"/>'),
    'MD': ('摩尔多瓦', 'Moldova', '0 0 513 342', '<path fill="#FFDA44" d="M0 0h513v342H0z"/><path fill="#D80027" d="M342 0h171v342H342z"/><path fill="#0052B4" d="M0 0h171v342H0z"/><path fill="#AF7F59" stroke="#231F20" stroke-width="3" stroke-miterlimit="10" d="m240.4 105.7 9.7 11.6-7.5 17.4-26.1-24.3-12.7 13.2v106.1l24.6-36 20.6 12.4-18 27.8 25.2 15.8 26.5-15.8-19.7-27.8 22.3-12.4 23.9 33.8v-106l-12.4-12-26.8 24.7-6.5-16.5 3.5-12.3-11.7-7.5z"/>'),
    'ME': ('黑山', 'Montenegro', '0 0 513 342', '<path fill="#ffc000" d="M0 0h513v342H0z"/><path fill="#e30000" d="M20 20h473v302H20z"/><path fill="#ffc000" d="M248.5 112.9c4.4 4.4 11.6 4.4 16 0l-4.7 4.7 22.7-22.7c4.9-4.5 12.1-5.6 18.2-2.8l2.1 1c5.7 2.9 6.7 8.7 2.3 13.1l4.7-4.7-22.8 22.8c-4.5 4.9-5.6 12.1-2.8 18.2l1 2.1c2.9 5.7 5.1 15.4 5.1 21.6v-11.3c0 6.2 4.4 9.1 10.2 6.2l2.1-1c5.7-2.9 6.7-8.7 2.3-13.1l4.7 4.7c-4.4-4.4-4.4-11.6 0-16l-4.7 4.7c5.2-5.5 9.6-11.6 13.1-18.2l1-2.1c2.9-5.7 6.3-15.1 7.9-21.2l5.8-23.3c1.5-6 5.9-6.8 9.6-1.8l20.2 26.9c3.8 5.1 6.9 14 6.9 20.6v22.4c0 6.3-2.2 15.8-5.1 21.7l-1 2.1c-3.5 6.6-7.9 12.7-13.1 18.2l-6.8 6.8c-5.4 5.2-11.5 9.6-18.2 13.1l-2.1 1c-5.7 2.9-15.5 5.1-21.6 5.1-6.2 0-6.9 2.2-1.1 5.1l2.1 1c5.7 2.9 13.8 8.7 18.2 13.1l-4.7-4.7c4.4 4.4 11.6 4.4 16 0l-4.7 4.7c4.4-4.4 11.6-4.4 16 0L339 226c4.6 4.9 5.7 12.1 2.9 18.2l-1 2.1c-2.9 5.7-10.4 10.2-16.4 10.2-7.5-.3-14.8-2-21.6-5.1l-2.1-1c-6.5-3.6-11.8-8.9-15.4-15.4l-1-2.1c-2.9-5.7-8.7-6.7-13.1-2.3l4.7-4.7c-4.4 4.7-5.2 11.8-1.8 17.3l10.3 15.4c3.4 5.1 2 12.1-3.1 15.5L266 284.4c-5.7 3.4-12.8 3.4-18.6 0L232 274.1c-5.1-3.4-6.5-10.3-3.1-15.5l10.3-15.4c3.4-5.5 2.6-12.6-1.8-17.3l4.7 4.7c-4.4-4.4-10.2-3.6-13.1 2.3l-1 2.1c-2.9 5.7-9.5 12.4-15.4 15.4l-2.1 1c-5.7 2.9-15.5 5.1-21.6 5.1-6.9-.3-13.1-4.2-16.4-10.2l-1-2.1c-2.8-6.1-1.6-13.3 2.9-18.2l-4.7 4.7c4.4-4.4 11.6-4.4 16 0L181 226c4.4 4.4 11.6 4.4 16 0l-4.7 4.7c5.5-5.2 11.6-9.6 18.2-13.1l2.1-1c5.7-2.9 5-5.1-1.1-5.1-7.5-.3-14.8-2-21.6-5.1l-2.1-1c-6.6-3.5-12.7-7.9-18.2-13.1l-6.8-6.8c-5.2-5.4-9.6-11.5-13.1-18.2l-1-2.1c-3.1-6.8-4.9-14.2-5.1-21.7V121c0-6.3 3.1-15.6 6.9-20.6l20.2-26.9c3.8-5.1 8.1-4.3 9.6 1.8l5.8 23.3c2 7.3 4.6 14.4 7.9 21.2l1 2.1c2.9 5.7 8.7 13.8 13.1 18.2l-4.7-4.7c4.4 4.4 4.4 11.6 0 16l4.7-4.7c-4.4 4.4-3.6 10.2 2.3 13.1l2.1 1c5.7 2.9 10.2 0 10.2-6.2v11.3c0-6.2 2.2-15.7 5.1-21.6l1-2.1c2.8-6.1 1.7-13.2-2.8-18.2l-22.7-22.7 4.7 4.7c-4.4-4.4-3.6-10.2 2.3-13.1l2.1-1c6.1-2.8 13.2-1.7 18.2 2.8l22.7 22.7-4.8-4.5zm-18-40.7c-4.4-4.4-3.2-9.5 2.8-11.5l12.4-4.2c3-1 6.9-7.5 10.8-7.5 3.9 0 7.8 6.5 10.8 7.5l12.4 4.2c6 2 7.2 7.1 2.8 11.5l-6.8 6.8c-5.3 4.7-12.1 7.5-19.2 7.9-6.2 0-14.8-3.5-19.2-7.9l-6.8-6.8z"/><path fill="#0371ba" d="M275 201.3h-37c-4.9 0-8.8-3.9-8.8-8.8v-34.2c0-4.9 3.9-8.8 8.8-8.8h37c4.9 0 8.8 3.9 8.8 8.8v34.2c0 4.8-3.9 8.8-8.8 8.8z"/><path fill="#39B54A" d="m230.8 212.8 24.4 17.9c.8.6 1.8.6 2.6 0l24.4-17.9c2.1-1.6 1.2-5.4-1.3-5.4h-48.8c-2.5 0-3.4 3.9-1.3 5.4z"/><path fill="#ffc000" d="M262.8 186.5h-12.5c-3.3 0-5.9-2.6-5.9-5.9V170c0-3.3 2.6-5.9 5.9-5.9h12.5c3.3 0 5.9 2.6 5.9 5.9v10.6c-.1 3.3-2.7 5.9-5.9 5.9z"/>'),
    'MF': ('法属圣马丁', 'St. Martin', '0 0 108 72', '<path d="M0 0h108v72H0z" fill="#003787"/><path d="M0 0h108L60 48v24H48V48z" fill="#fff"/><circle cx="54" cy="30" r="8" fill="#f9d90f"/><path d="M44 30h20L54 48z" fill="#fff"/><path d="M54 48 38 33h32z" fill="#cf142b"/>'),
    'MG': ('马达加斯加', 'Madagascar', '0 0 513 342', '<path fill="#f9423a" d="M0 0h513v171H0z"/><path fill="#00843d" d="M0 171h513v171H0z"/><path fill="#FFF" d="M0 0h171v342H0z"/>'),
    'MH': ('马绍尔群岛', 'Marshall Islands', '0 0 513 342', '<path fill="#1E509C" d="M0 0h513v342H0z"/><path fill="#FFF" d="M513 176.1V81.3L0 342l513-165.9z"/><path fill="#F18D36" d="M513 0v81.3L0 342 513 0z"/><path fill="#FFF" d="m126.7 99.3-7.8-54.1-7.7 54.1-20.8-23.7 10.7 31.6-31.5-10.7 23.6 20.8-54.1 7.7 54.1 7.7-23.6 20.8 31.5-10.7-10.7 31.6 20.8-23.7 7.7 54.1 7.8-54.1 20.7 23.7-10.6-31.6 31.5 10.7-23.6-20.8 54-7.7-54-7.7 23.6-20.8-31.5 10.7 10.6-31.6z"/>'),
    'MK': ('北马其顿', 'North Macedonia', '0 0 513 342', '<path fill="#FFDA44" d="M0 0h513v342H0z"/><g fill="#D80027"><path d="M384.6 342 256.5 167.3 283.4 342zM133.8 0l122.7 167.3L230.8 0zM229.6 342l26.9-174.7L128.4 342zM0 0v127.8l256.5 39.5L28.4 0zM0 342h18.2l238.3-174.7L0 206.7zM256.5 167.3 513 127.8V0h-28.4zM282.2 0l-25.7 167.3L379.2 0z"/><path d="M513 342V206.7l-256.5-39.4L494.8 342z"/><circle cx="256.5" cy="171" r="59.5"/></g><circle fill="#FFDA44" cx="256.5" cy="171" r="44.5"/>'),
    'ML': ('马里', 'Mali', '0 0 513 342', '<path fill="#14b53a" d="M0 0h171v342H0z"/><path fill="#fcd116" d="M171 0h171v342H171z"/><path fill="#ce1126" d="M342 0h171v342H342z"/>'),
    'MM': ('缅甸', 'Myanmar (Burma)', '0 0 513 342', '<path fill="#fecb00" d="M0 0h513v114H0z"/><path fill="#34b233" d="M0 114h513v114H0z"/><path fill="#ea2839" d="M0 228h513v114H0z"/><path fill="#FFF" d="M384.8 142.2h-98L256.5 49l-30.3 93.2h-98l79.3 57.6-30.3 93.2 79.3-56.9 79.3 56.9-30.3-93.2 79.3-57.6z"/>'),
    'MN': ('蒙古', 'Mongolia', '0 0 513 342', '<path fill="#0066b2" d="M0 0h513v342H0z"/><g fill="#da2031"><path d="M342 0h171v342H342zM0 0h171v342H0z"/></g><g fill="#ffd300"><path d="M108.3 166.3h14.8v74.2h-14.8zM48.9 166.3h14.8v74.2H48.9z"/><circle cx="86" cy="203.4" r="14.8"/><path d="M71.2 225.7h29.7v14.8H71.2zM71.2 166.3h29.7v14.8H71.2z"/><circle cx="86" cy="144" r="14.8"/><path d="M76.3 123.9h19.5L86 108.3z"/></g>'),
    'MO': ('澳门', 'Macao', '0 0 513 342', '<path fill="#0F7562" d="M0 0h513v342H0z"/><g fill="#FFDA44"><path d="M286.2 168.5c-4.2 0-8.2.8-11.9 2.2 2-4.5 3.4-9.5 3.4-14.9 0-21.2-21.2-37.1-21.2-37.1s-21.2 15.9-21.2 37.1c0 5.4 1.4 10.4 3.4 14.9-3.7-1.3-7.7-2.2-11.9-2.2-25.6 0-37.1 11.2-37.1 11.2s15.9 31.2 37.1 31.2c12.4 0 23-7.3 29.7-13.3 6.6 6 17.3 13.3 29.7 13.3 21.2 0 37.1-31.2 37.1-31.2s-10.8-11.2-37.1-11.2zM256.5 71.7l4.4 13.5h14.2l-11.5 8.3L268 107l-11.5-8.3L245 107l4.4-13.5-11.5-8.3h14.2zM202.6 95.3l8.4 7.6 9.9-5.7-4.7 10.4 8.5 7.6-11.3-1.2-4.6 10.3-2.4-11.1-11.3-1.1 9.9-5.7zM163.2 134.8l11.1 2.3 5.6-9.8 1.2 11.3 11.1 2.3-10.4 4.6 1.2 11.3-7.6-8.4-10.3 4.6 5.6-9.8zM310.4 95.3l-8.4 7.6-9.9-5.7 4.7 10.4-8.5 7.6 11.3-1.2 4.6 10.3 2.4-11.1 11.3-1.1-9.9-5.7zM349.8 134.8l-11.1 2.3-5.6-9.8-1.2 11.3-11.1 2.3 10.4 4.6-1.2 11.3 7.6-8.4 10.3 4.6-5.6-9.8z"/></g><g fill="#FFF"><path d="M256.5 270.3c16.8 0 32.4-5.6 44.8-15.1h-89.6c12.4 9.4 28 15.1 44.8 15.1zM188.5 225.7c2.4 5.4 5.3 10.4 8.9 15.1H238c13.9 0 18.5-7 18.5-7s5.3 7 18.6 7h40.6c3.5-4.6 6.5-9.7 8.9-15.1h-49.5c-15.5 0-18.6-10-18.6-10s-5.3 10-18.5 10h-49.5z"/></g>'),
    'MP': ('北马里亚纳群岛', 'Northern Mariana Islands', '0 0 750 500', '<path fill="#0071BC" d="M0 0h750v500H0V0z"/><g fill="#FFF" stroke="#000" stroke-width="1.9"><circle cx="375" cy="245" r="225" fill="#fff"/><circle cx="375" cy="245" r="165" fill="#0071BC"/></g><g stroke="#000"><path fill="#8C8A8C" stroke-width="1.9" d="M444.7 450c.7 11-7.8 20-18.8 20H323.6c-11 0-19.5-9-19-20l16.7-325c.6-11 10-20 21-20h61.4c11 0 20.5 9 21.2 20l19.8 325z"/><path fill="#FFF" stroke-width="2" stroke-linejoin="round" d="m373 114 30 93h97l-78 56 29 92-78-56-78 57 30-93-79-57h97l30-92z"/></g>'),
    'MQ': ('马提尼克', 'Martinique', '0 0 900 600', '<path fill="#231f1e" d="M0 0h900v600H0z"/><path fill="#00a650" d="M0 0h900v300H0z"/><path fill="#ef1923" d="m0 0 450 300L0 600z"/>'),
    'MR': ('毛里塔尼亚', 'Mauritania', '0 0 513 342', '<path fill="#00a95c" d="M0 0h513v342H0z"/><path fill="#d01c1f" d="M0 0h513v46H0zM0 296h513v46H0z"/><path fill="gold" d="M256 213.9c-46 0-84.3-32.3-93.8-75.4-1.4 6.6-2.2 13.5-2.2 20.6 0 53 43 96 96 96s96-43 96-96c0-7.1-.8-13.9-2.2-20.6-9.5 43.1-47.8 75.4-93.8 75.4z"/><path fill="gold" d="m256 87 8.9 27.5h29l-23.4 17 8.9 27.5-23.4-17-23.4 17 8.9-27.5-23.4-17h29z"/>'),
    'MS': ('蒙特塞拉特', 'Montserrat', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><path fill="#00A2B8" stroke="#FFF" stroke-width="3" d="M318.2 106.7v106.5c0 51.9 67.8 67.8 67.8 67.8s67.8-15.9 67.8-67.8V106.7H318.2z"/><path fill="#A35023" d="M319.7 212.7c0 50.8 66.3 66.3 66.3 66.3s66.3-15.6 66.3-66.3H319.7z"/><path fill="#510" d="M415.1 155.1h-19.4v-19.4h-19.4v19.4H357v19.4h19.3v58.1h19.4v-58.1h19.4z"/><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'MT': ('马耳他', 'Malta', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#cf142b" d="M256 0h256.5v342H256z"/><path stroke="#cf142b" stroke-width="10" d="M101.2 68.2V33H66v35.2H30.8v35.2H66v35.2h35.2v-35.2h35.2V68.2z"/><path fill="#fff" stroke="#acacac" stroke-width="5" d="M101.2 68.2V33H66v35.2H30.8v35.2H66v35.2h35.2v-35.2h35.2V68.2z"/><circle cx="85" cy="85" r="26" fill="none" stroke="#acacac" stroke-width="5"/><circle cx="85" cy="85" r="18" fill="#dedede" stroke="#acacac" stroke-width="5"/>'),
    'MU': ('毛里求斯', 'Mauritius', '0 0 513 342', '<path fill="#d01c1f" d="M0 0h513v85.5H0z"/><path fill="#2d3359" d="M0 85.5h513V171H0z"/><path fill="#f7b718" d="M0 171h513v85.5H0z"/><path fill="#008658" d="M0 256.5h513V342H0z"/>'),
    'MV': ('马尔代夫', 'Maldives', '0 0 720 480', '<path fill="#007E3A" stroke="#D21034" stroke-width="120" d="M60 60h600v360H60z"/><circle fill="#FFF" cx="390" cy="240" r="80"/><circle fill="#007E3A" cx="420" cy="240" r="80"/>'),
    'MW': ('马拉维', 'Malawi', '0 0 513 342', '<path d="M0 0h513v114H0z"/><path fill="#ce1126" d="M0 114h513v114H0z"/><path fill="#339e35" d="M0 228h513v114H0z"/><circle fill="#ce1126" cx="256.5" cy="125" r="95"/><path d="M0 100h513v14H0z"/>'),
    'MX': ('墨西哥', 'Mexico', '0 0 513 342', '<path fill="#dc2339" d="M342 0H0v341.3h513V0z"/><path fill="#11865d" d="M0 0h171v342H0z"/><path fill="#FFF" d="M171 0h171v342H171z"/><path fill="#8C9157" d="M195.8 171.2c0 21.6 11.5 41.7 30.3 52.5 5.8 3.4 13.2 1.4 16.6-4.4 3.4-5.8 1.4-13.2-4.4-16.6-11.3-6.5-18.2-18.5-18.2-31.5 0-6.7-5.4-12.1-12.1-12.1-6.7 0-12.2 5.4-12.2 12.1zm93.4 51.1c17.5-11.1 28-30.4 28-51.1 0-6.7-5.4-12.1-12.1-12.1s-12.1 5.4-12.1 12.1c0 12.4-6.3 24-16.8 30.7-5.7 3.5-7.5 10.9-4.1 16.7s10.9 7.5 16.7 4.1c0-.2.2-.3.4-.4z"/><ellipse fill="#C59262" cx="256.5" cy="159.1" rx="24.3" ry="36.4"/>'),
    'MY': ('马来西亚', 'Malaysia', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#c00"><path d="M0 0h513v24.4H0zM0 48.9h513v24.4H0zM0 97.7h513v24.4H0zM0 146.6h513V171H0zM0 195.4h513v24.4H0zM0 244.3h513v24.4H0zM0 293.1h513v24.4H0z"/></g><path fill="#006" d="M0 0h256.5v195.4H0z"/><path d="M153.3 42.1C122.6 30.7 88.5 46.3 77.1 77s4.2 64.8 34.9 76.2c13.3 5 28 5 41.4 0-30.7 24.5-75.4 19.6-100-11.1s-19.6-75.4 11.1-100c26-20.7 62.9-20.7 88.8 0zm26.7 75-20.6 23.3 5.4-30.6-31-1.6 27.3-14.9L143 68l28.6 12 8.4-29.9 8.4 29.9L217 68l-18 25.4 27.3 14.9-31 1.6 5.4 30.6-20.7-23.4z" fill="#fc0"/>'),
    'MZ': ('莫桑比克', 'Mozambique', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#006d66" d="M0 0h513v104H0z"/><path d="M0 119h513v104H0z"/><path fill="#f4d900" d="M0 238h513v104H0z"/><path fill="#cb0f31" d="M256 171 0 342V0z"/><path fill="#f4d900" d="m83.5 109.8 15.1 46.5h48.9L107.9 185l15.1 46.5-39.5-28.7-39.6 28.7L59 185l-39.5-28.7h48.9z"/>'),
    'NA': ('纳米比亚', 'Namibia', '0 0 513 342', '<path fill="#009a44" d="M0 0h513v342H0z"/><path fill="#002f6c" d="M0 342V0h513"/><path fill="#FFF" d="M513 67V0H412.5L0 275v67h100.5z"/><path fill="#c8102e" d="M513 0v40.2L60.3 342H0v-40.2L452.7 0z"/><path fill="#ffcd00" d="m188.1 104.1-22.8 10.7 12.2 22.1-24.8-4.8-3.1 25-17.3-18.4-17.2 18.4-3.1-25-24.8 4.8 12.2-22.1-22.8-10.7 22.8-10.7-12.2-22.1L112 76l3.1-25 17.2 18.4L149.6 51l3.1 25 24.8-4.7-12.2 22.1z"/>'),
    'NC': ('新喀里多尼亚', 'New Caledonia', '0 0 513 342', '<path fill="#009543" d="M0 234.8h513V342H0V234.8z"/><path fill="#ED4135" d="M0 105.8h513v129.3H0V105.8z"/><path fill="#0035AD" d="M0 0h513v106.8H0V0z"/><circle fill="#FAE600" stroke="#000" stroke-width="5.3" cx="192.4" cy="171" r="126.1"/><path d="m246.8 284.1-25.5 9.6-28.9 3.4-30.3-1.9-28.8-12.4s22.9-23.5 32.6-26.9c6.9-2.4 18-3 18-3V97.8l-.2-52.9h13.5l-.4 54.1v153.7s12.3 1 17.7 3.3c9 3.8 32.3 28.1 32.3 28.1z"/><path d="m168.3 80.8 39.5-19.7 5.1 10.3-39.5 19.7-5.1-10.3z"/><ellipse cx="190.6" cy="224.8" rx="13.5" ry="21.2"/><circle cx="190.3" cy="114.9" r="16.8"/><ellipse cx="191.1" cy="169.2" rx="16" ry="9.7"/><path d="M171.4 146.7h37.7v8h-37.7zM171.4 182.7h37.7v8h-37.7z"/><g fill="none" stroke="#000" stroke-width="10" stroke-miterlimit="10"><path d="M163.4 112.2s.8 26.8 27.3 26.8 26.5-26.8 26.5-26.8"/><path d="M163.4 224.8s1.9-26.6 27.3-26.6 26.5 26.6 26.5 26.6"/></g>'),
    'NE': ('尼日尔', 'Niger', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#e05206" d="M0 0h513v114H0z"/><path fill="#0db02b" d="M0 228h513v114H0z"/><circle fill="#e05206" cx="256.5" cy="171" r="32"/>'),
    'NF': ('诺福克岛', 'Norfolk Island', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#007934"><path d="M0 0h171v342H0zM342 0h171v342H342zM304 227 256 75l-48 152h41v40h14v-40z"/></g>'),
    'NG': ('尼日利亚', 'Nigeria', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#008751"><path d="M0 0h171v342H0zM342 0h171v342H342z"/></g>'),
    'NI': ('尼加拉瓜', 'Nicaragua', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#0067c6"><path d="M0 0h513v114H0zM0 228h513v114H0z"/></g><circle fill="none" stroke="#FFDA44" stroke-width="5" cx="256.5" cy="171" r="50"/><path fill="#0a47a5" d="M285.7 176.7h-58.4l-9.8 16.9h78z"/><path fill="#6fd8f3" d="m256.5 126.1-29.2 50.6h58.4z"/><path fill="#97c924" d="M221.7 186.4h69.6l-8-13.9h-53.6z"/><circle fill="red" cx="256.5" cy="161" r="5"/>'),
    'NL': ('荷兰', 'Netherlands', '0 0 513 342', '<path fill="#FFF" d="M0 114h513v114H0z"/><path fill="#cd1f2a" d="M0 0h513v114H0z"/><path fill="#1d4185" d="M0 228h513v114H0z"/>'),
    'NO': ('挪威', 'Norway', '0 0 513 342', '<path fill="#ba0c2f" d="M0 0h513v342H0z"/><path fill="#FFF" d="M513 211H202.6v131h-79.9V211H0v-80h122.7V0h79.9v131H513v61.4z"/><path fill="#00205b" d="M513 149.6v42.8H184V342h-42.7V192.4H0v-42.8h141.3V0H184v149.6z"/>'),
    'NP': ('尼泊尔', 'Nepal', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#0052B4" d="M0 342V-.2L281.1 175H87.8l184 167z"/><path fill="#D80027" d="M243.4 164.8 9.2 19.3v313.5h235.2l-184.1-168z"/><path fill="#FFF" d="m62.4 204.1 7.9 16.2 14.9-10.1-1.3 18 18-1.3-10.1 14.9 16.2 7.9-16.2 7.8 10.1 15-18-1.3 1.3 17.9L70.3 279l-7.9 16.2-7.8-16.2-14.9 10.1 1.3-17.9-18 1.3 10.1-15-16.2-7.8 16.2-7.9L23 226.9l18 1.3-1.3-18 14.9 10.1zM57.1 100.4l5.3 7.7 5.4-7.7 2 9.1 7.9-5-1.7 9.2 9.3-1.7-5.1 7.9 9.2 2-7.8 5.4 7.8 5.3-9.2 2 5.1 7.9-9.3-1.7 1.7 9.3-7.9-5.1-2 9.2-5.4-7.7-5.3 7.7-2-9.2-7.9 5.1 1.7-9.3-9.3 1.7 5.1-7.9-9.2-2 7.7-5.3-7.7-5.4 9.2-2-5.1-7.9 9.3 1.7-1.7-9.2 7.9 5z"/><path fill="#FFF" d="M18.5 108.7s4.8 27.7 44 27.7 44-27.7 44-27.7c0 9.4-6 46.5-44 46.5s-44-38.2-44-46.5z"/>'),
    'NR': ('瑙鲁', 'Nauru', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><path fill="#ffc72c" d="M0 155h513v32H0z"/><path fill="#FFF" d="m164.2 189 7.9 27.7 20.7-20-7 27.9 28-7-20.1 20.7 27.8 7.9-27.8 7.9 20.1 20.7-28-7 7 28-20.7-20.1-7.9 27.8-7.9-27.8-20.7 20.1 7-28-27.9 7 20-20.7-27.7-7.9 27.7-7.9-20-20.7 27.9 7-7-27.9 20.7 20z"/>'),
    'NU': ('纽埃', 'Niue', '0 0 513 342', '<path fill="#fedd00" d="M0 0h513v342H0z"/><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g><circle fill="#012169" cx="126.8" cy="85.7" r="29.9"/><g fill="#fedd00"><path d="m128.3 128.6 3.5 10.9h11.5l-9.3 6.7 3.5 10.9-9.2-6.7-9.3 6.7 3.5-10.9-9.2-6.7h11.4zM128.2 13.2l3.6 10.9h11.4l-9.2 6.7 3.5 10.9-9.3-6.7-9.2 6.7 3.5-10.9-9.3-6.7h11.5zM204.6 71.3l3.5 10.9h11.5l-9.3 6.7 3.5 10.9-9.2-6.7-9.3 6.7 3.5-10.9-9.2-6.7H201zM52.8 71.4l3.6 10.9h11.4l-9.3 6.8 3.6 10.8-9.3-6.7-9.3 6.7 3.6-10.8-9.3-6.8h11.5zM126.8 55.8l6.7 20.7h21.8l-17.7 12.8 6.8 20.6-17.6-12.7-17.7 12.7 6.8-20.6-17.6-12.8H120z"/></g>'),
    'NZ': ('新西兰', 'New Zealand', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><g fill="#D80027" stroke="#FFF" stroke-width="2" stroke-miterlimit="10"><path d="m448.9 107.7 4.2 13.1h13.8l-11.1 8.1L460 142l-11.1-8.1-11.1 8.1 4.2-13.1-11.1-8.1h13.7zM384.7 253.6l5.1 15.6h16.4l-13.2 9.7 5 15.6-13.3-9.7-13.2 9.7 5-15.6-13.3-9.7h16.5zM384.8 43.4l4.7 14.6h15.3l-12.4 8.9 4.7 14.6-12.3-9-12.4 9 4.7-14.6-12.3-8.9H380zM320.6 129.4l4.7 14.5h15.3l-12.3 9 4.7 14.5-12.4-8.9-12.3 8.9 4.7-14.5-12.4-9h15.3z"/></g><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'OM': ('阿曼', 'Oman', '0 0 513 342', '<path fill="#D80027" d="M0 0h513v342H0z"/><path fill="#FFF" d="M138 0h377v114H138z"/><path fill="#4A7C3A" d="M138 230h377v114H138z"/><g fill="none" stroke="#FFF" stroke-width="10" stroke-miterlimit="2"><path d="M40.3 35.2s37.1 48 50.8 54.5c13.7 6.5 17.1 5.7 17.1 5.7"/><path d="M100 35.2S62.9 80.6 53.3 87.6c-9.6 7-18.7 7.8-18.7 7.8M51.7 65.3h37.9M70.7 35.2v30.1"/></g>'),
    'PA': ('巴拿马', 'Panama', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#da121a" d="M256.5 0H513v171H256.5z"/><path fill="#072357" d="M0 171h256.5v171H0zM128 37.9l11.8 36.4h38.3l-31 22.4 11.9 36.4-31-22.5-31 22.5 11.9-36.4-31-22.4h38.3z"/><path fill="#da121a" d="m384 208.9 11.8 36.4h38.3l-31 22.4 11.9 36.4-31-22.5-31 22.5 11.9-36.4-31-22.4h38.3z"/>'),
    'PE': ('秘鲁', 'Peru', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#D80027"><path d="M0 0h171v342H0zM342 0h171v342H342z"/></g><path fill="#00A854" d="M224.3 119c4.3 7.6-17.1 71.9-6.5 87.8s21.9 22.4 38.2 22.4c16.3 0 30.7-6.8 39.6-24.7s-14.2-76.3-6.8-85.4c7.4-9.1 29.3 8.5 35.5 35.2 6.2 26.7-8.4 60.2-20.7 70-12.3 9.7-20.3 9.7-47.6 9.7s-32.4-1.4-45-10.7c-12.5-9.4-28.9-35.8-22.7-67.3 6.2-31.7 31.7-44.6 36-37z"/><path fill="#D91023" stroke="#E7CA00" stroke-width="2" d="M272.6 218.9H240c-7.5 0-13.6-6.1-13.6-13.6v-45c0-7.5 6.1-13.6 13.6-13.6h32.6c7.5 0 13.6 6.1 13.6 13.6v45c.1 7.5-6 13.6-13.6 13.6z"/><ellipse fill="#E7CA00" cx="256.4" cy="200.9" rx="25" ry="13.2"/><path fill="#FFF" d="M256.4 147.6v35.1h28.9c0-38.3 3.9-35.1-28.9-35.1z"/><path fill="#007EA8" d="M256.4 147.6v35.1h-28.9c0-37.9-3.7-35.1 28.9-35.1z"/><path fill="#947245" d="M270.1 158.1h1.6v21.5h-1.6z"/><circle fill="#D18219" stroke="#FFF" cx="241.8" cy="165.2" r="8.1"/><ellipse fill="none" stroke="#00A854" stroke-width="6" cx="256.4" cy="122.2" rx="20.5" ry="16.5"/><ellipse fill="none" stroke="#E7CA00" stroke-width="3" cx="256.4" cy="122.2" rx="20.5" ry="16.5"/><circle fill="#E7CA00" cx="270.9" cy="163.1" r="8.9"/>'),
    'PF': ('法属波利尼西亚', 'French Polynesia', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#D80027"><path d="M0 0h513v85H0zM0 257h513v85H0z"/></g><path fill="#1481DB" d="M329.5 171c0 40.3-32.7 73-73 73s-73-32.7-73-73"/><path fill="#FFAB50" d="M256.5 98c-40.3 0-73 32.7-73 73h146c0-40.3-32.7-73-73-73z"/><g fill="#FFF"><path d="M181.9 169.3h150.5v4.5H181.9z"/><path d="M222.4 162.9h66.5v10.9h-66.5z"/></g><g fill="#D80027" stroke="#630810" stroke-width="2"><path d="M212.8 131.1H223s-1.6 55.5.1 57.4c11.9 13.5 25.3 0 25.3 0s-2.7 18.9-17.8 18.9-17.8-18.7-17.8-18.7v-57.6zM298.4 131.1h-10.2s1.6 55.5-.1 57.4c-11.9 13.5-25.3 0-25.3 0s2.7 18.9 17.8 18.9c15.1 0 17.8-18.7 17.8-18.7v-57.6zM242.6 156l25.9 6.9v-36.4s-14-3.8-14-16.8 14-9.6 14-9.6-25.9-4.6-25.9 8.1V156z"/></g>'),
    'PG': ('巴布亚新几内亚', 'Papua New Guinea', '0 0 513 342', '<path d="M0 0h513v342H0z"/><path fill="#C8102E" d="M0 0h513v342"/><g fill="#FFF"><path d="m153.7 225 2.7 8.5h9l-7.2 5.2 2.7 8.6-7.2-5.3-7.3 5.3 2.8-8.6-7.3-5.2h9zM128.4 105l5.2 16h16.8l-13.6 9.9 5.2 16-13.6-9.9-13.6 9.9 5.2-16-13.6-9.9h16.8zM128.4 265.3l5.2 16h16.8l-13.6 9.9 5.2 16-13.6-9.9-13.6 9.9 5.2-16-13.6-9.9h16.8zM179.1 169.2l5.2 16h16.8l-13.6 9.9 5.2 16-13.6-9.9-13.6 9.9 5.2-16-13.6-9.9h16.8zM71.8 173.3l5.2 16h16.8l-13.6 9.9 5.2 15.9-13.6-9.8-13.6 9.8 5.2-15.9-13.6-9.9h16.8z"/></g><g fill="#FFCD00"><path d="M288 79.9s33 13.8 30 19.7c-2.9 5.9-17.4-7.1-30-3.5-12.7 3.5-28.6 32.4-28.6 32.4s18.6 2.7 34.2 1.5c15.6-1.2 19.7-7.4 19.7-7.4s.7 15.3 12.7 24.3c18.2 13.6 56.2 22.3 56.2 22.3s.6-6.5-2.7-20.7-8-21.4-8-21.4 55.7 38.3 51.2 59.3-30.1 19.6-30.1 19.6 28.4 12.5 37.4-13.5c12.4-35.6-42.4-65.2-42.4-65.2s6.5 3.1 17.1 4.6 20.3-.3 20.3-.3-13.8-43.6-29.2-52.1c-15.3-8.5-37.1-.9-37.1-.9s9.1-5.9 10-15.9c.9-10-3.5-24.1-3.5-24.1-50.1 21.2-21.2 41.2-33 49.2-2 1.4-9.5-9.9-18.8-8.2-11.5 1.8-25.4.3-25.4.3z"/><path d="M404.7 131.8s15.3 17.7 8.2 35.9c-7.1 18.3-37.7 13.5-37.7 13.5s24.7 13.9 40.6-5.3-2.4-43.6-2.4-43.6l-8.7-.5z"/></g>'),
    'PH': ('菲律宾', 'Philippines', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#0038A8" d="M513 0v171H256.5L0 0z"/><path fill="#CE1126" d="M513 171v171H0l256.5-171z"/><g fill="#FCD116"><path d="m22.1 33.8 8.5 11.9 13.8-4.5-8.6 11.7 8.5 11.8-13.8-4.6-8.6 11.7V57.2L8.2 52.7 22 48.4zM22.1 270.2l8.5 11.8 13.8-4.4-8.6 11.7 8.5 11.8-13.8-4.6-8.6 11.7v-14.6l-13.7-4.5 13.8-4.3zM210.5 152l-8.5 11.8-13.8-4.4 8.6 11.7-8.4 11.8 13.7-4.6 8.6 11.7v-14.6l13.7-4.5-13.8-4.3z"/><circle cx="95" cy="171" r="32"/><path d="m95 171 11.2 56.5-3.4 3.4-3.7 3.5-4.2 4.2-4.2-4.2-3.7-3.5-3.4-3.4L95 171zM95 171l-11.2-56.5 3.4-3.4 3.7-3.5 4.2-4.2 4.2 4.2 3.7 3.5 3.4 3.4L95 171zM95 171l56.5-11.2 3.4 3.4 3.5 3.7 4.2 4.2-4.2 4.2-3.5 3.7-3.4 3.4L95 171zM95 171l-56.5 11.2-3.4-3.4-3.5-3.7-4.2-4.2 4.2-4.2 3.5-3.7 3.4-3.4L95 171zM95 171l32-47.9h4.8l5.1.2h5.9v5.9l.2 5.1v4.8L95 171zM95 171l-32 47.9h-4.8l-5.1-.2h-5.9v-5.9l-.2-5.1v-4.8L95 171zM95 171l47.9 32v4.8l-.2 5.1v5.9h-5.9l-5.1.2h-4.8L95 171zM95 171l-47.9-32v-4.8l.2-5.1v-5.9h5.9l5.1-.2h4.8L95 171z"/></g>'),
    'PK': ('巴基斯坦', 'Pakistan', '0 0 900 600', '<path fill="#FFF" d="M0 0h900v600H0z"/><path fill="#01411C" d="M225 0h675v600H225z"/><path fill="#FFF" d="M562.5 120c99.4 0 180 80.6 180 180s-80.6 180-180 180-180-80.6-180-180 80.6-180 180-180z"/><path fill="#01411C" d="M498.9 135.8c68.1-60.5 172.4-54.4 232.9 13.7s54.4 172.4-13.7 232.9-172.4 54.4-232.9-13.7-54.4-172.4 13.7-232.9z"/><path fill="#FFF" d="m628.1 165.3 75.8 85.3-111.5-24.4L697 180.4l-57.7 98.5-11.2-113.6z"/>'),
    'PL': ('波兰', 'Poland', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#dc143c" d="M0 171h513v171H0z"/>'),
    'PM': ('圣皮埃尔和密克隆群岛', 'St. Pierre & Miquelon', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#00318A" d="M0 0h171v342H0z"/><path fill="#D80027" d="M342 0h171v342H342z"/>'),
    'PN': ('皮特凯恩群岛', 'Pitcairn Islands', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><g stroke="#000"><path fill="#96877d" d="m400.7 134.5-16.7 5.6-16.7-5.6-5.6-13.9 5.6-13.9h33.4l-5.6 13.9z"/><path fill="#006ec7" d="M345 134.5v61.2c0 29.8 39 39 39 39s39-9.1 39-39v-61.2h-78z"/><path fill="#337321" d="M348.6 210.2c9.6 18.4 35.4 24.5 35.4 24.5s25.9-6.1 35.4-24.5l-35.4-59-35.4 59z"/><path fill="#f7e017" d="m423 195.1-39-60.6-39 60.6v.6c0 5.5 1.3 10.3 3.5 14.5l35.4-55.1 35.4 55.1c2.2-4.2 3.5-9 3.5-14.5v-.6z"/></g><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g><path fill="#f7e017" d="M375 189.5h18.3l.1 5.5h-5.8v25.2l12.3-6.1 3 5-18.9 9.7-18.4-9.8 2.9-5.1 12.6 6.3V195H375z"/>'),
    'PR': ('波多黎各', 'Puerto Rico', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#E00"><path d="M0 0h513v68.4H0zM0 136.8h513v68.4H0zM0 273.6h513V342H0z"/></g><path fill="#04F" d="M256.5 171 0 342V0z"/><path fill="#FFF" d="m84 110.1 15.1 46.5H148l-39.6 28.8 15.1 46.5L84 203.1l-39.6 28.8 15.1-46.5L20 156.6h48.9z"/>'),
    'PS': ('巴勒斯坦领土', 'Palestinian Territories', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path d="M0 0h513v114H0z"/><path fill="#007A3D" d="M0 228h513v114H0z"/><path fill="#CE1126" d="M256.5 171 0 342V0z"/>'),
    'PT': ('葡萄牙', 'Portugal', '0 0 513 342', '<path fill="red" d="M0 0h513v342H0z"/><path fill="#060" d="M197 0v342H0V0z"/><circle fill="#FF0" cx="197.1" cy="171" r="64"/><path fill="red" d="M161.1 139v40c0 19.9 16.1 36 36 36s36-16.1 36-36v-40h-72z"/><path fill="#FFF" d="M197.1 191c-6.6 0-12-5.4-12-12v-16h24v16c0 6.6-5.3 12-12 12z"/>'),
    'PW': ('帕劳', 'Palau', '0 0 513 342', '<path fill="#09f" d="M0 0h513v342H0z"/><circle fill="#ff0" cx="220" cy="171" r="74"/>'),
    'PY': ('巴拉圭', 'Paraguay', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#D52B1E" d="M0 0h513v114H0z"/><path fill="#0038A8" d="M0 228h513v114H0z"/><path fill="#009B3A" d="m279.7 148-8.7 8.7c3.7 3.7 6 8.8 6 14.5 0 11.3-9.2 20.5-20.5 20.5s-20.5-9.2-20.5-20.5c0-5.7 2.3-10.8 6-14.5l-8.7-8.7c-5.9 5.9-9.6 14.1-9.6 23.2 0 18.1 14.7 32.8 32.8 32.8s32.8-14.7 32.8-32.8c0-9.1-3.7-17.3-9.6-23.2z"/><path fill="#FEDF00" stroke="#000" d="m256.5 157.2 3.2 9.9h10.5l-8.5 6.2 3.2 9.9-8.4-6.2-8.4 6.2 3.2-9.9-8.5-6.2h10.5z"/><circle fill="none" stroke="#000" stroke-width="2" cx="256.5" cy="171" r="45"/>'),
    'QA': ('卡塔尔', 'Qatar', '0 0 513 342', '<path fill="#8a1538" d="M0 0h513v342H0z"/><path fill="#FFF" d="M0 0v342h150.3l37.7-19.6-37.7-18.9 37.7-19-37.7-18.9 37.7-19-37.7-19 37.7-18.9-37.7-19 37.7-19-37.7-18.9 37.7-19-37.7-18.9 37.7-19-37.7-19L188 57l-37.7-19L188 19.1 150.3 0z"/>'),
    'RE': ('留尼汪', 'Réunion', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#00318A" d="M0 0h171v342H0z"/><path fill="#D80027" d="M342 0h171v342H342z"/>'),
    'RO': ('罗马尼亚', 'Romania', '0 0 513 342', '<path fill="#002b7f" d="M0 0h171v342H0z"/><path fill="#fcd116" d="M171 0h171v342H171z"/><path fill="#ce1126" d="M342 0h171v342H342z"/>'),
    'RS': ('塞尔维亚', 'Serbia', '0 0 513 342', '<path fill="#c6363c" d="M0 0h513v114H0z"/><path fill="#0c4076" d="M0 114h513v114H0z"/><path fill="#FFF" d="M0 228h513v114H0z"/><path fill="#c6363c" d="M120 96.8v85.1c0 48.4 63.3 63.3 63.3 63.3s63.3-14.8 63.3-63.3V96.8H120z"/><g fill="#edb92e"><path d="M146.1 111.6h74.2V82l-14.8 7.4-22.3-22.3L161 89.4 146.1 82zM231.7 193.8l-48.3-48.2-48.2 48.2 15.7 15.7 32.5-32.5 32.5 32.5z"/></g><path fill="#FFF" d="M231.7 148.7h-22.5c1.3-2.2 2-4.7 2-7.4 0-8.2-6.6-14.8-14.8-14.8-5.7 0-10.6 3.2-13.1 7.8-2.5-4.7-7.4-7.8-13.1-7.8-8.2 0-14.8 6.6-14.8 14.8 0 2.7.7 5.2 2 7.4h-22.1c0 8.2 7.1 14.8 15.3 14.8h-.6c0 8.2 6.6 14.8 14.8 14.8 0 7.3 5.2 13.3 12.1 14.6l-11.7 26.4c5.6 2.3 11.7 3.5 18.1 3.5s12.5-1.3 18.1-3.5L189.9 193c6.9-1.3 12.1-7.3 12.1-14.6 8.2 0 14.8-6.6 14.8-14.8h-.5c8.2 0 15.4-6.7 15.4-14.9z"/>'),
    'RU': ('俄罗斯', 'Russia', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v114H0z"/><path fill="#0039a6" d="M0 114h513v114H0z"/><path fill="#d52b1e" d="M0 228h513v114H0z"/>'),
    'RW': ('卢旺达', 'Rwanda', '0 0 513 342', '<path fill="#00A5E0" d="M0 0h513v171H0z"/><path fill="#F9D202" d="M0 171h513v85.5H0z"/><path fill="#1E5F3D" d="M0 256.5h513V342H0z"/><path fill="#F9D202" d="m420.6 36.1 2.3 35.9 11.6-34.1-7 35.3 19.9-29.9-15.8 32.2 27-23.7-23.7 27L467.1 63l-29.9 19.9 35.3-7-34.1 11.6 35.9 2.3-35.9 2.3 34.1 11.6-35.3-7 29.9 19.9-32.2-15.8 23.7 27-27-23.7 15.8 32.2-19.9-29.9 7 35.3-11.6-34.1-2.3 35.9-2.3-35.9-11.6 34.1 7-35.3-19.9 29.9 15.8-32.2-27 23.7 23.7-27-32.2 15.8L404 96.7l-35.3 7 34.1-11.6-35.9-2.3 35.9-2.3-34.1-11.6 35.3 7L374.1 63l32.2 15.8-23.7-27 27 23.7-15.8-32.2 19.9 29.9-7-35.3L418.3 72z"/><circle fill="#F9D202" stroke="#00A5E0" stroke-width="2" cx="420.6" cy="89.8" r="15.9"/>'),
    'SA': ('沙特阿拉伯', 'Saudi Arabia', '0 0 513 342', '<path d="M0 0h513v342H0z" fill="#fff"/><g fill="#00512e"><path d="M0 0v342h513V0zm218 76q1 2-2 5-3 2-1 4 3 4 0 6-2 1-5-1-6-6 0-14 6-4 8 0m-102 2 1 6q0 4-2 4-5 1-5-6l2-4zm39 1 1 2q-1 4-5 4-5 0-6-4c0-4 7-6 10-2m47 2q3 4 2 9c-1 2-22 19-24 19q-3 0-4-4l6-6 6-5v-3c-5-10 7-18 14-10m35-3q3 1 0 7-2 8-6 6c-3-1-3 14 0 19q2 4 7-1c2-3 2-5 2-15 0-12 0-13 2-13q5-2 5 13 1 11 3 13 3 6 6 3 3-2-1-12-3-12 1-16h9q2-2 9 1l6 2 1-2q4-4 6-1l3 17c3 16 3 16 7 24l15 30q1 6-4 5l-8-14-6-12 1 20c1 21 1 23-4 23q-4 2-4-15l-1-27-1-16-9-13c-8-12-8-13-11-13q-6-1-2 6l2 7q0 4 3 2 6-2 6 3-1 4-8 5l-5 2-5 2q-6 0-10-3-2-3-5 1-5 5-12 2-5-1-7-10l-1-3-1 3q-3 7-9 8-7 0-9-11-3-10 2-10 4-1 5 7l2 6q1 0 4-7 6-17 13-12h1c-1-1 2-10 4-11zm-97 10 2 16 1 9h4q5 2 6-1c2-1 2-2-1-11l-3-12 3-1 11 5V82q4-2 6 1l3 23 1 20h2q5 0 5 5 1 6 3 0 3-9 8-2 1 3 2 0 3-7 4-6c5 0 6 7 1 13q-3 3-7 3l-6 1q-5 4-10 0l-2-2v5c0 21-16 42-33 42q-21-1-23-21 0-5 2-6 4-1 6 6 1 12 12 13 14 2 24-15 6-11 1-5-12 18-28 11-7-5-9-17-2-6 1-7 5-3 6 6 1 12 10 12 7 0 13-8 5-8-1-7-11-1-8-12 8-11 17-5l3 2-1-12-4-22q-3 1 0 7c2 6 2 6 0 10l-5 5q-3 3-7 1h-5l-1 16c-1 19-1 20-4 21-4 1-4-2-4-19l1-15-3 1q-3 1-6-2c-2-2-2-2-3-14l-1-12q-2-1-2 10l-1 13q-3 6-8 4c-3-2-4-4-7-15q-4-15 2-14 4-1 5 8l1 5 1-6q0-13 9-12l6 2c2 3 2 4 2 14l1 11 2-1 1-8-2-16q-3-12 2-11 3-1 5 7m163-3q4 10 1 13-4 3-7-7-3-11 2-10zm12-3 3 7q2 6 1 8v16l2 27c2 22 2 21 6 21h3l-1-5-2-23-3-33c-2-16-1-19 3-19 3 0 8 14 6 16v24c5 47 5 48 0 47q-3-2-1 4l2 6q2 1 5-9 7-18 10-16 3 0 7 5 4 7 7 7 4-1 1-33l-1-21-10-12-9-15q0-5 8-1 5 2 6 6l2 6q3 4 1-4 0-10 3-10c4 0 9 10 7 13l-1 8q1 8 4 12l3 3-2-15c-2-16-2-19 1-20q3 0 5 4l4 5h2q6-4 8 9 0 8-4 8-3 0-4-6 1-8-3-5c-1 2-1 3 1 19l2 17 5 7c6 10 12 21 11 22q-2 3-5 2l-5-8-5-8 1 8c0 11 0 11-3 11q-5 3-5-7l-1-16c0-8-1-10-4-15l-4-5v19c1 21 0 25-5 28q-6 5-13-3l-4-5-4 9q-6 14-11 15-9-1-11-16-1-8-5-1c-3 5-12 13-19 17q-8 4-8-2-1-2 6-6c9-5 17-14 17-18l-5-78q2-4 5-1m89 5 4 6q1 1-2 3l-2 2 4 24q4 25 4 35c0 10 0 11-3 17q-7 13-19 14-8 0-7-2-2-4 7-6 15-2 14-23a708 708 0 0 0-8-75c3-2 3-1 8 5m-211 19 1 4q0 3 2 2 5 0 5 4c0 4-9 6-13 2-4-5 0-17 5-12m108 1h2l4-1q4 2 0 7-7 6-11-1v-5q3-2 5 0m55 2q3 4-1 6-2 0-1 5t-1 6q-1 2-10-6-8-7-6-9 3-4 7 0l2 2 2-3q5-3 8-1m-131 13c3 2 6 14 6 17q-1 6 6 1l10-4q5-1 7-4 4-9 10-12 10 0 11 9 0 7-16 13l-2 1 13 1c16 0 16 0 13 9q-2 7-4 7l-10 2q-19 3-17 9 1 2 4 3 6 3 3 7l-7 1q-13-2-21-10l-3-3-2 3q-7 10-19 13-10 2-15-10l-5 2q-18 10-19 8l-2-3c0-2 1-2 15-11l9-6q1-3 5-4c3 1 10-5 12-9q3-6-1-15l-2-8q1-5 6-6c3 0 8 5 8 7q-1 4-4 3v1l1 10c1 9-1 13-10 21l-7 6 2 3q5 9 15-2 10-8 10-23 0-10-6-24v-4q3-4 6 1m17 2q2 3 4 0 11-3 5 5c-4 5-12 5-15-1v-4zm118 5 1 2q1 2-7 8c-8 6-9 7-11 5q-5-4 6-10c8-6 8-6 11-5m-229 3q3 2-10 10-12 8-13 3-5-3 9-10 13-8 14-3m229 10c3 2 4 9 3 11q-3 3-6 1c-2-2-3-11-1-13q1-2 4 1m-172 7q3 3 2 7 1 5-3 5-3 1-3-3l-2-4q-3-3-1-6 4-2 7 1m-79 9 1 8q0 9 3 6 4-1 4 3-1 7-7 7-7-1-7-14-1-9 2-10zm168 12q0 4 3 2t4 3q-2 6-8 8l-4-2q-3-3-4-2-4 0-5-4l5-6q7-6 7-4 3 1 2 5m102 3q4 4 1 9-7 7-7-4t6-5m-42 73c0 2 1 2 12 2q24-1 22 11 0 7-6 10c-4 1-31 2-34 0q-2-1-2-6v-4h-82l-74-1c-16 0-28-10-28-10h92c91 0 92-1 92-2q-1-3 4-5c5-2 4 4 4 5"/><path d="m195 86 1 1 1-1-1-1q-2 0-1 1m84 5q-2 2 1 5l3 3-1-4-1-5zm-125 45q-3 3-1 4 5-1 6-4zm110-7q-4 5 0 3 6-4 2-4zm-31 30q0 6 4 8l5 4q3 2 2-3 0-3 4-7 4-3 2-4l-13-3h-5zm104 101q-1 3 13 2c11 0 13 0 14-2l-13-1z"/></g>'),
    'SB': ('所罗门群岛', 'Solomon Islands', '0 0 513 342', '<path fill="#205831" d="M0 0h513v342H0z"/><path fill="#004EB4" d="M0 342V0h513"/><path fill="#F4CA15" d="M0 328v14h28L513 14V0h-28z"/><g fill="#FFF"><path d="M47.2 11.5 54 32.6h22.3l-18 13.2 6.9 21.1-18-13.1-18 13.1L36 45.8 18 32.6h22.3zM160.8 11.5l6.9 21.1H190l-18 13.2 6.8 21.1-18-13.1-18 13.1 6.9-21.1-18-13.2H154zM47.2 122.3l6.8 21.1h22.3l-18 13.2 6.9 21.1-18-13-18 13 6.8-21.1-18-13.2h22.3zM160.8 122.3l6.9 21.1H190l-18 13.2 6.8 21.1-18-13-18 13 6.9-21.1-18-13.2H154zM104 66.9l6.8 21.2h22.3l-18 13 6.9 21.2-18-13.1-18 13.1 6.8-21.2-18-13h22.3z"/></g>'),
    'SC': ('塞舌尔', 'Seychelles', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><path fill="#F6CA3F" d="M185.9 0 0 342 368.2 0z"/><path fill="#007631" d="M513 224.5 0 342h513z"/><path fill="#CB262E" d="M513 0H358.2L0 342l513-224.9z"/><path fill="#002E69" d="M0 0v342L185.9 0z"/>'),
    'SD': ('苏丹', 'Sudan', '0 0 513 342', '<path fill="#cb0f32" d="M0 0h513v114H0z"/><path fill="#FFF" d="M0 114h513v114H0z"/><path d="M0 228h513v114H0z"/><path fill="#006e28" d="m0 0 200 171L0 342z"/>'),
    'SE': ('瑞典', 'Sweden', '0 0 513 342', '<path fill="#004F8E" d="M0 0h513v342H0z"/><path fill="#F6C500" d="M192.4.3h-64.2v138.8H0v64.1h128.2V342h64.2V203.2H513v-64.1H192.4z"/>'),
    'SG': ('新加坡', 'Singapore', '0 0 900 600', '<path fill="#FFF" d="M0 0h900v600H0V0z"/><path fill="#ED2939" d="M0 0h900v300H0V0z"/><g fill="#FFF"><path d="M129.7 150c0-48.8 29-90.9 70.6-109.9-3.4-.3-6.8-.5-10.2-.5-61 0-110.4 49.4-110.4 110.4s49.4 110.4 110.4 110.4c3.4 0 6.9-.2 10.2-.5-41.7-19-70.6-61.1-70.6-109.9zM260.9 90.1l16.9-12.3H257l-6.5-19.9-6.5 19.9h-20.8l16.9 12.3-6.5 19.8 16.9-12.3 16.9 12.3zM298.2 204.6l16.9-12.2h-20.9l-6.5-19.9-6.4 19.9h-20.9l16.9 12.2-6.5 19.9 16.9-12.3 16.9 12.3z"/><path d="m200.7 133.8 16.9-12.3h-20.9l-6.4-19.8-6.5 19.8h-20.9l16.9 12.3-6.4 19.9 16.9-12.3 16.9 12.3zM338.1 121.5h-20.9l-6.5-19.8-6.4 19.8h-20.9l16.9 12.3-6.5 19.9 16.9-12.3 16.9 12.3-6.4-19.9zM223.7 204.6l16.9-12.2h-20.9l-6.4-19.9-6.5 19.9h-20.9l16.9 12.2-6.4 19.9 16.9-12.3 16.9 12.3z"/></g>'),
    'SH': ('圣赫勒拿', 'St. Helena', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><path fill="#5f7dbd" d="M449 139.7c-.1 44.4-7.2 92.1-65 114.9-57.8-22.8-64.9-70.5-65-114.9h130z"/><path fill="#f2d049" d="M449 139.7c0-16.7-.9-32.9-.5-47.1C426.9 83 398.4 81 383.9 81s-42.9 2-64.6 11.6c.4 14.2-.5 30.4-.5 47.1H449z"/><path fill="#b38c79" d="m369.5 204.5.3 10.3-12.8.2 4.9 13.2h-17.3c-18-20.2-23.4-42.4-24.9-68.1l9.1-9.7 8.3 14.3 10.8-12.8 7 7.8.8 15.7 13.8 29.1z"/><path fill="#5c5568" d="m436.6 192.5-8.6 18.3h-47l-29.2-19.5 25.7 10.5h25.1l3.7-6.5 7.2.2 2-3z"/><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'SI': ('斯洛文尼亚', 'Slovenia', '0 0 240 160', '<path fill="#FF0D0B" d="M0 0h240v160H0V0z"/><path fill="#0E55BD" d="M0 0h240v106.7H0V0z"/><path fill="#FFF" d="M0 0h240v53.3H0V0z"/><path fill="#0E55BD" d="M99.5 30.8c-12.4-5.5-26.4-5.5-38.8 0-2.2 28.7 4.4 44.8 19.3 48.7 14.9-3.9 21.5-20 19.5-48.7z"/><g fill="#FF0"><path d="m82 37.1-1.5.1-.5-1.3-.5 1.3-1.5-.1.8 1.2-.8 1.2 1.5-.2.5 1.2.5-1.2 1.5.2-.8-1.2zM76.5 29.7l-1.4.2-.6-1.4-.6 1.4-1.4-.2.8 1.2-.8 1.2 1.4-.1.6 1.3.6-1.3 1.4.1-.8-1.2zM87.5 29.7l-1.4.2-.6-1.4-.6 1.4-1.4-.2.8 1.2-.8 1.2 1.4-.1.6 1.3.6-1.3 1.4.1-.8-1.2z"/></g><path fill="#FFF" d="m87.9 48.7-3.1 4.1-4.7-9.3-4.7 9.3-3.1-4.1-7.9 10.4c0 .5.1.9.3 1.5 2.1 7.6 8 13.7 15.5 16.3 7.5-2.5 13.3-8.7 15.5-16.3.1-.4.3-.9.3-1.5l-8.1-10.4z"/><path fill="#0E55BD" d="M64.5 60.5c.8 2.8 3.7 4.4 6.4 3.6.4-.1.8-.3 1.2-.5 1.6-.9 3.6-.9 5.2 0s3.6.9 5.2 0 3.6-.9 5.2 0c2.5 1.5 5.7.5 7.1-1.9.3-.4.4-.8.5-1.2l.3.1v3.9c-.9 0-1.9.3-2.7.7-1.6.9-3.6.9-5.2 0s-3.6-.9-5.2 0-3.6.9-5.2 0-3.6-.9-5.2 0-3.6.9-5.2 0c-.8-.4-1.7-.7-2.7-.7v-3.9"/><path fill="#0E55BD" d="M64.5 63.6c.8 2.8 3.7 4.4 6.4 3.6.4-.1.8-.3 1.2-.5 1.6-.9 3.6-.9 5.2 0s3.6.9 5.2 0 3.6-.9 5.2 0c2.5 1.5 5.7.5 7.1-1.9.3-.4.4-.8.5-1.2l.3.1v3.9c-.9 0-1.9.3-2.7.7-1.6.9-3.6.9-5.2 0s-3.6-.9-5.2 0-3.6.9-5.2 0-3.6-.9-5.2 0-3.6.9-5.2 0c-.8-.4-1.7-.7-2.7-.7v-3.9"/><path fill="#FF0D0B" d="m99.5 30.8-1.6 24.8c-.7 10.5-7.8 19.7-17.9 22.9-10.1-3.2-17.2-12.3-17.9-22.9l-1.6-24.8c-.5.3-.9.4-1.5.7l1.5 24.1C61.3 66.9 69.1 76.7 80 80c10.9-3.3 18.7-13.1 19.3-24.4l1.5-24.1c-.4-.3-.9-.6-1.3-.7z"/>'),
    'SJ': ('斯瓦尔巴和扬马延', 'Svalbard & Jan Mayen', '0 0 513 342', '<path fill="#ba0c2f" d="M0 0h513v342H0z"/><path fill="#FFF" d="M513 211H202.6v131h-79.9V211H0v-80h122.7V0h79.9v131H513v61.4z"/><path fill="#00205b" d="M513 149.6v42.8H184V342h-42.7V192.4H0v-42.8h141.3V0H184v149.6z"/>'),
    'SK': ('斯洛伐克', 'Slovakia', '0 85.333 512 341.333', '<path fill="#FFF" d="M0 85.337h512v341.326H0z"/><path fill="#0052B4" d="M0 196.641h512v118.717H0z"/><path fill="#D80027" d="M0 315.359h512v111.304H0z"/><path fill="#FFF" d="M129.468 181.799v85.136c0 48.429 63.267 63.267 63.267 63.267S256 315.362 256 266.935v-85.136H129.468z"/><path fill="#D80027" d="M146.126 184.294v81.941c0 5.472 1.215 10.64 3.623 15.485h85.97c2.408-4.844 3.623-10.012 3.623-15.485v-81.941h-93.216z"/><path fill="#FFF" d="M221.301 241.427h-21.425v-14.283h14.284v-14.283h-14.284v-14.284h-14.283v14.284h-14.282v14.283h14.282v14.283h-21.426v14.284h21.426v14.283h14.283v-14.283h21.425z"/><path fill="#0052B4" d="M169.232 301.658c9.204 5.783 18.66 9.143 23.502 10.636 4.842-1.494 14.298-4.852 23.502-10.636 9.282-5.833 15.79-12.506 19.484-19.939a24.878 24.878 0 0 0-14.418-4.583c-1.956 0-3.856.232-5.682.657-3.871-8.796-12.658-14.94-22.884-14.94-10.227 0-19.013 6.144-22.884 14.94a25.048 25.048 0 0 0-5.682-.657 24.88 24.88 0 0 0-14.418 4.583c3.691 7.433 10.198 14.106 19.48 19.939z"/>'),
    'SL': ('塞拉利昂', 'Sierra Leone', '0 85.333 512 341.333', '<path fill="#FFF" d="M0 85.337h512v341.326H0z"/><path fill="#6DA544" d="M0 85.337h512v113.775H0z"/><path fill="#338AF3" d="M0 312.888h512v113.775H0z"/>'),
    'SM': ('圣马力诺', 'San Marino', '0 85.333 512 341.333', '<path fill="#338AF3" d="M0 85.34h512v341.326H0z"/><path fill="#FFF" d="M512 85.334v166.69L0 256.175V85.334z"/><path fill="#6DA544" d="M323.744 203.099 256 270.843l-67.744-67.744a81.156 81.156 0 0 0-13.879 45.483v22.261c0 35.744 23.097 66.193 55.148 77.213-4.277 8.385-3.556 18.848 2.712 26.671l24.258-19.439 24.258 19.439c6.342-7.915 7.011-18.534 2.564-26.968 31.614-11.261 54.308-41.485 54.308-76.916v-22.261a81.174 81.174 0 0 0-13.881-45.483z"/><path fill="#FFDA44" d="M256 330.206c-32.732 0-59.362-26.63-59.362-59.362v-22.261c0-32.733 26.63-59.363 59.362-59.363s59.362 26.63 59.362 59.362v22.261c0 32.733-26.63 59.363-59.362 59.363z"/><path fill="#338AF3" d="M293.101 270.843v-22.261c0-20.458-16.643-37.101-37.101-37.101s-37.101 16.643-37.101 37.101v22.261L256 278.264l37.101-7.421z"/><path fill="#6DA544" d="M218.899 270.843c0 20.458 16.643 37.101 37.101 37.101s37.101-16.643 37.101-37.101h-74.202z"/><path fill="#FFDA44" d="M300.522 189.22c0-12.295-9.966-22.261-22.261-22.261a22.173 22.173 0 0 0-14.84 5.672v-13.093h7.421v-14.84h-7.421v-7.421h-14.84v7.421h-7.421v14.84h7.421v13.093a22.177 22.177 0 0 0-14.841-5.672c-12.295 0-22.261 9.966-22.261 22.261 0 6.591 2.867 12.512 7.421 16.589v13.093h74.203v-13.093c4.552-4.077 7.419-9.997 7.419-16.589z"/>'),
    'SN': ('塞内加尔', 'Senegal', '0 85.333 512 341.333', '<path fill="#FFDA44" d="M0 85.331h512v341.326H0z"/><path fill="#D80027" d="M330.207 85.331H512v341.337H330.207z"/><g fill="#496E2D"><path d="M0 85.331h181.793v341.337H0zM255.999 196.632l14.733 45.347h47.685l-38.576 28.029 14.734 45.348-38.576-28.026-38.577 28.026 14.737-45.348-38.576-28.029h47.681z"/></g>'),
    'SO': ('索马里', 'Somalia', '0 85.333 512 341.333', '<path fill="#338AF3" d="M0 85.331h512v341.337H0z"/><path fill="#FFF" d="m256 157.273 22.663 69.748H352l-59.332 43.106 22.664 69.749L256 296.769l-59.332 43.107 22.664-69.749L160 227.021h73.337z"/>'),
    'SR': ('苏里南', 'Suriname', '0 85.333 512 341.333', '<path fill="#FFF" d="M0 85.331h512v341.337H0z"/><path fill="#A2001D" d="M0 196.636h512v118.728H0z"/><g fill="#6DA544"><path d="M0 352.462h512v74.207H0zM0 85.331h512v74.207H0z"/></g><path fill="#FFDA44" d="m256.742 218.003 9.43 29.021h30.518L272 264.963l9.431 29.023-24.689-17.937-24.689 17.937 9.431-29.023-24.69-17.939h30.518z"/>'),
    'SS': ('南苏丹', 'South Sudan', '0 85.333 512 341.333', '<path fill="#FFF" d="M0 85.337h512v341.326H0z"/><path fill="#496E2D" d="M0 322.783h512v103.88H0z"/><path d="M0 85.337h512v104.515H0z"/><path fill="#A2001D" d="M0 210.877h512v89.656H0z"/><path fill="#0052B4" d="M256 256.006 0 426.668V85.331z"/><path fill="#FFDA44" d="m73.178 209.188 20.831 29.067 34.084-10.83-21.207 28.795 20.83 29.069-33.939-11.271-21.208 28.794.234-35.762-33.94-11.273 34.083-10.83z"/>'),
    'ST': ('圣多美和普林西比', 'São Tomé & Príncipe', '0 85.333 512 341.333', '<path fill="#FFDA44" d="M0 85.337h512v341.326H0z"/><g fill="#6DA544"><path d="M0 85.337h512v113.775H0zM0 312.888h512v113.775H0z"/></g><path fill="#D80027" d="M256 256.006 0 426.668V85.331z"/><path d="m302.049 226.318 7.368 22.674h23.842l-19.288 14.016 7.366 22.674-19.288-14.015-19.287 14.015 7.366-22.674-19.288-14.016h23.842zM376.252 226.318l7.367 22.674h23.842l-19.288 14.016 7.367 22.674-19.288-14.015-19.288 14.015 7.367-22.674-19.288-14.016h23.842z"/>'),
    'SV': ('萨尔瓦多', 'El Salvador', '0 85.333 512 341.333', '<path fill="#FFF" d="M0 85.337h512v341.326H0z"/><g fill="#0052B4"><path d="M0 85.337h512v113.775H0zM0 312.888h512v113.775H0z"/></g><path fill="#FFDA44" d="M228.582 261.936 256 214.447l27.418 47.489z"/><path fill="#6DA544" d="M291.616 277.616 256 295.425l-35.616-17.809v-23.744h71.232z"/><path fill="#FFDA44" d="m289.579 216.485-12.592 12.592c5.37 5.372 8.693 12.791 8.693 20.988 0 16.392-13.289 29.68-29.68 29.68-16.392 0-29.68-13.289-29.68-29.68 0-8.195 3.322-15.616 8.693-20.988l-12.592-12.592c-8.594 8.594-13.91 20.466-13.91 33.579 0 26.228 21.261 47.489 47.489 47.489s47.489-21.261 47.489-47.489c0-13.114-5.316-24.987-13.91-33.579z"/>'),
    'SX': ('荷属圣马丁', 'Sint Maarten', '0 85.333 512 341.333', '<path fill="#0052B4" d="M0 85.337h512v341.326H0z"/><path fill="#D80027" d="M512 85.331v166.69L0 256.173V85.331z"/><path fill="#FFF" d="M256 256.006 0 426.668V85.331z"/><g fill="#FFDA44"><path d="M59.621 256a59.546 59.546 0 0 0-.193 4.57c0 32.821 26.607 59.429 59.429 59.429s59.429-26.607 59.429-59.429c0-1.539-.078-3.061-.193-4.57H59.621z"/><circle cx="118.862" cy="210.287" r="18.286"/></g><path fill="#D80027" d="M77.715 205.714v59.429c0 31.494 41.144 41.143 41.144 41.143s41.144-9.649 41.144-41.143v-59.429H77.715z"/><path fill="#338AF3" d="M118.877 287.148c-7.632-2.746-22.876-9.767-22.876-22.006v-41.144h45.715v41.144c-.001 12.28-15.244 19.283-22.839 22.006z"/><path fill="#F3F3F3" d="M128.001 246.856v-9.142l-9.144-4.571-9.142 4.571v9.142l-4.571 4.573v18.285h27.428v-18.285z"/>'),
    'SY': ('叙利亚', 'Syria', '0 0 900 600', '<path d="M0 0h900v600H0z" fill="#0f0f0f"/><path d="M0 0h900v400H0z" fill="#fff"/><path d="M0 0h900v200H0z" fill="#047a3f"/><path d="m176.26 375 48.738-150 48.738 150-127.6-92.705h157.72M626.256 375l48.738-150 48.738 150-127.6-92.705h157.72M401.252 375l48.738-150 48.738 150-127.6-92.705h157.72" fill="#ce1126"/>'),
    'SZ': ('斯威士兰', 'Eswatini', '0 0 900 600', '<path fill="#2B5DEA" d="M0 0h900v600H0V0z"/><path fill="#FFDF29" d="M0 100h900v400H0V100z"/><path fill="#D70000" d="M0 150h900v300H0V150z"/><path fill="#FFF" d="M450 171.4v257.2c114.3 0 171.4-85.7 214.3-128.6-42.9-42.9-100-128.6-214.3-128.6z"/><path d="M450 171.4c-100 0-171.4 85.7-214.3 128.6C278.6 342.9 350 428.6 450 428.6V171.4z"/><path fill="#FFF" d="M346.3 254.3h21v91.3h-21zM398.2 254.3h21v91.3h-21z"/><path d="M477.8 254.3h21v91.3h-21zM529.7 254.3h21v91.3h-21z"/>'),
    'TC': ('特克斯和凯科斯群岛', 'Turks & Caicos Islands', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><path fill="#FFDA44" stroke="#fff" stroke-width="4" d="M332.1 106.7v78.2c0 38.1 51.9 49.8 51.9 49.8s51.9-11.7 51.9-49.8v-78.2H332.1z"/><path fill="#fcad56" d="M376.6 135.1c0 7.9-6.6 28.4-14.8 28.4S347 142.9 347 135.1c0-7.9 14.8-14.2 14.8-14.2s14.8 6.4 14.8 14.2z"/><path fill="#9e540a" d="M416 150.6c2.4-5.6 4.3-13.8 4.3-17.9 0-6.5-8.9-11.9-8.9-11.9s-8.9 5.3-8.9 11.9c0 4.1 1.9 12.3 4.3 17.9l-5.1 11.1c3 1.2 6.3 1.8 9.8 1.8 3.5 0 6.8-.7 9.8-1.8l-5.3-11.1z"/><path fill="#009e49" d="M372.9 184.9s-7.4 14.2-7.4 28.4h37.1c0-14.2-7.4-28.4-7.4-28.4l-11.1-7.1-11.2 7.1z"/><path fill="#ce1126" d="M395.1 184.9v-3.6c0-5.9-5-10.7-11.1-10.7s-11.1 4.8-11.1 10.7v3.6h22.2z"/><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'TD': ('乍得', 'Chad', '0 85.333 512 341.333', '<path fill="#FFDA44" d="M0 85.331h512v341.337H0z"/><path fill="#0052B4" d="M0 85.331h170.663v341.337H0z"/><path fill="#D80027" d="M341.337 85.331H512v341.337H341.337z"/>'),
    'TF': ('法属南部领地', 'French Southern Territories', '0 0 22.5 15', '<path fill="#FFF" d="M0 0h21v15H0V0z"/><path fill="#0A388A" d="M0 0h22.5v15H0V0z"/><path fill="#FFF" d="M0 0h11.3v7.5H0V0z"/><path fill="#D80027" d="M7.1 0h3.6v7H7.1V0z"/><path fill="#0A388A" d="M0 0h3.6v7H0V0z"/><path fill="#FFF" d="M3.6 0h3.6v7H3.6V0zM14.5 6h5L19 7h-1.5v.5h1l-.5 1h-.5V10h-1V7H15l-.5-1zm4 2.5 1 1.5h-2l1-1.5zm-3 0 1 1.5h-2l1-1.5zm1.5 3L16 10h2l-1 1.5zM20 8c-.3 0-.5-.2-.5-.5s.2-.5.5-.5.5.2.5.5-.2.5-.5.5zm-6 0c-.3 0-.5-.2-.5-.5s.2-.5.5-.5.5.2.5.5-.2.5-.5.5zm1 4c-.3 0-.5-.2-.5-.5s.2-.5.5-.5.5.2.5.5-.2.5-.5.5zm4 0c-.3 0-.5-.2-.5-.5s.2-.5.5-.5.5.2.5.5-.2.5-.5.5zm-2 1c-.3 0-.5-.2-.5-.5s.2-.5.5-.5.5.2.5.5-.2.5-.5.5z"/>'),
    'TG': ('多哥', 'Togo', '0 85.333 512 341.333', '<path fill="#FFDA44" d="M0 85.337h512v341.326H0z"/><g fill="#496E2D"><path d="M0 85.337h512V153.6H0zM0 358.4h512v68.263H0zM0 221.863h512v68.263H0z"/></g><path fill="#D80027" d="M0 85.337h204.054v204.054H0z"/><path fill="#FFF" d="m102.026 133.938 13.26 40.812h42.916l-34.718 25.226 13.26 40.814-34.718-25.224-34.719 25.224 13.263-40.814-34.718-25.226h42.913z"/>'),
    'TH': ('泰国', 'Thailand', '0 85.333 512 341.333', '<path fill="#FFF" d="M0 85.334h512V426.66H0z"/><path fill="#0052B4" d="M0 194.056h512v123.882H0z"/><g fill="#D80027"><path d="M0 85.334h512v54.522H0zM0 372.143h512v54.522H0z"/></g>'),
    'TJ': ('塔吉克斯坦', 'Tajikistan', '0 85.333 512 341.333', '<path fill="#FFF" d="M0 85.337h512v341.326H0z"/><path fill="#D80027" d="M0 85.337h512v113.775H0z"/><path fill="#6DA544" d="M0 312.888h512v113.775H0z"/><g fill="#FFDA44"><path d="M226.318 300.522h59.364v-25.23l-11.873 5.937L256 263.421l-17.809 17.808-11.873-5.937zM192.355 270.84l2.763 8.504h8.94l-7.233 5.255 2.763 8.502-7.233-5.255-7.234 5.255 2.763-8.502-7.233-5.255h8.94zM200.921 241.16l2.763 8.502h8.94l-7.233 5.255 2.763 8.504-7.233-5.256-7.234 5.256 2.763-8.504-7.233-5.255h8.94zM225.409 218.899l2.763 8.502h8.94l-7.233 5.255 2.763 8.504-7.233-5.256-7.234 5.256 2.763-8.504-7.233-5.255h8.94zM319.645 270.84l-2.763 8.504h-8.94l7.233 5.255-2.763 8.502 7.233-5.255 7.234 5.255-2.763-8.502 7.233-5.255h-8.94zM311.079 241.16l-2.763 8.502h-8.94l7.233 5.255-2.763 8.504 7.233-5.256 7.234 5.256-2.763-8.504 7.233-5.255h-8.94zM286.591 218.899l-2.763 8.502h-8.94l7.233 5.255-2.763 8.504 7.233-5.256 7.234 5.256-2.763-8.504 7.233-5.255h-8.94zM256 207.767l2.763 8.503h8.941l-7.234 5.256 2.763 8.502-7.233-5.254-7.233 5.254 2.763-8.502-7.234-5.256h8.941z"/></g>'),
    'TK': ('托克劳', 'Tokelau', '0 85.333 512 341.333', '<path fill="#0052B4" d="M0 85.337h512v341.326H0z"/><g fill="#FFF"><path d="m210.715 174.377 3.684 11.338h11.919l-9.643 7.006 3.684 11.337-9.644-7.007-9.644 7.007 3.684-11.337-9.645-7.006h11.921zM116.816 281.971l4.605 14.172h14.9l-12.055 8.757 4.606 14.173-12.056-8.76-12.055 8.76 4.604-14.173-12.054-8.757h14.899zM144.696 119.679l4.604 14.172h14.901l-12.056 8.758 4.606 14.171-12.055-8.759-12.056 8.759 4.606-14.171-12.055-8.758h14.9zM69.539 175.331l4.604 14.172h14.9l-12.055 8.758 4.606 14.171-12.055-8.758-12.056 8.758 4.606-14.171-12.055-8.758h14.9z"/></g><g fill="#FFDA44"><path d="M483.386 354.503H117.801s109.234-88.562 310.593-220.938c.001 0-88.443 128.935 54.992 220.938zM117.801 366.089c-11.177 0-11.195 17.37 0 17.37h365.585c11.177 0 11.195-17.37 0-17.37H117.801z"/></g>'),
    'TL': ('东帝汶', 'Timor-Leste', '0 85.333 512 341.333', '<path fill="#D80027" d="M0 85.337h512v341.326H0z"/><path fill="#FFDA44" d="M256 256 0 90.691v44.242L155.826 256 0 377.067v44.242z"/><path d="M0 90.691v330.618L189.217 256z"/><path fill="#FFF" d="m44.184 213.36 24.912 23.577 30.121-16.41-14.723 30.98 24.911 23.575-34.012-4.43L60.67 301.63l-6.296-33.716-34.012-4.43 30.119-16.408z"/>'),
    'TM': ('土库曼斯坦', 'Turkmenistan', '0 85.333 512 341.333', '<path fill="#496E2D" d="M0 85.337h512v341.326H0z"/><g fill="#FFF"><path d="M357.208 183.679c8.397-23.404-1.036-48.858-21.281-61.536a52.131 52.131 0 0 1 10.884 2.621c27.002 9.688 41.038 39.428 31.35 66.431s-39.428 41.038-66.431 31.35a52.182 52.182 0 0 1-10.069-4.895c23.686 3.084 47.15-10.566 55.547-33.971zM310.637 115.729l-7.297 9.427-11.22-4.026 6.712 9.852-7.296 9.427 11.443-3.338 6.712 9.852.361-11.914 11.444-3.339-11.221-4.025z"/><path d="m330.338 146.448-7.296 9.427-11.221-4.026 6.712 9.852-7.296 9.427 11.443-3.339 6.712 9.853.36-11.915 11.445-3.34-11.221-4.024zM275.9 126.916l-7.296 9.427-11.219-4.024 6.711 9.851-7.296 9.426 11.443-3.338 6.712 9.852.361-11.915 11.444-3.337-11.221-4.027zM275.101 162.105l-7.296 9.427-11.221-4.026 6.712 9.852-7.296 9.427 11.444-3.338 6.711 9.852.362-11.915 11.443-3.338-11.22-4.026zM308.585 174.118l-7.296 9.427-11.22-4.026 6.712 9.853-7.297 9.426 11.444-3.338 6.712 9.852.36-11.915 11.443-3.338-11.219-4.025z"/></g><path fill="#D80027" d="M83.478 85.337h89.043v341.326H83.478z"/><path fill="#FFF" d="m117.458 175.191-14.908-11.105v-15.705l14.908-11.105h21.084l14.908 11.105v15.705l-14.908 11.105z"/><g fill="#FF9811"><path d="M128 137.276h-10.542l-14.908 11.105v7.678H128zM128 175.191h10.542l14.908-11.105v-8.012H128z"/></g><path fill="#FFF" d="m117.458 374.725-14.908-11.106v-15.704l14.908-11.105h21.084l14.908 11.105v15.704l-14.908 11.106z"/><g fill="#FF9811"><path d="M128 336.81h-10.542l-14.908 11.105v7.678H128zM128 374.725h10.542l14.908-11.106v-8.011H128z"/></g><g fill="#496E2D"><path d="m117.458 274.957-14.908-11.105v-15.703l14.908-11.106h21.084l14.908 11.106v15.703l-14.908 11.105zM153.971 299.391h-6.493v-6.493h-11.411l-8.068-8.068-8.067 8.068h-11.41v6.493h-6.493v12.986h6.493v6.492h11.41l8.068 8.069 8.068-8.069h11.41v-6.492h6.493zM153.971 199.623h-6.493v-6.492h-11.411l-8.068-8.069-8.067 8.069h-11.41v6.492h-6.493v12.986h6.493v6.492h11.41l8.068 8.07 8.068-8.07h11.41v-6.492h6.493z"/></g><g fill="#D80027"><path d="M120.576 248.576h14.84v14.84h-14.84z"/><circle cx="128" cy="206.113" r="7.421"/><circle cx="128" cy="305.887" r="7.421"/></g>'),
    'TN': ('突尼斯', 'Tunisia', '0 85.333 512 341.333', '<path fill="#D80027" d="M0 85.331h512v341.337H0z"/><circle fill="#FFF" cx="256" cy="255.994" r="96"/><g fill="#D80027"><path d="m267.826 219.291 16.47 22.695 26.673-8.649-16.496 22.676 16.468 22.695-26.664-8.681-16.495 22.676.017-28.04-26.664-8.682 26.674-8.648z"/><path d="M277.818 312.724c-31.33 0-56.727-25.397-56.727-56.727s25.397-56.727 56.727-56.727c9.769 0 18.96 2.47 26.985 6.819-12.589-12.31-29.804-19.909-48.803-19.909-38.558 0-69.818 31.259-69.818 69.818s31.26 69.818 69.818 69.818c18.999 0 36.215-7.599 48.803-19.909-8.026 4.347-17.216 6.817-26.985 6.817z"/></g>'),
    'TO': ('汤加', 'Tonga', '0 85.333 512 341.333', '<path fill="#D80027" d="M0 85.331h512v341.337H0z"/><path fill="#FFF" d="M0 85.331h256v170.663H0z"/><path fill="#D80027" d="M141.357 157.303V130.59h-26.714v26.713H87.93v26.713h26.713v26.713h26.714v-26.713h26.713v-26.713z"/>'),
    'TR': ('土耳其', 'Türkiye', '0 0 513 342', '<path fill="#E30A17" d="M0 0h513v342H0z"/><path fill="#FFF" d="M259.7 118.6c-13.1-9.5-29-14.6-45.3-14.5-40.8 0-73.8 30.8-73.8 68.9s33.1 68.9 73.8 68.9c17.1 0 32.9-5.4 45.3-14.5-30 38.6-85.7 45.6-124.3 15.5s-45.6-85.7-15.5-124.3 85.7-45.6 124.3-15.5c5.8 4.5 11 9.8 15.5 15.5zm39.9 65.8-18.1 21.9 1.2-28.4-26.4-10.4 27.3-7.6 1.8-28.3 15.6 23.7 27.5-7.1-17.5 22 15.3 23.9-26.7-9.7z"/>'),
    'TT': ('特立尼达和多巴哥', 'Trinidad & Tobago', '0 85.333 512 341.333', '<path fill="#D80027" d="M0 85.337h512v341.326H0z"/><path fill="#FFF" d="m6.066 85.337 207.961 212.636 131.584 128.69h160.323L297.973 214.027 166.389 85.337z"/><path d="M43.364 85.337 384.69 426.663h83.946L127.31 85.337z"/>'),
    'TV': ('图瓦卢', 'Tuvalu', '0 0 513 342', '<path fill="#00B2EE" d="M0 171h256.5V0H513v342H0V171z"/><g fill="#FFDA44"><path d="m196.8 274.1 16.8 51.6-43.9-31.9H224l-43.9 31.9 16.7-51.6zM402.6 193.8l16.8 51.6-43.9-31.9h54.3l-43.9 31.9 16.7-51.6zM463.3 149.1l16.8 51.6-43.9-31.9h54.3l-43.9 31.9 16.7-51.6zM463.3 21.3 480.1 73l-44-32h54.3l-43.9 32 16.8-51.7zM410.3 75l16.8 51.6-43.9-31.9h54.3l-43.9 31.9L410.3 75zM332.9 107l16.8 51.6-43.9-31.9H360l-43.9 31.9 16.8-51.6zM350 245.4l16.8 51.6-43.9-31.9h54.3L333.3 297l16.7-51.6zM278.2 189.2l16.8 51.6-44-31.8h54.3l-43.9 31.9 16.8-51.7zM278.2 264.5l16.8 51.6-44-31.9h54.3l-43.9 31.9 16.8-51.6z"/></g><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'TW': ('台湾', 'Taiwan', '0 85.333 512 341.333', '<path fill="#D80027" d="M0 85.337h512v341.326H0z"/><path fill="#0052B4" d="M0 85.337h256V256H0z"/><path fill="#FFF" d="M186.435 170.669 162.558 181.9l12.714 23.125-25.927-4.961-3.286 26.192L128 206.993l-18.06 19.263-3.285-26.192-25.927 4.96 12.714-23.125-23.877-11.23 23.877-11.231-12.714-23.125 25.927 4.96 3.286-26.192L128 134.344l18.06-19.263 3.285 26.192 25.928-4.96-12.715 23.125z"/><circle fill="#0052B4" cx="128" cy="170.674" r="29.006"/><path fill="#FFF" d="M128 190.06c-10.692 0-19.391-8.7-19.391-19.391 0-10.692 8.7-19.391 19.391-19.391 10.692 0 19.391 8.7 19.391 19.391 0 10.691-8.699 19.391-19.391 19.391z"/>'),
    'TZ': ('坦桑尼亚', 'Tanzania', '0 85.333 512 341.333', '<path fill="#338AF3" d="M0 85.337h512v341.326H0z"/><path fill="#6DA544" d="M0 426.663V85.337h512"/><path fill="#FFDA44" d="M512 152.222V85.337H411.67L0 359.778v66.885h100.33z"/><path d="M512 85.337v40.125L60.193 426.663H0v-40.125L451.807 85.337z"/>'),
    'UA': ('乌克兰', 'Ukraine', '0 85.333 512 341.333', '<path fill="#FFDA44" d="M0 85.337h512v341.326H0z"/><path fill="#338AF3" d="M0 85.337h512V256H0z"/>'),
    'UG': ('乌干达', 'Uganda', '0 0 512 341.3', '<path fill="#232323" d="M0 0h512v341.3H0z"/><path fill="#FFDA44" d="M0 56.9h512v56.9H0z"/><path fill="#D32300" d="M0 113.8h512v56.9H0z"/><path fill="#FFDA44" d="M0 227.6h512v56.9H0z"/><path fill="#D32300" d="M0 284.4h512v56.9H0z"/><circle fill="#FFF" cx="256" cy="170.7" r="80.7"/><path d="M234.5 127.5c.9-1.4-19.6-2-19.6-2 1.7-2.5 18.4-10.5 18.4-10.5s-.9-6 2.7-9.8l-4.5-9.8s7-3.4 18.4-3.4 19.9 7 21 13.1l-6.4 3.4c-.1 4.7 1.7 11.6-4.3 17.3-5.9 5.7-8.3 6.9-8.5 18.8 0 3.9 2.3 8.2 8.8 11.7 17.4 9.3 38.6 28.2 44.6 33.9 6.1 5.7 5.1 19.2 2.6 25.2s-12.1 14.3-14.3 13.6c-2.2-.6 1.2-9.2-3.5-11.6 0 0-8.9-7.6-16.8.6s-.2 25.2 3.9 28c4.1 2.8 1.7 5-1.9 5H247c-3.8 0-5.4-2.3-1.9-5 7.6-3.8 12.4-15.3 7.4-20.3-4.9-4.9-18.3 1.5-21.5 6.3-2.8 2.8-8.8 3.6-12.9-1.4s-4.1-10.4-1.1-12.5c7-4.8 0 0 .1-.1 0 0 11.9-8.6 29.9-9 3.9 0 4.8-2.2 2.2-4.8 0 0-30.9-27.4-28.1-44.2 3-18.3 20-26.3 13.4-32.5-1.3-1.8 0 0 0 0z"/>'),
    'UM': ('美国本土外小岛屿', 'U.S. Outlying Islands', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#D80027"><path d="M0 0h513v26.3H0zM0 52.6h513v26.3H0zM0 105.2h513v26.3H0zM0 157.8h513v26.3H0zM0 210.5h513v26.3H0zM0 263.1h513v26.3H0zM0 315.7h513V342H0z"/></g><path fill="#2E52B2" d="M0 0h256.5v184.1H0z"/><g fill="#FFF"><path d="m47.8 138.9-4-12.8-4.4 12.8H26.2l10.7 7.7-4 12.8 10.9-7.9 10.6 7.9-4.1-12.8 10.9-7.7zM104.1 138.9l-4.1-12.8-4.2 12.8H82.6l10.7 7.7-4 12.8 10.7-7.9 10.8 7.9-4-12.8 10.7-7.7zM160.6 138.9l-4.3-12.8-4 12.8h-13.5l11 7.7-4.2 12.8 10.7-7.9 11 7.9-4.2-12.8 10.7-7.7zM216.8 138.9l-4-12.8-4.2 12.8h-13.3l10.8 7.7-4 12.8 10.7-7.9 10.8 7.9-4.3-12.8 11-7.7zM100 75.3l-4.2 12.8H82.6L93.3 96l-4 12.6 10.7-7.8 10.8 7.8-4-12.6 10.7-7.9h-13.4zM43.8 75.3l-4.4 12.8H26.2L36.9 96l-4 12.6 10.9-7.8 10.6 7.8L50.3 96l10.9-7.9H47.8zM156.3 75.3l-4 12.8h-13.5l11 7.9-4.2 12.6 10.7-7.8 11 7.8-4.2-12.6 10.7-7.9h-13.2zM212.8 75.3l-4.2 12.8h-13.3l10.8 7.9-4 12.6 10.7-7.8 10.8 7.8-4.3-12.6 11-7.9h-13.5zM43.8 24.7l-4.4 12.6H26.2l10.7 7.9-4 12.7L43.8 50l10.6 7.9-4.1-12.7 10.9-7.9H47.8zM100 24.7l-4.2 12.6H82.6l10.7 7.9-4 12.7L100 50l10.8 7.9-4-12.7 10.7-7.9h-13.4zM156.3 24.7l-4 12.6h-13.5l11 7.9-4.2 12.7 10.7-7.9 11 7.9-4.2-12.7 10.7-7.9h-13.2zM212.8 24.7l-4.2 12.6h-13.3l10.8 7.9-4 12.7 10.7-7.9 10.8 7.9-4.3-12.7 11-7.9h-13.5z"/></g>'),
    'US': ('美国', 'United States', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#D80027"><path d="M0 0h513v26.3H0zM0 52.6h513v26.3H0zM0 105.2h513v26.3H0zM0 157.8h513v26.3H0zM0 210.5h513v26.3H0zM0 263.1h513v26.3H0zM0 315.7h513V342H0z"/></g><path fill="#2E52B2" d="M0 0h256.5v184.1H0z"/><g fill="#FFF"><path d="m47.8 138.9-4-12.8-4.4 12.8H26.2l10.7 7.7-4 12.8 10.9-7.9 10.6 7.9-4.1-12.8 10.9-7.7zM104.1 138.9l-4.1-12.8-4.2 12.8H82.6l10.7 7.7-4 12.8 10.7-7.9 10.8 7.9-4-12.8 10.7-7.7zM160.6 138.9l-4.3-12.8-4 12.8h-13.5l11 7.7-4.2 12.8 10.7-7.9 11 7.9-4.2-12.8 10.7-7.7zM216.8 138.9l-4-12.8-4.2 12.8h-13.3l10.8 7.7-4 12.8 10.7-7.9 10.8 7.9-4.3-12.8 11-7.7zM100 75.3l-4.2 12.8H82.6L93.3 96l-4 12.6 10.7-7.8 10.8 7.8-4-12.6 10.7-7.9h-13.4zM43.8 75.3l-4.4 12.8H26.2L36.9 96l-4 12.6 10.9-7.8 10.6 7.8L50.3 96l10.9-7.9H47.8zM156.3 75.3l-4 12.8h-13.5l11 7.9-4.2 12.6 10.7-7.8 11 7.8-4.2-12.6 10.7-7.9h-13.2zM212.8 75.3l-4.2 12.8h-13.3l10.8 7.9-4 12.6 10.7-7.8 10.8 7.8-4.3-12.6 11-7.9h-13.5zM43.8 24.7l-4.4 12.6H26.2l10.7 7.9-4 12.7L43.8 50l10.6 7.9-4.1-12.7 10.9-7.9H47.8zM100 24.7l-4.2 12.6H82.6l10.7 7.9-4 12.7L100 50l10.8 7.9-4-12.7 10.7-7.9h-13.4zM156.3 24.7l-4 12.6h-13.5l11 7.9-4.2 12.7 10.7-7.9 11 7.9-4.2-12.7 10.7-7.9h-13.2zM212.8 24.7l-4.2 12.6h-13.3l10.8 7.9-4 12.7 10.7-7.9 10.8 7.9-4.3-12.7 11-7.9h-13.5z"/></g>'),
    'UY': ('乌拉圭', 'Uruguay', '0 0 513 342', '<path fill="#FFF" d="M0 0h513v342H0z"/><g fill="#0038a8"><path d="M0 38h513v38H0zM0 114h513v38H0zM0 190h513v38H0zM0 266h513v38H0z"/></g><path fill="#FFF" d="M0 0h256.5v190H0z"/><path fill="#FED443" d="m128.3 138.7-15.1 22.6-3.8-26.9L86 148.2l8.2-25.9-27.2 2.2 18.6-19.8L60.3 95l25.4-9.7L67 65.5l27.1 2.3-8.2-25.9 23.4 13.8 3.9-26.9 15.1 22.6 15.1-22.6 3.8 26.9 23.4-13.8-8.2 25.9 27.1-2.2-18.6 19.8 25.4 9.7-25.4 9.7 18.6 19.8-27.1-2.2 8.2 25.9-23.4-13.8-3.9 26.9-15-22.7zm0-.5c23.9.9 44-17.6 44.9-41.5.9-23.9-17.6-44-41.5-44.9h-3.4c-23.9.8-42.6 20.8-41.8 44.6.6 22.8 19 41.1 41.8 41.8zm0-10.6c-18.8 0-34-15.2-34-34s15.2-34 34-34 34 15.2 34 34-15.3 34-34 34z"/>'),
    'UZ': ('乌兹别克斯坦', 'Uzbekistan', '0 0 513 342', '<path fill="#3081f7" d="M0 0h513v108H0z"/><path fill="#ee162e" d="M0 108h513v9H0z"/><path fill="#FFF" d="M0 117h513v108H0z"/><path fill="#ee162e" d="M0 225h513v9H0z"/><path fill="#308738" d="M0 233h513v108H0z"/><g fill="#FFF"><path d="M53.5 54c0-23.1 16.4-35 34.3-38.9-2.7-.6-5.6-.9-8.5-.9-22 0-39.8 17.8-39.8 39.8s17.8 39.8 39.8 39.8c2.9 0 5.8-.3 8.5-.9C69.9 89 53.5 77.1 53.5 54zM111.4 75.3l1.8 5.9h6.2l-5 3.6 1.9 5.8-4.9-3.6-5 3.6 1.9-5.8-4.9-3.6h6.1zM139.2 75.3l1.9 5.9h6.1l-5 3.6 1.9 5.8-4.9-3.6-5 3.6 1.9-5.8-4.9-3.6h6.1zM167 75.3l1.9 5.9h6.1l-4.9 3.6 1.9 5.8-5-3.6-4.9 3.6 1.9-5.8-5-3.6h6.1zM194.9 75.3l1.9 5.9h6.1l-5 3.6 1.9 5.8-4.9-3.6-5 3.6 1.9-5.8-4.9-3.6h6.1zM222.7 75.3l1.9 5.9h6.1l-4.9 3.6 1.9 5.8-5-3.6-4.9 3.6 1.9-5.8-5-3.6h6.1zM139.2 46.4l1.9 5.8h6.1l-5 3.6 1.9 5.8-4.9-3.6-5 3.6 1.9-5.8-4.9-3.6h6.1zM167 46.4l1.9 5.8h6.1l-4.9 3.6 1.9 5.8-5-3.6-4.9 3.6 1.9-5.8-5-3.6h6.1zM194.9 46.4l1.9 5.8h6.1l-5 3.6 1.9 5.8-4.9-3.6-5 3.6 1.9-5.8-4.9-3.6h6.1zM222.7 46.4l1.9 5.8h6.1l-4.9 3.6 1.9 5.8-5-3.6-4.9 3.6 1.9-5.8-5-3.6h6.1zM167 17.4l1.9 5.8h6.1l-4.9 3.6 1.9 5.9-5-3.6-4.9 3.6 1.9-5.9-5-3.6h6.1zM194.9 17.4l1.9 5.8h6.1l-5 3.6 1.9 5.9-4.9-3.6-5 3.6 1.9-5.9-4.9-3.6h6.1zM222.7 17.4l1.9 5.8h6.1l-4.9 3.6 1.9 5.9-5-3.6-4.9 3.6 1.9-5.9-5-3.6h6.1z"/></g>'),
    'VA': ('梵蒂冈', 'Vatican City', '0 85.333 512 341.333', '<path fill="#FFDA44" d="M0 85.331h512v341.326H0z"/><path fill="#FFF" d="M256 85.331h256v341.337H256z"/><path fill="#ACABB1" d="m321.353 233.837 32.073 42.43c-5.053 7.651-5.026 17.961.817 25.692 7.414 9.807 21.374 11.748 31.182 4.335 9.807-7.414 11.748-21.374 4.334-31.182-5.843-7.731-15.756-10.568-24.495-7.795l-49.988-66.129-11.838 8.949-17.759 13.424 17.899 23.677 17.775-13.401zm46.175 48.78a7.421 7.421 0 1 1 8.95 11.84 7.421 7.421 0 0 1-8.95-11.84z"/><path fill="#FFDA44" d="m376.367 247.24 17.899-23.677-17.759-13.424-11.838-8.949-49.988 66.129c-8.74-2.775-18.651.063-24.495 7.795-7.414 9.808-5.473 23.768 4.334 31.182 9.808 7.414 23.768 5.473 31.182-4.335 5.845-7.731 5.871-18.041.817-25.692l32.073-42.43 17.775 13.401zm-62.504 45.771a7.42 7.42 0 1 1-11.84-8.95 7.42 7.42 0 0 1 11.84 8.95z"/>'),
    'VC': ('圣文森特和格林纳丁斯', 'St. Vincent & Grenadines', '0 85.333 512 341.333', '<path fill="#FFDA44" d="M0 85.331h512v341.337H0z"/><path fill="#338AF3" d="M0 85.331h170.663v341.337H0z"/><g fill="#6DA544"><path d="M341.337 85.331H512v341.337H341.337zM214.261 283.82l-33.393-50.086 33.392-50.087 33.392 50.087zM297.739 283.82l-33.391-50.086 33.391-50.087 33.393 50.087zM256 350.603l-33.391-50.087L256 250.429l33.391 50.087z"/></g>'),
    'VE': ('委内瑞拉', 'Venezuela', '0 0 22.5 15', '<path fill="#FFCE00" d="M0 0h22.5v5H0z"/><path fill="#203899" d="M0 5h22.5v5H0z"/><path fill="#D82B2B" d="M0 10h22.5v5H0z"/><path fill="#FFF" d="m12.13 5.38.14.46.45.14-.39.27.01.48-.38-.29-.45.15.15-.44-.28-.38h.47zM10.36 5.38l.27.39h.47l-.28.38.15.45-.45-.16-.38.28.01-.47-.39-.28.45-.13zM13.8 5.94l-.01.48.39.27-.46.14-.14.45-.27-.38h-.48l.29-.38-.15-.45.45.16zM8.69 5.96l.4.27.44-.18-.13.46.3.36-.47.02-.26.4-.16-.44-.46-.12.37-.3zM15.24 7.13l-.2.44.25.4-.47-.05-.31.36-.1-.46-.43-.18.41-.24.03-.47.35.31zM15.43 8.25l.21.43.47.07-.34.33.08.46-.42-.22-.42.22.08-.46-.34-.33.47-.07zM7 8.2l.21.43.47.06-.34.33.08.47L7 9.27l-.42.22.08-.47-.34-.33.47-.06zM7.31 7.05l.45.14.38-.29v.48l.39.26-.45.15-.13.46-.28-.38-.47.01.27-.38z"/>'),
    'VG': ('英属维尔京群岛', 'British Virgin Islands', '0 0 513 342', '<path fill="#012169" d="M0 0h513v342H0z"/><path fill="#ffc72c" d="m384.8 174.7-46.2 46.2c8.7 16.7 26.1 28.1 46.2 28.1s37.6-11.4 46.2-28.1l-46.2-46.2z"/><path fill="#006129" stroke="#fff" stroke-width="3" d="M332.7 93v81.8c0 39.8 52 52 52 52s52-12.2 52-52V93h-104z"/><path fill="#FFF" d="M373.6 130.1h22.3v59.5h-22.3z"/><circle fill="#9c4c00" cx="384.8" cy="130.1" r="11.2"/><g fill="#ffc72c"><path d="M347.6 107.8h14.9v14.9h-14.9zM347.6 141.3h14.9v14.9h-14.9zM347.6 174.7h14.9v14.9h-14.9zM407.1 107.8H422v14.9h-14.9zM407.1 141.3H422v14.9h-14.9zM407.1 174.7H422v14.9h-14.9z"/></g><path fill="#012169" d="M0 0h256.5v171H0z"/><g fill="#FFF"><path d="M256.5 0v30.6l-45.3 25.2h45.3v59.4h-59.2l59.2 32.9V171h-26.7l-73.7-40.9V171h-55.7v-48.7L12.8 171H0v-30.6l45.3-25.2H0V55.8h59.2L0 22.9V0h26.7l73.7 40.9V0h55.7v48.7L243.7 0z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM100.4 55.8 0 0v15.8l72 40z"/></g><g fill="#D80027"><path d="M144.3 0h-32.1v69.5H0v32h112.2V171h32.1v-69.5h112.2v-32H144.3z"/><path d="M156.1 115.2 256.5 171v-15.8l-72-40zM72 115.2l-72 40V171l100.4-55.8zM100.4 55.8 0 0v15.8l72 40zM184.5 55.8l72-40V0L156.1 55.8z"/></g>'),
    'VI': ('美属维尔京群岛', 'U.S. Virgin Islands', '0 0 512 341.3', '<path fill="#FFF" d="M0 0h512v341.3H0z"/><path fill="#1583C4" d="m397.7 166.3-51 97.7c-1.1 2-.3 4.5 1.8 5.6 2 1.1 4.5.3 5.6-1.8l51-97.7c1-2.1.1-4.6-2-5.5-2-.9-4.3-.2-5.4 1.7z"/><path fill="#1583C4" d="m404.9 188-57.8 75.4c-1.3 1.9-.8 4.5 1.1 5.8 1.7 1.2 4.1.9 5.5-.7l57.8-75.4c1.4-1.8 1.1-4.4-.8-5.8-1.8-1.5-4.4-1.1-5.8.7z"/><path fill="#1583C4" d="m379 181.3-32.5 83.1c-.8 2.1.2 4.6 2.4 5.4 2.1.8 4.6-.2 5.4-2.4l32.5-83.1c.7-2.2-.4-4.5-2.6-5.3-2.1-.6-4.3.4-5.2 2.3z"/><path fill="#409347" d="M122.1 171.9c.4 1.7 1.2 4.7 2.2 8.5 1.7 6.4 3.6 12.8 5.6 18.7 2.3 6.9 14.7 31.4 20.2 39.1 6.9 9.7 14.1 19.3 21.5 28.6 1.6 1.9 4.5 2.1 6.4.5 1.8-1.6 2.1-4.3.7-6.2-7.3-9.2-14.4-18.6-21.2-28.2-4.2-5.8-17.2-31.1-19-36.7-2.9-8.7-5.4-17.6-7.6-26.5-.5-2.4-2.9-4-5.3-3.5s-4 2.9-3.5 5.3c-.1.2 0 .3 0 .4z"/><g fill="#FFD836" stroke="#231F20" stroke-miterlimit="10"><path d="M297.1 114.9S279.5 42.8 261 42.8c-6.9 0-11.9-.6-15.4 6.4-.9 1.7-20.7-1.6-19.1 20.8.5 6.9 1.1-9.8 14.9-3.4 6.3 3-16.4 48.2-16.4 48.2h72.1z"/><path d="m466.1 48.4-90.9 22c-75.3 18.3-42.1 44.4-42.1 44.4l-72.1 12-72.1-12s33.2-26.1-42.1-44.4l-90.9-22C43.1 45.3 38.1 51.8 45.3 63c0 0 106.6 104 126.8 112 20.2 8.1 40.8 0 40.8 0s-14.9 8.7-24 24c-9.2 15.3-4.6 34.7-38.9 40.2-5.5 6.6-5 14 2.9 19.9 7.9 5.8 72.1-48.1 72.1-48.1s-24 24.4-24 36.1c0 5.1 44.1 53.8 60.1 53.8s60.1-48.7 60.1-53.8c0-11.7-24-36.1-24-36.1s64.2 53.9 72.1 48.1 11.4-19.3 2.8-19.9c-28-1.8-29.7-24.9-38.9-40.2-9.2-15.3-24-24-24-24s20.6 8.1 40.8 0S476.7 63 476.7 63c7.2-11.2 2.3-17.7-10.6-14.6z"/></g><path fill="#FFF" stroke="#231F20" stroke-miterlimit="10" d="M201.3 111.8v80.3c0 45.7 59.7 59.7 59.7 59.7s59.7-14 59.7-59.7v-80.3H201.3z"/><g fill="#D80027"><path d="M225.2 137.7V235c8.2 6 17 10.2 23.9 12.9V137.7h-23.9zM296.8 137.7V235c-8.2 6-17 10.2-23.9 12.9V137.7h23.9z"/></g><path fill="#0052B4" d="M201.3 111.8h119.4v37.9H201.3z"/><path fill="#1583C4" d="m60.1 210.5-21.9-58.1H15.7l31.8 80.8h25.2l31.5-80.8H81.7zM451.5 151.9h18.9v81.7h-18.9z"/>'),
    'VN': ('越南', 'Vietnam', '0 85.333 512 341.333', '<path fill="#D80027" d="M196.641 85.337H0v341.326h512V85.337z"/><path fill="#FFDA44" d="m256 157.279 22.663 69.747H352l-59.332 43.106 22.664 69.749L256 296.774l-59.332 43.107 22.664-69.749L160 227.026h73.337z"/>'),
    'VU': ('瓦努阿图', 'Vanuatu', '0 85.333 512 341.333', '<path d="M0 85.337h512v341.326H0z"/><path fill="#6DA544" d="M512 256v170.663H0L215.185 256z"/><path fill="#D80027" d="M512 85.337V256H215.185L0 85.337z"/><path d="M221.001 239.304 26.868 85.337H8.956l208.168 165.098H512v-11.131zM8.956 426.663h17.912l194.133-153.967H512v-11.131H217.124zM0 92.44v14.206L188.317 256 0 405.354v14.205L206.229 256z"/><g fill="#FFDA44"><path d="M8.956 85.337H0v7.103L206.229 256 0 419.559v7.104h8.956l208.168-165.098H512v-11.13H217.124z"/><path d="M63.718 292.382v-14.295c14.265 0 25.87-11.606 25.87-25.869 0-10.092-8.211-18.303-18.304-18.303-6.875 0-12.469 5.593-12.469 12.469 0 4.397 3.577 7.974 7.974 7.974a4.514 4.514 0 0 0 4.508-4.508h14.295c0 10.368-8.435 18.804-18.802 18.804-12.279-.002-22.269-9.993-22.269-22.271 0-14.758 12.006-26.764 26.764-26.764 17.975 0 32.599 14.623 32.599 32.599 0 22.145-18.018 40.164-40.166 40.164z"/></g>'),
    'WF': ('瓦利斯和富图纳', 'Wallis & Futuna', '0 0 150 100', '<path fill="#D80B30" d="M0 0h150v100H0z"/><path fill="#00318A" d="M0 0h20v44.33H0z"/><path fill="#FFF" d="M20 0h20v44.33H20z"/><path fill="none" stroke="#FFF" stroke-width="3" d="M0 44.33h62.75V0"/><path fill="#FFF" d="M108.08 43.29 87.96 23.17h40.25l-20.13 20.12zm-6.7 6.71L81.25 29.88v40.25L101.38 50zm6.7 6.71L87.96 76.83h40.25l-20.13-20.12zm6.71-6.71 20.13-20.13v40.25L114.79 50z"/>'),
    'WS': ('萨摩亚', 'Samoa', '0 85.333 512 341.333', '<path fill="#D80027" d="M0 85.331h512v341.337H0z"/><path fill="#0052B4" d="M0 85.331h256v170.663H0z"/><g fill="#FFF"><path d="m165.483 181.79 2.764 8.504h8.939l-7.232 5.254 2.763 8.503-7.234-5.255-7.233 5.255 2.763-8.503-7.233-5.254h8.94zM120.579 115.007l4.606 14.173h14.9l-12.055 8.757 4.605 14.171-12.056-8.758-12.054 8.758 4.605-14.171-12.056-8.757h14.901zM165.101 129.848l4.606 14.172h14.9l-12.055 8.757 4.604 14.173-12.055-8.76-12.054 8.76 4.604-14.173-12.055-8.757h14.9zM129.909 189.211l4.606 14.172h14.9l-12.055 8.758 4.604 14.171-12.055-8.759-12.054 8.759 4.604-14.171-12.055-8.758h14.9zM90.899 152.108l4.605 14.173h14.9l-12.055 8.757 4.604 14.173-12.054-8.76-12.055 8.76 4.604-14.173-12.055-8.757h14.9z"/></g>'),
    'YE': ('也门', 'Yemen', '0 85.333 512 341.333', '<path fill="#FFF" d="M0 85.337h512v341.326H0z"/><path fill="#D80027" d="M0 85.337h512v113.775H0z"/><path d="M0 312.888h512v113.775H0z"/>'),
    'YT': ('马约特', 'Mayotte', '0 0 90 60', '<path fill="#FFF" d="M0 0h90v60H0z"/><path stroke="#7f7f7f" stroke-width=".25" fill="#ABABAB" d="M75.6 39.6c-1.1.7 0 1.8-.6 1.9-.6.1-1.5-1.4-.2-2.5 1.6-1.5 5.8 0 5.9 4.3 0 2.2-.9 6.8-7.2 6.8-7.6 0-11.4-5.7-11.4-11.4 0-4.8 3.7-13.5 6.5-14.6 3.1-1.2 6.7-3.5 6.8-5 0-.5-1.4-.1-3.3.9-3.1 1.7-6.6 2.5-6.6 1.4s2.9-3.1 4-4.6c1.2-1.6.9-5.5 3-5.5 7.6 0 9.9 7.7 7 11.7-1.9 2.6 4.3 1 4.3 1s0 5.3-3.2 7.3c-3 1.8-4.8 3.9-4.8 3.9s.2-4.6-.5-3.9c-.6.7-11.1 4.5-10.3 12 .3 3 4.5 5.4 8.5 5.2s5.7-2.4 5.8-4.9c.1-3.9-3-4.4-3.7-4zM10.7 43.6c.1 2.5 1.8 4.7 5.8 4.9s8.2-2.2 8.5-5.2c.8-7.5-9.7-11.3-10.3-12-.7-.7-.5 3.9-.5 3.9s-1.8-2.1-4.8-3.9c-3.2-2-3.2-7.3-3.2-7.3s6.2 1.6 4.3-1c-2.9-4-.6-11.7 7-11.7 2.1 0 1.8 3.9 3 5.5 1.1 1.5 4 3.5 4 4.6s-3.5.3-6.6-1.4c-1.9-1-3.3-1.4-3.3-.9.1 1.5 3.7 3.8 6.8 5 2.8 1.1 6.5 9.8 6.5 14.6 0 5.7-3.8 11.4-11.4 11.4-6.3 0-7.2-4.6-7.2-6.8.1-4.3 4.3-5.8 5.9-4.3 1.2 1.1.4 2.7-.2 2.5-.6-.1.6-1.2-.6-1.9-.6-.4-3.7.1-3.7 4z"/><path fill="#DE393A" d="M31 28.8v14c0 1.9 2.1 1.6 2.1 1.6h9.3c1.2 0 2.6 2.3 2.6 2.3s1.4-2.3 2.5-2.3h9.6s2 .2 2-1.8V28.7H31z"/><path fill="#3951A3" d="M31 13.1h28v15.7H31z"/><path fill="#FFF" d="M50.1 16.5c-.4 2.4-2.5 4.2-5.1 4.2-2.5 0-4.6-1.8-5.1-4.2-.5.9-.8 1.9-.8 3 0 3.3 2.6 5.9 5.9 5.9 3.3 0 5.9-2.6 5.9-5.9 0-1.1-.3-2.1-.8-3z"/><circle fill="#FEE05F" cx="39.1" cy="36.5" r="3"/><circle fill="#FEE05F" cx="50.9" cy="36.5" r="3"/>'),
    'ZA': ('南非', 'South Africa', '0 85.333 512 341.333', '<path fill="#FFF" d="M0 85.337h512v341.326H0z"/><path d="M114.024 256.001 0 141.926v228.17z"/><path fill="#ffb915" d="M161.192 256 0 94.7v47.226l114.024 114.075L0 370.096v47.138z"/><path fill="#007847" d="M509.833 289.391c.058-.44.804-.878 2.167-1.318v-65.464H222.602L85.33 85.337H0V94.7L161.192 256 0 417.234v9.429h85.33l137.272-137.272h287.231z"/><path fill="#000c8a" d="M503.181 322.783H236.433l-103.881 103.88H512v-103.88z"/><path fill="#e1392d" d="M503.181 189.217H512V85.337H132.552l103.881 103.88z"/>'),
    'ZM': ('赞比亚', 'Zambia', '0 85.333 512 341.333', '<path fill="#496E2D" d="M0 85.331h512v341.337H0z"/><path fill="#FF9811" d="M490.668 195.476h-48c0-8.836-7.164-16-16-16s-16 7.164-16 16h-48c0 8.836 7.697 16 16.533 16h-.533c0 8.836 7.162 16 16 16 0 8.836 7.162 16 16 16h32c8.836 0 16-7.164 16-16 8.836 0 16-7.164 16-16h-.533c8.837 0 16.533-7.164 16.533-16z"/><path fill="#D80027" d="M341.337 255.994h56.888v170.663h-56.888z"/><path fill="#FF9811" d="M455.112 255.994H512v170.663h-56.888z"/><path d="M398.225 255.994h56.888v170.663h-56.888z"/>'),
    'ZW': ('津巴布韦', 'Zimbabwe', '0 85.333 512 341.333', '<path d="M0 85.333h512V426.67H0z"/><g fill="#FFDA44"><path d="M0 134.196h512v48.868H0zM0 329.668h512v48.868H0z"/></g><path fill="#057f44" d="M0 85.333h512v48.868H0z"/><g fill="#D80027"><path d="M0 183.069h512v48.868H0zM0 280.806h512v48.868H0z"/></g><path fill="#057f44" d="M0 378.542h512v48.128H0z"/><path fill="#FFF" d="M276.992 255.996 106.329 426.659H0V85.333h106.329z"/><path d="M256 255.996 85.334 426.662h20.987l170.667-170.666L106.321 85.33H85.334z"/><path fill="#D80027" d="m102.465 202.57 13.259 40.812h42.917l-34.718 25.226 13.26 40.814-34.718-25.224-34.72 25.224 13.262-40.814-34.718-25.226h42.915z"/><path fill="#FFDA44" d="m138.94 259.335-34.559-12.243s-2.553-23.955-2.708-24.766c-1.173-6.18-6.603-10.851-13.123-10.851-7.376 0-13.357 5.98-13.357 13.357 0 1.223.178 2.402.486 3.528l-9.689 9.755h17.229c0 17.882-13.344 17.882-13.344 35.691l7.402 17.809h44.522l7.422-17.809h-.004a17.782 17.782 0 0 0 1.381-5.231c6.397-2.589 8.342-9.24 8.342-9.24z"/>'),
}


def flag_emoji(code):
    if code not in COUNTRY_DATA:
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def country_name(code):
    info = COUNTRY_DATA.get(code)
    return "%s %s (%s)" % (info[0], info[1], code) if info else code or "—"


def flag_svg(code, x, cy, size):
    """Only paths compiled into the program can enter an SVG document."""
    info = COUNTRY_DATA.get(code)
    if not info:
        return ""
    view, shapes = info[2:]
    height = size * (0.5 if code == "CA" else 2 / 3)
    label = html.escape(country_name(code))
    return ('<svg x="%g" y="%g" width="%g" height="%g" viewBox="%s" '
            'role="img" aria-label="%s" overflow="hidden"><title>%s</title>%s</svg>' %
            (x, cy - height / 2, size, height, view, label, label, shapes))


def country_html(code):
    if code not in COUNTRY_DATA:
        return html.escape(code or "—")
    return ('<span class="country">' + flag_svg(code, 0, 6, 24) + '<span>' +
            html.escape(country_name(code)) + '</span></span>')


def enrich_places(value):
    """JSON retains country_code for compatibility. Only add metadata for known codes."""
    if isinstance(value, list):
        return [enrich_places(item) for item in value]
    if isinstance(value, dict):
        result = {k: enrich_places(v) for k, v in value.items()}
        code = value.get("country_code")
        if code in COUNTRY_DATA:
            result.update(country_name=COUNTRY_DATA[code][1], country_name_zh=COUNTRY_DATA[code][0],
                          country_flag=flag_emoji(code))
        return result
    return value


def region_pair(value, available):
    code = value[1:-1]
    if code not in COUNTRY_DATA:
        return value
    zh = COUNTRY_DATA[code][0]
    icon = (flag_emoji(code) + " ") if os.name != "nt" else ""
    for candidate in (icon + zh + " " + code, icon + zh, zh + " " + code, icon + value, value):
        if width(candidate) <= available:
            return candidate
    return value


def country_header(b, group, cursor, route):
    code, asn = group["country"], group["asn"]
    if code not in COUNTRY_DATA:
        b.text(cursor, 41, code + "   /   " + asn, "fg", 17, 550, numeric=True)
    else:
        zh, en = COUNTRY_DATA[code][:2]
        b.nodes.append(flag_svg(code, cursor, 34, 42 if code == "CA" else 34))
        x = cursor + (54 if code == "CA" else 46)
        available = 1210 - x - (9 * width(route) + 24 if route else 0)
        parts = "%s  %s" % (zh, en)
        if width(parts) * 10 + 80 + width(asn) * 11 <= available:
            b.text(x, 41, zh, "white", 19, 680)
            x += width(zh) * 10 + 9
            b.text(x, 41, en, "fg", 18, 520)
            x += max(57, 10 * len(en)) + 12
            b.text(x, 41, "(" + code + ")   /   " + asn, "dim", 17, 550, numeric=True)
        else:
            b.text(x, 30, zh + "  ·  " + code, "white", 16, 650, limit=max(10, int(available / 9)))
            b.text(x, 52, asn + "  /  " + en, "dim", 15, 500, limit=max(13, int(available / 9)))
    if route:
        b.text(1220, 40, route, "dim", 15.5, 500, "end", limit=20)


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


LIST_STATES = {"cache": "本地缓存", "fresh": "已更新", "stale": "已过期", "unsupported": "未覆盖",
               "missing": "无缓存", "no_asn": "缺 ASN", "invalid": "数据异常", "cache_error": "缓存失败",
               "cooldown": "待重试", "error": "更新失败"}
RISK_TONES = ("green", "teal", "amber", "red")


def risk_tone(info):
    if info["score"] is None:
        return "muted"
    if info["limited"] and info["score"] < 40:
        return "amber"
    return RISK_TONES[rating(info["score"])]


def verdict(info):
    if info["score"] is None:
        return "证据不足"
    return info["rating"] + "风险" + (" · 有限" if info["limited"] else "")


def list_state(record):
    if record["hit"] is True:
        return "命中", "amber" if record["id"] == "tor" else "red"
    if record["hit"] is False:
        return "未命中", "green"
    return LIST_STATES.get(record["state"], "未知"), "muted"


def signal_text(category):
    if category["points"] is None:
        return "暂无数据"
    if not category["evidence"]:
        return "已查项无加分"
    return "、".join(v["reason"] for v in category["evidence"])


def brief_reputation(service):
    if service["state"] not in ("ok", "partial"):
        return field(None)
    if service["id"] == "vt":
        n = service["votes"]["malicious"]
        return field(str(n) + " 恶意", "red" if n >= 3 else "amber" if n else "green")
    if service["id"] == "crowd":
        word = service.get("reputation")
        value = {"safe": "安全", "benign": "正常", "suspicious": "可疑", "malicious": "恶意",
                 "known": "已知", "neutral": "中性", "unknown": "未知"}.get(word)
        return field(value, {"malicious": "red", "suspicious": "amber", "safe": "green"}.get(word, "muted"))
    risk = service["score"]
    return field("%g" % risk, RISK_TONES[rating(risk)]) if risk is not None else field(None)


def reputation_details(entries):
    for entry in entries:
        if entry["state"] != "ok":
            continue
        if entry["id"] == "abuse":
            n = entry.get("reports_90d")
            unique = entry.get("reporters")
            yield "AbuseIPDB    近 90 天举报 %s 次  ·  独立举报者 %s" % (
                n if n is not None else "未知", unique if unique is not None else "未知")
        if entry["id"] == "vt":
            votes = entry["votes"]
            yield "VirusTotal    " + "  /  ".join("%s %s" % (title, votes[k] if votes[k] is not None else "—")
                for k, title in (("malicious", "恶意"), ("suspicious", "可疑"), ("harmless", "无害"),
                                 ("undetected", "未判定")))
        if entry["id"] == "crowd" and entry.get("behaviors"):
            yield "CrowdSec    " + "、".join(entry["behaviors"])


def intel_layout(bundle, columns, put, matrix, note, mixed):
    scorecard = bundle["summary"]
    tag = " · 出口 " + bundle["exit_id"] if mixed else ""
    put("section", "", "综合风险" + tag, bundle["network"] + "  /  " + bundle["network_basis"])
    put("summary", scorecard)
    if bundle.get("asn_conflict"):
        note("ASN 来源存在分歧。无多数结论时不做 ASN-DROP 判定。", "amber")
    if bundle.get("asn_input"):
        note("ASN 由本次查询手动提供。", "link")
    if scorecard["limited"]:
        note("覆盖有限，分数只反映已取得的信号。缺少数据不能证明安全。", "amber")
    else:
        note("本地评估取最高分类分，加其余分类分之和的 10%，上限 100。")
    online = any(service["state"] != "offline" for service in bundle["sources"])
    if online:
        entries = [service for service in bundle["sources"] if service["id"] != "freegeo"]
        put("section", "", "声誉与网络信号" + tag, "已授权地址查询" if bundle["submitted"] else "出口自查")
        short = {} if columns >= 7 else {"technik": "Technik", "proxycheck": "ProxyChk", "abuse": "AbuseIP", "vt": "VT"}
        for part in chunks(entries, columns):
            matrix("情报源", [field(short.get(x["id"], x["name"]), "fg") for x in part])
            matrix("状态", [chip(BAD_SOURCE[x["state"]], {"ok": "green", "partial": "link", "missing_key": "muted",
                             "needs_ip": "muted", "disabled": "muted"}.get(x["state"], "amber")) for x in part])
            matrix("声誉", [brief_reputation(x) for x in part])
            for k in ("is_vpn", "is_proxy", "is_tor", "is_datacenter", "is_abuse"):
                matrix(FLAGS[k], [flag_cell(x["flags"].get(k)) for x in part])
            put("gap")
        for text in reputation_details(entries):
            note(text, "link")
        for entry in bundle["sources"]:
            if entry.get("curl_code"):
                note("%s   连接失败（curl %d）" % (entry["name"], entry["curl_code"]), "amber")
        if any(x["state"] == "missing_key" for x in entries):
            note("无密钥表示接口未调用。精简数据与缺失字段均不视为否。")
    put("section", "", "本地名单" + tag, "已核对 %d / 6  ·  命中 %d" %
        (scorecard["lists_checked"], scorecard["matches"]))
    for part in chunks(bundle["lists"], min(3, columns)):
        matrix("名单", [field(x["name"], "fg") for x in part])
        matrix("结果", [chip(*list_state(x)) for x in part])
        matrix("记录数", [field(("{:,}".format(x["records"]) if x["records"] is not None else None), "muted") for x in part])
        put("gap")
    if any(x["id"] == "tor" and x["hit"] for x in bundle["lists"]):
        note("Tor 出口表示匿名网络信号，不能单独证明存在恶意行为。")
    locations = [x for x in bundle["sources"] if x["state"] in ("ok", "partial")
                 and x["id"] in ("technik", "ipapi", "freegeo", "proxycheck")]
    if locations:
        put("section", "", "地理位置对照" + tag, "IP 数据库估算")
        for part in chunks(locations, max(1, min(4, (columns + 1) // 2))):
            matrix("来源", [field(x["name"], "fg") for x in part])
            matrix("国家地区", [region_cell(x.get("country_code")) if x.get("country_code")
                                  else field(x.get("country"), "link") for x in part])
            matrix("省州", [field(x.get("region")) for x in part])
            matrix("城市", [field(x.get("city")) for x in part])
            matrix("ASN", [field(x.get("asn"), "teal") for x in part])
            put("gap")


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
        route = {"direct": "直连", "demo": "离线演示", "offline": "离线"}.get(report["route"], "代理")
        put("section", "01", "指定 IP 查询" if report.get("target_lookup") else "出口信息", route + "  /  " + family)
        if mixed:
            note("各库看到的出口不同，请按出口编号分别阅读。", "amber")
        for letter, item in sorted(exits.items()):
            subset = [v for v in valid if v["exit_id"] == letter]
            country = majority([v["country_code"] for v in subset if v.get("country_code")])
            asn = majority([v["asn"] for v in subset if v.get("asn")])
            if report.get("target_lookup"):
                total = row["intel"][0]["summary"]
                count = "%s / 6" % total["lists_checked"] if report["route"] == "offline" else "%s / 6" % total["sources_used"]
            else:
                count = "%d / %d" % (len(subset), len(checks))
            label = "查询地址" if report.get("target_lookup") else ("出口 " + letter) if mixed else "出口地址"
            put("identity", label, item["ip"],
                "IPv%d" % item["version"], country or "未知", asn or "未知",
                count)
            loc = row.get("locations", {}).get(letter)
            if loc:
                note("IP 位置估计    " + place_label(loc) + "    /    " + location_caption(loc),
                     "amber" if loc["status"] == "conflict" else "link")
        if not valid:
            note("未取得有效的公网地址。", "red")
        if mixed and row.get("intel"):
            note("存在多个出口，仅核对首个出口的额外自查信号；其余出口仅做本地匹配。", "amber")
        for item in checks:
            if "error" in item:
                note(item["provider"] + "   " + item["error"], "amber")
        for bundle in row.get("intel", []):
            intel_layout(bundle, columns, put, matrix, note, mixed)
        if valid and not report.get("target_lookup") and not (len(checks) == 1 and valid[0]["provider"] == "ipify"):
            put("section", "02", "IP 类型属性", "%d 个数据源" % len(checks))
            for part in chunks(checks, columns):
                matrix("数据库", [field(x["provider"], "fg") for x in part])
                if mixed:
                    matrix("出口", [field(x.get("exit_id"), "amber") for x in part])
                matrix("使用类型", [type_cell(x.get("usage")) for x in part])
                matrix("网络类型", [type_cell(x.get("company")) for x in part])
                if row.get("locations"):
                    matrix("省州", [field(x.get("region_zh") or x.get("region")) for x in part])
                    matrix("城市", [field(x.get("city_zh") or x.get("city")) for x in part])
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
    sequence = 0
    for index, data in enumerate(rows):
        if data[0] == "section":
            sequence = 1 if data[2] in ("出口信息", "指定 IP 查询") else sequence + 1
            rows[index] = ("section", "%02d" % sequence, data[2], data[3])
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
            icon = flag_emoji(cc) if os.name != "nt" else ""
            place = (icon + " " + country_name(cc)).strip()
            for line in wrap("%s  %s  %s  %s  ·  %s" % (address, family, place, asn, count), cols - name_w):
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
                if title == "情报源" and width(text) > size - 2:
                    text = {"TechnikNews": "Technik", "proxycheck": "ProxyChk", "VirusTotal": "VT",
                            "AbuseIPDB": "AbuseIP"}.get(text, text)
                if title in ("地区", "国家地区") and re.fullmatch(r"\[[A-Z]{2}\]", text):
                    text = region_pair(text, size - 2)
                label = fit(text, size - 2, True)
                line += " " + paint(label, tone, tone.startswith("@")) + " "
            lines.append(line)
        elif kind == "summary":
            info = args[0]
            score_value = info["score"]
            value = str(score_value) if score_value is not None else "—"
            lines.append(paint(fit("评分  " + value + "/100  " + verdict(info), cols).rstrip(), risk_tone(info), True))
            for item in info["categories"]:
                points = "—" if item["points"] is None else str(item["points"])
                lines.append(paint(fit(item["label"], 10), "link") + paint(points.rjust(3) + "/" + str(item["cap"]), "fg"))
                lines.extend(paint("  " + line, "muted") for line in wrap(signal_text(item), cols - 2))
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
                        (710, "自治系统", asn), (934, "名单覆盖" if report["route"] == "offline" else "数据源", count))
            for x, name, value in x_values:
                if x != 60:
                    rect(x - 25, y + 15, 1, 48, TONE["line"])
                if name == "国家或地区" and value in COUNTRY_DATA:
                    zh, en = COUNTRY_DATA[value][:2]
                    text(x, y + 26, name + "  ·  " + value, "muted", 16)
                    emit(flag_svg(value, x, y + 51, 30))
                    if width(zh) + width(en) <= 14:
                        text(x + 38, y + 57, zh + " " + en, "fg", 16, True)
                    else:
                        text(x + 38, y + 57, fit(zh, 14).rstrip(), "fg", 17, True)
                    continue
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
                if title in ("地区", "国家地区") and re.fullmatch(r"\[[A-Z]{2}\]", label) and label[1:3] in COUNTRY_DATA:
                    code = label[1:3]
                    place = COUNTRY_DATA[code][0]
                    if width(place) * 9 + 38 > step - 10:
                        place = code
                    start = x - (32 + width(place) * 8.5) / 2
                    emit(flag_svg(code, start, y + 16, 25))
                    text(start + 32, y + 22, place, "link", 16)
                elif tone.startswith("@"):
                    w = min(108, step - 12)
                    pill(x - w / 2, y + 3, w, label, tone[1:])
                else:
                    px = 17 if tone in ("muted", "faint") else 18
                    text(x, y + 23, fit(label, int((step - 12) / (px * 0.62))).rstrip(), tone, px, title in ("数据库", "服务商", "名单", "情报源"), "middle")
            y += 33
        elif kind == "summary":
            info = args[0]
            tint = risk_tone(info)
            rect(left, y, 212, 193, "#152840", 10)
            rect(left + 14, y + 13, 4, 166, TONE[tint], 2)
            text(150, y + 34, "综合风险分", "muted", 16, True, "middle")
            text(150, y + 98, str(info["score"]) if info["score"] is not None else "—", tint, 57, True, "middle")
            pill(72, y + 114, 156, verdict(info), tint, 29)
            text(150, y + 172, "名单命中  %d / %d" % (info["matches"], info["lists_checked"]),
                 "muted", 15, False, "middle")
            for i, c in enumerate(info["categories"]):
                top = y + i * 39
                if not i % 2:
                    rect(270, top, right - 270, 36, "#142238", 5)
                text(287, top + 25, c["label"], "link", 17, True)
                rect(395, top + 14, 221, 8, "#2b405b", 4)
                n = c["points"]
                tone = (RISK_TONES[rating(n)] if n < 25 else "amber" if n < 55 else "orange" if n < 70 else "red") if n is not None else "muted"
                if n:
                    rect(395, top + 14, 221 * n / c["cap"], 8, TONE[tone], 4)
                text(678, top + 25, "%s / %d" % (str(n) if n is not None else "—", c["cap"]), tone, 17, True, "middle")
                text(740, top + 24, fit(signal_text(c), 36).rstrip(), "muted", 16)
            y += 200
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


def intel_html(bundle):
    def cells(row):
        return "<tr>" + "".join("<td>" + (country_html(x[0]) + html.escape(x[1])
                                           if isinstance(x, tuple) else html.escape(str(x))) + "</td>"
                                    for x in row) + "</tr>"

    def table(labels, rows):
        head = "".join("<th>" + html.escape(x) + "</th>" for x in labels)
        return "<table><thead><tr>" + head + "</tr></thead><tbody>" + "".join(cells(r) for r in rows) + "</tbody></table>"

    result = bundle["summary"]
    evidence = []
    for row in result["categories"]:
        detail = "、".join(v["reason"] + " +" + str(v["weight"]) for v in row["evidence"])
        evidence.append([row["label"], str(row["points"]) if row["points"] is not None else "—",
                         row["cap"], detail or signal_text(row)])
    sources = []
    for item in bundle["sources"]:
        location = place_label(item)
        code = item.get("country_code")
        if code in COUNTRY_DATA:
            place = (code, (" / " + location) if location else "")
        else:
            place = " / ".join(x for x in (item.get("country"), code, location) if x) or "—"
        note = " · ".join(reputation_details([item])) or brief_reputation(item)[0]
        if item.get("curl_code"):
            note = "curl %d" % item["curl_code"]
        sources.append([item["name"], BAD_SOURCE[item["state"]], item.get("http", "—"),
                        place, item["asn"] or "—", note])
    lists = []
    for item in bundle["lists"]:
        ts = item["fetched"]
        stamp = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M") if ts else "—"
        lists.append([item["name"], list_state(item)[0], LIST_STATES.get(item["state"], "未知"), stamp])
    title = "综合风险与名单依据 · " + bundle["ip"]
    return ("<details><summary>" + html.escape(title) + "</summary>"
            + "<p>每类只取最高项。总分为最高一类加其余分类分总和的 10%，四舍五入，上限 100。"
            "分档为 0–15 较低、16–39 低、40–69 中、70–100 高。评分是本地模型，不是恶意概率。</p>"
            + table(["类别", "分数", "上限", "已知信号"], evidence)
            + table(["来源", "状态", "HTTP", "估计位置", "ASN", "声誉依据"], sources)
            + table(["名单", "结果", "状态", "下载时间 UTC"], lists)
            + "</details>")


# Each overview is a self-contained vector scene. The same scene supplies the
# on-screen dashboard, the PNG download and the clipboard, without a server.
class Board:
    ink = {"white": "#f2f7ff", "dim": "#9baec5", "quiet": "#8299b4", "stroke": "#263951",
           "surface": "#121f32", "inset": "#19293e", "paper": "#0b1525", "blue": "#8ac4ff",
           **TONE}
    face = "Inter,system-ui,-apple-system,Segoe UI,PingFang SC,Microsoft YaHei,sans-serif"
    mono = "SFMono-Regular,Menlo,Consolas,monospace"

    def __init__(self, w):
        self.w = w
        self.nodes = []

    def box(self, x, y, w, h, tone, radius=0, border=False, alpha=1):
        edge = ' stroke="#263951"' if border else ""
        self.nodes.append('<rect x="%g" y="%g" width="%g" height="%g" rx="%g" fill="%s" opacity="%g"%s/>' %
                          (x, y, max(0, w), h, radius, self.ink[tone], alpha, edge))

    def text(self, x, y, value, tone="fg", size=17, weight=500, anchor="start", numeric=False, limit=None):
        label = str(value)
        original = label
        if limit:
            label = fit(label, limit).rstrip()
        title = "<title>" + html.escape(original) + "</title>" if label != original else ""
        self.nodes.append('<text x="%g" y="%g" fill="%s" font-family="%s" font-size="%g" font-weight="%s" '
                          'text-anchor="%s">%s%s</text>' % (x, y, self.ink[tone], self.mono if numeric else self.face,
                                                          size, weight, anchor, title, html.escape(label)))

    def dot(self, x, y, tone, radius=4):
        self.nodes.append('<circle cx="%g" cy="%g" r="%g" fill="%s"/>' % (x, y, radius, self.ink[tone]))

    def badge(self, x, y, w, value, tone):
        self.box(x, y, w, 27, tone, 6, alpha=0.13)
        self.text(x + w / 2, y + 19, value, tone, 15.5, 650, "middle")

    def panel(self, x, y, title, hint=None, w=488, h=268):
        self.box(x, y, w, h, "surface", 15, True)
        self.text(x + 21, y + 33, title, "white", 20, 680)
        if hint:
            self.text(x + w - 21, y + 32, hint, "dim", 15, 500, "end", limit=34)

    def finish(self, h):
        return ('<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-label="IP 检测总览" width="%d" height="%d" '
                'viewBox="0 0 %d %d"><title>IP 质量检测 · 一屏总览</title>'
                '<rect width="100%%" height="100%%" fill="%s"/>%s</svg>' %
                (self.w, h, self.w, h, self.ink["paper"], "".join(self.nodes)))


def exit_groups(report):
    # A split route gets independent panels. Never combine unrelated IPs.
    groups = []
    for row in report["results"]:
        checks = row["checks"]
        good = [c for c in checks if "error" not in c]
        by_exit = {b["exit_id"]: b for b in row.get("intel", [])}
        for tag in dict.fromkeys([c["exit_id"] for c in good] or ["A"]):
            local = [c for c in good if c["exit_id"] == tag]
            mixed = row.get("same_egress") is False
            cohort = local if mixed else checks
            item = local[0] if local else {}
            version = item.get("version", row["requested_family"])
            family = ("IPv%d" % version) if version in (4, 6) else "自动"
            label = family + (" · 出口 " + tag if mixed else "")
            bundle = by_exit.get(tag)
            country = majority([d["country_code"] for d in local if d.get("country_code")])
            asn = majority([d["asn"] for d in local if d.get("asn")])
            groups.append(dict(row=row, tag=tag, checks=cohort, local=local, bundle=bundle, mixed=mixed,
                               location=row.get("locations", {}).get(tag),
                               family=family, label=label, ip=item.get("ip", "未取得地址"),
                               country=country or (bundle or {}).get("country_code") or "—",
                               asn=asn or (bundle or {}).get("asn") or "ASN 未知"))
    return sorted(groups, key=lambda g: not bool(g["local"]))


def board_header(b, report, group, narrow):
    for i, h in enumerate((12, 22, 32, 23)):
        b.box(25 + i * 9, 49 - h, 6, h, "accent", 2)
    b.text(74, 44, "IP 质量检测", "white", 25, 720)
    route = {"demo": "演示", "direct": "直连", "offline": "离线"}.get(report["route"], "代理")
    if report.get("target_lookup"):
        route += " · 指定 IP"
    if report["demo"]:
        b.badge(b.w - 195, 20, 170, "离线演示 · 合成数据", "amber")
    else:
        b.text(b.w - 25, 40, header_label(report), "dim", 14 if narrow else 16, 500, "end", True)
    long_ip = len(group["ip"]) > 24
    if narrow:
        b.text(24, 82, group["ip"], "accent", 17 if long_ip else 22, 650, numeric=True)
        code = group["country"]
        if code in COUNTRY_DATA:
            b.nodes.append(flag_svg(code, 24, 103, 32))
            b.text(66, 109, country_name(code), "fg", 16, 620, limit=49)
            b.text(24, 134, "   /   ".join((group["label"], group["asn"], route)), "dim", 16)
            return 152
        b.text(24, 108, "   /   ".join((group["label"], code, group["asn"], route)), "dim", 16)
        return 125
    b.box(244, 21, 1, 26, "stroke")
    b.text(269, 42, group["ip"], "accent", 17 if long_ip else 23, 650, numeric=True)
    cursor = 269 + max(147, width(group["ip"]) * (10.5 if long_ip else 14.1) + 18)
    b.badge(cursor, 20, 75, group["family"], "blue")
    cursor += 94
    if group["mixed"]:
        route = group["label"] + "  ·  " + route
    elif report["demo"]:
        route = ""
    country_header(b, group, cursor, route)
    return 69


def risk_panel(b, x, y, bundle):
    info = bundle["summary"]
    score_value = info["score"]
    tone = risk_tone(info) if score_value is not None else "quiet"
    b.panel(x, y, "综合风险", bundle["network"] + "  /  " + bundle["network_basis"])
    cx, cy, r = x + 102, y + 140, 61
    for color, pct in [("stroke", 100), (tone, score_value)]:
        if not pct:
            continue
        length = 2 * math.pi * r
        b.nodes.append('<circle cx="%g" cy="%g" r="%g" fill="none" stroke="%s" stroke-width="10" '
                       'stroke-linecap="round" stroke-dasharray="%g %g" transform="rotate(-90 %g %g)"/>' %
                       (cx, cy, r, b.ink[color], length * pct / 100, length, cx, cy))
    b.text(cx, cy + 7, score_value if score_value is not None else "—", tone, 47, 700, "middle", True)
    b.text(cx, cy + 33, "满分 100", "dim", 15.5, 500, "middle")
    b.badge(x + 24, y + 222, 156, verdict(info), tone)
    for i, entry in enumerate(info["categories"]):
        yy = y + 73 + i * 39
        value = entry["points"]
        c = "quiet" if value is None else "teal" if value < 25 else "amber" if value < 55 else "orange" if value < 70 else "red"
        b.text(x + 201, yy + 5, entry["label"], "fg", 16.5)
        b.box(x + 295, yy - 4, 116, 8, "stroke", 4)
        if value:
            b.box(x + 295, yy - 4, 116 * value / entry["cap"], 8, c, 4)
        b.text(x + 464, yy + 6, value if value is not None else "—", c, 18, 650, "end", True)


def database_panel(b, x, y, checks):
    ok = sum("error" not in v for v in checks)
    b.panel(x, y, "数据源对照", "%d / %d  已返回" % (ok, len(checks)),
            h=118 if b.w == 536 and len(checks) == 1 else 268)
    for xx, key, align in [(21, "来源", "start"), (165, "地区", "middle"), (248, "类型", "middle"),
                           (335, "风险分", "middle"), (466, "耗时", "end")]:
        b.text(x + xx, y + 62, key, "dim", 15, 500, align)
    b.box(x + 20, y + 73, 448, 1, "stroke")
    for index, result in enumerate(checks):
        line = y + 96 + index * min(25, 156 / max(1, len(checks) - 1))
        b.text(x + 21, line, result.get("provider", "—"), "fg", 17, 580, limit=12)
        if "error" in result:
            b.text(x + 466, line, result["error"], "orange", 15.5, 500, "end", limit=35)
            continue
        code = result.get("country_code")
        if code in COUNTRY_DATA:
            name = COUNTRY_DATA[code][0]
            label = name if width(name) <= 6 else code
            b.nodes.append(flag_svg(code, x + 125, line - 6, 24))
            b.text(x + 156, line, label, "blue", 15, 520)
        else:
            b.text(x + 165, line, code or "—", "blue", 16.5, 500, "middle", True)
        value = result.get("usage") or result.get("company")
        b.text(x + 248, line, value or "—", "dim" if not value else "fg", 16, 500, "middle", limit=8)
        score_value = result.get("score")
        b.text(x + 335, line, ("%g" % round(score_value, 1)) if score_value is not None else "—",
               GRADE_STYLE[grade(score_value)] if score_value is not None else "quiet", 17, 640, "middle", True)
        b.text(x + 466, line, "%d ms" % result["elapsed_ms"] if "elapsed_ms" in result else "—",
               "dim", 15.5, 500, "end", True)


def lists_panel(b, x, y, bundle):
    info = bundle["summary"]
    b.panel(x, y, "本地名单", "已核对 %d / 6" % info["lists_checked"])
    b.text(x + 138, y + 32, "%d 命中" % info["matches"] if info["lists_checked"] else "无有效名单",
           "red" if info["matches"] else "green" if info["lists_checked"] else "amber", 16, 650)
    names = {"drop4": "Spamhaus IP", "drop6": "Spamhaus v6", "asndrop": "Spamhaus ASN",
             "et": "ET Compromised", "blocklist": "Blocklist.de", "tor": "Tor Exit", "cins": "CINS Army"}
    for i, row in enumerate(bundle["lists"]):
        xx, yy = x + 21 + 232 * (i % 2), y + 65 + 31 * (i // 2)
        label, tone = list_state(row)
        tint = "dim" if tone == "muted" else tone
        b.dot(xx + 3, yy - 6, tint, 3.3)
        b.text(xx + 14, yy, names.get(row["id"], row["name"]), "fg", 15.5)
        b.text(xx + 211, yy, label, tint, 15.5, 550, "end")
    b.box(x + 21, y + 148, 446, 1, "stroke")
    geo = [item for item in bundle["sources"] if item.get("state") in ("ok", "partial")
           and item["id"] in ("freegeo", "technik", "ipapi", "proxycheck")]
    b.text(x + 21, y + 181, "位置对照", "white", 18, 650)
    if geo:
        b.text(x + 465, y + 180, "%d 个来源" % len(geo), "dim", 15, 500, "end")
        for idx, entry in enumerate(geo):
            xx, yy = x + 21 + 232 * (idx % 2), y + 211 + 31 * (idx // 2)
            place = (entry.get("city_zh") or entry.get("city") or entry.get("region_zh")
                     or entry.get("region") or entry.get("country_code") or entry.get("country") or "—")
            b.text(xx, yy, entry["name"], "dim", 15.5, limit=12)
            b.text(xx + 211, yy, place, "blue", 16, 550, "end", limit=12)
    else:
        b.text(x + 21, y + 223, "没有可用的位置数据", "dim", 16)


def reputation_panel(b, x, y, bundle):
    entries = [s for s in bundle["sources"] if s["id"] != "freegeo"]
    b.panel(x, y, "声誉与网络信号", "%d / 6  有效" % bundle["summary"]["sources_used"])
    for i, source in enumerate(entries):
        yy = y + 70 + 35 * i
        label, tone = reputation_label(source)
        b.text(x + 21, yy, source["name"], "fg", 16.5, 550)
        b.text(x + 248, yy, BAD_SOURCE[source["state"]], "dim", 15, 500, "middle")
        b.text(x + 465, yy, label, tone, 16, 580, "end")


def reputation_label(entry):
    state = entry["state"]
    if state not in ("ok", "partial"):
        tone = "dim" if state in ("disabled", "missing_key", "offline", "needs_ip") else "orange"
        return BAD_SOURCE[state], tone
    if entry["id"] == "vt":
        bad = entry["votes"]["malicious"]
        return "%d 恶意 · %s 可疑" % (bad, entry["votes"].get("suspicious") or 0), (
            "red" if bad else "amber" if entry["votes"].get("suspicious") else "green")
    if entry["id"] == "abuse":
        reports = entry.get("reports_90d")
        return ("%g 分 · %s 次举报" % (entry["score"], reports if reports is not None else "—"),
                RISK_TONES[rating(entry["score"])])
    if entry["id"] == "proxycheck" and entry.get("score") is not None:
        return "%g 分" % entry["score"], RISK_TONES[rating(entry["score"])]
    if entry["id"] == "crowd":
        return brief_reputation(entry)
    flags = entry.get("flags", {})
    found = [FLAGS.get(k, "异常") for k, v in flags.items() if v is True]
    if found:
        return " · ".join(found[:2]), "amber"
    return ("精简数据", "dim") if state == "partial" else ("已返回", "teal")


def reputation_strip(b, x, y, bundle):
    b.box(x, y, 1488, 77, "surface", 13, True)
    b.text(x + 21, y + 33, "声誉信号", "white", 18, 650)
    b.text(x + 21, y + 57, "%d / 6 有效" % bundle["summary"]["sources_used"], "dim", 15)
    for i, source in enumerate(e for e in bundle["sources"] if e["id"] != "freegeo"):
        xx = x + 136 + i * 224
        b.box(xx, y + 16, 1, 45, "stroke")
        b.text(xx + 24, y + 31, source["name"], "dim", 16, 540)
        label, tone = reputation_label(source)
        b.dot(xx + 28, y + 52, tone)
        b.text(xx + 43, y + 58, label, tone, 17, 650, limit=19)


def signals_panel(b, x, y, group):
    checks = group["local"]
    b.panel(x, y, "风险信号", "标记数 / 有数据的来源")
    for i, (flag, label) in enumerate([("is_proxy", "代理"), ("is_vpn", "VPN"), ("is_tor", "Tor"),
                                       ("is_datacenter", "机房"), ("is_abuse", "滥用"), ("is_bot", "机器人")]):
        values = [v.get("flags", {}).get(flag) for v in checks]
        known = sum(v is not None for v in values)
        yes = sum(v is True for v in values)
        tone = "red" if yes else "teal" if known else "quiet"
        yy = y + 70 + i * 34
        b.text(x + 21, yy, label, "fg", 16.5)
        for j, val in enumerate(values):
            c = "quiet" if val is None else "orange" if val else "teal"
            slot = min(180, 216 / max(1, len(values)))
            b.box(x + 124 + j * slot, yy - 12, slot - 6, 10, c, 3, alpha=0.35 if val is None else 0.9)
        b.text(x + 465, yy, "%d / %d" % (yes, known) if known else "未提供", tone, 16.5, 600, "end")


def score_panel(b, x, y, group):
    b.panel(x, y, "风险评分", "各库独立计分")
    scored = [v for v in group["checks"] if v.get("provider") in SCORED]
    if not scored:
        b.text(x + 22, y + 100, "该来源没有可用的风险分", "dim")
    for i, item in enumerate(scored):
        yy = y + 85 + i * 47
        num = item.get("score")
        b.text(x + 21, yy, item["provider"], "fg", 17)
        b.box(x + 138, yy - 10, 207, 8, "stroke", 4)
        if num is not None:
            tone = GRADE_STYLE[grade(num)]
            if num:
                b.box(x + 138, yy - 10, num * 2.07, 8, tone, 4)
            b.text(x + 464, yy, "%g  %s" % (num, GRADES[grade(num)]), tone, 17, 600, "end")
        else:
            b.text(x + 464, yy, "未知", "dim", 16, 500, "end")


def service_groups(row):
    for key in ("media", "ai", "web", "other", "regional"):
        items = [v for v in row["sites"] if v["group"] == key]
        if items:
            title = {"media": "流媒体", "ai": "AI 服务", "web": "搜索与站点",
                     "other": "其他", "regional": REGIONS.get(row.get("region"), ("地区服务",))[0].split(" · ")[0]}[key]
            yield title, items


def service_state(site):
    value = site.get("result") or ("超时" if "超时" in site.get("error", "") else "失败")
    return value, RESULT_STYLE.get(value, "dim")


def services_panel(b, y, row, small):
    lines = []
    for title, group in service_groups(row):
        parts = [group] if small else list(chunks(group, 7))
        lines.extend((title if i == 0 else "续", part) for i, part in enumerate(parts))
    if not lines:
        return y
    n = len(row["sites"])
    step = 39 if len(lines) > 6 else 43
    h = 57 + step * len(lines)
    b.panel(24, y, "服务与地区", "%d 个站点" % n, w=b.w-48, h=h)
    if not small:
        b.text(206, y + 32, "可达仅表示站点响应，地区以站点或边缘节点为准", "dim", 15.5)
    for i, (name, part) in enumerate(lines):
        yy = y + 45 + i * step
        b.text(44, yy + 24, name, "link" if name != "续" else "quiet", 16.5, 600, limit=13)
        if small:
            tones = [service_state(item)[1] for item in part]
            passed = sum(v in ("green", "teal") for v in tones)
            bad = sum(v in ("red", "orange") for v in tones)
            b.text(190, yy + 24, "响应 %d" % passed, "teal", 16, 550)
            b.text(294, yy + 24, "需关注 %d" % bad, "red" if bad else "dim", 16, 550)
            b.text(474, yy + 24, "共 %d" % len(part), "fg", 16, 600, "end")
            continue
        cell = 1326 / max(3, len(part))
        for index, item in enumerate(part):
            xx = 172 + index * cell
            label, tone = service_state(item)
            cc = item.get("country_code")
            b.box(xx, yy, cell - 8, 35, "inset", 7)
            b.dot(xx + 13, yy + 17, tone, 4.2)
            tight = cc and cell < 235 and len(label) >= 3
            b.text(xx + 24, yy + 23, item["name"], "fg", 14.5 if tight else 16, 560, limit=9)
            right = xx + cell - (17 if tight else 21)
            b.text(right, yy + 23, label, tone, 16, 650, "end")
            edge = right - len(label) * 16 - 9
            name_end = xx + 24 + width(item["name"]) * (8.6 if tight else 9.7)
            room = edge - name_end - 6
            if cc in COUNTRY_DATA and room >= 18:
                zh = COUNTRY_DATA[cc][0]
                available = room - 29
                show_name = width(zh) * 7.6 <= available
                if show_name or room >= 49:
                    caption = zh if show_name else cc
                    length = width(caption) * 7.6 if show_name else 18
                    b.text(edge, yy + 23, caption, "dim", 14.5, 530, "end", not show_name)
                    edge -= length + 6
                fw = min(21, room)
                b.nodes.append(flag_svg(cc, edge - fw, yy + 17, fw))
                edge -= fw
            elif cc and room >= 24:
                b.text(edge, yy + 23, cc, "dim", 15, 500, "end", True)
                edge -= 20
            if cell >= 245 and edge - name_end >= 52 and item.get("http"):
                b.text((name_end + edge) / 2, yy + 23, item["http"], "dim", 15, 500, "middle", True)
    return y + h + 12


def location_strip(b, y, location, compact):
    if not location:
        return y
    warn = location["status"] == "conflict"
    tone = "amber" if warn else "accent"
    b.box(24, y - 4, b.w - 48, 34, tone, 8, alpha=0.08)
    b.nodes.append(('<g transform="translate(37 %d)" fill="none" stroke="%s" stroke-width="1.8">'
                    '<path d="M10 20Q2 12 2 8.5A8 8 0 1 1 18 8.5Q18 12 10 20Z"/>'
                    '<circle cx="10" cy="8.5" r="2.6"/></g>') % (y + 2, b.ink[tone]))
    if not compact:
        b.text(68, y + 19, "IP 位置估计", tone, 16.5, 650)
    b.text(67 if compact else 185, y + 19, place_label(location, not compact),
           "white", 17 if compact else 18, 620, limit=29 if compact else 99)
    b.text(b.w - 40, y + 19, location_caption(location), tone, 14.5 if compact else 16, 540, "end")
    return y + 39


def overview_svg(report, group, narrow=False):
    row, bundle = group["row"], group["bundle"]
    # Smaller reports avoid empty columns.
    target = report.get("target_lookup", False)
    identity_only = not bundle and not row["sites"] and len(group["checks"]) <= 1
    compact = narrow or identity_only
    b = Board(536 if compact else 1536)
    y = board_header(b, report, group, compact)
    y = location_strip(b, y, group.get("location"), compact)
    if bundle:
        risk_panel(b, 24, y, bundle)
    elif not group["local"]:
        b.panel(24, y, "出口检测", "未完成")
        for n, entry in enumerate(group["checks"][:7]):
            b.text(45, y + 65 + n * 29, entry.get("provider", "—"), "fg")
            b.text(490, y + 65 + n * 29, entry.get("error", "查询失败"), "orange", 15, 500, "end", limit=34)
    elif identity_only and group["local"][0].get("provider") == "ipify":
        b.panel(24, y, "出口 IP", "ipify", h=133)
        b.text(45, y + 78, "仅获取公网地址，未请求额外的风险数据。", "dim", 16)
        b.text(45, y + 108, "响应时间   %d ms" % group["local"][0]["elapsed_ms"], "fg", 17)
        y -= 135
    elif identity_only:
        signals_panel(b, 24, y, group)
    else:
        score_panel(b, 24, y, group)
    if not compact:
        if target and bundle:
            reputation_panel(b, 524, y, bundle)
        else:
            database_panel(b, 524, y, group["checks"])
        if bundle:
            lists_panel(b, 1024, y, bundle)
        else:
            signals_panel(b, 1024, y, group)
    y += 280
    if identity_only and group["local"] and group["local"][0].get("provider") != "ipify":
        database_panel(b, 24, y, group["checks"])
        y += 130
    elif compact and bundle and not row["sites"]:
        lists_panel(b, 24, y, bundle)
        y += 280
    if bundle and not compact and not target:
        reputation_strip(b, 24, y, bundle)
        y += 89
    y = services_panel(b, y, row, compact)
    if compact and row["sites"]:
        b.text(25, y + 21, "站点与数据源明细请见「完整报告」", "dim", 17)
        y += 32
    note = "本地生成 · 地址已掩码" if report["masked"] else "含完整 IP 地址，分享前请核对"
    if report["demo"]:
        note = "离线演示 · 合成数据"
    if report.get("stopped"):
        state = "代理失败，已停止"
    elif group["mixed"]:
        state = "多个出口分别展示，站点按实际线路检测"
    elif not report["complete"]:
        state = "部分项目未完成，请查看依据"
    else:
        state = "—  表示未提供" if not compact else ""
    if not compact and report["complete"] and bundle and not group["mixed"]:
        sources = group["local"] + [s for s in bundle["sources"] if s["state"] == "ok"]
        parts = []
        for k, label in (("is_proxy", "代理"), ("is_vpn", "VPN"), ("is_tor", "Tor"), ("is_datacenter", "机房"),
                         ("is_abuse", "滥用")):
            answers = [v.get("flags", {}).get(k) for v in sources]
            known = sum(t is not None for t in answers)
            if known:
                parts.append("%s %d/%d" % (label, sum(t is True for t in answers), known))
        if parts:
            state = "标记 / 有效来源     " + "    ·    ".join(parts)
    if compact and state:
        b.text(24, y + 18, state, "amber", 16)
        y += 28
    elif state:
        b.text(b.w / 2, y + 19, state, "dim" if report["complete"] and not group["mixed"] else "amber", 15, 500, "middle")
    b.text(24, y + 19, note, "amber" if not report["masked"] or report["demo"] else "dim", 16, 540)
    b.text(b.w - 24, y + 19, ("v" if compact else "IP QUALITY SAFE  /  ") + VERSION, "dim", 15, 550, "end", True)
    return b.finish(y + 36)


REPORT_CSS = r"""
:root {
  color-scheme: dark;
  --gap: clamp(9px,1.4vh,16px);
  --edge: clamp(12px,1.55vw,32px);
  --muted: #a0b3c9;
  font-family: system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
}
* {box-sizing:border-box}
[hidden] {display:none!important}
body {margin:0;background:#060e1b;color:#e9f3ff}
main {width:min(1920px,calc(100% - 2 * var(--edge)));margin:0 auto;padding:var(--gap) 0}
button,select {color:inherit;background:transparent;border:0;font:inherit;cursor:pointer}
button:focus-visible,select:focus-visible,[role=button]:focus-visible,summary:focus-visible {outline:3px solid #60dfd2;outline-offset:3px}
.tools,.actions,.tabs,.tools button,.choice {display:flex;align-items:center}
.tools {position:sticky;z-index:2;top:0;background:#060e1b;box-shadow:0 0 0 var(--gap) #060e1b;margin:0 auto var(--gap);justify-content:space-between;gap:12px;font-size:14px;font-weight:580}
.actions {gap:9px}
.tabs {padding:4px;border-radius:11px;background:#101d30;gap:2px;box-shadow:inset 0 0 0 1px #23344b}
.tools button,.choice {height:36px;white-space:nowrap;justify-content:center;gap:8px;padding:0 16px;border-radius:8px}
button svg {width:17px;height:17px;flex:none}
.tabs button {color:var(--muted)}
.tabs button:hover,.download:hover,.choice:hover {background:#1a304a;color:#fff}
.tabs button[aria-pressed=true] {background:#233851;color:#fff;box-shadow:0 1px 4px #0309136b}
.copy {background:#64e5ce;color:#072723;font-weight:710}
.copy:hover {background:#99f5e3}
.download,.choice {background:#111f32;box-shadow:inset 0 0 0 1px #30435c}
.choice {color:#c6d8ee;padding:0 10px}
.choice select {min-width:110px;background:#111f32;padding:1px 0}
button:disabled {cursor:progress;opacity:.6}
.sheet {margin:0 auto;overflow:hidden;border-radius:16px;box-shadow:0 0 0 1px #26364c,0 10px 45px #0003;background:#0b1525}
.sheet[role=button] {cursor:copy}
.sheet>svg {display:block;width:100%;height:auto}
.country {display:inline-flex;align-items:center;gap:8px;white-space:nowrap}
.country svg {flex:none;display:block}
#full {width:min(1120px,100%);margin:auto;overflow-x:auto;padding:2px}
#full .sheet {min-width:805px}
#evidence {max-width:1320px;margin:auto}
#evidence h2 {margin:18px 0 10px;font-size:18px;color:#93e5e1}
details {overflow:auto;border-radius:12px;background:#101d30;padding:15px 19px;margin:12px 0;border:1px solid #293950}
summary {cursor:pointer;color:#71e8d1;font-weight:620}
details p,.notice {line-height:1.7;color:var(--muted);font-size:15px}
table {border-collapse:collapse;width:100%;min-width:560px;margin:12px 0 18px;text-align:left;font-size:14px}
th,td {padding:10px;border-bottom:1px solid #293951;text-align:left;overflow-wrap:anywhere}
th {color:#95d2ff;white-space:nowrap}
#status {position:fixed;z-index:5;bottom:clamp(14px,4vh,50px);left:50%;transform:translateX(-50%);
  background:#d9fff4;color:#07372e;box-shadow:0 5px 28px #0006;padding:12px 19px;font-size:15px;
  font-weight:650;border-radius:11px;width:max-content;max-width:90vw;pointer-events:none}
#status:empty {display:none}
#status.error {background:#ffdfab;color:#522605}
dialog {width:min(90vw,740px);border:1px solid #405977;border-radius:16px;background:#101d30;color:#f3f7ff;padding:20px}
dialog::backdrop {background:#010813c9}
dialog h2 {font-size:18px;margin:0}
dialog img {display:block;max-width:100%;max-height:55vh;margin:auto;object-fit:contain}
dialog button {padding:9px 16px;border-radius:8px;background:#243854;margin-top:12px}
dialog .copy {float:right;background:#64e5ce}
@media (max-height:680px) {
  :root {--gap:7px}
  .tools button,.choice {height:31px}
  .tabs {padding:3px}
}
@media (max-width:850px) {
  :root {--edge:10px;--gap:10px}
  .tools {flex-wrap:wrap;justify-content:center;gap:8px;font-size:13px}
  .tabs {width:100%;justify-content:space-evenly;padding:3px}
  .tools button {padding:0 11px;gap:6px;height:33px}
  .tools svg {width:15px}
  .actions {width:100%;justify-content:flex-end;gap:7px}
  .actions button {flex:1}
  .choice {margin-right:auto;max-width:43%;height:33px}
  .choice select {min-width:0;width:100%}
  .sheet {border-radius:11px}
  .tabs button {flex:1}
}
@media (max-width:420px) {
  .tabs button svg,.actions:has(.choice) button svg {display:none}
  .tools button {padding:0 8px}
}
@media print {
  .tools,#status,dialog,details {display:none!important}
  body,main {padding:0;margin:0;width:100%;background:white}
  .sheet {box-shadow:none;max-width:100%!important;border-radius:0;break-inside:avoid}
  .sheet>svg {max-height:97vh;print-color-adjust:exact}
}
"""


REPORT_JS = r"""
(() => {
  'use strict';
  const id = key => document.getElementById(key);
  const panels = ['overview', 'full', 'evidence'];
  const tabs = Array.from(document.querySelectorAll('[data-view]'));
  const pages = Array.from(document.querySelectorAll('.overview-page'));
  const copy = id('copy');
  const save = id('download');
  const selector = id('scope');
  const dialog = id('fallback');
  const tools = id('tools');
  const notice = id('status');
  let view = 'overview', timer, fallbackURL, busy = false;
  let current = null;

  function showMessage(text, error=false) {
    clearTimeout(timer);
    notice.textContent = text;
    notice.className = error ? 'error' : '';
    timer = setTimeout(() => { notice.textContent = ''; }, error ? 6500 : 2400);
  }

  function fitOverview() {
    const width = id('app').clientWidth;
    if (view !== 'overview') {
      tools.style.maxWidth = view === 'full' ? '1120px' : '1320px';
      current = id('long-report');
      return;
    }
    const page = pages[selector ? selector.selectedIndex : 0];
    pages.forEach(node => { node.hidden = node !== page; });
    const narrow = width < 865 || (width < 1120 && window.innerHeight > width);
    const variants = page.querySelectorAll('.sheet');
    current = variants[narrow && variants.length > 1 ? 1 : 0];
    variants.forEach(node => { node.hidden = node !== current; });
    const bounds = current.firstElementChild.viewBox.baseVal;
    const gap = parseFloat(getComputedStyle(id('app')).paddingTop);
    const height = Math.max(1, window.innerHeight - tools.offsetHeight - 3 * gap - 4);
    const minWidth = Math.min(width, bounds.width > 1000 ? 930 : 324);
    const target = Math.floor(Math.min(width, bounds.width * 1.27,
                                      Math.max(minWidth, height * bounds.width / bounds.height)));
    current.style.maxWidth = target + 'px';
    tools.style.maxWidth = Math.max(Math.min(width, 850), target) + 'px';
  }

  function choose(next) {
    view = next;
    panels.forEach(key => { id(key).hidden = key !== view; });
    tabs.forEach(tab => tab.setAttribute('aria-pressed', String(tab.dataset.view === view)));
    if (selector) selector.parentElement.hidden = view !== 'overview';
    id('copy-label').textContent = view === 'evidence' ? '复制完整图' : '复制图片';
    save.title = view === 'overview' ? '下载当前总览' : '下载完整报告图片';
    fitOverview();
    window.scrollTo(0, 0);
  }

  // Rasterize only the local, pre-rendered SVG. No page screenshots, network
  // requests, third-party fonts, scriptable SVG or clipboard reads.
  async function rasterize(svg) {
    const area = svg.viewBox.baseVal;
    const scale = Math.min(2, 14500 / Math.max(area.width, area.height),
                            Math.sqrt(14000000 / (area.width * area.height)));
    const canvas = document.createElement('canvas');
    canvas.width = Math.round(area.width * scale);
    canvas.height = Math.round(area.height * scale);
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('canvas');
    const vector = svg.cloneNode(true);
    vector.setAttribute('width', String(canvas.width));
    vector.setAttribute('height', String(canvas.height));
    const markup = new XMLSerializer().serializeToString(vector);
    const url = URL.createObjectURL(new Blob([markup], {type:'image/svg+xml;charset=utf-8'}));
    try {
      const image = new Image();
      await new Promise((resolve, reject) => {
        image.onload = resolve;
        image.onerror = reject;
        image.src = url;
      });
      ctx.fillStyle = '#0b1525';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(image, 0, 0, canvas.width, canvas.height);
      return await new Promise((resolve, reject) =>
        canvas.toBlob(blob => blob ? resolve(blob) : reject(new Error('png')), 'image/png'));
    } finally {
      URL.revokeObjectURL(url);
      canvas.width = canvas.height = 1;
    }
  }

  function download(url, name) {
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    document.body.appendChild(link);
    link.click();
    link.remove();
  }

  function dispose() {
    if (fallbackURL) URL.revokeObjectURL(fallbackURL);
    fallbackURL = null;
    id('preview-image').removeAttribute('src');
  }

  function fallback(blob, name) {
    dispose();
    fallbackURL = URL.createObjectURL(blob);
    id('preview-image').setAttribute('src', fallbackURL);
    id('fallback-save').onclick = () => download(fallbackURL, name);
    if (dialog.showModal) dialog.showModal();
    else dialog.setAttribute('open', '');
  }

  async function exportImage(action) {
    if (busy || !current) return;
    busy = true;
    copy.disabled = save.disabled = true;
    const name = view === 'overview' ? 'ip-quality-overview.png' : 'ip-quality-report.png';
    const png = rasterize(current.firstElementChild);
    try {
      if (action === 'download') {
        const url = URL.createObjectURL(await png);
        download(url, name);
        setTimeout(() => URL.revokeObjectURL(url), 60000);
        showMessage('已请求保存 PNG 图片');
      } else {
        try {
          // Start the write within the click event, including on Safari.
          if (!navigator.clipboard || !navigator.clipboard.write || !window.ClipboardItem)
            throw new Error('unsupported');
          const item = new ClipboardItem({'image/png': png});
          await navigator.clipboard.write([item]);
          showMessage('图片已复制，可直接粘贴');
        } catch (_) {
          fallback(await png, name);
        }
      }
    } catch (_) {
      showMessage('图片生成失败，请尝试用新版浏览器打开报告', true);
    } finally {
      copy.disabled = save.disabled = busy = false;
    }
  }

  tabs.forEach(tab => tab.addEventListener('click', () => choose(tab.dataset.view)));
  if (selector) selector.addEventListener('change', fitOverview);
  copy.addEventListener('click', () => exportImage('copy'));
  save.addEventListener('click', () => exportImage('download'));
  document.querySelectorAll('.sheet').forEach(sheet => {
    sheet.addEventListener('click', () => {
      if (!String(window.getSelection()).trim()) exportImage('copy');
    });
    sheet.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        exportImage('copy');
      }
    });
  });
  id('dismiss').addEventListener('click', () => {
    if (dialog.close) dialog.close();
    else { dialog.removeAttribute('open'); dispose(); }
  });
  dialog.addEventListener('close', dispose);
  window.addEventListener('resize', fitOverview);
  window.addEventListener('pageshow', fitOverview);
  choose('overview');
})();
"""


def toolbar_icon(name):
    paths = {
        "overview": "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
        "full": "M5 3h14v18H5zM9 8h6M9 12h6M9 16h4",
        "evidence": "M4 5h16M4 12h12M4 19h8M18 16v6M15 19h6",
        "copy": "M9 9h12v12H9zM5 15H3V3h12v2",
        "download": "M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5",
    }
    return ('<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" '
            'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">'
            '<path d="' + paths[name] + '"/></svg>')


def board_wrapper(content, ident="", hidden=False):
    return ('<div class="sheet" role="button" tabindex="0" title="点击复制 PNG 图片" aria-label="复制当前报告图片"'
            + (' id="' + ident + '"' if ident else "") + (" hidden" if hidden else "") + ">" + content + "</div>")


def evidence_row(values):
    cells = [country_html(v) if i == 2 else html.escape(str(v) if v is not None else "—")
             for i, v in enumerate(values)]
    return "<tr>" + "".join("<td>" + v + "</td>" for v in cells) + "</tr>"


def evidence_content(report):
    out = []
    for row in report["results"]:
        fam = row["requested_family"]
        title = "IPv%d" % fam if fam in (4, 6) else "检测结果"
        out.append("<h2>" + title + "</h2>")
        for tag, loc in row.get("locations", {}).items():
            label = "出口 " + tag + " · " if row.get("same_egress") is False else ""
            out.append('<p class="notice">' + html.escape(label + "IP 位置估计   " + place_label(loc)
                       + "   /   " + location_caption(loc)) + "。城市来自 IP 数据库，仅供参考。</p>")
        for bundle in row.get("intel", []):
            out.append(intel_html(bundle))
        if row.get("checks") and not report.get("target_lookup"):
            places = bool(row.get("locations"))
            column = "<th>省州与城市</th>" if places else ""
            out.append("<details><summary>各 IP 数据库的判断</summary><table><thead><tr>"
                       "<th>来源</th><th>出口</th><th>国家或地区</th>" + column +
                       "<th>ASN</th><th>类型</th><th>风险分</th><th>响应</th></tr></thead><tbody>")
            for item in row["checks"]:
                if "error" in item:
                    fields = [item["provider"], "—", "—", "—", "—", "—", item["error"]]
                else:
                    fields = [item["provider"], item["ip"], item.get("country_code"), item.get("asn"),
                              item.get("usage") or item.get("company"), item.get("score"),
                              str(item["elapsed_ms"]) + " ms" if "elapsed_ms" in item else None]
                if places:
                    fields.insert(3, place_label(item) or "—")
                out.append(evidence_row(fields))
            out.append("</tbody></table></details>")
        if not row["sites"]:
            continue
        out.append('<details open><summary>查看检测依据与响应时间</summary><table><thead><tr>'
                   '<th>站点</th><th>HTTP</th><th>地区</th><th>地区依据</th><th>响应时间</th><th>说明</th></tr></thead><tbody>')
        for item in row["sites"]:
            source = {"page": "页面", "edge": "边缘节点", "redirect": "跳转路径"}.get(item.get("country_source"), "—")
            evidence = item.get("status", item.get("error", "—"))
            vals = [item["name"], item.get("http", "—"), item.get("country_code") or "—", source,
                    str(item["elapsed_ms"]) + " ms" if "elapsed_ms" in item else "—", evidence]
            out.append(evidence_row(vals))
        out.append("</tbody></table></details>")
    return "".join(out)


def html_report(report):
    # No external assets, dynamic code or interpolated script. Only the exact
    # built-in UI code is permitted by this document's content security policy.
    digest = base64.b64encode(hashlib.sha256(REPORT_JS.encode("utf-8")).digest()).decode("ascii")
    policy = ("default-src 'none'; script-src 'sha256-" + digest + "'; style-src 'unsafe-inline'; "
              "img-src blob:; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'")
    groups = exit_groups(report)
    out = ['<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="' + policy + '">',
           '<title>IP 质量检测 · 本地报告</title><style>', REPORT_CSS, '</style></head><body>',
           '<main id="app"><header id="tools" class="tools"><nav class="tabs" aria-label="报告视图">']
    for tab, label in (("overview", "一屏总览"), ("full", "完整报告"), ("evidence", "检测依据")):
        out.append('<button type="button" data-view="%s" aria-controls="%s" aria-pressed="%s">%s%s</button>' %
                   (tab, tab, "true" if tab == "overview" else "false", toolbar_icon(tab), label))
    out.append('</nav><div class="actions">')
    if len(groups) > 1:
        out.append('<label class="choice"><select id="scope" aria-label="选择地址族与出口">')
        for i, group in enumerate(groups):
            out.append('<option value="%d">%s</option>' % (i, html.escape(group["label"])))
        out.append("</select></label>")
    out += ['<button id="copy" class="copy" type="button">', toolbar_icon("copy"),
            '<span id="copy-label">复制图片</span></button>',
            '<button id="download" class="download" type="button">', toolbar_icon("download"),
            '保存 PNG</button></div></header><section id="overview" aria-label="一屏总览">']
    for index, group in enumerate(groups):
        out.append('<div class="overview-page"' + (" hidden" if index else "") + ">")
        out.append(board_wrapper(overview_svg(report, group)))
        if group["bundle"] or group["row"]["sites"] or len(group["checks"]) > 1:
            out.append(board_wrapper(overview_svg(report, group, narrow=True), hidden=True))
        out.append("</div>")
    out += ['</section><section id="full" aria-label="完整报告" hidden>',
            board_wrapper(svg_report(report), "long-report"), '</section>',
            '<section id="evidence" aria-label="检测依据" hidden>', evidence_content(report),
            '</section><noscript>此浏览器未启用脚本，图片复制与视图切换不可用。</noscript>',
            '</main><div role="status" id="status" aria-live="polite"></div>',
            '<dialog id="fallback" aria-labelledby="dialog-title"><h2 id="dialog-title">请手动复制图片</h2>',
            '<p class="notice">浏览器没有允许写入剪贴板。右键或长按下图选择“复制图片”，也可以保存 PNG。</p>',
            '<img id="preview-image" alt="报告 PNG 预览"><button id="dismiss" type="button">关闭</button>',
            '<button id="fallback-save" class="copy" type="button">保存 PNG</button></dialog>',
            '<script type="text/javascript">', REPORT_JS, '</script></body></html>\n']
    return "".join(out)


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
    checks.extend([len(COUNTRY_DATA) == 249, country_name("CA") == "加拿大 Canada (CA)",
                   len(LIST_NAMES) == 7, len(INTEL_NAMES) == 7,
                   assessment([], [{"hit": True, "id": "drop4", "name": "test"}], "未知")["score"] == 90,
                   assessment([], [], "未知")["score"] is None,
                   parse_feed("tor", b"192.0.2.1\n")["count"] == 1])
    checks.append(normalize_place("US", "CA", "Los Angeles")["city_zh"] == "洛杉矶")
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
    print("  6   增强检测 · 当前出口、风险与本地名单")
    print("  7   指定公网 IP · 直连查询情报服务")
    print("  8   离线 · 查询已有名单")
    print("  0   退出\n")
    print("  联网检测时目标服务能看到连接出口。报告默认掩码。")
    try:
        choice = input("  选择 [0–8]，回车退出  ").strip()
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
        elif choice == "6":
            args = ["--direct", "--intel", "--full"]
        elif choice in ("7", "8"):
            if choice == "7":
                print("  仅将指定 IP 提交给固定情报服务，不会连接到该地址。")
            addr = input("  公网 IPv4 或 IPv6  ").strip()
            args = ["--direct" if choice == "7" else "--offline", "--ip", addr]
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
        report = demo_report(los_angeles=opt.demo_la, include_place=opt.city)
    else:
        if not opt.offline:
            check_curl()
        if sys.stderr.isatty():
            names = [SOURCES[p][0] for p in opt.providers]
            if opt.offline:
                print("仅检查本地名单，未联网。", file=sys.stderr)
            elif opt.share_ip:
                print("将完整地址提交至已启用的情报接口。名单在本地匹配。", file=sys.stderr)
            else:
                print("%s  ·  %s  ·  服务方可看到出口 IP。" % (route_title(opt), " / ".join(names)),
                      file=sys.stderr)
        opt.show_progress = sys.stderr.isatty() and not opt.json and (opt.full or opt.intel)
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
    text = (json.dumps(enrich_places(report), ensure_ascii=False, indent=2, allow_nan=False)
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
