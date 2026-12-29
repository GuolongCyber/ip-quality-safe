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

VERSION = "1.4.0"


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

  ./ip-safe.sh --demo --open                  在本机打开深色演示报告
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
服务方能看到连接出口。报告默认掩码，仅增强报告显示城市估计，不展示坐标、代理地址或原始响应。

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
                company=network_label(company), city=safe_place(city), region=safe_place(region),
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
    add_demo_intel(row)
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
                if title == "情报源" and width(text) > size - 2:
                    text = {"TechnikNews": "Technik", "proxycheck": "ProxyChk", "VirusTotal": "VT",
                            "AbuseIPDB": "AbuseIP"}.get(text, text)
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
        return "<tr>" + "".join("<td>" + html.escape(str(x)) + "</td>" for x in row) + "</tr>"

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
        place = " / ".join(x for x in (item.get("country_code") or item.get("country"), item.get("region"),
                                      item.get("city")) if x) or "—"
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
        b.text(24, 108, "   /   ".join((group["label"], group["country"], group["asn"], route)), "dim", 16)
        return 125
    b.box(244, 21, 1, 26, "stroke")
    b.text(269, 42, group["ip"], "accent", 17 if long_ip else 23, 650, numeric=True)
    cursor = 269 + max(147, width(group["ip"]) * (10.5 if long_ip else 14.1) + 18)
    b.badge(cursor, 20, 75, group["family"], "blue")
    cursor += 94
    b.text(cursor, 41, group["country"] + "   /   " + group["asn"], "fg", 17, 550, numeric=True)
    if b.w == 1536:
        if group["mixed"]:
            route = group["label"] + "  ·  " + route
        elif report["demo"]:
            route = ""
        if cursor + 425 < 1115:
            b.text(1115, 40, route, "dim", 17, 500, "end")
        else:
            b.text(1218, 40, route, "dim", 15, 500, "end", limit=17)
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
        b.text(x + 165, line, result.get("country_code") or "—", "blue", 16.5, 500, "middle", True)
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
            place = entry.get("city") or entry.get("region") or entry.get("country_code") or entry.get("country") or "—"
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
    h = 57 + 43 * len(lines)
    b.panel(24, y, "服务与地区", "%d 个站点" % n, w=b.w-48, h=h)
    if not small:
        b.text(206, y + 32, "可达仅表示站点响应，地区以站点或边缘节点为准", "dim", 15.5)
    for i, (name, part) in enumerate(lines):
        yy = y + 45 + i * 43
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
            b.text(xx + 25, yy + 23, item["name"], "fg", 16, 560, limit=9)
            right = xx + cell - 21
            b.text(right, yy + 23, label, tone, 16, 650, "end")
            room = cell - 53 - len(label) * 16 - width(item["name"]) * 9
            if cc and room >= 32 and (cell >= 235 or len(label) < 4):
                b.text(right - len(label) * 16 - 10, yy + 23, cc, "dim", 15, 500, "end", True)
                room -= 29
            if cell >= 245 and room >= 64 and item.get("http"):
                b.text(xx + 127, yy + 23, item["http"], "dim", 15, 500, "middle", True)
    return y + h + 12


def overview_svg(report, group, narrow=False):
    row, bundle = group["row"], group["bundle"]
    # Smaller reports avoid empty columns.
    target = report.get("target_lookup", False)
    identity_only = not bundle and not row["sites"] and len(group["checks"]) <= 1
    compact = narrow or identity_only
    b = Board(536 if compact else 1536)
    y = board_header(b, report, group, compact)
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
.sheet svg {display:block;width:100%;height:auto}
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
  .sheet svg {max-height:97vh;print-color-adjust:exact}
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


def evidence_content(report):
    out = []
    for row in report["results"]:
        fam = row["requested_family"]
        title = "IPv%d" % fam if fam in (4, 6) else "检测结果"
        out.append("<h2>" + title + "</h2>")
        for bundle in row.get("intel", []):
            out.append(intel_html(bundle))
        if row.get("checks") and not report.get("target_lookup"):
            out.append("<details><summary>各 IP 数据库的判断</summary><table><thead><tr>"
                       "<th>来源</th><th>出口</th><th>地区</th><th>ASN</th><th>类型</th><th>风险分</th><th>响应</th>"
                       "</tr></thead><tbody>")
            for item in row["checks"]:
                if "error" in item:
                    fields = [item["provider"], "—", "—", "—", "—", "—", item["error"]]
                else:
                    fields = [item["provider"], item["ip"], item.get("country_code"), item.get("asn"),
                              item.get("usage") or item.get("company"), item.get("score"),
                              str(item["elapsed_ms"]) + " ms" if "elapsed_ms" in item else None]
                out.append("<tr>" + "".join("<td>" + html.escape(str(f) if f is not None else "—") + "</td>"
                                             for f in fields) + "</tr>")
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
            out.append("<tr>" + "".join("<td>" + html.escape(str(v)) + "</td>" for v in vals) + "</tr>")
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
    checks.extend([len(LIST_NAMES) == 7, len(INTEL_NAMES) == 7,
                   assessment([], [{"hit": True, "id": "drop4", "name": "test"}], "未知")["score"] == 90,
                   assessment([], [], "未知")["score"] is None,
                   parse_feed("tor", b"192.0.2.1\n")["count"] == 1])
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
        report = demo_report()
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
