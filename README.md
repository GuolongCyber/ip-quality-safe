# IP Quality Safe

**出口 IP、风险评分与服务地区检测。** 支持 Windows、macOS 和 Linux。终端彩色显示，本地导出 SVG、HTML、JSON 或纯文本。默认离线，无图床上传、自动安装或邮件探测。

[Windows x64 便携版](https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.2.0/ip-safe-windows-x64.zip) · [全部下载与校验](https://github.com/GuolongCyber/ip-quality-safe/releases/tag/v1.2.0) · [独立脚本](ip-safe.sh) · [Python 源码](ip-safe.py)

## 在线一行运行

以下命令使用固定标签 [v1.2.0](https://github.com/GuolongCyber/ip-quality-safe/tree/v1.2.0)，直接从 GitHub 加载启动代码。建议先查看 [Windows 入口](ip-safe.ps1) 或 [Mac 入口](ip-safe.sh)。首次下载使用终端当前的网络设置。检测结束会在本机打开深色 HTML 报告，终端也保留彩色结果。

### Windows · PowerShell

```powershell
& ([scriptblock]::Create((irm -UseBasicParsing https://raw.githubusercontent.com/GuolongCyber/ip-quality-safe/v1.2.0/ip-safe.ps1))) --direct --full --open --color always
```

在 Windows PowerShell 5.1 或 PowerShell 7 中运行。已安装 Python 3.9+ 时下载并校验固定版本的单文件程序，否则临时下载约 12 MB 的 Windows x64 便携包。启动器校验 SHA-256，结束后清理临时目录。无需更改执行策略。去掉末尾的 `--direct --full --open --color always` 可以进入中文菜单。

### Mac · 终端（zsh 或 Bash）

```bash
bash <(curl -q -fsSL https://raw.githubusercontent.com/GuolongCyber/ip-quality-safe/v1.2.0/ip-safe.sh) --direct --full --open --color always
```

Mac 需要系统 Python 3.9+、curl 8.7+。这条命令直接执行下载的脚本。如需先验证哈希，请使用下方的下载校验步骤。

### 更换参数

两端都可以替换命令末尾的 `--direct --full --open --color always`。

| 目的 | 换成 |
| --- | --- |
| 只看彩色样例，不发起 IP 检测 | `--demo --open --color always` |
| 只做离线自检 | `--self-test` |
| 预览检测清单 | `--preview --full` |
| 经本机代理检测，不回退直连 | `-x socks5h://127.0.0.1:7890 --full --open --color always` |
| 检测北美组，另存本地报告 | `--direct --full -R us -o report.html` |

在线命令仍需联网获取程序。代理端口请按实际情况替换。Windows 入口收到 `-x` 时，后续程序下载也走指定代理。仅从菜单中选择代理时，程序已完成下载。

### 终端与深色报告

\`--open\` 使用系统默认应用打开本机 HTML，页面内嵌与示例相同的矢量图，无外部资源。即使有站点超时，也会显示已完成的项目。默认保存在系统临时目录，文件可在关闭页面后手动删除。想保留副本请加 \`-o report.html\`。不希望打开浏览器时去掉 \`--open\`。

\`--color always\` 强制为终端报告加深色底，不修改终端配置。普通文本输出、管道或禁用 ANSI 颜色的终端可能无法显示相同样式。演示是合成的北美示例，实际地区和服务状态取决于当前出口。\`curl 28\` 表示请求超时。

## Windows

下载 [ZIP](https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.2.0/ip-safe-windows-x64.zip)，**全部解压**，双击 `ip-safe.cmd`。输入 `1` 预览样例，`2` 直连检测，`3` 通过指定代理检测，回车退出。便携版自带 [Python 官方嵌入包](https://www.python.org/downloads/release/python-31411/)，需要 64 位 Windows 和系统 curl 8.7+。无需 WSL、Git Bash、管理员权限或安装 Python。

在解压后的程序目录中，也可以使用 PowerShell 或 CMD。

```powershell
.\ip-safe.cmd --demo --open
.\ip-safe.cmd --direct --full --open -o report.html
.\ip-safe.cmd -x socks5h://127.0.0.1:7890 --full
```

已有 Python 3.9+ 的用户可直接下载 [ip-safe.py](https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.2.0/ip-safe.py)，运行 `py -3 -I -S -B -X utf8 .\ip-safe.py --demo`。如需校验下载包，在解压前运行 `Get-FileHash .\ip-safe-windows-x64.zip -Algorithm SHA256`，与发布页的 `.sha256` 文件核对。

## macOS 与 Linux

需要 Bash 3.2+、`/usr/bin/python3` 3.9+ 和 `/usr/bin/curl` 8.7+。macOS 的 Python 可能由 Command Line Tools 提供。在空目录下载固定版本，校验后离线自检。

```bash
curl -q -fsSL --proto '=https' --proto-redir '=https' --no-clobber \
  https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.2.0/ip-safe.sh \
  -o ip-safe.sh &&
printf '%s  ip-safe.sh\n' '42b8f898b113675214485e4c07f6760b2e5bf65daafbabced1834273096f703c' | shasum -a 256 -c - &&
chmod 755 ip-safe.sh &&
./ip-safe.sh --self-test
```

Linux 如无 `shasum`，可用 `sha256sum -c -`。

## 使用示例

下表中的参数可以接在 `./ip-safe.sh` 或 `.\ip-safe.cmd` 后面。直连和代理二选一。示例代理端口需要与本机监听端口一致。

| 目的 | 参数 |
| --- | --- |
| 离线演示，另存矢量图 | `--demo -o preview.svg` |
| 离线预览所有请求目标 | `--full --preview` |
| 七库对照、全局服务、自动地区组 | `--direct --full` |
| 指定北美地区组并保存检测依据 | `--direct --full -R us -o report.html` |
| 全部请求使用本机代理 | `-x socks5h://127.0.0.1:7890 --full` |
| 只做七库检测 | `--direct --full --sites none` |
| 只使用 IPQuery，另测指定站点 | `--direct --full --provider ipquery --sites chatgpt,claude,netflix` |
| 只获取 IPv4 地址 | `--direct -4 --provider ipify` |
| 对照 IPQuery 和 IPPure，分别检测双栈 | `--direct --dual --provider both -o report.json` |
| 精简版，只查询 IPQuery | `--direct` |

### 报告样式

下面的图片由 `--demo` 生成，数值和状态为合成示例。实测报告只展示接口返回的证据。

![IP Quality Safe 离线报告示例](docs/preview.svg)

## 检测范围

`--full` 默认访问七个出口查询接口、全球站点和至多一个匹配的地区组。北美组有 12 个地区站点，连同 15 个全球站点和最多 3 个同站点地区请求，每个地址族最多 37 次请求。服务方可以看到与它建立连接的公网出口。脚本不把返回的 IP 写进另一个服务的请求。

| 数据源 | 代号 | 主要字段 |
| --- | --- | --- |
| [IPPure](https://ippure.com/en/MyIP-Info-API) | `ippure` | 欺诈分、住宅属性 |
| [IPForAI](https://ipforai.cc/cli) | `ipforai` | 网络与接入类型、环境分、部分 AI 地区政策参考 |
| [IPFastCheck](https://ipfastcheck.com/api) | `ipfast` | 风险分、网络类型、代理、VPN、Tor、托管、滥用 |
| [IPWHOIS](https://ipwhois.io/documentation) | `ipwhois` | 国家或地区、ASN、连接类型 |
| [IPinfo](https://ipinfo.io/developers/ipinfo-api) | `ipinfo` | 国家或地区、ASN |
| [IPQuery](https://ipquery.io/developers/api) | `ipquery` | 风险分、VPN、代理、Tor、机房、移动网络 |
| [IP2Location.io](https://www.ip2location.io/ip2location-documentation) | `ip2loc` | 国家或地区、ASN、代理标记 |

`--provider all` 选择七库，`both` 选择 IPQuery 与 IPPure，[ipify](https://www.ipify.org/) 仅查出口。各库独立判断。不同出口标为 A、B 等，不合并评分，也不自动选择地区组。缺失字段显示灰色横线。IPForAI 使用 `100 − 环境分` 统一方向，其他三项使用各库原分。为了便于阅读，色条在 10、25、55、80 处分档，仅供对照。

### 服务与地区

- `--sites media` 覆盖 TikTok、Disney+、Netflix、YouTube、Prime Video、Spotify、Reddit。
- `--sites ai` 覆盖 ChatGPT、Claude、Gemini、Grok、Meta AI。
- `--sites web` 检查 Google、Cloudflare 边缘和 Wikipedia 的匿名用户封禁信息。未尝试编辑、登录或绕过访问限制。
- `-R auto` 按多数结果选择地区。可指定 `us`、`jp`、`gb`、`tw`、`hk`、`sg`、`kr`、`au`、`eu`、`cn`，或 `-R none` 关闭。显式指定 `--sites` 时默认不再附加地区组。`--help` 列出可用站点代号。

完整版读取受限大小的公开页面和地区信号，精简模式指定站点时只发 HEAD。**可达**表示收到站点响应。**地区支持**需要站点明确给出支持标记。**片页**和**套餐页**只说明看到了相应页面。跳转、验证、认证、限流、受限和网络错误单独标注。地区来自站点、[边缘节点](https://developers.cloudflare.com/fundamentals/reference/cdn-cgi-endpoint/)或受支持的地区路径。实际账号登录、订阅、内容播放和 DNS 解锁方式无法由这些信号保证。

## 隐私与网络边界

- `--direct` 忽略代理环境变量。代理模式只使用 `-x` 指定的 HTTP CONNECT、HTTPS 或 SOCKS5h 代理。`socks5://` 自动改为远端解析。只接收 IP 和端口，`localhost` 映射到 `127.0.0.1`。不接收代理账号密码。
- 忽略 `.curlrc` 和 `NO_PROXY`，核对 [curl 的实际代理使用情况、远端地址和端口](https://curl.se/docs/manpage.html#-w)。代理传输失败会停止，不改走直连。代理运营方仍能看到目标域名。系统 VPN、透明代理及代理之后的路由由网络环境决定。
- `-4` 和 `-6` 在直连时限制地址族。代理模式下由代理选择出口，脚本核对 IP 服务返回的地址族。`--dual` 仅支持直连。
- 仅允许预设 HTTPS 站点，要求 TLS 1.2+，验证证书，不跟随跳转。IP 响应上限 32 KiB，页面上限 2 MiB，连接超时 4 秒，单次传输超时 9 秒。直连最多 5 个并发请求，代理串行。未嵌入密钥或 Cookie。
- 默认隐藏 IPv4 后两段和 IPv6 后六段，省略城市、定位坐标、代理地址和原始响应。`-f` 显示完整 IP，也会影响保存的文件。分享前请检查内容。
- `-o` 仅新建 `.html`、`.svg`、`.json`、`.txt`，拒绝覆盖。HTML 内嵌 SVG 和检测依据，无脚本或外链资源。Unix 报告权限为 `0600`，Windows 在支持访问控制的本地卷上为当前用户和系统设置文件权限。兼容旧参数 `-I`、`--no-img`、`-S`、`-n`。
- `--color auto|always|never` 控制终端颜色。默认识别终端和 `NO_COLOR`，按宽度自动分组。`-j` 输出 JSON。

退出码 `0` 表示检测流程完成或离线命令成功，`1` 表示部分请求失败，`2` 表示参数或输出路径有误，`3` 表示环境或自检异常。HTTP 403 等状态也属于有效站点响应。

## 测试与打包

`ip-safe.py` 是共用源码。更新后运行 `python3 -I -S -B tools/build.py` 生成独立 Bash 脚本、离线示例与校验文件。加入 `--runtime python-3.14.11-embed-amd64.zip` 可使用官方校验值匹配的嵌入包构建 Windows ZIP。构建脚本本身不下载文件。

```bash
python3 -I -S -B -X utf8 -m unittest discover -s tests -v
```

Windows 可将 `python3` 换为 `py -3`。本机 TLS 测试需要 OpenSSL，Windows 使用 Git for Windows 随附的 openssl.exe。测试只使用合成数据和回环服务，不访问外部检测目标，不改动系统信任库。

参考 [Stance-git/ip-quality](https://github.com/Stance-git/ip-quality/tree/08b399792c26d1a8a70ed32c04b1810fff326e04) 的检测项目和命令行设计。修改说明见 [NOTICE](NOTICE)，项目采用 [AGPL-3.0-only](LICENSE)。Windows 包内 Python 运行时的许可证见 `runtime/LICENSE.txt`。
