# IP Quality Safe

**出口和指定 IP 查询、综合风险、六类本地名单与服务地区检测。** 支持 Windows、macOS 和 Linux。终端彩色显示，本地导出 SVG、HTML、JSON 或纯文本。默认离线，无图床上传、自动安装或邮件探测。

[Windows x64 便携版](https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.5.0/ip-safe-windows-x64.zip) · [全部下载与校验](https://github.com/GuolongCyber/ip-quality-safe/releases/tag/v1.5.0) · [独立脚本](ip-safe.sh) · [Python 源码](ip-safe.py)

## 省州与城市

打开完整版，标题下方会直接显示位置估计，例如 **加利福尼亚州 · 洛杉矶 / Los Angeles, California**。中文名称由内置对照表提供，未收录的地名保留来源原文。位置来自已有 IP 数据库，不额外请求定位服务，不读取 GPS，也不展示经纬度、邮编或街道。

- **默认显示**　完整版、增强检测及在线指定 IP 查询。快速检测加 `--city` 即可显示。只返回 IP 的 ipify 无城市数据。
- **核对来源**　同一出口、同一地址族分别统计。每个数据源只投一票，分母只含可用于本次比较的城市结果。出现多数结论时显示一致数，如 9/11。仅有一条时标明单一来源。没有多数、同名城市的州省冲突时标记待确认。点击「检测依据」可查看每个来源的判断。
- **隐私**　分享前可加 `--no-city`，所有输出和复制图片都将移除城市、州省信息，保留国家与地区。地理结果反映查询的 IP 或代理出口，可能与本人位置不同。站点返回的国家码不会被转换成出口城市。
- **离线样例**　`--demo-la --open` 查看洛杉矶示例，`--demo --open` 查看多伦多示例。两者使用合成数据，无法与实时查询混用。
- **JSON**　`results[].locations` 按出口编号保存 `city`、`region`、对应中文名、来源一致数和状态。原来的顶层 `results[].region` 仍表示流媒体分区。

## 一屏总览与复制图片

打开 HTML 后默认展示一屏总览。常见桌面尺寸可同时查看评分、数据源、名单和站点状态。双栈或多出口报告可在右上角选择出口，窄屏自动改用分组摘要。

**国家和地区**　总览标题会显示旗帜、中英文名称及代码，例如「🇨🇦 加拿大 Canada (CA)」。表格根据空间显示国旗、名称或代码，悬停图标可看全名。站点和数据库各自使用实际返回的地区，未知时不补猜。249 个 ISO 国家和地区的名称及图标均内置在程序中，渲染和复制图片无需下载外部资源。

![一屏总览 · 合成数据](docs/overview.svg)

- **复制总览**　点击图面或「复制图片」，然后在聊天或文档中粘贴。图片不含操作按钮。
- **复制长图**　切到「完整报告」再复制。切到「检测依据」可以查看详细结果，复制按钮会标明「复制完整图」。
- **保存与兼容**　点击「保存 PNG」可下载当前图。若浏览器限制剪贴板权限，弹窗会显示可右键或长按复制的图片。桌面浏览器请直接打开本地 HTML，部分聊天应用的文件预览会禁用脚本。
- **隐私**　图片保留当前报告的掩码设置。使用过 `-f` 时图片也含完整 IP，分享前请核对。复制只在用户点击或键盘触发时写入图片，不读取剪贴板，不上传文件。

[下载交互示例](https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.5.0/preview.html) · [查看完整长图](docs/preview.svg)

## 在线一行运行

以下命令使用固定标签 [v1.5.0](https://github.com/GuolongCyber/ip-quality-safe/tree/v1.5.0)，直接从 GitHub 加载启动代码。建议先查看 [Windows 入口](ip-safe.ps1) 或 [Mac 入口](ip-safe.sh)。首次下载使用终端当前的网络设置。检测结束会在本机打开带复制按钮的深色 HTML 报告，终端也保留彩色结果。

### Windows · PowerShell

```powershell
& ([scriptblock]::Create((irm -UseBasicParsing https://raw.githubusercontent.com/GuolongCyber/ip-quality-safe/v1.5.0/ip-safe.ps1))) --direct --full --intel --open --color always
```

在 Windows PowerShell 5.1 或 PowerShell 7 中运行。已安装 Python 3.9+ 时下载并校验固定版本的单文件程序，否则临时下载约 12 MB 的 Windows x64 便携包。启动器校验 SHA-256，结束后清理临时目录。无需更改执行策略。去掉末尾的 `--direct --full --intel --open --color always` 可以进入中文菜单。

### Mac · 终端（zsh 或 Bash）

```bash
bash <(curl -q -fsSL https://raw.githubusercontent.com/GuolongCyber/ip-quality-safe/v1.5.0/ip-safe.sh) --direct --full --intel --open --color always
```

Mac 需要系统 Python 3.9+、curl 8.7+。这条命令直接执行下载的脚本。如需先验证哈希，请使用下方的下载校验步骤。

### 更换参数

两端都可以替换命令末尾的 `--direct --full --intel --open --color always`。

| 目的 | 换成 |
| --- | --- |
| 查看洛杉矶样例，不发起 IP 检测 | `--demo-la --open` |
| 只看彩色样例，不发起 IP 检测 | `--demo --open --color always` |
| 只做程序自检 | `--self-test` |
| 预览检测清单 | `--preview --full --intel` |
| 经本机代理检测，不回退直连 | `-x socks5h://127.0.0.1:7890 --full --intel --open --color always` |
| 检测北美组，另存本地报告 | `--direct --full -R us -o report.html` |

在线命令仍需联网获取程序。代理端口请按实际情况替换。Windows 入口收到 `-x` 时，后续程序下载也走指定代理。仅从菜单中选择代理时，程序已完成下载。

## 聚合 IP 检测

参考 [RandAddress 聚合 IP 检测](https://www.randaddress.com/zh/ip-checker/) 的检测维度，直接调用各提供方的公开接口。名单在本机匹配，评分由本项目计算。无需 RandAddress 账号，不调用网站的私有后端。

| 需求 | 命令末尾参数 | 地址如何使用 |
| --- | --- | --- |
| 检测本机出口 | `--direct --intel --open` | 向支持自查的接口请求当前连接的数据，不主动转发探测出的地址 |
| 额外对照流媒体和 AI | `--direct --full --intel --open` | 保留七库和原有分区检测 |
| 查询一个公网 IP | `--direct --ip 1.1.1.1 --open` | 把指定地址交给已启用的固定情报接口，不连接到被查地址 |
| 查询一个 IPv6 | `--direct --ip 2606:4700:4700::1111 --open` | 可通过 IPv4 网络查询 IPv6 地址的情报 |
| 按本机出口查询外部声誉 | `--direct --share-ip --open` | 允许转发单一出口的完整地址；遇到多个出口时不转发 |
| 只在本地匹配已缓存的名单 | `--offline --ip 1.1.1.1 --asn AS13335` | 不发起检测请求。ASN 可省略，省略时无法匹配 ASN-DROP |

`--ip` 只接受一个公网 IPv4 或 IPv6。主机名、私网地址、地址段和批量输入均不接受。检查指定地址不会改变网络路由，不能据此推测该 IP 访问各站点的实际结果，所以不能同时使用 `--sites`、`--full` 或 `-R`。要完全离线，请在本机副本上运行 `--offline`，不要使用在线启动命令。

**隐私提示**　联网查询服务能看到连接出口。即使报告隐藏了部分地址，`--ip` 和 `--share-ip` 的查询接口仍将获得完整目标地址。命令中的地址还可能进入系统进程列表和终端历史。建议先用 `--preview` 查看请求范围。普通 `--direct` 不启动增强检测。

### 情报与位置来源

| 服务 | 提供的信号 | 使用方式 |
| --- | --- | --- |
| [TechnikNews](https://api.techniknews.net/ipgeo/) | 地区、ASN、代理、托管 | 无需密钥 |
| [ipapi.is](https://ipapi.is/developers.html) | 地区、网络类型、VPN、代理、Tor、托管和滥用标记 | 匿名响应精简，完整字段使用 `IPSAFE_IPAPI_KEY` |
| [proxycheck.io](https://proxycheck.io/api/) | 风险、置信度、匿名网络标记、地理与网络信息 | 使用 v3 的免密钥额度 |
| [AbuseIPDB](https://docs.abuseipdb.com/api/v2) | 置信度、近 90 天举报数和独立举报者 | `IPSAFE_ABUSEIPDB_KEY` |
| [CrowdSec CTI](https://docs.crowdsec.net/u/cti_api/getting_started/) | 声誉与扫描、暴力尝试等行为 | `IPSAFE_CROWDSEC_KEY` |
| [VirusTotal](https://docs.virustotal.com/reference/ip-info) | 恶意、可疑、无害和未判定的引擎数 | `IPSAFE_VIRUSTOTAL_KEY` |
| [FreeIPAPI](https://freeipapi.com/docs/api-reference/get-ip-info) | 辅助核对地理位置和 ASN | 无需密钥，不占六个声誉来源名额 |

后三个声誉库需要用户自行设置对应的环境变量，并以 `--ip` 或 `--share-ip` 明确允许地址查询。不要把密钥粘到命令参数、公开仓库或截图里。脚本只将密钥通过标准输入传给对应 curl 请求，不写入报告、缓存或 curl 参数。没有密钥时显示「无密钥」。服务限流、会员计划不支持 90 天、跳转、证书错误和返回 IP 不一致均不会被当作否。

### 六类本地名单

首次联网增强检测会通过 HTTPS 下载适用的完整公共数据文件。**下载请求不带被查 IP**。缓存保存在系统临时目录的用户专属子目录，只有公开名单和刷新时间标记。系统可能清除临时目录，离线查询不会自行补下载。

| 来源 | 匹配方法 | 正常缓存时长 |
| --- | --- | --- |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | IPv4 或 IPv6 网段包含关系 | 24 小时 |
| [Spamhaus ASN-DROP](https://www.spamhaus.org/drop/asndrop.json) | 自治系统号 | 24 小时 |
| [Emerging Threats Compromised](https://rules.emergingthreats.net/blockrules/compromised-ips.txt) | 单地址 | 6 小时 |
| [CINS Army](https://cinsarmy.com/list-download/) | 单地址 | 6 小时 |
| [Blocklist.de](https://www.blocklist.de/en/export.html) | 单地址 | 1 小时 |
| [Tor Project](https://check.torproject.org/torbulkexitlist) | Tor 出口地址 | 1 小时 |

未覆盖该地址族、数据失效、缓存缺失、下载失败及 ASN 未知均保留为未知。名单不在发行包内分发，来源与许可归各数据提供方。缓存刷新遵守 [Spamhaus 下载要求](https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/)。使用公开服务时还应遵守其各自的用途和配额限制。

### 如何读分数

综合分分为 **0–15 较低、16–39 低、40–69 中、70–100 高**。每类只用最高项。总分取五类中的最高分，加上其余四类之和的 10%，四舍五入，最高 100。此公式是本项目的可解释模型，不能用来推断 RandAddress 的精确输出或恶意概率。

| 分类 | 代表信号与权重 |
| --- | --- |
| 威胁库 | DROP 或 ASN-DROP 90，ET 85，CINS 75，Blocklist.de 70 |
| 匿名网络 | Tor 65，代理 50，VPN 45。匿名网络本身不能证明滥用 |
| 声誉 | AbuseIPDB 置信度至少 75、VirusTotal 至少 3 个恶意判定或 CrowdSec 恶意均取 80。proxycheck 最高计 80 |
| 网络类型 | 数据中心与托管 25，CDN、公共 DNS、骨干网 12，搜索引擎 8 |
| 攻击行为 | CrowdSec 扫描或暴力尝试 35，滥用或失陷标记 25 |

ASN 判断使用各来源的明确类型、少量本地 ASN 参考及已知公共 DNS 地址。支持住宅、企业、移动、数据中心、托管、CDN、公共 DNS、搜索引擎、骨干网、教育、政府和未知。小型参考表不覆盖所有 ASN，也不能区分同一大型网络内的所有用途。仅能确认 ISP 时不会据此推断为家宽。

在 HTML 的「检测依据」中展开「综合风险与名单依据」可查看具体信号、各源状态和名单下载时间。不同出口分别评估，额外的自查情报只与首个地址核对，其他地址保留本地名单和原有数据库信号。若可用声誉源不足 4 个、可用名单不足 4 类或有数据的分类少于 3 类，显示「覆盖有限」。无法获得足够证据时不显示虚假的零分。

### 终端与深色报告

\`--open\` 使用系统默认应用打开本机 HTML，页面内嵌与示例相同的矢量图，无外部资源。即使有站点超时，也会显示已完成的项目。默认保存在系统临时目录，文件可在关闭页面后手动删除。想保留副本请加 \`-o report.html\`。不希望打开浏览器时去掉 \`--open\`。

\`--color always\` 强制为终端报告加深色底，不修改终端配置。普通文本输出、管道或禁用 ANSI 颜色的终端可能无法显示相同样式。演示是合成的北美示例，实际地区和服务状态取决于当前出口。\`curl 28\` 表示请求超时。

## Windows

下载 [ZIP](https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.5.0/ip-safe-windows-x64.zip)，**全部解压**，双击 `ip-safe.cmd`。输入 `1` 预览样例，`2` 直连检测，`3` 指定代理，`6` 增强检测，`7` 指定 IP，`8` 离线查询。便携版自带 [Python 官方嵌入包](https://www.python.org/downloads/release/python-31411/)，需要 64 位 Windows 和系统 curl 8.7+。无需 WSL、Git Bash、管理员权限或安装 Python。

在解压后的程序目录中，也可以使用 PowerShell 或 CMD。

```powershell
.\ip-safe.cmd --demo --open
.\ip-safe.cmd --direct --full --open -o report.html
.\ip-safe.cmd -x socks5h://127.0.0.1:7890 --full
```

已有 Python 3.9+ 的用户可直接下载 [ip-safe.py](https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.5.0/ip-safe.py)，运行 `py -3 -I -S -B -X utf8 .\ip-safe.py --demo`。如需校验下载包，在解压前运行 `Get-FileHash .\ip-safe-windows-x64.zip -Algorithm SHA256`，与发布页的 `.sha256` 文件核对。

## macOS 与 Linux

需要 Bash 3.2+、`/usr/bin/python3` 3.9+ 和 `/usr/bin/curl` 8.7+。macOS 的 Python 可能由 Command Line Tools 提供。在空目录下载固定版本，校验后离线自检。

```bash
curl -q -fsSL --proto '=https' --proto-redir '=https' --no-clobber \
  https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.5.0/ip-safe.sh \
  -o ip-safe.sh &&
printf '%s  ip-safe.sh\n' 'eec1b2714d2bee336093178c435245e7ad2c157e8f645aef02312bcb16a148da' | shasum -a 256 -c - &&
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
| 快速查看当前出口的城市 | `--direct --city --open` |
| 精简版，只查询 IPQuery | `--direct` |

### 报告样式

`--demo --open` 在本机打开可复制的合成样例。`--demo -o preview.svg` 保留原版完整长图。

JSON 保留原有的 `country_code` 字段。能识别的代码另附 `country_name`（英文）、`country_name_zh`（中文）和 `country_flag`（Unicode 旗帜）。终端中的旗帜字符由字体支持情况决定，HTML、SVG 和复制的 PNG 使用内嵌矢量图形。

## 检测范围

`--full` 默认访问七个出口查询接口、全球站点和至多一个匹配的地区组。北美组有 12 个地区站点，连同 15 个全球站点和最多 3 个同站点地区请求，每个地址族最多 37 次请求。服务方可以看到与它建立连接的公网出口。上述数量不含 `--intel` 的额外请求。默认不转发返回的出口 IP。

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
- 仅允许预设 HTTPS 站点，要求 TLS 1.2+，验证证书，不跟随跳转。常规 IP 响应上限 32 KiB，情报响应上限 1 MiB，页面上限 2 MiB，名单上限 8 MiB。连接超时 4 秒，单次传输超时 9 秒，名单下载超时 35 秒。直连最多 5 个并发请求，代理串行。未嵌入密钥或 Cookie。
- 默认隐藏 IPv4 后两段和 IPv6 后六段，省略定位坐标、代理地址和原始响应。完整版、增强检测和指定 IP 查询显示城市与省州估计，可加 `--no-city` 隐藏。`-f` 显示完整 IP，也会影响保存的文件。分享前请检查内容。
- `-o` 仅新建 `.html`、`.svg`、`.json`、`.txt`，拒绝覆盖。HTML 内嵌 SVG 和检测依据。内容安全策略只允许哈希匹配的内置脚本处理视图、复制和保存，禁用网络连接和外部资源。Unix 报告权限为 `0600`，Windows 在支持访问控制的本地卷上为当前用户和系统设置文件权限。兼容旧参数 `-I`、`--no-img`、`-S`、`-n`。
- `--color auto|always|never` 控制终端颜色。默认识别终端和 `NO_COLOR`，按宽度自动分组。`-j` 输出 JSON。

退出码 `0` 表示检测流程完成或离线命令成功，`1` 表示部分请求失败，`2` 表示参数或输出路径有误，`3` 表示环境或自检异常。HTTP 403 等状态也属于有效站点响应。

## 测试与打包

`ip-safe.py` 是共用源码。更新后运行 `python3 -I -S -B tools/build.py` 生成独立 Bash 脚本、离线示例与校验文件。加入 `--runtime python-3.14.11-embed-amd64.zip` 可使用官方校验值匹配的嵌入包构建 Windows ZIP。构建脚本本身不下载文件。

```bash
python3 -I -S -B -X utf8 -m unittest discover -s tests -v
```

Windows 可将 `python3` 换为 `py -3`。本机 TLS 测试需要 OpenSSL，Windows 使用 Git for Windows 随附的 openssl.exe。测试只使用合成数据和回环服务，不访问外部检测目标，不改动系统信任库。

参考 [Stance-git/ip-quality](https://github.com/Stance-git/ip-quality/tree/08b399792c26d1a8a70ed32c04b1810fff326e04) 的检测项目和命令行设计。修改说明见 [NOTICE](NOTICE)，项目采用 [AGPL-3.0-only](LICENSE)。Windows 包内 Python 运行时的许可证见 `runtime/LICENSE.txt`。

图标来源包括 [country-flag-icons](https://www.npmjs.com/package/country-flag-icons/v/1.6.20) 及 [country-flags 的加拿大旗帜](https://github.com/hampusborgos/country-flags/blob/main/svg/ca.svg)，授权信息见 [NOTICE](NOTICE)。
