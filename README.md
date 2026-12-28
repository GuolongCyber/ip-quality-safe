# IP Quality Safe

在终端查看当前出口 IP、ASN 和风险标记，按需检查 AI 与流媒体站点的 HTTPS 响应。一个脚本，报告只输出到终端或指定的本地文件。**不带参数时不联网。**

[下载 v1.0.0](https://github.com/GuolongCyber/ip-quality-safe/releases/tag/v1.0.0) · [完整源码](ip-safe.sh) · [校验值](SHA256SUMS) · [测试](tests/)

## 快速开始

在空目录中下载固定版本。下面的命令会校验脚本并运行离线自检。

```bash
curl -q -fsSL --proto '=https' --proto-redir '=https' --no-clobber \
  https://github.com/GuolongCyber/ip-quality-safe/releases/download/v1.0.0/ip-safe.sh \
  -o ip-safe.sh &&
printf '%s  ip-safe.sh\n' '85c4b76c4eca57adbf52639f1eaea1c5d410a2be1ed52988e7e5344c06bc77c4' | shasum -a 256 -c - &&
chmod 755 ip-safe.sh &&
./ip-safe.sh --self-test
```

需要 Bash 3.2+、`/usr/bin/python3` 3.9+、`/usr/bin/curl` 8.7+。macOS 的 Python 可能由 Command Line Tools 提供。仅使用标准库，脚本不会安装依赖、调用 sudo 或修改系统配置。Linux 如无 `shasum`，上面的校验步骤可用 `sha256sum -c -`。

| 目的 | 命令 |
| --- | --- |
| 离线列出将访问的地址 | `./ip-safe.sh --preview --sites chatgpt,netflix` |
| 直连查当前出口和风险标记 | `./ip-safe.sh --direct` |
| 只通过本机 SOCKS5 代理查询 | `./ip-safe.sh -x socks5h://127.0.0.1:7890` |
| 只通过本机 HTTP 代理查询 | `./ip-safe.sh -x http://127.0.0.1:7890` |
| 只获取 IPv4 地址 | `./ip-safe.sh --direct -4 --provider ipify` |
| 对照两个数据源 | `./ip-safe.sh --direct --provider both` |
| 分别测 IPv4 和 IPv6 | `./ip-safe.sh --direct --dual` |
| 顺便查 ChatGPT、Claude、Netflix 的响应 | `./ip-safe.sh --direct --sites chatgpt,claude,netflix` |
| 保存掩码 JSON 报告 | `./ip-safe.sh --direct -o result.json` |

代理端口为示例，请换成自己的监听端口。**使用代理时只传 `-x`。** `--direct` 会忽略 curl 的代理环境变量。两种路径互斥。想先核对请求，可以在命令中加 `--preview`，也可加 `-j` 查看 JSON 清单。

## 数据流

每个地址族默认向 IPQuery 发一个 HTTPS GET。每家服务只根据它自己收到的连接识别出口，脚本不会把返回的 IP 拼进另一个服务的请求。默认省略城市、定位坐标、代理地址和原始响应。

| `--provider` | 请求目标 | 报告内容 |
| --- | --- | --- |
| `ipquery`（默认） | [api.ipquery.io](https://ipquery.io/developers/api) | IP、ASN、国家或地区码、风险分及 VPN、代理、Tor、机房、移动网络标记 |
| `ippure` | [my.ippure.com](https://ippure.com/en/MyIP-Info-API) | IP、ASN、国家或地区码、欺诈分、住宅属性 |
| `both` | 前两家各一次 | 分别显示结果。出口不同时会提示，分数不合并 |
| `ipify` | [api64.ipify.org、api.ipify.org 或 api6.ipify.org](https://www.ipify.org/) | 仅 IP 和地址族，域名取决于所选地址族 |

服务方能看到与它建立连接的公网出口。掩码仅影响报告。风险分来自各家数据库，未知值保留为未知。切换代理、负载均衡或网络分流都可能使不同站点看到不同出口。

### 可选站点

`--sites` 接受以下组名或以逗号分隔的站点代号。默认不访问这些站点。每个站点只请求首页的 HTTPS HEAD，不发送登录凭证，不跟随跳转。

| 组 | 可单独指定的代号 |
| --- | --- |
| `ai` | `chatgpt`、`claude`、`gemini`、`grok`、`meta` |
| `media` | `netflix`、`youtube`、`disney`、`spotify`、`prime`、`tiktok` |

HTTP 200 只说明站点回复了请求。跳转、需要认证、拒绝访问、限流、HEAD 不受支持和超时分别显示。单次请求无法证明账号可登录、内容可播放或地区已解锁。

## 网络与文件保护

- `-x` 支持 HTTP CONNECT、HTTPS 代理和 SOCKS5h。`socks5://` 会自动升级为 `socks5h://`，把目标域名交给代理解析。仅接受 IP 字面量和端口，`localhost` 映射到 `127.0.0.1`。不接收代理账号密码。
- 忽略 `.curlrc`、`NO_PROXY` 等环境配置。每次传输核对 curl 的 [proxy_used、远端地址和端口](https://curl.se/docs/manpage.html#-w)。代理连接或校验失败时停止，不回退到直连。代理运营方仍能看到目标域名。系统 VPN、透明代理及代理之后的路由由网络环境决定。
- `-4` 和 `-6` 在直连时限制连接地址族。代理模式由代理选择出口，脚本核对 IP 服务返回的地址族，遇到不匹配会报错。`--dual` 仅支持直连。
- 仅允许预设 HTTPS 站点。要求 TLS 1.2 或以上，验证证书，响应体上限 32 KiB，连接超时 4 秒，单次传输超时 9 秒。没有 HTTP 明文查询、自动重试、图床上传、SMTP、黑名单批量探测或外部 DNS 工具调用。
- 默认隐藏 IPv4 后两段和 IPv6 后六段。`-f` 显示完整 IP，也会影响 JSON 和保存的文件。分享前请检查内容。`-j` 输出 JSON，`-o` 新建权限为 `0600` 的 `.txt` 或 `.json` 文件，拒绝覆盖已有文件及符号链接。
- 兼容原脚本的 `-I`、`--no-img`、`-S`、`-n`。这些保护始终启用，无需另加参数。

## 验证

```bash
./ip-safe.sh --self-test
/usr/bin/python3 -I -S -B -X utf8 -m unittest discover -s tests -v
```

完整测试需要 `/usr/bin/openssl`，只使用临时测试证书和本机回环服务，不访问外部 IP 查询接口，也不修改系统信任库。

退出码 `0` 表示检测流程完成或离线命令成功，`1` 表示有请求未完成，`2` 表示参数或输出路径有误，`3` 表示运行环境或自检异常。站点返回 403 等状态时仍会记录实际响应。

## 来源与许可证

参考 [Stance-git/ip-quality](https://github.com/Stance-git/ip-quality/tree/08b399792c26d1a8a70ed32c04b1810fff326e04) 的命令行设计和检测项目，重新实现了网络请求、脱敏和本地报告。修改记录见 [NOTICE](NOTICE)，采用 [AGPL-3.0-only](LICENSE)。
