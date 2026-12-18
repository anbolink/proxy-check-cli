<div align="center">

# proxy-check-cli

**零依赖 Node.js 代理检测 CLI — 批量校验 HTTP CONNECT 与 SOCKS5 连通性、握手延迟及出口 ASN**

<p>
  <a href="https://www.npmjs.com/package/@anbowork/proxy-check-cli"><img src="https://img.shields.io/npm/v/@anbowork/proxy-check-cli?style=flat-square&color=0581FA&labelColor=0F172A" alt="npm version" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0581FA?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square&labelColor=0F172A" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0581FA?style=flat-square&labelColor=0F172A" alt="MIT License" />
</p>

<p>
  <strong>简体中文</strong> ·
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/README.en.md">English</a> ·
  <a href="https://www.anbolink.com/zh/tools/socks5-proxy-test">网页版 SOCKS5 检测</a> ·
  <a href="https://www.anbolink.com/zh">AnBoLink 官网</a>
</p>

</div>

---

## 3 秒快速开始

无需克隆仓库，直接通过 `npx` 运行单条或批量代理检测：

```bash
npx @anbowork/proxy-check-cli --proxy socks5://user:pass@198.51.100.10:1080
```

或全局安装：

```bash
npm install -g @anbowork/proxy-check-cli
proxy-check --proxy http://user:pass@198.51.100.10:8080 --direct
```

从文件批量并发检测（自动跳过空行与 `#` 注释）：

```bash
proxy-check --file proxies.txt --type socks5 --concurrency 5
```

---

## 核心能力

| 特性 | 说明 |
|---|---|
| **零第三方依赖** | 仅依赖 Node.js `>= 20` 内置模块（`node:net`、`node:tls`、`node:dns`） |
| **双协议完整握手** | 支持 SOCKS5（RFC 1928 + RFC 1929 账密认证）与 HTTP `CONNECT`（Basic 认证） |
| **兼容多种格式** | 支持标准 URL（`socks5://` / `socks5h://` / `http://`）与批量 `host:port:user:pass` |
| **密码自动脱敏** | 终端表格与 JSON 输出中所有密码一律替换为 `***` |
| **直连基线对照** | 加 `--direct` 同屏输出本机 DNS 解析与直连出口 IP，方便核对分流与泄漏 |
| **纯隧道连通模式** | 通过 `--target host:port` 仅测试隧道握手与目标端口可达性，不请求外部 IP 库 |

---

## 常用参数

| 参数 | 说明 | 默认值 |
|---|---|---|
| `-p, --proxy <spec>` | 代理地址（可重复传入多条） | — |
| `-f, --file <path>` | 从文本文件批量读取代理列表 | — |
| `-t, --type <proto>` | `host:port[:user:pass]` 格式默认协议（`socks5` \| `http`） | `socks5` |
| `--target <host:port>` | 仅测原始隧道可达性，跳过外部 IP/ASN 查询 | — |
| `--endpoint <url>` | 自定义出口 IP / ASN 查询接口 | `https://ipwho.is/` |
| `--direct` | 附带本机直连与本地 DNS 解析对照 | `false` |
| `--timeout <ms>` | 单个代理超时毫秒数 | `8000` |
| `-c, --concurrency <n>` | 最大并发检测数（`1`–`100`） | `5` |
| `--json` | 输出 JSON 结构化数据供脚本解析 | `false` |

<details>
<summary>点击查看终端输出示例与批量文件格式</summary>

`proxies.txt` 示例：

```text
# 支持混写标准 URL 与 host:port:user:pass
socks5://alice:secret@198.51.100.10:1080
http://alice:secret@198.51.100.10:8080
203.0.113.20:1080:bob:pass123
```

终端输出示例：

```text
STATUS  PROXY                                     LATENCY  EXIT IP        COUNTRY  ASN / ISP              DETAIL
------  ----------------------------------------  -------  -------------  -------  ---------------------  ---------------
OK      socks5://alice:***@198.51.100.10:1080     412ms    198.51.100.10  US       AS7922 Comcast Cable   handshake 118ms
OK      http://alice:***@198.51.100.10:8080       438ms    198.51.100.10  US       AS7922 Comcast Cable   handshake 124ms
FAIL    socks5://bob:***@203.0.113.20:1080        109ms    -              -        -                      SOCKS5 authentication failed

Summary: 2 passed, 1 failed (3 total)
```

</details>

---

## 配套浏览器在线工具（AnBoLink 免费免登录）

由 **[AnBoLink（安泊 VPN）](https://www.anbolink.com/zh)** 提供全套免费网页端网络与代理诊断工具，适合配合终端排查或分享给团队成员使用：

| 在线工具 / 服务 | 用途 | 直达链接 |
|---|---|---|
| **SOCKS5 代理批量检测** | 网页端一次检测多条 SOCKS5 代理连通性与出口 IP | [anbolink.com/zh/tools/socks5-proxy-test](https://www.anbolink.com/zh/tools/socks5-proxy-test) |
| **HTTP 代理检测** | 检查 HTTP 代理可达性、响应状态与出口归属 | [anbolink.com/zh/tools/http-proxy-test](https://www.anbolink.com/zh/tools/http-proxy-test) |
| **DNS 泄漏检测** | 核对实际 DNS 解析服务器与代理出口是否一致 | [anbolink.com/zh/tools/dns-leak](https://www.anbolink.com/zh/tools/dns-leak) |
| **WebRTC 泄漏检测** | 检查浏览器 WebRTC 是否暴露内网或真实公网 IP | [anbolink.com/zh/tools/webrtc-leak](https://www.anbolink.com/zh/tools/webrtc-leak) |
| **ASN 与出口归属查询** | 核对 IP 所属 ASN 运营商类型（家宽 / 机房） | [anbolink.com/zh/tools/asn-lookup](https://www.anbolink.com/zh/tools/asn-lookup) |
| **独享住宅 IP 与代理 IP** | 需要纯净 ISP 独享固定 IP 或 HTTP/SOCKS5 代理时查看 | [anbolink.com/zh/proxy-ip](https://www.anbolink.com/zh/proxy-ip) |

---

<div align="center">
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/LICENSE">MIT License</a> · Maintained for <a href="https://www.anbolink.com">AnBoLink</a>
</div>
