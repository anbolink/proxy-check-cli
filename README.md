# proxy-check-cli

一行命令测你的 IP 是不是真家宽、能不能用 Claude / OpenAI / Gemini。零依赖，打开终端就能跑。

[![npm](https://img.shields.io/npm/v/@anbowork/proxy-check-cli?style=flat-square&color=0581FA&labelColor=0F172A)](https://www.npmjs.com/package/@anbowork/proxy-check-cli)
![Node >= 20](https://img.shields.io/badge/node-%3E%3D20-0581FA?style=flat-square&labelColor=0F172A)
![Zero deps](https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square&labelColor=0F172A)
![MIT](https://img.shields.io/badge/license-MIT-0581FA?style=flat-square&labelColor=0F172A)

**简体中文** · [English](https://github.com/anbolink/proxy-check-cli/blob/main/README.en.md) · [在线工具页](https://www.anbolink.com/zh/tools/proxy-check-cli)

---

```bash
npx @anbowork/proxy-check-cli
```

```text
Current IP · Direct  [S · 100/100]
──────────────────────────────────────────
Grade        S · Clean Native Residential
IP           73.15.1.1
Location     US · Los Angeles · California
ASN / ISP    AS7922 Comcast Cable Communications
Category     Residential (Home Broadband)
Origin       Native (RIR: US)
Risk         0/100 (low)
AI Unlock    ✓ OpenAI  ✓ Claude  ✓ Gemini  ✓ Grok  ✓ Cursor  (5/5)
```

> 账密仅在本地握手，绝不上传；终端与 JSON 输出一律脱敏为 `***`。

## 常用命令

| 想做什么 | 直接运行 |
| --- | --- |
| 测本机 IP + 家宽评级 + AI 解锁 | `npx @anbowork/proxy-check-cli` |
| 截图发群（自动打码 IP） | `npx @anbowork/proxy-check-cli --share` |
| 扫本机 Clash / v2rayN / Surge 端口对比直连 | `npx @anbowork/proxy-check-cli scan` |
| 查任意 IP 是不是真家宽 | `npx @anbowork/proxy-check-cli 73.15.1.1` |
| 测一条代理（账密本地握手，输出脱敏 `***`） | `npx @anbowork/proxy-check-cli socks5://user:pass@ip:port` |

小技巧：加 `--media` 顺便测 Netflix / YouTube / Disney+ / TikTok / Spotify；加 `--no-ai` 跳过 AI 检测；加 `--direct` 绕过环境变量代理。

## AI 工具一键接入

```bash
npx skills add anbolink/proxy-check-cli
```

支持 Claude Code / Cursor / Antigravity / Windsurf；同时内置零依赖 MCP Server（`npx -y @anbowork/proxy-check-cli mcp`），配置见下方折叠栏。

---

<details>
<summary><strong>进阶用法：批量筛选导出、MCP 配置、Node.js 调用</strong></summary>

### 批量筛选代理并导出

```bash
npx @anbowork/proxy-check-cli -f proxies.txt \
  --only-home --only-native --clean-only --country US \
  --require-ai openai,claude --sort latency \
  --export-ok clean-us-home.csv --export-format csv
```

也支持管道传入：

```bash
cat proxies.txt | npx @anbowork/proxy-check-cli --only-residential --sort latency
```

### MCP Server 配置

```json
{
  "mcpServers": {
    "proxy-check": {
      "command": "npx",
      "args": ["-y", "@anbowork/proxy-check-cli", "mcp"]
    }
  }
}
```

内置 5 个工具：`check_ip`（不传 `ips` 自动查本机）、`check_proxy`、`check_ai_access`、`filter_proxies`、`scan_local_proxies`。

### Node.js 调用（ESM）

```js
import { checkIp, checkProxy, scanLocalProxies, parseProxySpec } from "@anbowork/proxy-check-cli";

const ip = await checkIp("73.15.1.1", { deep: true });
const proxy = await checkProxy(parseProxySpec("socks5://user:pass@198.51.100.10:1080"), { deep: true });
const local = await scanLocalProxies();
```

</details>

<details>
<summary><strong>完整参数速查表</strong></summary>

| 分类 | 参数 | 说明 |
| --- | --- | --- |
| 子命令 | `proxy-check` / `me` | 检测本机 IP、评级、AI 解锁与双栈一致性 |
| | `scan` | 扫描本机 Clash / v2rayN / sing-box / Surge 端口对比直连 |
| | `<ip>` / `ip <ip...>` | 查询指定 IPv4/IPv6 的住宅/原生/风险与评级 |
| | `ai [list]` | 仅测 AI 解锁（支持 `all`、`chatgpt` 或逗号分隔） |
| | `media [list]` | 仅测流媒体解锁（Netflix / YouTube / Disney+ / TikTok / Spotify） |
| | `mcp` | 启动零依赖 stdio MCP Server |
| 展示分享 | `--share` / `--mask-ip` | 打码 IP 为 `a.b.*.*`；`--share` 隐藏 rDNS/本地 DNS 并附签名 |
| | `--no-ai` | 跳过本机自检与 `scan` 中的默认 AI 探测 |
| | `--media [list]` | 附加流媒体解锁探测 |
| 输入 | `-p, --proxy <spec>` | 指定代理地址（可重复，支持省略 `-p`） |
| | `-f, --file <path>` | 从文件或 STDIN（`-`）读取代理列表 |
| | `-t, --type <proto>` | 裸格式默认协议：`socks5` / `socks4` / `socks4a` / `http` / `https` |
| 探测 | `--direct` | 绕过环境变量代理直连检测，或附带直连基线对照 |
| | `--deep` | 开启 rDNS（PTR）与 RIPEstat RIR 原生 IP 核验 |
| | `--ai [services]` | 检测 AI 解锁（默认 `openai,claude,gemini,grok,cursor`，或 `all`） |
| | `--probe-url <url>` | 追加自定义 HTTP/HTTPS 探测地址 |
| | `--check-rotation` | 二次探测区分静态（`static`）与轮换（`rotating`）IP |
| | `--provider <name>` | `auto` / `ipquery` / `ipwho` / `ip-api` / `ipapi` / `ipinfo` |
| | `--endpoint <url>` | 自定义出口 IP JSON 接口 |
| | `--target <host:port>` | 仅测原始隧道握手 |
| 筛选导出 | `--only-residential` / `--only-home` | 仅保留住宅 IP / 家庭宽带 |
| | `--only-native` / `--clean-only` | 仅保留原生 IP / 低风险纯净 IP（风险分 <= 30） |
| | `--ip-type <list>` / `--max-risk <n>` | 按分类或最大风险分筛选 |
| | `--country <codes>` / `--max-latency <ms>` | 按国家代码或最大延迟筛选 |
| | `--require-ai <list>` | 仅保留指定 AI 平台全部通过的代理 |
| | `--sort <mode>` | 按 `latency`、`risk` 或 `status` 排序 |
| | `--export-ok <path>` / `--export-format <fmt>` | 导出结果（`url` / `hostport` / `json` / `csv`） |
| | `--json` / `--jsonl` | 输出 JSON 或逐行 JSONL |
| 其他 | `--retries <n>` / `--timeout <ms>` / `-c <n>` | 重试次数、超时毫秒数、并发数 |

</details>

---

**免登录网页工具**：[命令行工具页](https://www.anbolink.com/zh/tools/proxy-check-cli) · [SOCKS5 检测](https://www.anbolink.com/zh/tools/socks5-proxy-test) · [HTTP 检测](https://www.anbolink.com/zh/tools/http-proxy-test) · [DNS 泄漏](https://www.anbolink.com/zh/tools/dns-leak) · [WebRTC 泄漏](https://www.anbolink.com/zh/tools/webrtc-leak) · [ASN 查询](https://www.anbolink.com/zh/tools/asn-lookup) · [独享住宅 IP](https://www.anbolink.com/zh/proxy-ip)

[MIT License](https://github.com/anbolink/proxy-check-cli/blob/main/LICENSE) · Maintained for [AnBoLink](https://www.anbolink.com)
