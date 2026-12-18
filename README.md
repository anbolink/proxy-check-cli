<div align="center">

# proxy-check-cli

**零依赖 Node.js 代理与住宅 IP 检测 CLI + MCP Server — 支持 SOCKS5/SOCKS4/HTTP/HTTPS 代理验证、住宅/家宽/原生 IP/风险纯度识别、AI 平台解锁检测与智能筛选导出**

<p>
  <a href="https://www.npmjs.com/package/@anbowork/proxy-check-cli"><img src="https://img.shields.io/npm/v/@anbowork/proxy-check-cli?style=flat-square&color=0581FA&labelColor=0F172A" alt="npm version" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0581FA?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square&labelColor=0F172A" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0581FA?style=flat-square&labelColor=0F172A" alt="MIT License" />
</p>

<p>
  <strong>简体中文</strong> ·
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/README.en.md">English</a> ·
  <a href="https://www.anbolink.com/zh/tools/proxy-check-cli">专项工具页</a> ·
  <a href="https://www.anbolink.com/zh/tools/socks5-proxy-test">网页版检测</a> ·
  <a href="https://www.anbolink.com/zh">AnBoLink 官网</a>
</p>

<p>
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/demo.gif?v=3" alt="proxy-check-cli 批量测速与健康筛选演示" width="900" />
</p>

</div>

---

## 为什么选择 `proxy-check-cli`（v0.3.0）

<p align="center">
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/vs-mainstream.png?v=2" alt="proxy-check-cli 对比 curl、Python 脚本与在线检测站" width="900" />
</p>

- **住宅 / 家宽 / 移动 / 原生 IP 与风险评分深度识别** — 自动区分 **家宽住宅（Residential）**、**移动蜂窝（Mobile）**、**静态 ISP**、**机房（Datacenter）** 与 **VPN/Tor/代理池**；支持 `--deep` 结合 rDNS（PTR）特征与 RIPEstat RIR 注册地核对 **原生 IP（Native）vs 广播 IP（Broadcast）**，并输出 `0–100` 风险评分与纯净度等级。
- **主流 AI 平台连通与解锁一键检测** — 内置检测 **OpenAI、Claude、Gemini、Grok/xAI、Cursor、DeepSeek、Perplexity、GitHub、HuggingFace** 以及自定义 `--probe-url`，自动识别地区限制（Geo-block）、Cloudflare 质询（`cf-mitigated`）与限流（429）。
- **全协议握手 + 纯本地脱敏 `***`** — 原生支持 `socks5://`、`socks5h://`、`socks4://`、`socks4a://`、`http://`、`https://`（TLS 隧道代理）及 `user:pass@host:port`、`host:port:user:pass`；账密仅在本地握手，终端与 JSON 输出一律脱敏为 `***`。
- **静态 vs 轮换检测 + 精准筛选导出** — 支持 `--check-rotation` 检测动态住宅轮换 IP，`--only-home` / `--only-residential` / `--only-native` / `--clean-only` / `--require-ai` 一条龙筛选节点，并导出为 `url`、`hostport`、`json` 或 `csv`。
- **内置零依赖 MCP Server** — 直接通过 `npx -y @anbowork/proxy-check-cli mcp` 接入 **Claude Code / Cursor / Antigravity / Windsurf**，让 AI Agent 原生拥有测代理、查家宽、测 AI 解锁能力。

---

## 3 秒快速开始

### 1. 查询任意 IP 是否为住宅 / 家宽 / 原生 IP / 低风险

```bash
npx @anbowork/proxy-check-cli ip 73.15.1.1 172.58.1.1 52.95.110.1 185.220.101.1
```

### 2. 检测代理连通性 + 家宽归属 + 原生 IP + AI 解锁

```bash
npx @anbowork/proxy-check-cli \
  -p "socks5://user:pass@198.51.100.10:1080" \
  --deep --ai openai,claude,gemini,cursor --check-rotation
```

### 3. 直接测试本机或代理的 AI 平台解锁状态

```bash
# 测试当前网络直连 AI 平台解锁
npx @anbowork/proxy-check-cli ai all

# 测试指定代理对 OpenAI / Claude / Gemini 的解锁情况
npx @anbowork/proxy-check-cli ai openai,claude,gemini \
  -p "http://user:pass@198.51.100.10:8080"
```

### 4. 批量筛选纯净美国原生家宽代理并导出 CSV / URL

```bash
npx @anbowork/proxy-check-cli -f proxies.txt \
  --only-home --only-native --clean-only --country US \
  --require-ai openai,claude --sort latency \
  --export-ok clean-us-home.csv --export-format csv
```

### 5. 作为 MCP Server 接入 AI 编程工具

在 Claude Code、Cursor、Antigravity 或 Windsurf 的 MCP 配置中加入：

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

可用 MCP 工具：`check_ip`、`check_proxy`、`check_ai_access`、`filter_proxies`。

---

## Node.js 编程调用（ESM）

```js
import {
  parseProxySpec,
  checkIp,
  checkProxy,
  checkAiAccess,
  filterCheckResults
} from "@anbowork/proxy-check-cli";

// 1. 直接查询 IP 是否为家宽 / 原生 / 低风险
const ipInfo = await checkIp("73.15.1.1", { deep: true });
console.log({
  category: ipInfo.ipCategory,       // "residential" | "mobile" | "isp" | "datacenter" | "vpn_proxy"
  isHomeBroadband: ipInfo.isHomeBroadband,
  isNative: ipInfo.isNative,
  risk: ipInfo.risk
});

// 2. 检测代理并验证 OpenAI / Claude / Gemini 解锁
const spec = parseProxySpec("socks5://user:pass@198.51.100.10:1080");
const res = await checkProxy(spec, {
  deep: true,
  checkRotation: true,
  aiServices: ["openai", "claude", "gemini"],
  timeoutMs: 8000
});
console.log({ ok: res.ok, ip: res.ip, label: res.label, ai: res.ai, rotation: res.rotation });

// 3. 单独检测直连 AI 平台可达性
const aiStatus = await checkAiAccess({ services: ["openai", "claude", "gemini", "cursor"] });
console.log(aiStatus);
```

---

## 常用子命令与参数

### 子命令

- `proxy-check ip <ip1> [ip2 ...]` — 直接查询一个或多个 IPv4/IPv6 的住宅/家宽/移动/机房分类、原生归属与风险评分
- `proxy-check ai [services]` — 检测直连或配合 `-p/-f` 检测代理对主流 AI 平台的解锁情况（支持 `all` 或逗号分隔）
- `proxy-check mcp` — 启动零依赖 stdio MCP Server

### 核心参数

- `-p, --proxy <spec>` — 代理地址（支持 `socks5://`、`socks5h://`、`socks4://`、`socks4a://`、`http://`、`https://`、`user:pass@host:port`、`host:port:user:pass`），可重复传入
- `-f, --file <path>` — 从文件读取代理列表，传入 `-` 时从 STDIN 读取（自动忽略空行与 `#` 注释）
- `-t, --type <proto>` — 裸格式默认协议：`socks5`、`socks4`、`socks4a`、`http`、`https`（默认 `socks5`）
- `--ip <addr>` / `--ip-file <path>` — 检测指定 IP 或 IP 列表文件
- `--provider <name>` — IP 情报源：`auto`（自动容灾 `ipquery -> ipwho -> ip-api`）、`ipquery`、`ipwho`、`ip-api`、`ipapi`（支持 `IPAPI_IS_KEY`）、`ipinfo`（支持 `IPINFO_TOKEN`）
- `--endpoint <url>` — 自定义出口 IP/ASN JSON 接口（关闭自动多源容灾）
- `--deep` — 开启 rDNS（PTR）与 RIPEstat RIR 原生 IP 核验
- `--ai [services]` — 检测 AI 平台解锁（默认 `openai,claude,gemini,grok,cursor`，或传 `all` / 指定列表）
- `--probe-url <url>` — 追加自定义 HTTP/HTTPS 探测地址（可重复）
- `--check-rotation` — 通过代理二次探测以区分静态 IP（`static`）与动态轮换 IP（`rotating`）
- `--direct` — 附带本机直连基线对照，并自动检测代理是否泄漏本机直连 IP
- `--target <host:port>` — 仅测原始隧道握手，不请求外部 IP 接口

### 筛选、排序与导出

- `--only-residential` — 仅保留住宅 IP（含家宽与移动蜂窝）
- `--only-home` / `--only-broadband` — 仅保留家庭宽带（`isHomeBroadband === true`）
- `--only-native` — 仅保留原生 IP（RIR 注册国家与出口地理国家一致，自动开启 `--deep`）
- `--clean-only` — 仅保留低风险纯净 IP（风险分 <= 30 且非 Proxy/VPN/Tor/Abuser）
- `--ip-type <list>` — 按分类筛选（如 `residential,mobile,isp,datacenter,vpn_proxy`）
- `--max-risk <0..100>` — 最大允许风险分阈值
- `--country <codes>` — 按 ISO 国家代码筛选（如 `US,JP,SG`）
- `--max-latency <ms>` — 最大允许总延迟（毫秒）
- `--require-ai <list>` — 仅保留指定 AI 平台全部解锁通过的代理
- `--sort <mode>` — 排序方式：`latency`（延迟升序）、`risk`（风险分升序）或 `status`
- `--export-ok <path>` / `--export-format <fmt>` — 导出健康且符合筛选条件的节点，支持 `url`、`hostport`、`json`、`csv`
- `--json` / `--jsonl` — 输出完整 JSON 或逐行 JSONL
- `--retries <n>` / `--timeout <ms>` / `-c, --concurrency <n>` / `--no-color`

---

## 配套浏览器在线工具（AnBoLink 免费免登录）

由 **[AnBoLink（安泊 VPN）](https://www.anbolink.com/zh)** 提供全套免费网页端网络与代理诊断工具，适合配合终端排查或分享给团队成员使用：

<p align="center">
  <a href="https://www.anbolink.com/zh/tools/socks5-proxy-test">
    <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/web-checker.png?v=2" alt="AnBoLink 网页版 SOCKS5 代理批量检测工具" width="900" />
  </a>
</p>

- **[命令行专项介绍页（命令生成器与本地格式校验）](https://www.anbolink.com/zh/tools/proxy-check-cli)** — 图形化拼装 CLI/ESM 参数，纯浏览器检查代理格式与 `***` 脱敏预览
- **[SOCKS5 代理批量检测](https://www.anbolink.com/zh/tools/socks5-proxy-test)** — 网页端一次检测多条 SOCKS5 代理连通性与出口 IP
- **[HTTP 代理检测](https://www.anbolink.com/zh/tools/http-proxy-test)** — 检查 HTTP 代理可达性、响应状态与出口归属
- **[DNS 泄漏检测](https://www.anbolink.com/zh/tools/dns-leak)** — 核对实际 DNS 解析服务器与代理出口是否一致
- **[WebRTC 泄漏检测](https://www.anbolink.com/zh/tools/webrtc-leak)** — 检查浏览器 WebRTC 是否暴露内网或真实公网 IP
- **[ASN 与出口归属查询](https://www.anbolink.com/zh/tools/asn-lookup)** — 核对 IP 所属 ASN 运营商类型（家宽 / 机房）
- **[独享住宅 IP 与代理 IP](https://www.anbolink.com/zh/proxy-ip)** — 需要纯净 ISP 独享固定 IP 或 HTTP/SOCKS5 代理时查看

---

<div align="center">
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/LICENSE">MIT License</a> · Maintained for <a href="https://www.anbolink.com">AnBoLink</a>
</div>
