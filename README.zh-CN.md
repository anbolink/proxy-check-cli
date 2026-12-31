<div align="center">

# proxy-check-cli

**一行命令生成五分区 IP / 代理专业体检报告：双 ISP 纯度、DNS 泄漏、20 个海外 AI 与流媒体地区解锁，零依赖直出矢量 PDF**

<p>
  <a href="https://www.npmjs.com/package/@anbowork/proxy-check-cli"><img src="https://img.shields.io/npm/v/@anbowork/proxy-check-cli?style=flat-square&color=0581FA&labelColor=0F172A" alt="npm version" /></a>
  <a href="https://www.npmjs.com/package/@anbowork/proxy-check-cli"><img src="https://img.shields.io/npm/dm/@anbowork/proxy-check-cli?style=flat-square&color=0581FA&labelColor=0F172A" alt="npm downloads" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0581FA?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square&labelColor=0F172A" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0581FA?style=flat-square&labelColor=0F172A" alt="MIT License" />
  <a href="https://hub.docker.com/r/anbohq/proxy-check-cli"><img src="https://img.shields.io/docker/v/anbohq/proxy-check-cli?sort=semver&style=flat-square&color=0581FA&labelColor=0F172A&label=docker" alt="Docker Hub" /></a>
  <a href="https://mcptry.com/servers/io.github.anbolink/proxy-check-cli"><img src="https://mcptry.com/badge/io.github.anbolink/proxy-check-cli" alt="mcptry" /></a>
  <a href="https://glama.ai/mcp/servers/anbolink/proxy-check-cli"><img src="https://glama.ai/mcp/servers/anbolink/proxy-check-cli/badges/score.svg" alt="Glama MCP Server" /></a>
</p>

<p>
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="https://www.anbolink.com/zh/tools/proxy-check-cli">在线工具页</a> ·
  <a href="https://www.anbolink.com/zh/proxy-ip">独享住宅 IP</a>
</p>

```bash
npx @anbowork/proxy-check-cli
```

<p>
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/demo.gif?v=7" alt="proxy-check-cli v0.5.1 五分区专业体检报告与 PDF 导出动态演示" width="860" />
</p>

</div>

> 账密仅在本地握手，绝不上传；终端与 JSON 输出一律脱敏为 `***`。

---

## 为什么好用

<p align="center">
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/vs-mainstream-zh.png?v=7" alt="proxy-check-cli 对比 curl、IP 检测站与 Python 脚本" width="860" />
</p>

- **五分区体检报告 · 真实链路诊断**：结合双 ISP / 家宽 / 原生 RIR 核验、20 格纯度进度条与 6 项风控信号矩阵，精确拆解 `TCP / TLS / DNS` 真实耗时，并同步检测双栈一致性、时区偏移比对、递归 DNS 泄漏与本机活跃代理端口。
- **20 个 AI + 5 大流媒体地区解锁**：默认并发检测 10 项 AI（含 `ChatGPT Web`、`Claude Web` CF 盾检测）与 5 大流媒体（Netflix / YouTube / Disney+ / TikTok / Spotify）落地地区码（如 `[US]`），加 `--ai all` 覆盖全部 **20 个主流海外 AI 平台**。
- **零依赖直出 PDF / HTML 报告 · 本地脱敏**：加 `--pdf` 或 `--report report.html` 一键导出专业排版报告，无需安装任何依赖。所有代理账密仅在本地握手并自动脱敏为 `***`。

---

## 安装方式

```bash
# 免安装直接运行（Node.js >= 20）
npx @anbowork/proxy-check-cli

# Homebrew（macOS / Linux）
brew install anbolink/tap/proxy-check

# Docker（支持 linux/amd64 与 linux/arm64）
docker run --rm anbohq/proxy-check-cli

# 全局安装 npm 包
npm i -g @anbowork/proxy-check-cli
```

---

## 常用命令

- **测本机 IP + 家宽评级 + AI/流媒体解锁 + DNS 泄漏**：`npx @anbowork/proxy-check-cli`
- **一键导出零依赖矢量 PDF / HTML 体检报告**：`npx @anbowork/proxy-check-cli --pdf`（或 `--report report.html`）
- **截图发群（自动打码 IP）**：`npx @anbowork/proxy-check-cli --share`
- **扫本机 Clash / v2rayN / Surge 端口对比直连**：`npx @anbowork/proxy-check-cli scan`
- **查任意 IP 是不是真家宽**：`npx @anbowork/proxy-check-cli 73.15.1.1`
- **测一条代理（账密本地握手，输出脱敏 `***`）**：`npx @anbowork/proxy-check-cli socks5://user:pass@ip:port`

小技巧：加 `--no-ai` / `--no-media` 跳过默认解锁检测；加 `--direct` 绕过环境变量代理。

---

## 批量家宽与 AI 解锁筛选演示

<p align="center">
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/scan-demo.gif?v=5" alt="proxy-check-cli 批量筛选真家宽与 AI 解锁代理动态演示" width="860" />
</p>

---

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
cat proxies.txt | npx @anbowork/proxy-check-cli \
  --only-residential --sort latency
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

也可以通过 Docker 运行 MCP Server（无需本地 Node 环境）：

```json
{
  "mcpServers": {
    "proxy-check": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "anbohq/proxy-check-cli", "mcp"]
    }
  }
}
```

内置 5 个工具：`check_ip`（不传 `ips` 自动查本机）、`check_proxy`、`check_ai_access`、`filter_proxies`、`scan_local_proxies`。

安装前也可以在 [Glama MCP 目录页](https://glama.ai/mcp/servers/anbolink/proxy-check-cli) 浏览全部工具定义、查看质量评分，或直接通过 [MCP Inspector](https://glama.ai/mcp/inspector) 在线测试。

### Node.js 调用（ESM）

```js
import {
  checkIp,
  checkProxy,
  scanLocalProxies,
  parseProxySpec,
  writeReportFile,
} from "@anbowork/proxy-check-cli";

const ip = await checkIp("73.15.1.1", { deep: true });
const spec = parseProxySpec("socks5://user:pass@198.51.100.10:1080");
const proxy = await checkProxy(spec, { deep: true });
const local = await scanLocalProxies();
await writeReportFile("diagnostic-report.pdf", [ip], { share: true });
```

</details>

<details>
<summary><strong>完整参数速查</strong></summary>

#### 子命令

- `proxy-check` / `me` — 检测本机 IP、评级、AI 解锁与双栈一致性
- `scan` — 扫描本机 Clash / v2rayN / sing-box / Surge 端口对比直连
- `<ip>` / `ip <ip...>` — 查询指定 IPv4/IPv6 的住宅/原生/风险与评级
- `ai [list]` — 仅测 AI 解锁（支持 `all`、别名 `xai`/`meta`/`muse-spark` 或逗号分隔）
- `media [list]` — 仅测流媒体解锁（Netflix / YouTube / Disney+ / TikTok / Spotify）
- `mcp` — 启动零依赖 stdio MCP Server

#### 展示分享与报告导出

- `--share` / `--mask-ip` — 打码 IP 为 `a.b.*.*`；`--share` 隐藏 rDNS/系统 DNS/邮编/本机代理提示并附签名
- `--pdf [path]` — 零依赖导出矢量 PDF 体检报告（默认：`proxy-check-report.pdf`）
- `--report <path>` — 导出体检报告（按后缀支持 `.pdf` 或 `.html`）
- `--no-ai` / `--no-media` — 跳过本机自检中的默认 AI / 流媒体探测
- `--media [list]` — 指定流媒体解锁探测列表

#### 输入

- `-p, --proxy <spec>` — 指定代理地址（可重复，支持省略 `-p`）
- `-f, --file <path>` — 从文件或 STDIN（`-`）读取代理列表
- `-t, --type <proto>` — 裸格式默认协议：`socks5` / `socks4` / `socks4a` / `http` / `https`

#### 探测

- `--direct` — 绕过环境变量代理直连检测，或附带直连基线对照
- `--deep` — 开启 rDNS（PTR）与 RIPEstat RIR 原生 IP 核验
- `--ai [services]` — 检测 AI 解锁（默认报告检测 10 项 API+Web；`all` 覆盖 20 个主流海外 AI）
- `--probe-url <url>` — 追加自定义 HTTP/HTTPS 探测地址
- `--check-rotation` — 二次探测区分静态（`static`）与轮换（`rotating`）IP
- `--provider <name>` — `anbolink`（与 AnboVPN 官网 / Ipregistry 统一的单一数据源，默认）
- `--endpoint <url>` — 自定义出口 IP JSON 接口
- `--target <host:port>` — 仅测原始隧道握手

#### 筛选导出

- `--only-residential` / `--only-home` — 仅保留住宅 IP / 家庭宽带
- `--only-native` / `--clean-only` — 仅保留原生 IP / 低风险纯净 IP（风险分 <= 30）
- `--ip-type <list>` / `--max-risk <n>` — 按分类或最大风险分筛选
- `--country <codes>` / `--max-latency <ms>` — 按国家代码或最大延迟筛选
- `--require-ai <list>` — 仅保留指定 AI 平台全部通过的代理
- `--sort <mode>` — 按 `latency`、`risk` 或 `status` 排序
- `--export-ok <path>` / `--export-format <fmt>` — 导出结果（`url` / `hostport` / `json` / `csv`）
- `--json` / `--jsonl` — 输出 JSON 或逐行 JSONL

#### 其他

- `--retries <n>` / `--timeout <ms>` / `-c <n>` — 重试次数、超时毫秒数、并发数

</details>

---

**免登录网页工具**：[命令行工具页](https://www.anbolink.com/zh/tools/proxy-check-cli) · [SOCKS5 检测](https://www.anbolink.com/zh/tools/socks5-proxy-test) · [HTTP 检测](https://www.anbolink.com/zh/tools/http-proxy-test) · [DNS 泄漏](https://www.anbolink.com/zh/tools/dns-leak) · [WebRTC 泄漏](https://www.anbolink.com/zh/tools/webrtc-leak) · [ASN 查询](https://www.anbolink.com/zh/tools/asn-lookup) · [独享住宅 IP](https://www.anbolink.com/zh/proxy-ip)

<div align="center">
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/LICENSE">MIT License</a> · Maintained for <a href="https://www.anbolink.com">AnBoLink</a>
</div>
