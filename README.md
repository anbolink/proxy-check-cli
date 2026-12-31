<div align="center">

# proxy-check-cli

**One command for a 5-section IP & proxy diagnostic report — Dual-ISP purity, DNS leak, 20 AI & streaming unlocks, and zero-dep vector PDF export.**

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
  <strong>English</strong> ·
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/README.zh-CN.md">简体中文</a> ·
  <a href="https://www.anbolink.com/tools/proxy-check-cli">Online Tool</a> ·
  <a href="https://www.anbolink.com/proxy-ip">Residential IP</a>
</p>

```bash
npx @anbowork/proxy-check-cli
```

<p>
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/demo.gif?v=7" alt="proxy-check-cli v0.5.1 5-section diagnostic report and PDF export demo" width="860" />
</p>

</div>

> Credentials never leave your machine. Passwords are always masked as `***` in terminal and JSON output.

---

## Why `proxy-check-cli`

<p align="center">
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/vs-mainstream.png?v=7" alt="proxy-check-cli vs curl, IP checkers, and Python scripts" width="860" />
</p>

- **5-section diagnostic report & real latency** — Combines Dual-ISP / Home Broadband / Native RIR verification, an `S–D` purity bar with 6 fraud-risk signals, true `TCP / TLS / DNS` RTT breakdown, dual-stack & timezone alignment, recursive DNS leak checks, and active local proxy port alerts.
- **20 AI + 5 streaming unlocks with region tags** — Probes 10 AI endpoints (API + Web Cloudflare-challenge checks like `chatgpt` & `claude-web`) and 5 streaming platforms (Netflix, YouTube, Disney+, TikTok, Spotify) concurrently with region badges (`[US]`); pass `--ai all` for all **20 overseas AI platforms**.
- **Zero-dep vector PDF / HTML export & local redaction** — Add `--pdf` or `--report report.html` to save a standalone diagnostic report with zero extra dependencies. All proxy handshakes stay local and passwords are always masked as `***`.

---

## Install

```bash
# Run directly without installing (Node.js >= 20)
npx @anbowork/proxy-check-cli

# Homebrew (macOS / Linux)
brew install anbolink/tap/proxy-check

# Docker (linux/amd64 and linux/arm64)
docker run --rm anbohq/proxy-check-cli

# Global npm install
npm i -g @anbowork/proxy-check-cli
```

---

## Common Commands

- **Check your IP + grade + AI/media unlocks + DNS leak**: `npx @anbowork/proxy-check-cli`
- **Export a zero-dep vector PDF / HTML report**: `npx @anbowork/proxy-check-cli --pdf` (or `--report report.html`)
- **Mask IP for screenshot sharing**: `npx @anbowork/proxy-check-cli --share`
- **Scan local Clash / v2rayN / Surge ports**: `npx @anbowork/proxy-check-cli scan`
- **Check if any IP is residential**: `npx @anbowork/proxy-check-cli 73.15.1.1`
- **Test a proxy (redacted as `***`)**: `npx @anbowork/proxy-check-cli socks5://user:pass@ip:port`

Tips: add `--no-ai` / `--no-media` to skip default unlock checks; `--direct` to bypass env proxy variables.

---

## Batch Residential & AI Filter Demo

<p align="center">
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/scan-demo.gif?v=5" alt="proxy-check-cli batch residential and AI filter demo" width="860" />
</p>

---

## AI Agent Setup

```bash
npx skills add anbolink/proxy-check-cli
```

Works with Claude Code, Cursor, Antigravity, and Windsurf. Also ships a zero-dependency MCP server (`npx -y @anbowork/proxy-check-cli mcp`) — config below.

---

<details>
<summary><strong>Advanced: Batch Filtering, MCP Config & Node.js API</strong></summary>

### Batch Filter & Export Proxies

```bash
npx @anbowork/proxy-check-cli -f proxies.txt \
  --only-home --only-native --clean-only --country US \
  --require-ai openai,claude --sort latency \
  --export-ok clean-us-home.csv --export-format csv
```

Or pipe from STDIN:

```bash
cat proxies.txt | npx @anbowork/proxy-check-cli \
  --only-residential --sort latency
```

### MCP Server Config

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

Or run the MCP server via Docker (no local Node.js required):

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

Tools: `check_ip` (omit `ips` to inspect the current machine), `check_proxy`, `check_ai_access`, `filter_proxies`, `scan_local_proxies`.

You can also browse all tools, check the quality score on the [Glama MCP server listing](https://glama.ai/mcp/servers/anbolink/proxy-check-cli), or test the server online with [MCP Inspector](https://glama.ai/mcp/inspector) before installing.

### Node.js API (ESM)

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
<summary><strong>Full CLI Options Cheat-Sheet</strong></summary>

#### Subcommands

- `proxy-check` / `me` — Check current IP, grade, AI unlocks & dual-stack egress
- `scan` — Scan local Clash / v2rayN / sing-box / Surge ports vs direct
- `<ip>` / `ip <ip...>` — Inspect IPv4/IPv6 residential/native/risk status & grade
- `ai [list]` — Check AI unlocks only (`all`, aliases `xai`/`meta`/`muse-spark`, or comma-separated)
- `media [list]` — Check streaming unlocks (Netflix, YouTube, Disney+, TikTok, Spotify)
- `mcp` — Start zero-dependency stdio MCP server

#### Share & Reports

- `--share` / `--mask-ip` — Mask IPs as `a.b.*.*`; `--share` hides rDNS/system DNS/ZIP/local hints and adds footer
- `--pdf [path]` — Export zero-dependency vector PDF diagnostic report (default: `proxy-check-report.pdf`)
- `--report <path>` — Export diagnostic report (`.pdf` or `.html`)
- `--no-ai` / `--no-media` — Skip default AI / streaming probes in self-check mode
- `--media [list]` — Configure streaming unlock probes

#### Input

- `-p, --proxy <spec>` — Proxy spec (repeatable; `-p` is optional)
- `-f, --file <path>` — Read proxy list from file or `-` for STDIN
- `-t, --type <proto>` — Default protocol: `socks5` / `socks4` / `socks4a` / `http` / `https`

#### Probe

- `--direct` — Bypass env proxy or add a direct baseline check
- `--deep` — Enable rDNS (PTR) + RIPEstat RIR native-origin check
- `--ai [services]` — Test AI platforms (default report: 10 API+Web checks; `all` for 20 platforms)
- `--probe-url <url>` — Probe a custom HTTP/HTTPS URL
- `--check-rotation` — Probe twice to detect `static` vs `rotating` IPs
- `--provider <name>` — `anbolink` (unified AnboVPN Ipregistry source; default)
- `--endpoint <url>` — Custom IP/ASN JSON endpoint
- `--target <host:port>` — Raw tunnel handshake test only

#### Filter & Export

- `--only-residential` / `--only-home` — Keep only residential / home broadband IPs
- `--only-native` / `--clean-only` — Keep only native IPs / low-risk IPs (`risk <= 30`)
- `--ip-type <list>` / `--max-risk <n>` — Filter by category or max risk score
- `--country <codes>` / `--max-latency <ms>` — Filter by country code or max latency
- `--require-ai <list>` — Require listed AI services to pass
- `--sort <mode>` — Sort by `latency`, `risk`, or `status`
- `--export-ok <path>` / `--export-format <fmt>` — Export as `url`, `hostport`, `json`, or `csv`
- `--json` / `--jsonl` — Output JSON or JSONL

#### Other

- `--retries <n>` / `--timeout <ms>` / `-c <n>` — Retries, timeout in ms, concurrency

</details>

---

**Free Browser Tools**: [CLI Tool Page](https://www.anbolink.com/tools/proxy-check-cli) · [SOCKS5 Checker](https://www.anbolink.com/tools/socks5-proxy-test) · [HTTP Checker](https://www.anbolink.com/tools/http-proxy-test) · [DNS Leak](https://www.anbolink.com/tools/dns-leak) · [WebRTC Leak](https://www.anbolink.com/tools/webrtc-leak) · [ASN Lookup](https://www.anbolink.com/tools/asn-lookup) · [Residential IP](https://www.anbolink.com/proxy-ip)

<div align="center">
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/LICENSE">MIT License</a> · Maintained for <a href="https://www.anbolink.com">AnBoLink</a>
</div>
