<div align="center">

# proxy-check-cli

**Zero-dependency Node.js Proxy & Residential IP Intelligence CLI + MCP Server — Verify SOCKS5/SOCKS4/HTTP/HTTPS proxies, detect residential/home broadband/native IPs & risk scores, test AI platform unlocks, and filter/export clean nodes**

<p>
  <a href="https://www.npmjs.com/package/@anbowork/proxy-check-cli"><img src="https://img.shields.io/npm/v/@anbowork/proxy-check-cli?style=flat-square&color=0581FA&labelColor=0F172A" alt="npm version" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0581FA?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square&labelColor=0F172A" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0581FA?style=flat-square&labelColor=0F172A" alt="MIT License" />
</p>

<p>
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/README.md">简体中文</a> ·
  <strong>English</strong> ·
  <a href="https://www.anbolink.com/tools/proxy-check-cli">Official Web Page</a> ·
  <a href="https://www.anbolink.com/tools/socks5-proxy-test">Web Checker</a> ·
  <a href="https://www.anbolink.com">AnBoLink</a>
</p>

<p>
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/demo.gif?v=3" alt="proxy-check-cli interactive batch check and export demo" width="900" />
</p>

</div>

---

## Why `proxy-check-cli` (v0.3.0)

<p align="center">
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/vs-mainstream.png?v=2" alt="proxy-check-cli vs curl, Python scripts, and online proxy checkers" width="900" />
</p>

- **Residential / Home Broadband / Mobile / Native IP & Risk Scoring** — Distinguishes **Residential (Home Broadband)**, **Mobile**, **Static ISP**, **Datacenter**, and **VPN/Tor/Proxy** exits with a `0–100` risk score. `--deep` combines rDNS (PTR) patterns and RIPEstat RIR allocations to detect **Native vs Broadcast** IPs.
- **Mainstream AI Platform Unlock Checks** — Built-in probes for **OpenAI, Claude, Gemini, Grok/xAI, Cursor, DeepSeek, Perplexity, GitHub, HuggingFace**, plus custom `--probe-url` targets, automatically catching geo-blocks, Cloudflare challenges (`cf-mitigated`), and `429` rate limits.
- **Multi-Protocol Handshakes & `***` Redaction** — Supports `socks5://`, `socks5h://`, `socks4://`, `socks4a://`, `http://`, `https://` (TLS CONNECT), `user:pass@host:port`, and `host:port:user:pass`. Credentials never leave your machine and are always masked as `***` in tables and JSON.
- **Rotation Detection + Smart Filtering & Multi-Format Export** — Detect static vs rotating proxies with `--check-rotation`, filter by `--only-home`, `--only-residential`, `--only-native`, `--clean-only`, `--require-ai`, and export as `url`, `hostport`, `json`, or `csv`.
- **Built-in Zero-Dependency MCP Server** — Run `npx -y @anbowork/proxy-check-cli mcp` inside **Claude Code, Cursor, Antigravity, or Windsurf** so AI agents can check residential IPs, proxies, and AI unlock status natively.

---

## Quick Start

### 1. Inspect IPs for Residential / Home Broadband / Native Origin / Risk

```bash
npx @anbowork/proxy-check-cli ip 73.15.1.1 172.58.1.1 52.95.110.1 185.220.101.1
```

### 2. Verify a Proxy + Deep Residential/Native Check + AI Unlocks + Rotation

```bash
npx @anbowork/proxy-check-cli \
  -p "socks5://user:pass@198.51.100.10:1080" \
  --deep --ai openai,claude,gemini,cursor --check-rotation
```

### 3. Check Direct or Proxied AI Platform Reachability

```bash
# Test all built-in AI platforms directly
npx @anbowork/proxy-check-cli ai all

# Test OpenAI / Claude / Gemini through an HTTP/HTTPS proxy
npx @anbowork/proxy-check-cli ai openai,claude,gemini \
  -p "http://user:pass@198.51.100.10:8080"
```

### 4. Filter Clean Native US Home Broadband Proxies & Export to CSV

```bash
npx @anbowork/proxy-check-cli -f proxies.txt \
  --only-home --only-native --clean-only --country US \
  --require-ai openai,claude --sort latency \
  --export-ok clean-us-home.csv --export-format csv
```

### 5. Use as an MCP Server in Claude Code / Cursor / Antigravity / Windsurf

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

Exposed MCP tools: `check_ip`, `check_proxy`, `check_ai_access`, `filter_proxies`.

---

## Programmatic API (ESM)

```js
import {
  parseProxySpec,
  checkIp,
  checkProxy,
  checkAiAccess
} from "@anbowork/proxy-check-cli";

const ipInfo = await checkIp("73.15.1.1", { deep: true });
console.log({
  category: ipInfo.ipCategory,       // "residential" | "mobile" | "isp" | "datacenter" | "vpn_proxy"
  isHomeBroadband: ipInfo.isHomeBroadband,
  isNative: ipInfo.isNative,
  risk: ipInfo.risk
});

const spec = parseProxySpec("socks5://user:pass@198.51.100.10:1080");
const res = await checkProxy(spec, {
  deep: true,
  checkRotation: true,
  aiServices: ["openai", "claude", "gemini"],
  timeoutMs: 8000
});
console.log({ ok: res.ok, ip: res.ip, label: res.label, ai: res.ai, rotation: res.rotation });

const aiStatus = await checkAiAccess({ services: ["openai", "claude", "gemini", "cursor"] });
console.log(aiStatus);
```

---

## Subcommands & Options

### Subcommands

- `proxy-check ip <ip1> [ip2 ...]` — Inspect IPv4/IPv6 addresses for residential/home broadband/datacenter classification, native origin, rDNS, and risk score
- `proxy-check ai [services]` — Check direct or proxied reachability to AI platforms (`all` or comma-separated list)
- `proxy-check mcp` — Start the zero-dependency stdio MCP server

### Core Options

- `-p, --proxy <spec>` — Proxy spec (`socks5://`, `socks5h://`, `socks4://`, `socks4a://`, `http://`, `https://`, `user:pass@host:port`, `host:port:user:pass`), repeatable
- `-f, --file <path>` — Read proxy list from file, or `-` for STDIN (`#` comments ignored)
- `-t, --type <proto>` — Default protocol for bare specs: `socks5`, `socks4`, `socks4a`, `http`, `https` (default: `socks5`)
- `--ip <addr>` / `--ip-file <path>` — Inspect IP addresses directly
- `--provider <name>` — IP intel provider: `auto` (`ipquery -> ipwho -> ip-api`), `ipquery`, `ipwho`, `ip-api`, `ipapi` (`IPAPI_IS_KEY`), `ipinfo` (`IPINFO_TOKEN`)
- `--endpoint <url>` — Custom IP/ASN JSON endpoint (disables multi-provider fallback)
- `--deep` — Enable rDNS (PTR) + RIPEstat RIR native-origin verification
- `--ai [services]` — Test AI platforms (default: `openai,claude,gemini,grok,cursor`, or `all`)
- `--probe-url <url>` — Test a custom HTTP/HTTPS URL through each proxy (repeatable)
- `--check-rotation` — Probe twice to classify `static` vs `rotating` exit IPs
- `--direct` — Run a direct baseline check and flag proxies leaking the direct IP
- `--target <host:port>` — Test raw tunnel reachability only, skipping external IP lookup

### Filtering, Sorting & Export

- `--only-residential` — Keep only residential or mobile proxies
- `--only-home` / `--only-broadband` — Keep only home broadband (`isHomeBroadband === true`)
- `--only-native` — Keep only native-origin IPs (implies `--deep`)
- `--clean-only` — Keep only low-risk clean proxies (`risk.score <= 30`, non-VPN/Tor/Abuser)
- `--ip-type <list>` — Filter by category (`residential,mobile,isp,datacenter,vpn_proxy`)
- `--max-risk <0..100>` — Maximum allowed risk score
- `--country <codes>` — Filter by ISO country codes (e.g. `US,JP,SG`)
- `--max-latency <ms>` — Maximum allowed total latency in ms
- `--require-ai <list>` — Require all listed AI services to pass
- `--sort <mode>` — Sort by `latency`, `risk`, or `status`
- `--export-ok <path>` / `--export-format <fmt>` — Export matched healthy entries as `url`, `hostport`, `json`, or `csv`
- `--json` / `--jsonl` — Output structured JSON or newline-delimited JSONL
- `--retries <n>` / `--timeout <ms>` / `-c, --concurrency <n>` / `--no-color`

---

## Browser Companion Tools (AnBoLink — Free, No Login)

Powered by **[AnBoLink (AnboVPN)](https://www.anbolink.com)** — free zero-login online diagnostics for proxy, DNS, and ASN checks:

<p align="center">
  <a href="https://www.anbolink.com/tools/socks5-proxy-test">
    <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/web-checker.png?v=2" alt="AnBoLink free browser SOCKS5 proxy batch checker" width="900" />
  </a>
</p>

- **[Official Tool Page (Command Builder & Local Validator)](https://www.anbolink.com/tools/proxy-check-cli)** — Build CLI/ESM snippets visually and verify proxy syntax offline with `***` redaction
- **[SOCKS5 Proxy Checker](https://www.anbolink.com/tools/socks5-proxy-test)** — Test SOCKS5 proxy reachability and exit IP online
- **[HTTP Proxy Checker](https://www.anbolink.com/tools/http-proxy-test)** — Verify HTTP proxy connectivity and response status
- **[DNS Leak Test](https://www.anbolink.com/tools/dns-leak)** — Compare actual DNS resolvers against your proxy exit
- **[WebRTC Leak Test](https://www.anbolink.com/tools/webrtc-leak)** — Check if WebRTC exposes local or real public IP
- **[ASN Lookup](https://www.anbolink.com/tools/asn-lookup)** — Inspect ASN, organization, and ISP residential vs hosting type
- **[HTTP / SOCKS5 Proxy & Dedicated IP](https://www.anbolink.com/proxy-ip)** — Dedicated ISP residential IP and standalone proxy plans

---

<div align="center">
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/LICENSE">MIT License</a> · Maintained for <a href="https://www.anbolink.com">AnBoLink</a>
</div>
