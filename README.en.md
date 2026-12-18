<div align="center">

# proxy-check-cli

**Zero-dependency Node.js CLI to verify HTTP CONNECT and SOCKS5 proxies, latency percentiles, ISP vs Hosting IP type & export healthy proxies**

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
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/demo.gif?v=2" alt="proxy-check-cli interactive batch check and export demo" width="900" />
</p>

</div>

---

## Why `proxy-check-cli` Outperforms Mainstream Checkers

<p align="center">
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/vs-mainstream.png?v=2" alt="proxy-check-cli vs curl, Python scripts, and online proxy checkers" width="900" />
</p>

- **100% local credential verification + `***` redaction** — Credentials never leave your machine to third-party web checkers; console tables and JSON outputs always mask passwords as `***`.
- **Sort by speed, inspect percentiles & export healthy proxies** — `--sort latency` ranks working proxies fastest-first, reports `min / p50 / p95` latency stats, and `--export-ok ok.txt` saves clean working URLs only.
- **ISP vs Hosting exit classification** — Inspects ASN/ISP metadata to tag each working exit IP as `ISP` or `Hosting` inline.
- **STDIN pipeline & automatic retries** — Pipe lists directly from `cat proxies.txt | proxy-check` and retry flaky nodes cleanly with `--retries`.

---

## Quick Start

Run directly with `npx` without cloning:

```bash
npx @anbowork/proxy-check-cli \
  -p "socks5://user:pass@198.51.100.10:1080"
```

Batch-check from a file, compare with direct baseline, sort by latency, and export healthy proxies:

```bash
npx @anbowork/proxy-check-cli -f proxies.txt \
  --direct --sort latency --export-ok ok.txt
```

Pipe via STDIN and emit structured JSON:

```bash
cat proxies.txt | npx @anbowork/proxy-check-cli \
  --concurrency 10 --retries 1 --json
```

Or install globally:

```bash
npm install -g @anbowork/proxy-check-cli
proxy-check -p "http://user:pass@198.51.100.10:8080" --direct
```

---

## Programmatic API

Import `@anbowork/proxy-check-cli` directly as a zero-dependency ESM library in health checks or CI scripts:

```js
import {
  parseProxySpec,
  checkProxy,
  computeLatencyStats
} from "@anbowork/proxy-check-cli";

const spec = parseProxySpec("socks5://user:pass@198.51.100.10:1080");
const res = await checkProxy(spec, { timeoutMs: 5000, retries: 1 });

console.log({
  ok: res.ok,
  ip: res.ip,
  ipType: res.ipType, // "isp" | "hosting" | "unknown"
  stats: computeLatencyStats([res])
});
```

---

## Features

- **Zero external dependencies** — Built strictly on Node.js `>= 20` standard modules (`node:net`, `node:tls`, `node:dns`).
- **Dual protocol handshake** — Supports SOCKS5 (RFC 1928 + RFC 1929 auth) and HTTP `CONNECT` (`Basic` auth) without touching global proxy agents.
- **Flexible formats & STDIN** — Parses `socks5://`, `socks5h://`, `http://`, batch `host:port:user:pass`, files (`-f`), and piped STDIN (`-f -`).
- **ISP / Hosting detection & latency percentiles** — Classifies exit IP type and calculates `min / p50 / p95` latency across healthy proxies.
- **Clean export & credential redaction** — `--sort`, `--retries`, and `--export-ok` filter working proxies while masking all passwords in console/JSON output.
- **Direct baseline & offline tunnel mode** — `--direct` prints local DNS & direct IP; `--target host:port` tests raw tunnel reachability with zero third-party IP API calls.

---

## CLI Options

- `-p, --proxy <spec>` — Proxy specification, repeatable
- `-f, --file <path>` — Read proxy list from a text file, or `-` to read from STDIN (`#` comments ignored)
- `-t, --type <proto>` — Default protocol for `host:port[:user:pass]`, `socks5` or `http` (default: `socks5`)
- `--target <host:port>` — Test raw tunnel reachability only, skipping IP/ASN lookup
- `--endpoint <url>` — Custom IP/ASN JSON endpoint (default: `https://ipwho.is/`)
- `--direct` — Include direct baseline and local DNS lookup (default: `false`)
- `--sort <mode>` — Sort proxy rows by `latency` or `status` (keeps `--direct` baseline first)
- `--retries <n>` — Retry failed proxies up to `n` times, `0`–`3` (default: `0`)
- `--export-ok <path>` — Write healthy proxies only to a file (one canonical URL per line)
- `--timeout <ms>` — Per-proxy timeout in milliseconds (default: `8000`)
- `-c, --concurrency <n>` — Maximum concurrent checks, `1`–`100` (default: `5`)
- `--json` — Emit structured JSON output including `summary.latency` (`minMs`, `p50Ms`, `p95Ms`)
- `--no-color` — Disable ANSI color output (auto-disabled in pipes / `NO_COLOR`)

<details>
<summary>View example terminal output & batch file format (v0.2.3)</summary>

Example `proxies.txt`:

```text
# Lines starting with # are ignored
socks5://alice:secret@198.51.100.10:1080
http://alice:secret@198.51.100.11:8080
203.0.113.45:1080:nodex:pass123
```

Example terminal output:

```text
STATUS  PROXY                                   LATENCY  EXIT IP         COUNTRY  IP TYPE  DETAIL
------  --------------------------------------  -------  --------------  -------  -------  ---------------
OK      socks5://alice:***@198.51.100.10:1080   148ms    198.51.100.10   US       ISP      handshake 42ms
OK      http://alice:***@198.51.100.11:8080     186ms    198.51.100.11   US       ISP      handshake 51ms
OK      socks5://nodex:***@203.0.113.45:1080    312ms    203.0.113.45    DE       Hosting  handshake 94ms
FAIL    socks5://bob:***@203.0.113.99:1080      -        -               -        -        SOCKS5 authentication failed

Summary: 3 passed, 1 failed (4 total)
Latency: min 148ms | p50 186ms | p95 312ms
Exported 3 healthy proxies -> ok.txt
```

</details>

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
