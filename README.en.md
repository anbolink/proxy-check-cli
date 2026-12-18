<div align="center">

# proxy-check-cli

**Zero-dependency Node.js CLI to verify HTTP CONNECT and SOCKS5 proxies, handshake latency & exit ASN**

<p>
  <a href="https://www.npmjs.com/package/@anbowork/proxy-check-cli"><img src="https://img.shields.io/npm/v/@anbowork/proxy-check-cli?style=flat-square&color=0581FA&labelColor=0F172A" alt="npm version" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0581FA?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square&labelColor=0F172A" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0581FA?style=flat-square&labelColor=0F172A" alt="MIT License" />
</p>

<p>
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/README.md">简体中文</a> ·
  <strong>English</strong> ·
  <a href="https://www.anbolink.com/tools/socks5-proxy-test">Web SOCKS5 Checker</a> ·
  <a href="https://www.anbolink.com">AnBoLink</a>
</p>

</div>

---

## Quick Start

Run directly with `npx` without cloning:

```bash
npx @anbowork/proxy-check-cli --proxy socks5://user:pass@198.51.100.10:1080
```

Or install globally:

```bash
npm install -g @anbowork/proxy-check-cli
proxy-check --proxy http://user:pass@198.51.100.10:8080 --direct
```

Batch-check from a file (blank lines and `#` comments are ignored):

```bash
proxy-check --file proxies.txt --type socks5 --concurrency 5
```

---

## Features

| Capability | Details |
|---|---|
| **Zero external dependencies** | Built strictly on Node.js `>= 20` standard modules (`node:net`, `node:tls`, `node:dns`) |
| **Dual protocol handshake** | Supports SOCKS5 (RFC 1928 + RFC 1929 auth) and HTTP `CONNECT` (`Basic` auth) |
| **Flexible formats** | Parses `socks5://`, `socks5h://`, `http://` URLs and batch `host:port:user:pass` lists |
| **Credential redaction** | Always masks passwords as `***` in console tables and JSON output |
| **Direct baseline** | `--direct` prints local DNS resolution and direct exit IP alongside proxied results |
| **Offline tunnel mode** | `--target host:port` tests raw tunnel reachability without calling any third-party IP API |

---

## CLI Options

| Option | Description | Default |
|---|---|---|
| `-p, --proxy <spec>` | Proxy specification (repeatable) | — |
| `-f, --file <path>` | Read proxy list from a text file | — |
| `-t, --type <proto>` | Default protocol for `host:port[:user:pass]` (`socks5` \| `http`) | `socks5` |
| `--target <host:port>` | Test raw tunnel reachability only (skip IP/ASN lookup) | — |
| `--endpoint <url>` | Custom IP/ASN JSON endpoint | `https://ipwho.is/` |
| `--direct` | Include direct baseline and local DNS lookup | `false` |
| `--timeout <ms>` | Per-proxy timeout in milliseconds | `8000` |
| `-c, --concurrency <n>` | Maximum concurrent checks (`1`–`100`) | `5` |
| `--json` | Emit structured JSON output for scripts | `false` |

<details>
<summary>View example terminal output & batch file format</summary>

Example `proxies.txt`:

```text
# Lines starting with # are ignored
socks5://alice:secret@198.51.100.10:1080
http://alice:secret@198.51.100.10:8080
203.0.113.20:1080:bob:pass123
```

Example terminal output:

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

## Browser Companion Tools (AnBoLink — Free, No Login)

Powered by **[AnBoLink (AnboVPN)](https://www.anbolink.com)** — free zero-login online diagnostics for proxy, DNS, and ASN checks:

| Tool / Solution | Purpose | Link |
|---|---|---|
| **SOCKS5 Proxy Checker** | Test SOCKS5 proxy reachability and exit IP online | [anbolink.com/tools/socks5-proxy-test](https://www.anbolink.com/tools/socks5-proxy-test) |
| **HTTP Proxy Checker** | Verify HTTP proxy connectivity and response status | [anbolink.com/tools/http-proxy-test](https://www.anbolink.com/tools/http-proxy-test) |
| **DNS Leak Test** | Compare actual DNS resolvers against your proxy exit | [anbolink.com/tools/dns-leak](https://www.anbolink.com/tools/dns-leak) |
| **WebRTC Leak Test** | Check if WebRTC exposes local or real public IP | [anbolink.com/tools/webrtc-leak](https://www.anbolink.com/tools/webrtc-leak) |
| **ASN Lookup** | Inspect ASN, organization, and ISP residential vs hosting type | [anbolink.com/tools/asn-lookup](https://www.anbolink.com/tools/asn-lookup) |
| **HTTP / SOCKS5 Proxy & Dedicated IP** | Dedicated ISP residential IP and standalone proxy plans | [anbolink.com/proxy-ip](https://www.anbolink.com/proxy-ip) |

---

<div align="center">
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/LICENSE">MIT License</a> · Maintained for <a href="https://www.anbolink.com">AnBoLink</a>
</div>
