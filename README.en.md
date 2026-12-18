# proxy-check-cli

[简体中文](./README.md) · [English](./README.en.md)

Zero-dependency Node.js CLI to verify **HTTP CONNECT** and **SOCKS5** (`socks5://` / `socks5h://`) proxies, measure TCP and handshake latency, and inspect exit IP, country, and ASN metadata.

Built for quick terminal troubleshooting before configuring fingerprint browsers, API clients, or server scripts.

## Features

- **Zero external dependencies** — runs on standard Node.js `>= 20` (`node:net`, `node:tls`, `node:dns`).
- **Dual protocol support** — SOCKS5 (RFC 1928 + RFC 1929 username/password auth) and HTTP `CONNECT` (`Basic` auth).
- **Flexible input formats** — supports URL format (`socks5://user:pass@host:port`, `http://...`) and batch `host:port:user:pass` lists.
- **Credential-safe output** — passwords are always masked (`***`) in console tables and JSON output.
- **Direct baseline comparison** — optional `--direct` mode prints local DNS resolution and direct exit IP alongside proxied results.
- **Offline target probing** — optional `--target host:port` tests raw tunnel connectivity without calling any third-party IP API.

## Quick Start

Run directly without installing or cloning:

```bash
npx @anbowork/proxy-check-cli --proxy socks5://user:pass@198.51.100.10:1080
```

Or install globally:

```bash
npm install -g @anbowork/proxy-check-cli
proxy-check --proxy http://user:pass@198.51.100.10:8080 --direct
```

Or run from a local clone:

```bash
git clone https://github.com/anbolink/proxy-check-cli.git
cd proxy-check-cli
node ./bin/proxy-check.mjs --proxy socks5://user:pass@198.51.100.10:1080
```

Or install from the repository directory:

```bash
npm install -g .
proxy-check --proxy http://user:pass@198.51.100.10:8080 --direct
```

### Batch check from a file

Create `proxies.txt`:

```text
# Lines starting with # are ignored
socks5://alice:secret@198.51.100.10:1080
http://alice:secret@198.51.100.10:8080
203.0.113.20:1080:bob:pass123
```

Run:

```bash
node ./bin/proxy-check.mjs --file proxies.txt --type socks5 --concurrency 5
```

### Example output

```text
STATUS  PROXY                                     LATENCY  EXIT IP        COUNTRY  ASN / ISP              DETAIL
------  ----------------------------------------  -------  -------------  -------  ---------------------  ---------------
OK      socks5://alice:***@198.51.100.10:1080     412ms    198.51.100.10  US       AS7922 Comcast Cable   handshake 118ms
OK      http://alice:***@198.51.100.10:8080       438ms    198.51.100.10  US       AS7922 Comcast Cable   handshake 124ms
FAIL    socks5://bob:***@203.0.113.20:1080        109ms    -              -        -                      SOCKS5 authentication failed

Summary: 2 passed, 1 failed (3 total)
```

## CLI Options

| Option | Description | Default |
|---|---|---|
| `-p, --proxy <spec>` | Proxy specification (repeatable) | — |
| `-f, --file <path>` | Read proxy specifications from a text file | — |
| `-t, --type <proto>` | Default protocol for `host:port[:user:pass]` (`socks5` \| `http`) | `socks5` |
| `--target <host:port>` | Test raw tunnel reachability only (skip external JSON lookup) | — |
| `--endpoint <url>` | Custom IP/ASN JSON endpoint | `https://ipwho.is/` |
| `--direct` | Include a direct (non-proxied) baseline & local DNS lookup | `false` |
| `--timeout <ms>` | Per-proxy timeout in milliseconds | `8000` |
| `-c, --concurrency <n>` | Maximum concurrent checks (`1`–`100`) | `5` |
| `--json` | Emit structured JSON output for scripts | `false` |

## Browser-Based Companion Tools

Prefer checking from a browser or verifying WebRTC / DNS behavior visually? Use the free online diagnostics at [anbolink.com/tools](https://www.anbolink.com/tools):

| Browser Tool | Purpose | Link |
|---|---|---|
| SOCKS5 Proxy Test | Test SOCKS5 proxy reachability and exit address online | [anbolink.com/tools/socks5-proxy-test](https://www.anbolink.com/tools/socks5-proxy-test) |
| HTTP Proxy Test | Check HTTP proxy connectivity and response headers | [anbolink.com/tools/http-proxy-test](https://www.anbolink.com/tools/http-proxy-test) |
| DNS Leak Test | Verify DNS resolver routing vs exit IP | [anbolink.com/tools/dns-leak](https://www.anbolink.com/tools/dns-leak) |
| WebRTC Leak Test | Check whether WebRTC exposes local or real public IP | [anbolink.com/tools/webrtc-leak](https://www.anbolink.com/tools/webrtc-leak) |
| ASN Lookup | Inspect ASN number, organization, and IP classification | [anbolink.com/tools/asn-lookup](https://www.anbolink.com/tools/asn-lookup) |
| Who Am I | View current public IP, headers, and connection metadata | [anbolink.com/tools/who-am-i](https://www.anbolink.com/tools/who-am-i) |

## Documentation

Full guides on protocol differences (`HTTP CONNECT` vs `SOCKS5`), diagnosing `ERR_CONNECTION_RESET`, and ASN verification:
- [AnboVPN Engineering Docs (English)](https://anbolink.github.io/cli/getting-started)
- [AnboVPN 技术文档（简体中文）](https://anbolink.github.io/zh/cli/getting-started)

## Testing

```bash
npm test
```

## License

[MIT](./LICENSE) © 2026 AnboVPN
