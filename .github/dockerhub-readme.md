# AnBo Proxy Check CLI & MCP Server

Zero-dependency Node.js CLI and stdio **Model Context Protocol (MCP)** server that generates a **5-section IP & proxy diagnostic report** in one command — Dual-ISP / residential purity, recursive DNS leak checks, real `TCP / TLS / DNS` RTT breakdown, **20 AI + 5 streaming platform** reachability checks with region tags, and zero-dependency vector **PDF / HTML** report export.

- **Online Diagnostic Tool**: [anbolink.com/tools/proxy-check-cli](https://www.anbolink.com/tools/proxy-check-cli)
- **Free Browser Network Suite**: [anbolink.com/tools](https://www.anbolink.com/tools)
- **GitHub Repository**: [github.com/anbolink/proxy-check-cli](https://github.com/anbolink/proxy-check-cli)
- **npm Package**: [@anbowork/proxy-check-cli](https://www.npmjs.com/package/@anbowork/proxy-check-cli)
- **Glama MCP Directory**: [glama.ai/mcp/servers/anbolink/proxy-check-cli](https://glama.ai/mcp/servers/anbolink/proxy-check-cli)

![proxy-check-cli capability comparison](https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/vs-mainstream.png?v=7)

## Quick Start (Docker CLI)

Multi-arch images (`linux/amd64` and `linux/arm64`) are published automatically on every release.

```bash
# 1. Inspect current exit IP, S-D purity grade, DNS leak & AI/streaming unlocks
docker run --rm anbohq/proxy-check-cli

# 2. Mask sensitive IP octets for clean screenshot sharing
docker run --rm anbohq/proxy-check-cli --share

# 3. Export a zero-dependency vector PDF or HTML diagnostic report
docker run --rm -v "$PWD:/out" anbohq/proxy-check-cli --pdf /out/proxy-report.pdf

# 4. Inspect a specific IPv4/IPv6 address with deep rDNS & RIR native check
docker run --rm anbohq/proxy-check-cli 73.15.1.1 --deep

# 5. Test an HTTP CONNECT or SOCKS5 proxy (credentials stay local & masked as ***)
docker run --rm anbohq/proxy-check-cli socks5://user:pass@198.51.100.10:1080

# 6. Probe all 20 AI platforms
docker run --rm anbohq/proxy-check-cli --ai all
```

## Batch Screen a Proxy Pool

Filter a proxy list by residential/home-broadband ASN, native RIR registration, fraud risk score, target country, and AI platform reachability:

```bash
cat proxies.txt | docker run -i --rm anbohq/proxy-check-cli \
  --only-residential --clean-only --country US \
  --require-ai openai,claude --sort latency
```

## Run as an MCP Server (Claude Desktop / Cursor / Windsurf)

No local Node.js installation required — run the stdio MCP server directly inside Docker:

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

Exposed MCP tools:
- `check_ip` — Inspect exit IP or arbitrary IPv4/IPv6 purity, ASN type, and fraud signals
- `check_proxy` — Verify HTTP/HTTPS/SOCKS4/SOCKS5 proxy handshake latency and exit metadata
- `check_ai_access` — Concurrently test reachability across 20 AI platforms
- `filter_proxies` — Batch-screen proxy lists with residential, risk, and latency filters
- `scan_local_proxies` — Discover local proxy ports and compare against direct egress

## Alternative Installation Methods

- **npx (Node.js >= 20)**: `npx @anbowork/proxy-check-cli`
- **Homebrew (macOS / Linux)**: `brew install anbolink/tap/proxy-check`
- **Go Single-Binary Companion (`ipcheck`)**: [github.com/anbolink/ipcheck](https://github.com/anbolink/ipcheck)

## Related Browser-Based Network Tools

- [SOCKS5 Proxy Test](https://www.anbolink.com/tools/socks5-proxy-test) · [HTTP Proxy Test](https://www.anbolink.com/tools/http-proxy-test)
- [DNS Leak Test](https://www.anbolink.com/tools/dns-leak) · [WebRTC Leak Test](https://www.anbolink.com/tools/webrtc-leak) · [ASN Lookup](https://www.anbolink.com/tools/asn-lookup)
- [Dedicated Native & ISP Residential IPs](https://www.anbolink.com/residential-ip) · [HTTP / SOCKS5 Proxy Access](https://www.anbolink.com/proxy-ip)

## License

MIT — Maintained by [AnBoLink](https://www.anbolink.com)
