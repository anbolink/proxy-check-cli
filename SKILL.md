---
name: proxy-check-cli
description: Check current public IP, residential/home broadband/native origin, S-D quality grade, IPv4/IPv6 dual-stack mismatch, local proxy ports (Clash/v2rayN/sing-box/Surge), AI platform unlocks (OpenAI/Claude/Gemini/Grok/Cursor/ChatGPT Web), streaming unlocks (Netflix/YouTube/Disney+/TikTok/Spotify), and batch-filter/export proxies with zero dependencies.
---

# proxy-check-cli

Zero-dependency Node.js (>= 20) CLI and MCP server for IP quality, proxy verification, local proxy discovery, AI unlock diagnostics, and streaming unlock checks.

All proxy handshakes run locally and passwords are always redacted as `***` in terminal, JSON, and CSV output.

## Quick Commands

```bash
# Check current machine IP + Grade + AI unlocks + IPv4/IPv6 dual-stack
npx -y @anbowork/proxy-check-cli --json

# Screenshot-friendly masked report (masks IPs, hides rDNS/system DNS/ZIP/local hints)
npx -y @anbowork/proxy-check-cli --share

# Export zero-dependency vector PDF or print-ready HTML diagnostic report
npx -y @anbowork/proxy-check-cli --pdf
npx -y @anbowork/proxy-check-cli --report report.html --share

# Bypass shell proxy env vars and check direct egress
npx -y @anbowork/proxy-check-cli --direct --json

# Scan active local proxy ports (Clash, v2rayN, sing-box, Surge, etc.)
npx -y @anbowork/proxy-check-cli scan --json

# Include streaming media unlocks (Netflix, YouTube, Disney+, TikTok, Spotify)
npx -y @anbowork/proxy-check-cli --media --json

# Inspect a specific IPv4 or IPv6 address (no subcommand needed)
npx -y @anbowork/proxy-check-cli 73.15.1.1 --json

# Test a single proxy (SOCKS5/5h/4/4a, HTTP, HTTPS) with AI unlocks
npx -y @anbowork/proxy-check-cli socks5://user:pass@host:port --deep --ai --json

# Batch filter clean native US home broadband proxies and export CSV
npx -y @anbowork/proxy-check-cli -f proxies.txt \
  --only-home --only-native --clean-only --country US \
  --require-ai openai,claude --sort latency \
  --export-ok clean-us-home.csv --export-format csv
```

## Standalone Subcommands

- `proxy-check ai [all|openai,claude,...]` — Check AI platform unlocks only (includes `chatgpt` for ChatGPT Web).
- `proxy-check media [all|netflix,youtube,...]` — Check streaming unlocks only.
- `proxy-check scan` — Probe common local proxy ports and compare against direct egress.
- `proxy-check mcp` — Start the zero-dependency stdio MCP server exposing `check_ip`, `check_proxy`, `check_ai_access`, `filter_proxies`, and `scan_local_proxies`.

## Tips for AI Agents

- Always pass `--json` when parsing results programmatically.
- Use `--no-ai` / `--no-media` when you only need fast IP/ASN classification without unlock probes.
- Never print raw credentials from proxy files; the CLI already masks them as `***`.
