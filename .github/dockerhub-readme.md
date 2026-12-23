# AnBo Proxy Check CLI & MCP Server

Zero-dependency Node.js CLI and stdio MCP server to verify SOCKS5/HTTP proxies, identify residential / ISP / native IPs, and test access eligibility across 19 major AI platforms (OpenAI, Claude, Gemini, Grok, Cursor, and more).

- **Official Tool Page**: https://www.anbolink.com/tools/proxy-check-cli
- **GitHub Repository**: https://github.com/anbolink/proxy-check-cli
- **npm Package**: https://www.npmjs.com/package/@anbowork/proxy-check-cli
- **Homebrew Tap**: `brew install anbolink/tap/proxy-check`

## Quick Start (CLI)

```bash
# Check current IP, residential/ISP grade & AI platform unlocks
docker run --rm anbohq/proxy-check-cli

# Mask IP for clean screenshot sharing
docker run --rm anbohq/proxy-check-cli --share

# Check a specific IP or proxy (credentials stay local and are masked as ***)
docker run --rm anbohq/proxy-check-cli 73.15.1.1
```

## Run as an MCP Server (Claude Desktop / Cursor / Windsurf)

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

## License

MIT
