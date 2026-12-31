# AnBo Proxy Check CLI & MCP Server

Zero-dependency Node.js CLI and stdio MCP server delivering a 5-section IP & proxy diagnostic report (Dual-ISP purity, DNS leak check, true TCP/TLS RTT, 20 AI & 5 streaming unlocks with region tags, and zero-dep vector PDF/HTML export).

- **Official Tool Page**: https://www.anbolink.com/tools/proxy-check-cli
- **GitHub Repository**: https://github.com/anbolink/proxy-check-cli
- **npm Package**: https://www.npmjs.com/package/@anbowork/proxy-check-cli
- **Homebrew Tap**: `brew install anbolink/tap/proxy-check`

## Quick Start (CLI)

```bash
# Check current IP, 5-section purity report, DNS leak & AI/media unlocks
docker run --rm anbohq/proxy-check-cli

# Export a zero-dependency vector PDF diagnostic report
docker run --rm -v "$PWD:/out" anbohq/proxy-check-cli --pdf /out/report.pdf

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
