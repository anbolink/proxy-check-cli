import { createRequire } from "node:module";
import { loadProxyFile, parseProxySpec } from "./parser.mjs";
import { checkDirect, checkProxy, DEFAULT_ENDPOINT } from "./probe.mjs";

const require = createRequire(import.meta.url);
const pkg = require("../package.json");

export function printHelp() {
  console.log(`proxy-check v${pkg.version} — Zero-dependency HTTP CONNECT & SOCKS5 proxy checker

Usage:
  proxy-check --proxy <spec> [options]
  proxy-check --file <path> [options]

Proxy formats:
  socks5://[user:pass@]host:port
  socks5h://[user:pass@]host:port
  http://[user:pass@]host:port
  host:port[:user:pass]           (uses --type protocol, default socks5)

Options:
  -p, --proxy <spec>        Proxy specification (repeatable)
  -f, --file <path>         Read proxy list from file (# comments & blank lines ignored)
  -t, --type <proto>        Default protocol for bare host:port[:user:pass] (socks5|http, default: socks5)
      --target <host:port>  Test raw TCP/TLS tunnel reachability without external HTTP probe
      --endpoint <url>      Custom IP/ASN JSON endpoint (default: ${DEFAULT_ENDPOINT})
      --direct              Also run a direct baseline check (local DNS + exit IP) for comparison
      --timeout <ms>        Per-proxy timeout in ms (default: 8000)
  -c, --concurrency <n>     Max concurrent checks (default: 5)
      --json                Output machine-readable JSON
  -h, --help                Show this help message
  -v, --version             Show version

Browser tools: https://www.anbolink.com/tools
Documentation: https://anbolink.github.io/cli/getting-started`);
}

export function parseCliArgs(argv) {
  const opts = {
    proxies: [],
    file: null,
    type: "socks5",
    target: null,
    endpoint: DEFAULT_ENDPOINT,
    direct: false,
    timeoutMs: 8000,
    concurrency: 5,
    json: false,
    help: false,
    version: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const nextValue = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for option ${arg}`);
      }
      i += 1;
      return argv[i];
    };

    switch (arg) {
      case "-h":
      case "--help":
        opts.help = true;
        break;
      case "-v":
      case "--version":
        opts.version = true;
        break;
      case "-p":
      case "--proxy":
        opts.proxies.push(nextValue());
        break;
      case "-f":
      case "--file":
        opts.file = nextValue();
        break;
      case "-t":
      case "--type":
        opts.type = nextValue().toLowerCase();
        break;
      case "--target":
        opts.target = nextValue();
        break;
      case "--endpoint":
        opts.endpoint = nextValue();
        break;
      case "--direct":
        opts.direct = true;
        break;
      case "--timeout": {
        const val = Number(nextValue());
        if (!Number.isInteger(val) || val < 100) {
          throw new Error("--timeout must be an integer >= 100");
        }
        opts.timeoutMs = val;
        break;
      }
      case "-c":
      case "--concurrency": {
        const val = Number(nextValue());
        if (!Number.isInteger(val) || val < 1 || val > 100) {
          throw new Error("--concurrency must be an integer between 1 and 100");
        }
        opts.concurrency = val;
        break;
      }
      case "--json":
        opts.json = true;
        break;
      default:
        if (arg.startsWith("-")) {
          throw new Error(`Unknown option: ${arg}`);
        }
        opts.proxies.push(arg);
        break;
    }
  }

  return opts;
}

async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let nextIndex = 0;

  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (nextIndex < items.length) {
      const current = nextIndex;
      nextIndex += 1;
      results[current] = await worker(items[current], current);
    }
  });

  await Promise.all(workers);
  return results;
}

function formatTable(rows) {
  if (rows.length === 0) return "";
  const headers = ["STATUS", "PROXY", "LATENCY", "EXIT IP", "COUNTRY", "ASN / ISP", "DETAIL"];
  const data = rows.map((r) => [
    r.ok ? "OK" : "FAIL",
    r.proxy,
    r.totalMs !== null ? `${r.totalMs}ms` : "-",
    r.ip || "-",
    r.country || "-",
    [r.asn, r.isp].filter(Boolean).join(" ") || "-",
    r.ok ? (r.mode === "target" ? `connected ${r.target}` : `handshake ${r.handshakeMs ?? r.dnsMs ?? 0}ms`) : r.error || "failed"
  ]);

  const widths = headers.map((h, idx) =>
    Math.min(48, Math.max(h.length, ...data.map((row) => row[idx].length)))
  );

  const renderRow = (cols) =>
    cols
      .map((col, idx) => {
        const str = col.length > widths[idx] ? `${col.slice(0, widths[idx] - 3)}...` : col;
        return str.padEnd(widths[idx]);
      })
      .join("  ");

  const lines = [renderRow(headers), widths.map((w) => "-".repeat(w)).join("  ")];
  for (const row of data) {
    lines.push(renderRow(row));
  }
  return lines.join("\n");
}

export async function main(argv = process.argv.slice(2)) {
  const opts = parseCliArgs(argv);

  if (opts.help) {
    printHelp();
    return 0;
  }
  if (opts.version) {
    console.log(pkg.version);
    return 0;
  }

  const specs = opts.proxies.map((raw) => parseProxySpec(raw, opts.type));
  if (opts.file) {
    const fromFile = await loadProxyFile(opts.file, opts.type);
    specs.push(...fromFile);
  }

  if (specs.length === 0 && !opts.direct) {
    printHelp();
    console.error("\nError: provide at least one --proxy, --file, or --direct.");
    return 1;
  }

  const results = [];
  if (opts.direct) {
    results.push(await checkDirect({ endpoint: opts.endpoint, timeoutMs: opts.timeoutMs }));
  }

  if (specs.length > 0) {
    const proxyResults = await runWithConcurrency(specs, opts.concurrency, (spec) =>
      checkProxy(spec, {
        endpoint: opts.endpoint,
        target: opts.target,
        timeoutMs: opts.timeoutMs
      })
    );
    results.push(...proxyResults);
  }

  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          summary: { total: results.length, passed, failed },
          results
        },
        null,
        2
      )
    );
  } else {
    console.log(formatTable(results));
    if (opts.direct && results[0]?.ok && results[0].dnsIps?.length) {
      console.log(`\nLocal DNS (${new URL(opts.endpoint).hostname}): ${results[0].dnsIps.join(", ")}`);
    }
    console.log(`\nSummary: ${passed} passed, ${failed} failed (${results.length} total)`);
  }

  return failed > 0 ? 1 : 0;
}
