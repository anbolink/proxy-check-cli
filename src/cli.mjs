import fs from "node:fs/promises";
import { createRequire } from "node:module";
import { formatProxyUrl, loadProxyFile, parseProxySpec, parseProxyText } from "./parser.mjs";
import { checkDirect, checkProxy, DEFAULT_ENDPOINT } from "./probe.mjs";

const require = createRequire(import.meta.url);
const pkg = require("../package.json");

function paint(enabled, code, text) {
  return enabled ? `\x1b[${code}m${text}\x1b[0m` : text;
}

async function readStdinText() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function formatIpTypeLabel(ipType) {
  if (ipType === "isp") return "ISP";
  if (ipType === "hosting") return "Hosting";
  return "-";
}

/**
 * Compute min, p50, and p95 latency in ms across successful probes.
 */
export function computeLatencyStats(results) {
  const values = results
    .filter((r) => r && r.ok && Number.isFinite(r.totalMs))
    .map((r) => r.totalMs)
    .sort((a, b) => a - b);
  if (values.length === 0) {
    return null;
  }
  const pickPercentile = (p) => {
    const idx = Math.max(0, Math.min(values.length - 1, Math.ceil(p * values.length) - 1));
    return values[idx];
  };
  return {
    minMs: values[0],
    p50Ms: pickPercentile(0.5),
    p95Ms: pickPercentile(0.95)
  };
}

/**
 * Sort proxy results by latency or status while keeping a leading direct baseline first.
 */
export function sortCheckResults(results, sortBy) {
  if (!sortBy) {
    return results;
  }
  const directRows = results.filter((r) => r.mode === "direct");
  const proxyRows = results.filter((r) => r.mode !== "direct");

  proxyRows.sort((a, b) => {
    if (a.ok !== b.ok) {
      return a.ok ? -1 : 1;
    }
    if (sortBy === "latency") {
      const aLat = Number.isFinite(a.totalMs) ? a.totalMs : Number.POSITIVE_INFINITY;
      const bLat = Number.isFinite(b.totalMs) ? b.totalMs : Number.POSITIVE_INFINITY;
      return aLat - bLat;
    }
    return 0;
  });

  return [...directRows, ...proxyRows];
}

export function printHelp() {
  console.log(`proxy-check v${pkg.version} — Zero-dependency HTTP CONNECT & SOCKS5 proxy checker

Usage:
  proxy-check --proxy <spec> [options]
  proxy-check --file <path> [options]
  cat proxies.txt | proxy-check [options]

Proxy formats:
  socks5://[user:pass@]host:port
  socks5h://[user:pass@]host:port
  http://[user:pass@]host:port
  host:port[:user:pass]           (uses --type protocol, default socks5)

Options:
  -p, --proxy <spec>        Proxy specification (repeatable)
  -f, --file <path>         Read proxy list from file (use - for STDIN; # comments ignored)
  -t, --type <proto>        Default protocol for bare host:port[:user:pass] (socks5|http, default: socks5)
      --target <host:port>  Test raw TCP/TLS tunnel reachability without external HTTP probe
      --endpoint <url>      Custom IP/ASN JSON endpoint (default: ${DEFAULT_ENDPOINT})
      --direct              Also run a direct baseline check (local DNS + exit IP) for comparison
      --sort <mode>         Sort proxy rows by latency or status (latency|status)
      --retries <n>         Retry failed proxies up to n times (0..3, default: 0)
      --export-ok <path>    Write healthy proxies to a file (one canonical URL per line)
      --timeout <ms>        Per-proxy timeout in ms (default: 8000)
  -c, --concurrency <n>     Max concurrent checks (default: 5)
      --json                Output machine-readable JSON
      --no-color            Disable ANSI color output
  -h, --help                Show this help message
  -v, --version             Show version

Browser tools: https://www.anbolink.com/tools/socks5-proxy-test`);
}

export function parseCliArgs(argv) {
  const opts = {
    proxies: [],
    file: null,
    type: "socks5",
    target: null,
    endpoint: DEFAULT_ENDPOINT,
    direct: false,
    sort: null,
    retries: 0,
    exportOk: null,
    timeoutMs: 8000,
    concurrency: 5,
    json: false,
    noColor: false,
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
      case "--sort": {
        const mode = nextValue().toLowerCase();
        if (mode !== "latency" && mode !== "status") {
          throw new Error("--sort must be 'latency' or 'status'");
        }
        opts.sort = mode;
        break;
      }
      case "--retries": {
        const val = Number(nextValue());
        if (!Number.isInteger(val) || val < 0 || val > 3) {
          throw new Error("--retries must be an integer between 0 and 3");
        }
        opts.retries = val;
        break;
      }
      case "--export-ok":
        opts.exportOk = nextValue();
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
      case "--no-color":
        opts.noColor = true;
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

export function formatTable(rows, { color = false } = {}) {
  if (rows.length === 0) return "";
  const headers = ["STATUS", "PROXY", "LATENCY", "EXIT IP", "COUNTRY", "ASN / ISP", "IP TYPE", "DETAIL"];
  const data = rows.map((r) => [
    r.ok ? "OK" : "FAIL",
    r.proxy,
    r.totalMs !== null ? `${r.totalMs}ms` : "-",
    r.ip || "-",
    r.country || "-",
    [r.asn, r.isp].filter(Boolean).join(" ") || "-",
    formatIpTypeLabel(r.ipType),
    r.ok
      ? (r.mode === "target"
          ? `connected ${r.target}`
          : `handshake ${r.handshakeMs ?? r.dnsMs ?? 0}ms${r.attempts > 1 ? ` (try ${r.attempts})` : ""}`)
      : r.error || "failed"
  ]);

  const widths = headers.map((h, idx) =>
    Math.min(48, Math.max(h.length, ...data.map((row) => row[idx].length)))
  );

  const colorizeCell = (colIdx, padded, rowIdx) => {
    if (!color || rowIdx < 0) return padded;
    const rawRow = rows[rowIdx];
    if (colIdx === 0) {
      return paint(true, rawRow.ok ? "32" : "31", padded);
    }
    if (colIdx === 2 && rawRow.ok && Number.isFinite(rawRow.totalMs)) {
      const latCode = rawRow.totalMs < 250 ? "32" : rawRow.totalMs < 700 ? "33" : "31";
      return paint(true, latCode, padded);
    }
    if (colIdx === 6) {
      if (rawRow.ipType === "isp") return paint(true, "32", padded);
      if (rawRow.ipType === "hosting") return paint(true, "33", padded);
    }
    return padded;
  };

  const renderRow = (cols, rowIdx = -1) =>
    cols
      .map((col, idx) => {
        const str = col.length > widths[idx] ? `${col.slice(0, widths[idx] - 3)}...` : col;
        const padded = str.padEnd(widths[idx]);
        return colorizeCell(idx, padded, rowIdx);
      })
      .join("  ");

  const lines = [
    paint(color, "1;36", renderRow(headers)),
    paint(color, "90", widths.map((w) => "-".repeat(w)).join("  "))
  ];
  for (let i = 0; i < data.length; i += 1) {
    lines.push(renderRow(data[i], i));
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
  if (opts.file === "-") {
    const stdinText = await readStdinText();
    specs.push(...parseProxyText(stdinText, opts.type, "stdin"));
  } else if (opts.file) {
    const fromFile = await loadProxyFile(opts.file, opts.type);
    specs.push(...fromFile);
  } else if (specs.length === 0 && !opts.direct && !process.stdin.isTTY) {
    const stdinText = await readStdinText();
    if (stdinText.trim()) {
      specs.push(...parseProxyText(stdinText, opts.type, "stdin"));
    }
  }

  if (specs.length === 0 && !opts.direct) {
    printHelp();
    console.error("\nError: provide at least one --proxy, --file, STDIN list, or --direct.");
    return 1;
  }

  const specRegistry = new WeakMap();
  const rawResults = [];
  if (opts.direct) {
    rawResults.push(await checkDirect({ endpoint: opts.endpoint, timeoutMs: opts.timeoutMs }));
  }

  if (specs.length > 0) {
    const proxyResults = await runWithConcurrency(specs, opts.concurrency, async (spec) => {
      const res = await checkProxy(spec, {
        endpoint: opts.endpoint,
        target: opts.target,
        timeoutMs: opts.timeoutMs,
        retries: opts.retries
      });
      specRegistry.set(res, spec);
      return res;
    });
    rawResults.push(...proxyResults);
  }

  const results = sortCheckResults(rawResults, opts.sort);
  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;
  const latency = computeLatencyStats(results);

  let exportedCount = 0;
  if (opts.exportOk) {
    const okLines = results
      .filter((r) => r.ok && specRegistry.has(r))
      .map((r) => formatProxyUrl(specRegistry.get(r)));
    exportedCount = okLines.length;
    await fs.writeFile(opts.exportOk, okLines.length > 0 ? `${okLines.join("\n")}\n` : "", "utf8");
  }

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          summary: {
            total: results.length,
            passed,
            failed,
            ...(latency ? { latency } : {})
          },
          results
        },
        null,
        2
      )
    );
  } else {
    const useColor = Boolean(process.stdout.isTTY) && !opts.noColor && !("NO_COLOR" in process.env);
    console.log(formatTable(results, { color: useColor }));
    if (opts.direct && results[0]?.mode === "direct" && results[0]?.ok && results[0].dnsIps?.length) {
      console.log(`\nLocal DNS (${new URL(opts.endpoint).hostname}): ${results[0].dnsIps.join(", ")}`);
    }
    console.log(`\nSummary: ${passed} passed, ${failed} failed (${results.length} total)`);
    if (latency) {
      console.log(`Latency: min ${latency.minMs}ms | p50 ${latency.p50Ms}ms | p95 ${latency.p95Ms}ms`);
    }
    if (opts.exportOk) {
      console.log(`Exported ${exportedCount} healthy proxies -> ${opts.exportOk}`);
    }
  }

  return failed > 0 ? 1 : 0;
}
