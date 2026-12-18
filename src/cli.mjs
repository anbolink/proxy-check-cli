import fs from "node:fs/promises";
import net from "node:net";
import { createRequire } from "node:module";
import {
  AI_SERVICES,
  checkAiAccess,
  DEFAULT_AI_SERVICES,
  parseAiServicesArg
} from "./ai-check.mjs";
import {
  computeLatencyStats,
  filterCheckResults,
  formatExport,
  hasActiveFilters,
  sortCheckResults
} from "./filter.mjs";
import { checkIp, DEFAULT_ENDPOINT, SUPPORTED_PROVIDERS } from "./ip-intel.mjs";
import { startMcpServer } from "./mcp.mjs";
import {
  loadIpFile,
  loadProxyFile,
  parseIpListText,
  parseProxySpec,
  parseProxyText
} from "./parser.mjs";
import { checkDirect, checkProxy } from "./probe.mjs";

export { computeLatencyStats, sortCheckResults };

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

function looksLikeAiServiceList(token) {
  if (!token || token.startsWith("-") || token.includes("://") || token.includes("@") || token.includes(":")) {
    return false;
  }
  if (net.isIP(token) !== 0) {
    return false;
  }
  const lower = token.toLowerCase();
  if (lower === "all" || lower === "default") {
    return true;
  }
  const parts = lower.split(",").map((s) => s.trim()).filter(Boolean);
  return parts.length > 0 && parts.every((p) => Object.prototype.hasOwnProperty.call(AI_SERVICES, p));
}

function formatRiskLabel(risk) {
  if (!risk || typeof risk.score !== "number") return "-";
  const lvl = risk.level === "medium" ? "med" : risk.level;
  return `${risk.score} (${lvl})`;
}

function formatOriginLabel(row) {
  if (!row.ipOrigin || row.ipOrigin === "unknown") return "-";
  if (row.ipOrigin === "native") return "Native";
  return row.rirCountry ? `Bcast(${row.rirCountry})` : "Broadcast";
}

function formatAiCell(ai) {
  if (!ai) return "-";
  if (ai.ok) return `${ai.passed}/${ai.total}`;
  const failed = ai.failedServices?.length ? ` (!${ai.failedServices.slice(0, 2).join(",")})` : "";
  return `${ai.passed}/${ai.total}${failed}`;
}

export function printHelp() {
  console.log(`proxy-check v${pkg.version} — Zero-dependency Residential IP, AI Unlock & Proxy Diagnostics CLI

Usage:
  proxy-check --proxy <spec> [options]
  proxy-check --file <path> [options]
  proxy-check ip <ip1> [ip2 ...] [options]
  proxy-check ai [services] [--proxy <spec>] [options]
  proxy-check mcp
  cat proxies.txt | proxy-check [options]

Proxy formats:
  socks5://[user:pass@]host:port    socks5h://[user:pass@]host:port
  socks4://[user@]host:port         socks4a://[user@]host:port
  http://[user:pass@]host:port      https://[user:pass@]host:port
  host:port[:user:pass]             user:pass@host:port

Core options:
  -p, --proxy <spec>         Proxy specification (repeatable)
  -f, --file <path>          Read proxy list from file (- for STDIN; # comments ignored)
  -t, --type <proto>         Default protocol for bare specs (socks5|socks4|socks4a|http|https)
      --target <host:port>   Test raw TCP/TLS tunnel reachability without external IP probe
      --endpoint <url>       Custom IP/ASN JSON endpoint (disables multi-provider fallback)
      --provider <name>      IP intel provider (auto|ipquery|ipwho|ip-api|ipapi|ipinfo)
      --direct               Include direct baseline check (local DNS + exit IP + leak check)
      --timeout <ms>         Per-check timeout in ms (default: 8000)
  -c, --concurrency <n>      Max concurrent checks, 1..100 (default: 5)
      --retries <n>          Retry failed proxies 0..3 times (default: 0)

Residential / IP Intelligence & AI Unlock:
      --ip <addr>            Inspect an IP directly for residential/broadband/risk (repeatable)
      --ip-file <path>       Read IP addresses from file (- for STDIN)
      --deep                 Run rDNS (PTR) + RIR registry native-origin verification
      --ai [services]        Test AI platforms (default: ${DEFAULT_AI_SERVICES.join(",")}; or 'all')
                             Supported: ${Object.keys(AI_SERVICES).join(", ")}
      --probe-url <url>      Probe a custom HTTP/HTTPS URL through each proxy (repeatable)
      --check-rotation       Probe exit IP twice to detect static vs rotating proxies

Filtering, Sorting & Export:
      --only-residential     Keep only residential or mobile proxies
      --only-home            Keep only home broadband (家宽) proxies
      --only-native          Keep only native-origin IPs (implies --deep)
      --clean-only           Keep only low-risk clean proxies (risk <= 30, non-VPN/Tor/Abuser)
      --ip-type <types>      Filter by category (residential,mobile,isp,datacenter,vpn_proxy)
      --max-risk <0..100>    Keep only proxies with risk score <= threshold
      --country <codes>      Keep only matching ISO country codes (e.g. US,JP,SG)
      --max-latency <ms>     Keep only proxies with total latency <= ms
      --require-ai <list>    Keep only proxies where all listed AI services pass
      --sort <mode>          Sort results by latency, risk, or status
      --export-ok <path>     Write matched healthy results to file
      --export-format <fmt>  Export format: url, hostport, json, or csv (default: url)
      --json                 Output structured JSON
      --jsonl                Output newline-delimited JSON (one object per line)
      --no-color             Disable ANSI colors
      --mcp                  Start zero-dependency MCP stdio server (same as 'proxy-check mcp')
  -h, --help                 Show this help message
  -v, --version              Show version

Browser tools: https://www.anbolink.com/tools/proxy-check-cli`);
}

export function parseCliArgs(argv) {
  const opts = {
    subcommand: null,
    proxies: [],
    ips: [],
    file: null,
    ipFile: null,
    type: "socks5",
    target: null,
    endpoint: null,
    provider: "auto",
    deep: false,
    ai: null,
    probeUrls: [],
    checkRotation: false,
    onlyResidential: false,
    onlyHomeBroadband: false,
    ipTypes: [],
    onlyNative: false,
    cleanOnly: false,
    maxRisk: null,
    countries: [],
    maxLatency: null,
    requireAi: [],
    direct: false,
    sort: null,
    retries: 0,
    exportOk: null,
    exportFormat: "url",
    timeoutMs: 8000,
    concurrency: 5,
    json: false,
    jsonl: false,
    noColor: false,
    mcp: false,
    help: false,
    version: false
  };

  let startIdx = 0;
  if (argv[0] === "ip" || argv[0] === "ai" || argv[0] === "mcp") {
    opts.subcommand = argv[0];
    startIdx = 1;
    if (opts.subcommand === "ip") {
      opts.deep = true;
    } else if (opts.subcommand === "ai") {
      if (argv[1] && looksLikeAiServiceList(argv[1])) {
        opts.ai = parseAiServicesArg(argv[1]);
        startIdx = 2;
      } else {
        opts.ai = [...DEFAULT_AI_SERVICES];
      }
    } else if (opts.subcommand === "mcp") {
      opts.mcp = true;
    }
  }

  for (let i = startIdx; i < argv.length; i += 1) {
    const arg = argv[i];
    const nextValue = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for option ${arg}`);
      }
      i += 1;
      return argv[i];
    };

    if (arg.startsWith("--ai=")) {
      opts.ai = parseAiServicesArg(arg.slice(5));
      continue;
    }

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
      case "--ip":
        opts.ips.push(nextValue());
        opts.deep = true;
        break;
      case "--ip-file":
        opts.ipFile = nextValue();
        opts.deep = true;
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
      case "--provider": {
        const p = nextValue().toLowerCase();
        if (!SUPPORTED_PROVIDERS.includes(p)) {
          throw new Error(`--provider must be one of: ${SUPPORTED_PROVIDERS.join(", ")}`);
        }
        opts.provider = p;
        break;
      }
      case "--deep":
        opts.deep = true;
        break;
      case "--ai":
        if (i + 1 < argv.length && looksLikeAiServiceList(argv[i + 1])) {
          i += 1;
          opts.ai = parseAiServicesArg(argv[i]);
        } else {
          opts.ai = [...DEFAULT_AI_SERVICES];
        }
        break;
      case "--probe-url":
        opts.probeUrls.push(nextValue());
        break;
      case "--check-rotation":
        opts.checkRotation = true;
        break;
      case "--only-residential":
        opts.onlyResidential = true;
        break;
      case "--only-home":
      case "--only-broadband":
        opts.onlyHomeBroadband = true;
        break;
      case "--ip-type":
        opts.ipTypes.push(
          ...nextValue()
            .split(",")
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean)
        );
        break;
      case "--only-native":
        opts.onlyNative = true;
        opts.deep = true;
        break;
      case "--clean-only":
        opts.cleanOnly = true;
        break;
      case "--max-risk": {
        const val = Number(nextValue());
        if (!Number.isInteger(val) || val < 0 || val > 100) {
          throw new Error("--max-risk must be an integer between 0 and 100");
        }
        opts.maxRisk = val;
        break;
      }
      case "--country":
        opts.countries.push(
          ...nextValue()
            .split(",")
            .map((s) => s.trim().toUpperCase())
            .filter(Boolean)
        );
        break;
      case "--max-latency": {
        const val = Number(nextValue());
        if (!Number.isInteger(val) || val < 1) {
          throw new Error("--max-latency must be a positive integer");
        }
        opts.maxLatency = val;
        break;
      }
      case "--require-ai":
        opts.requireAi = parseAiServicesArg(nextValue());
        break;
      case "--direct":
        opts.direct = true;
        break;
      case "--sort": {
        const mode = nextValue().toLowerCase();
        if (mode !== "latency" && mode !== "status" && mode !== "risk") {
          throw new Error("--sort must be 'latency', 'risk', or 'status'");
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
      case "--export-format": {
        const fmt = nextValue().toLowerCase();
        if (!["url", "hostport", "json", "csv"].includes(fmt)) {
          throw new Error("--export-format must be url, hostport, json, or csv");
        }
        opts.exportFormat = fmt;
        break;
      }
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
      case "--jsonl":
        opts.jsonl = true;
        break;
      case "--no-color":
        opts.noColor = true;
        break;
      case "--mcp":
        opts.mcp = true;
        break;
      default:
        if (arg.startsWith("-")) {
          throw new Error(`Unknown option: ${arg}`);
        }
        if (opts.subcommand === "ip") {
          opts.ips.push(arg);
        } else {
          opts.proxies.push(arg);
        }
        break;
    }
  }

  if (opts.requireAi.length > 0) {
    const merged = new Set(opts.ai || []);
    for (const s of opts.requireAi) {
      merged.add(s);
    }
    opts.ai = [...merged];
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

export function formatAiTable(services, { color = false } = {}) {
  if (!services || services.length === 0) return "";
  const headers = ["SERVICE", "STATUS", "HTTP", "LATENCY", "URL", "DETAIL"];
  const data = services.map((s) => [
    s.label || s.service,
    s.ok ? "UNLOCK" : s.status.toUpperCase(),
    s.httpStatus !== null && s.httpStatus !== undefined ? String(s.httpStatus) : "-",
    Number.isFinite(s.latencyMs) ? `${s.latencyMs}ms` : "-",
    s.url || "-",
    s.detail || "-"
  ]);

  const widths = headers.map((h, idx) =>
    Math.min(48, Math.max(h.length, ...data.map((row) => row[idx].length)))
  );

  const renderRow = (cols, rowIdx = -1) =>
    cols
      .map((col, idx) => {
        const str = col.length > widths[idx] ? `${col.slice(0, widths[idx] - 3)}...` : col;
        const padded = str.padEnd(widths[idx]);
        if (!color || rowIdx < 0) return padded;
        const raw = services[rowIdx];
        if (idx === 1) {
          return paint(true, raw.ok ? "32" : raw.status === "cf_challenge" ? "33" : "31", padded);
        }
        return padded;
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

export function formatTable(rows, { color = false } = {}) {
  if (rows.length === 0) return "";

  const showOrigin = rows.some(
    (r) => (r.ipOrigin && r.ipOrigin !== "unknown") || Boolean(r.rirCountry)
  );
  const showAi = rows.some((r) => Boolean(r.ai));

  const headers = ["STATUS", "TARGET", "LATENCY", "EXIT IP", "COUNTRY", "ASN / ISP", "CATEGORY", "RISK"];
  if (showOrigin) headers.push("ORIGIN");
  if (showAi) headers.push("AI");
  headers.push("DETAIL");

  const data = rows.map((r) => {
    let detail;
    if (r.ok) {
      if (r.mode === "target") {
        detail = `connected ${r.target}`;
      } else if (r.mode === "ip") {
        detail = r.rdns ? `rDNS: ${r.rdns}` : r.provider || "ok";
      } else {
        const parts = [`handshake ${r.handshakeMs ?? r.dnsMs ?? 0}ms`];
        if (r.attempts > 1) parts.push(`try ${r.attempts}`);
        if (r.rotation?.checked) parts.push(r.rotation.type);
        if (r.leakedDirectIp) parts.push("LEAK: matches direct IP");
        detail = parts.join(" · ");
      }
    } else {
      detail = r.error || "failed";
    }

    const rowCells = [
      r.ok ? "OK" : "FAIL",
      r.proxy,
      r.totalMs !== null ? `${r.totalMs}ms` : "-",
      r.ip || "-",
      r.country || "-",
      [r.asn, r.isp].filter(Boolean).join(" ") || "-",
      r.label || "-",
      formatRiskLabel(r.risk)
    ];
    if (showOrigin) rowCells.push(formatOriginLabel(r));
    if (showAi) rowCells.push(formatAiCell(r.ai));
    rowCells.push(detail);
    return rowCells;
  });

  const widths = headers.map((h, idx) =>
    Math.min(48, Math.max(h.length, ...data.map((row) => row[idx].length)))
  );

  const catIdx = 6;
  const riskIdx = 7;
  const originIdx = showOrigin ? 8 : -1;
  const aiIdx = showAi ? (showOrigin ? 9 : 8) : -1;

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
    if (colIdx === catIdx && rawRow.ok) {
      if (rawRow.isHomeBroadband || rawRow.ipCategory === "mobile") return paint(true, "32", padded);
      if (rawRow.ipCategory === "isp") return paint(true, "36", padded);
      if (rawRow.ipCategory === "datacenter") return paint(true, "33", padded);
      if (rawRow.ipCategory === "vpn_proxy") return paint(true, "31", padded);
    }
    if (colIdx === riskIdx && rawRow.risk) {
      const rCode =
        rawRow.risk.level === "low" ? "32" : rawRow.risk.level === "medium" ? "33" : "31";
      return paint(true, rCode, padded);
    }
    if (colIdx === originIdx && rawRow.ipOrigin) {
      if (rawRow.ipOrigin === "native") return paint(true, "32", padded);
      if (rawRow.ipOrigin === "broadcast") return paint(true, "33", padded);
    }
    if (colIdx === aiIdx && rawRow.ai) {
      return paint(true, rawRow.ai.ok ? "32" : rawRow.ai.passed > 0 ? "33" : "31", padded);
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
  if (opts.mcp) {
    return startMcpServer();
  }

  const ips = [...opts.ips];
  if (opts.ipFile === "-") {
    const stdinText = await readStdinText();
    ips.push(...parseIpListText(stdinText, "stdin"));
  } else if (opts.ipFile) {
    ips.push(...(await loadIpFile(opts.ipFile)));
  }

  const specs = opts.proxies.map((raw) => parseProxySpec(raw, opts.type));
  if (opts.file === "-") {
    const stdinText = await readStdinText();
    specs.push(...parseProxyText(stdinText, opts.type, "stdin"));
  } else if (opts.file) {
    const fromFile = await loadProxyFile(opts.file, opts.type);
    specs.push(...fromFile);
  } else if (
    specs.length === 0 &&
    ips.length === 0 &&
    !opts.direct &&
    opts.subcommand !== "ai" &&
    !process.stdin.isTTY
  ) {
    const stdinText = await readStdinText();
    if (stdinText.trim()) {
      specs.push(...parseProxyText(stdinText, opts.type, "stdin"));
    }
  }

  const useColor =
    Boolean(process.stdout.isTTY) && !opts.noColor && !("NO_COLOR" in process.env);

  // Standalone direct AI unlock check (`proxy-check ai ...`)
  if (
    opts.subcommand === "ai" &&
    specs.length === 0 &&
    ips.length === 0 &&
    !opts.direct
  ) {
    const aiResult = await checkAiAccess({
      proxySpec: null,
      services: opts.ai || DEFAULT_AI_SERVICES,
      probeUrls: opts.probeUrls,
      timeoutMs: opts.timeoutMs,
      concurrency: opts.concurrency
    });
    if (opts.jsonl) {
      for (const s of aiResult.services) {
        console.log(JSON.stringify(s));
      }
    } else if (opts.json) {
      console.log(JSON.stringify(aiResult, null, 2));
    } else {
      console.log(formatAiTable(aiResult.services, { color: useColor }));
      console.log(
        `\nAI Unlock Summary: ${aiResult.passed}/${aiResult.total} reachable${
          aiResult.failedServices.length ? ` (blocked: ${aiResult.failedServices.join(", ")})` : ""
        }`
      );
    }
    return aiResult.ok ? 0 : 1;
  }

  if (specs.length === 0 && ips.length === 0 && !opts.direct) {
    printHelp();
    console.error("\nError: provide --proxy, --file, --ip, STDIN list, or --direct.");
    return 1;
  }

  const specRegistry = new WeakMap();
  const rawResults = [];
  let directResult = null;

  if (opts.direct) {
    directResult = await checkDirect({
      endpoint: opts.endpoint,
      provider: opts.provider,
      deep: opts.deep,
      aiServices: opts.ai || [],
      probeUrls: opts.probeUrls,
      aiConcurrency: opts.concurrency,
      timeoutMs: opts.timeoutMs
    });
    rawResults.push(directResult);
  }

  if (ips.length > 0) {
    const ipResults = await runWithConcurrency(ips, opts.concurrency, (ip) =>
      checkIp(ip, {
        endpoint: opts.endpoint,
        provider: opts.provider,
        deep: opts.deep,
        timeoutMs: opts.timeoutMs
      })
    );
    rawResults.push(...ipResults);
  }

  if (specs.length > 0) {
    const proxyResults = await runWithConcurrency(specs, opts.concurrency, async (spec) => {
      const res = await checkProxy(spec, {
        endpoint: opts.endpoint,
        provider: opts.provider,
        target: opts.target,
        deep: opts.deep,
        checkRotation: opts.checkRotation,
        aiServices: opts.ai || [],
        probeUrls: opts.probeUrls,
        aiConcurrency: opts.concurrency,
        timeoutMs: opts.timeoutMs,
        retries: opts.retries
      });
      if (directResult?.ok && directResult.ip && res.ok && res.ip === directResult.ip) {
        res.leakedDirectIp = true;
      }
      specRegistry.set(res, spec);
      return res;
    });
    rawResults.push(...proxyResults);
  }

  const filters = {
    onlyResidential: opts.onlyResidential,
    onlyHomeBroadband: opts.onlyHomeBroadband,
    ipTypes: opts.ipTypes,
    onlyNative: opts.onlyNative,
    cleanOnly: opts.cleanOnly,
    maxRisk: opts.maxRisk,
    countries: opts.countries,
    maxLatency: opts.maxLatency,
    requireAi: opts.requireAi
  };

  const filtersActive = hasActiveFilters(filters);
  const filteredInfo = filterCheckResults(rawResults, filters);
  const results = sortCheckResults(filteredInfo.results, opts.sort);

  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;
  const latency = computeLatencyStats(results);

  let exportedCount = 0;
  if (opts.exportOk) {
    const okRows = results.filter((r) => {
      if (!r.ok || r.mode === "direct") return false;
      if (opts.exportFormat === "url" || opts.exportFormat === "hostport") {
        return specRegistry.has(r);
      }
      return true;
    });
    exportedCount = okRows.length;
    const exportedText = formatExport(okRows, specRegistry, opts.exportFormat);
    await fs.writeFile(opts.exportOk, exportedText, "utf8");
  }

  if (opts.jsonl) {
    for (const r of results) {
      console.log(JSON.stringify(r));
    }
  } else if (opts.json) {
    console.log(
      JSON.stringify(
        {
          summary: {
            total: results.length,
            passed,
            failed,
            ...(filtersActive
              ? {
                  filtered: {
                    totalBeforeFilter: filteredInfo.totalBeforeFilter,
                    matched: filteredInfo.matchedCount,
                    excluded: filteredInfo.filteredOutCount
                  }
                }
              : {}),
            ...(latency ? { latency } : {})
          },
          results
        },
        null,
        2
      )
    );
  } else {
    if (results.length > 0) {
      console.log(formatTable(results, { color: useColor }));
    } else {
      console.log("No results matched the active filters.");
    }
    if (opts.direct && results[0]?.mode === "direct" && results[0]?.ok && results[0].dnsIps?.length) {
      const host = results[0].target
        ? new URL(results[0].target).hostname
        : new URL(DEFAULT_ENDPOINT).hostname;
      console.log(`\nLocal DNS (${host}): ${results[0].dnsIps.join(", ")}`);
    }
    console.log(`\nSummary: ${passed} passed, ${failed} failed (${results.length} total)`);
    if (filtersActive) {
      console.log(
        `Filtered: ${filteredInfo.matchedCount} matched out of ${filteredInfo.totalBeforeFilter} (${filteredInfo.filteredOutCount} excluded)`
      );
    }
    if (latency) {
      console.log(`Latency: min ${latency.minMs}ms | p50 ${latency.p50Ms}ms | p95 ${latency.p95Ms}ms`);
    }
    if (opts.exportOk) {
      console.log(
        `Exported ${exportedCount} healthy entries (${opts.exportFormat}) -> ${opts.exportOk}`
      );
    }
  }

  if (filtersActive) {
    return filteredInfo.matchedCount > 0 ? 0 : 1;
  }
  return failed > 0 ? 1 : 0;
}
