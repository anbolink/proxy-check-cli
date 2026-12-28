import fs from "node:fs/promises";
import net from "node:net";
import { createRequire } from "node:module";
import {
  AI_SERVICES,
  AI_SERVICE_ALIASES,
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
import {
  checkIp,
  DEFAULT_ENDPOINT,
  maskIpAddress,
  SUPPORTED_PROVIDERS
} from "./ip-intel.mjs";
import { startMcpServer } from "./mcp.mjs";
import {
  checkMediaAccess,
  DEFAULT_MEDIA_SERVICES,
  MEDIA_SERVICES,
  parseMediaServicesArg
} from "./media-check.mjs";
import {
  loadIpFile,
  loadProxyFile,
  parseIpListText,
  parseProxySpec,
  parseProxyText
} from "./parser.mjs";
import { checkDirect, checkProxy } from "./probe.mjs";
import { scanLocalProxies } from "./scanner.mjs";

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

function looksLikeServiceList(token, registry) {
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
  return parts.length > 0 && parts.every((p) => Object.prototype.hasOwnProperty.call(registry, p));
}

function looksLikeAiServiceList(token) {
  if (!token || token.startsWith("-") || token.includes("://") || token.includes("/") || net.isIP(token) !== 0) {
    return false;
  }
  const lower = token.toLowerCase();
  if (lower === "all" || lower === "default") {
    return true;
  }
  const parts = lower.split(",").map((s) => s.trim()).filter(Boolean);
  return (
    parts.length > 0 &&
    parts.every(
      (p) =>
        Object.prototype.hasOwnProperty.call(AI_SERVICES, p) ||
        Object.prototype.hasOwnProperty.call(AI_SERVICE_ALIASES, p)
    )
  );
}

function looksLikeMediaServiceList(token) {
  return looksLikeServiceList(token, MEDIA_SERVICES);
}

function isLoopbackEndpoint(endpoint) {
  if (!endpoint) return false;
  try {
    const host = new URL(endpoint).hostname.toLowerCase();
    return host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
  } catch {
    return false;
  }
}

function formatProbeToken(item, { color = false } = {}) {
  const name = item.label || item.service;
  if (item.ok) {
    if (item.status === "originals_only") {
      return `${paint(color, "33", "!")} ${name}(orig)`;
    }
    return `${paint(color, "32", "✓")} ${name}`;
  }
  let tag = "err";
  if (item.status === "geo_blocked") tag = "geo";
  else if (item.status === "cf_challenge") tag = "cf";
  else if (item.status === "rate_limited") tag = "429";
  else if (item.status === "blocked") tag = "403";
  const sym = item.status === "cf_challenge" ? paint(color, "33", "!") : paint(color, "31", "✗");
  return `${sym} ${name}(${tag})`;
}

function formatInlineProbes(result, { color = false } = {}) {
  if (!result || !result.services?.length) return "-";
  const tokens = result.services.map((s) => formatProbeToken(s, { color }));
  const count = `(${result.passed}/${result.total})`;
  return `${tokens.join("  ")}  ${paint(color, result.ok ? "32" : result.passed > 0 ? "33" : "31", count)}`;
}

function gradeColorCode(grade) {
  if (grade === "S" || grade === "A") return "32";
  if (grade === "B") return "36";
  if (grade === "C") return "33";
  return "31";
}

function formatRiskLabel(risk) {
  if (!risk || typeof risk.score !== "number") return "-";
  const lvl = risk.level === "medium" ? "med" : risk.level;
  return `${risk.score} (${lvl})`;
}

function formatOriginLabel(row) {
  if (!row.ipOrigin || row.ipOrigin === "unknown") return "-";
  if (row.ipOrigin === "native") return "Native";
  if (row.ipOrigin === "non_native") return "Non-native";
  return row.rirCountry ? `Bcast(${row.rirCountry})` : "Broadcast";
}

function formatAiCell(ai) {
  if (!ai) return "-";
  if (ai.ok) return `${ai.passed}/${ai.total}`;
  const failed = ai.failedServices?.length ? ` (!${ai.failedServices.slice(0, 2).join(",")})` : "";
  return `${ai.passed}/${ai.total}${failed}`;
}

const ENV_PROXY_VARS = [
  "ALL_PROXY",
  "all_proxy",
  "HTTPS_PROXY",
  "https_proxy",
  "HTTP_PROXY",
  "http_proxy"
];

/**
 * Resolve a proxy specification from standard environment variables, if configured.
 * Respects NO_PROXY / no_proxy when set to "*".
 * @param {Record<string, string | undefined>} [env=process.env]
 * @returns {{ envVar: string, spec: ReturnType<typeof parseProxySpec> } | null}
 */
export function resolveEnvProxy(env = process.env) {
  const noProxy = (env.NO_PROXY || env.no_proxy || "").trim();
  if (noProxy === "*") {
    return null;
  }

  for (const envVar of ENV_PROXY_VARS) {
    const raw = (env[envVar] || "").trim();
    if (!raw) continue;
    try {
      const spec = parseProxySpec(raw, "http");
      return { envVar, spec };
    } catch {
      // Ignore malformed env proxy values and keep checking fallbacks.
    }
  }
  return null;
}

export function printHelp() {
  console.log(`proxy-check v${pkg.version} — Check your IP, AI unlocks, local proxies & streaming

Quick start:
  proxy-check                               Check current IP + Grade + AI unlocks
  proxy-check --share                       Mask IP for clean screenshot sharing
  proxy-check scan                          Scan local Clash / v2rayN / Surge ports
  proxy-check --media                       Include Netflix / YouTube / Disney+ / TikTok
  proxy-check 73.15.1.1                     Check any IPv4/IPv6 address directly
  proxy-check socks5://user:pass@ip:port    Check a proxy directly (passwords masked as ***)
  proxy-check -f proxies.txt --only-home    Batch filter home broadband proxies
  proxy-check ai / media / mcp              Run standalone AI, media, or MCP server

Proxy formats:
  socks5://[user:pass@]host:port    socks5h://[user:pass@]host:port
  socks4://[user@]host:port         socks4a://[user@]host:port
  http://[user:pass@]host:port      https://[user:pass@]host:port
  host:port[:user:pass]             user:pass@host:port

Core options:
  -p, --proxy <spec>         Proxy specification (repeatable)
  -f, --file <path>          Read proxy list from file (- for STDIN; # comments ignored)
  -t, --type <proto>         Default protocol for bare specs (socks5|socks4|socks4a|http|https)
      --direct               Bypass env proxy & test direct connection (or add baseline)
      --target <host:port>   Test raw TCP/TLS tunnel reachability without external IP probe
      --endpoint <url>       Custom IP/ASN JSON endpoint (disables multi-provider fallback)
      --provider <name>      IP intel provider (anbolink; unified AnboVPN Ipregistry source)
      --timeout <ms>         Per-check timeout in ms (default: 8000)
  -c, --concurrency <n>      Max concurrent checks, 1..100 (default: 5)
      --retries <n>          Retry failed proxies 0..3 times (default: 0)

IP Intelligence, AI & Media:
      --ip <addr>            Inspect an IP directly (repeatable)
      --ip-file <path>       Read IP addresses from file (- for STDIN)
      --deep                 Run rDNS (PTR) + RIR registry native-origin verification
      --ai [services]        Test AI platforms (default: ${DEFAULT_AI_SERVICES.join(",")}; or 'all')
                             Supported: ${Object.keys(AI_SERVICES).join(", ")}
      --no-ai                Skip default AI unlock probes in self-check / scan mode
      --media [services]     Test streaming unlocks (default: ${DEFAULT_MEDIA_SERVICES.join(",")}; or 'all')
      --probe-url <url>      Probe a custom HTTP/HTTPS URL (repeatable)
      --check-rotation       Probe exit IP twice to detect static vs rotating proxies
      --share                Mask IPs, omit rDNS/local DNS, and add footer for sharing
      --mask-ip              Mask IP addresses in terminal output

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
      --json / --jsonl       Output structured JSON or newline-delimited JSONL
      --no-color             Disable ANSI colors
      --mcp                  Start MCP stdio server (same as 'proxy-check mcp')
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
    provider: "anbolink",
    deep: false,
    ai: null,
    noAi: false,
    media: null,
    probeUrls: [],
    checkRotation: false,
    share: false,
    maskIp: false,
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
  if (
    argv[0] === "ip" ||
    argv[0] === "me" ||
    argv[0] === "ai" ||
    argv[0] === "media" ||
    argv[0] === "scan" ||
    argv[0] === "mcp"
  ) {
    opts.subcommand = argv[0];
    startIdx = 1;
    if (opts.subcommand === "ip" || opts.subcommand === "me" || opts.subcommand === "scan") {
      opts.deep = true;
    } else if (opts.subcommand === "ai") {
      if (argv[1] && looksLikeAiServiceList(argv[1])) {
        opts.ai = parseAiServicesArg(argv[1]);
        startIdx = 2;
      } else {
        opts.ai = [...DEFAULT_AI_SERVICES];
      }
    } else if (opts.subcommand === "media") {
      if (argv[1] && looksLikeMediaServiceList(argv[1])) {
        opts.media = parseMediaServicesArg(argv[1]);
        startIdx = 2;
      } else {
        opts.media = [...DEFAULT_MEDIA_SERVICES];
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
    if (arg.startsWith("--media=")) {
      opts.media = parseMediaServicesArg(arg.slice(8));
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
        if (p !== "auto" && !SUPPORTED_PROVIDERS.includes(p)) {
          throw new Error(`--provider must be one of: ${SUPPORTED_PROVIDERS.join(", ")}`);
        }
        opts.provider = p === "auto" ? "anbolink" : p;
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
      case "--no-ai":
        opts.noAi = true;
        break;
      case "--media":
        if (i + 1 < argv.length && looksLikeMediaServiceList(argv[i + 1])) {
          i += 1;
          opts.media = parseMediaServicesArg(argv[i]);
        } else {
          opts.media = [...DEFAULT_MEDIA_SERVICES];
        }
        break;
      case "--share":
        opts.share = true;
        opts.maskIp = true;
        break;
      case "--mask-ip":
        opts.maskIp = true;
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
        if (opts.subcommand === "ip" || net.isIP(arg) !== 0) {
          opts.ips.push(arg);
          opts.deep = true;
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

export function formatDetailCard(row, { color = false, share = false, maskIp = false } = {}) {
  const shouldMask = Boolean(maskIp || share);
  const displayIp = (ip) => (shouldMask ? maskIpAddress(ip) : ip);

  let title;
  if (row.mode === "ip") {
    title = `IP Inspection · ${displayIp(row.proxy || row.ip || "-")}`;
  } else if (row.viaEnvProxy) {
    title = `Current IP · via $${row.viaEnvProxy} (${row.proxy})`;
  } else {
    title = "Current IP · Direct";
  }
  if (!row.ok) {
    title = `${title} (FAILED)`;
  } else if (row.grade) {
    const badge = `[${row.grade.grade} · ${row.grade.score}/100]`;
    title = `${title}  ${paint(color, gradeColorCode(row.grade.grade), badge)}`;
  }

  const lines = [
    paint(color, row.ok ? "1;36" : "1;31", title),
    paint(color, "90", "──────────────────────────────────────────")
  ];

  const rows = [];
  if (!row.ok) {
    rows.push(["Error", paint(color, "31", row.error || "failed")]);
  } else {
    if (row.grade) {
      rows.push([
        "Grade",
        `${paint(color, gradeColorCode(row.grade.grade), row.grade.grade)} · ${row.grade.summary}`
      ]);
    }
    if (row.ip) {
      rows.push(["IP", paint(color, "1", displayIp(row.ip))]);
    }
    if (row.dualStack) {
      const primaryIsV4 = net.isIP(row.ip || "") === 4;
      const otherLabel = primaryIsV4 ? "IPv6" : "IPv4";
      const otherEntry = primaryIsV4 ? row.dualStack.ipv6 : row.dualStack.ipv4;
      if (otherEntry?.ip) {
        const suffix = otherEntry.country ? ` (${otherEntry.country})` : "";
        rows.push([otherLabel, `${displayIp(otherEntry.ip)}${suffix}`]);
      }
    }
    const locationParts = [];
    for (const part of [row.country, row.city, row.region]) {
      if (part && !locationParts.includes(part)) {
        locationParts.push(part);
      }
    }
    if (locationParts.length > 0) {
      rows.push(["Location", locationParts.join(" · ")]);
    }
    const asnIsp = [row.asn, row.isp].filter(Boolean).join(" ");
    if (asnIsp) {
      rows.push(["ASN / ISP", asnIsp]);
    }
    if (row.label) {
      let catText = row.isHomeBroadband ? `${row.label} (Home Broadband)` : row.label;
      if (color) {
        if (row.isHomeBroadband || row.ipCategory === "mobile") catText = paint(true, "32", catText);
        else if (row.ipCategory === "isp") catText = paint(true, "36", catText);
        else if (row.ipCategory === "datacenter") catText = paint(true, "33", catText);
        else if (row.ipCategory === "vpn_proxy") catText = paint(true, "31", catText);
      }
      rows.push(["Category", catText]);
    }
    if (row.ipOrigin && row.ipOrigin !== "unknown") {
      let originText;
      if (row.ipOrigin === "native") {
        originText = row.rirCountry ? `Native (RIR: ${row.rirCountry})` : "Native";
        if (color) originText = paint(true, "32", originText);
      } else if (row.ipOrigin === "non_native") {
        originText = "Non-native";
        if (color) originText = paint(true, "33", originText);
      } else {
        originText =
          row.rirCountry && row.country
            ? `Broadcast (RIR: ${row.rirCountry} -> ${row.country})`
            : row.rirCountry
              ? `Broadcast (RIR: ${row.rirCountry})`
              : "Broadcast";
        if (color) originText = paint(true, "33", originText);
      }
      rows.push(["Origin", originText]);
    }
    if (row.risk && typeof row.risk.score === "number") {
      let riskText = `${row.risk.score}/100 (${row.risk.level})`;
      if (color) {
        const rCode =
          row.risk.level === "low" ? "32" : row.risk.level === "medium" ? "33" : "31";
        riskText = paint(true, rCode, riskText);
      }
      rows.push(["Risk", riskText]);
    }
    if (row.rdns && !shouldMask) {
      rows.push(["rDNS", row.rdns]);
    }
    if (row.totalMs !== null && row.totalMs !== undefined) {
      let latText = `${row.totalMs}ms`;
      if (row.mode === "direct" && row.dnsMs !== null && row.dnsMs !== undefined) {
        latText = `${row.totalMs}ms (DNS ${row.dnsMs}ms)`;
      } else if (row.handshakeMs !== null && row.handshakeMs !== undefined) {
        latText = `${row.totalMs}ms (handshake ${row.handshakeMs}ms)`;
      }
      rows.push(["Latency", latText]);
    }
    if (row.dnsIps?.length && !shouldMask) {
      rows.push(["Local DNS", row.dnsIps.join(", ")]);
    }
    if (row.ai?.services?.length) {
      rows.push(["AI Unlock", formatInlineProbes(row.ai, { color })]);
    }
    if (row.media?.services?.length) {
      rows.push(["Media", formatInlineProbes(row.media, { color })]);
    }
  }

  for (const [label, value] of rows) {
    lines.push(`${paint(color, "90", label.padEnd(11))}  ${value}`);
  }

  if (row.dualStack?.mismatch) {
    lines.push("");
    lines.push(
      paint(
        color,
        "33",
        `⚠ Dual-stack mismatch: IPv4 (${row.dualStack.ipv4?.country}) != IPv6 (${row.dualStack.ipv6?.country}) — may trigger AI/geo blocks`
      )
    );
  }

  if (row.viaEnvProxy) {
    lines.push("");
    lines.push(paint(color, "90", `Tip: pass --direct to bypass $${row.viaEnvProxy}`));
  }

  if (
    row.ai?.services?.length > 5 ||
    row.ai?.services?.some((s) => s.service === "custom")
  ) {
    lines.push("");
    lines.push(formatAiTable(row.ai.services, { color }));
    lines.push(
      `\nAI Unlock: ${row.ai.passed}/${row.ai.total} reachable${
        row.ai.failedServices?.length ? ` (blocked: ${row.ai.failedServices.join(", ")})` : ""
      }`
    );
  }

  if (share) {
    lines.push("");
    lines.push(paint(color, "90", "Tested via npx @anbowork/proxy-check-cli"));
  }

  return lines.join("\n");
}

export function formatTable(rows, { color = false, maskIp = false } = {}) {
  if (rows.length === 0) return "";

  const showOrigin = rows.some(
    (r) => (r.ipOrigin && r.ipOrigin !== "unknown") || Boolean(r.rirCountry)
  );
  const showAi = rows.some((r) => Boolean(r.ai));
  const showMedia = rows.some((r) => Boolean(r.media));

  const headers = ["STATUS", "TARGET", "LATENCY", "EXIT IP", "COUNTRY", "ASN / ISP", "CATEGORY", "RISK"];
  if (showOrigin) headers.push("ORIGIN");
  if (showAi) headers.push("AI");
  if (showMedia) headers.push("MEDIA");
  headers.push("DETAIL");

  const data = rows.map((r) => {
    let detail;
    if (r.ok) {
      if (r.mode === "target") {
        detail = `connected ${r.target}`;
      } else if (r.mode === "ip") {
        detail = r.rdns ? `rDNS: ${r.rdns}` : r.provider || "ok";
      } else if (r.mode === "direct") {
        detail = `dns ${r.dnsMs ?? 0}ms`;
      } else {
        const parts = [`handshake ${r.handshakeMs ?? r.dnsMs ?? 0}ms`];
        if (r.app) parts.unshift(r.app);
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
      r.ip ? (maskIp ? maskIpAddress(r.ip) : r.ip) : "-",
      r.country || "-",
      [r.asn, r.isp].filter(Boolean).join(" ") || "-",
      r.label || "-",
      formatRiskLabel(r.risk)
    ];
    if (showOrigin) rowCells.push(formatOriginLabel(r));
    if (showAi) rowCells.push(formatAiCell(r.ai));
    if (showMedia) rowCells.push(formatAiCell(r.media));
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
    opts.subcommand !== "media" &&
    opts.subcommand !== "scan" &&
    opts.subcommand !== "me" &&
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

  // Standalone streaming / media unlock check (`proxy-check media ...`)
  if (
    opts.subcommand === "media" &&
    specs.length === 0 &&
    ips.length === 0 &&
    !opts.direct
  ) {
    const mediaResult = await checkMediaAccess({
      proxySpec: null,
      services: opts.media || DEFAULT_MEDIA_SERVICES,
      timeoutMs: opts.timeoutMs,
      concurrency: opts.concurrency
    });
    if (opts.jsonl) {
      for (const s of mediaResult.services) {
        console.log(JSON.stringify(s));
      }
    } else if (opts.json) {
      console.log(JSON.stringify(mediaResult, null, 2));
    } else {
      console.log(formatAiTable(mediaResult.services, { color: useColor }));
      console.log(
        `\nMedia Unlock Summary: ${mediaResult.passed}/${mediaResult.total} reachable${
          mediaResult.failedServices.length ? ` (blocked: ${mediaResult.failedServices.join(", ")})` : ""
        }`
      );
    }
    return mediaResult.ok ? 0 : 1;
  }

  // Local proxy port scan (`proxy-check scan`)
  if (opts.subcommand === "scan") {
    const defaultScanAi = opts.noAi
      ? []
      : opts.ai || (isLoopbackEndpoint(opts.endpoint) ? [] : [...DEFAULT_AI_SERVICES]);
    const scanResult = await scanLocalProxies({
      envProxy: opts.direct ? null : resolveEnvProxy(),
      checkOptions: {
        endpoint: opts.endpoint,
        provider: opts.provider,
        deep: true,
        aiServices: defaultScanAi,
        mediaServices: opts.media || [],
        probeUrls: opts.probeUrls,
        aiConcurrency: opts.concurrency,
        timeoutMs: opts.timeoutMs
      }
    });
    const combined = [scanResult.direct, ...scanResult.proxies].filter(Boolean);
    if (opts.jsonl) {
      for (const r of combined) console.log(JSON.stringify(r));
    } else if (opts.json) {
      console.log(JSON.stringify(scanResult, null, 2));
    } else if (scanResult.proxies.length === 0) {
      console.log(
        formatDetailCard(scanResult.direct, {
          color: useColor,
          share: opts.share,
          maskIp: opts.maskIp
        })
      );
      console.log("\nNo active local proxy ports detected (checked Clash, v2rayN, sing-box, Surge, etc.).");
    } else {
      console.log(formatTable(combined, { color: useColor, maskIp: opts.maskIp }));
      console.log(
        `\nScanned: ${scanResult.detectedPorts.length} local port(s) active, ${scanResult.proxies.filter((p) => p.ok).length}/${scanResult.proxies.length} proxy check(s) passed`
      );
    }
    return scanResult.direct?.ok || scanResult.proxies.some((p) => p.ok) ? 0 : 1;
  }

  const isSelfCheck =
    opts.subcommand === "me" ||
    (specs.length === 0 && ips.length === 0 && opts.subcommand !== "ai" && opts.subcommand !== "media");
  if (isSelfCheck) {
    opts.deep = true;
  }

  const selfAiServices = opts.noAi
    ? []
    : opts.ai || (isLoopbackEndpoint(opts.endpoint) ? [] : [...DEFAULT_AI_SERVICES]);

  const specRegistry = new WeakMap();
  const rawResults = [];
  let directResult = null;

  if (isSelfCheck) {
    const envProxy = opts.direct ? null : resolveEnvProxy();
    if (envProxy) {
      const envRes = await checkProxy(envProxy.spec, {
        endpoint: opts.endpoint,
        provider: opts.provider,
        deep: true,
        aiServices: selfAiServices,
        mediaServices: opts.media || [],
        probeUrls: opts.probeUrls,
        aiConcurrency: opts.concurrency,
        timeoutMs: opts.timeoutMs,
        retries: opts.retries
      });
      envRes.viaEnvProxy = envProxy.envVar;
      specRegistry.set(envRes, envProxy.spec);
      rawResults.push(envRes);
    } else {
      directResult = await checkDirect({
        endpoint: opts.endpoint,
        provider: opts.provider,
        deep: true,
        checkDualStack: !opts.endpoint,
        aiServices: selfAiServices,
        mediaServices: opts.media || [],
        probeUrls: opts.probeUrls,
        aiConcurrency: opts.concurrency,
        timeoutMs: opts.timeoutMs
      });
      rawResults.push(directResult);
    }
  } else if (opts.direct) {
    directResult = await checkDirect({
      endpoint: opts.endpoint,
      provider: opts.provider,
      deep: opts.deep,
      aiServices: opts.noAi ? [] : opts.ai || [],
      mediaServices: opts.media || [],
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
        aiServices: opts.noAi ? [] : opts.ai || [],
        mediaServices: opts.media || [],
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
  } else if (!filtersActive && results.length === 1 && (isSelfCheck || results[0].mode === "ip")) {
    console.log(
      formatDetailCard(results[0], {
        color: useColor,
        share: opts.share,
        maskIp: opts.maskIp
      })
    );
    if (opts.exportOk) {
      console.log(
        `\nExported ${exportedCount} healthy entries (${opts.exportFormat}) -> ${opts.exportOk}`
      );
    }
  } else {
    if (results.length > 0) {
      console.log(formatTable(results, { color: useColor, maskIp: opts.maskIp }));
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
