import { createRequire } from "node:module";
import { AI_SERVICES, checkAiAccess, DEFAULT_AI_SERVICES, parseAiServicesArg } from "./ai-check.mjs";
import {
  computeLatencyStats,
  filterCheckResults,
  sortCheckResults
} from "./filter.mjs";
import { checkIp, SUPPORTED_PROVIDERS } from "./ip-intel.mjs";
import { parseProxySpec } from "./parser.mjs";
import { checkDirect, checkProxy } from "./probe.mjs";
import { scanLocalProxies } from "./scanner.mjs";

const require = createRequire(import.meta.url);
const pkg = require("../package.json");

const SUPPORTED_PROTOCOL_VERSIONS = ["2025-03-26", "2024-11-05"];

function negotiateProtocolVersion(params) {
  const requested = params?.protocolVersion;
  if (typeof requested === "string" && SUPPORTED_PROTOCOL_VERSIONS.includes(requested)) {
    return requested;
  }
  return SUPPORTED_PROTOCOL_VERSIONS[0];
}

export const MCP_TOOLS = [
  {
    name: "check_ip",
    description:
      "Inspect one or more IPv4/IPv6 addresses — or omit 'ips' to inspect the current machine's public IP — for residential / home broadband (家宽), mobile, datacenter, native vs broadcast origin, rDNS, ASN/ISP, and fraud risk score.",
    annotations: {
      title: "Check IP Residential & Risk Intelligence",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      properties: {
        ips: {
          type: "array",
          items: { type: "string" },
          description:
            "Optional list of IPv4 or IPv6 addresses to inspect. Omit or pass empty array to check the current machine's public IP."
        },
        provider: {
          type: "string",
          enum: SUPPORTED_PROVIDERS,
          description: "IP intelligence provider (default: anbolink, unified AnboVPN Ipregistry source)."
        },
        deep: {
          type: "boolean",
          description: "Whether to run rDNS + RIR native-origin checks (default: true)."
        },
        timeoutMs: {
          type: "integer",
          minimum: 100,
          description: "Request timeout in milliseconds (default: 8000)."
        }
      }
    }
  },
  {
    name: "check_proxy",
    description:
      "Test one or more proxies (SOCKS5, SOCKS4, SOCKS4a, HTTP, HTTPS) for connectivity, handshake/total latency, residential/home broadband classification, native IP check, risk score, IP rotation, and AI platform reachability. Passwords are always masked as ***.",
    annotations: {
      title: "Test Proxy Connectivity, IP Grade & AI Unlocks",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      properties: {
        proxies: {
          type: "array",
          items: { type: "string" },
          minItems: 1,
          description: "Proxy specs (URL or host:port[:user:pass] or user:pass@host:port)."
        },
        defaultProtocol: {
          type: "string",
          enum: ["socks5", "socks4", "socks4a", "http", "https"],
          description: "Default protocol for bare host:port specs (default: socks5)."
        },
        provider: {
          type: "string",
          enum: SUPPORTED_PROVIDERS,
          description: "IP intelligence provider (default: anbolink, unified AnboVPN Ipregistry source)."
        },
        deep: {
          type: "boolean",
          description: "Run rDNS + RIR native-origin checks on exit IP (default: false)."
        },
        checkRotation: {
          type: "boolean",
          description: "Probe twice to detect static vs rotating exit IP (default: false)."
        },
        aiServices: {
          type: "array",
          items: { type: "string" },
          description: `Optional AI services to test through the proxy (supported: ${Object.keys(AI_SERVICES).join(", ")}, or ["all"]).`
        },
        probeUrls: {
          type: "array",
          items: { type: "string" },
          description: "Optional custom HTTP/HTTPS URLs to verify reachability through the proxy."
        },
        timeoutMs: {
          type: "integer",
          minimum: 100,
          description: "Per-proxy timeout in ms (default: 8000)."
        },
        retries: {
          type: "integer",
          minimum: 0,
          maximum: 3,
          description: "Retry failed proxies 0..3 times (default: 0)."
        },
        concurrency: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          description: "Max concurrent checks (default: 5)."
        }
      },
      required: ["proxies"]
    }
  },
  {
    name: "check_ai_access",
    description:
      "Check direct or proxied reachability and unlock status for mainstream overseas AI platforms (OpenAI, Claude, Gemini, Grok/xAI, Meta Muse, Cursor, GitHub Copilot, Windsurf, Mistral, OpenRouter, Groq, Cohere, DeepSeek, Perplexity, GitHub, HuggingFace, ChatGPT Web, Grok Web, Muse Web) and custom URLs, detecting geo-blocks and Cloudflare challenges.",
    annotations: {
      title: "Check Overseas AI Platform Unlock Status",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      properties: {
        proxy: {
          type: "string",
          description: "Optional proxy spec. Omit to test direct connectivity."
        },
        defaultProtocol: {
          type: "string",
          enum: ["socks5", "socks4", "socks4a", "http", "https"],
          description: "Default protocol if proxy omits scheme (default: socks5)."
        },
        services: {
          type: "array",
          items: { type: "string" },
          description: `AI services to test (default: ${DEFAULT_AI_SERVICES.join(", ")}; supports "all" or any of ${Object.keys(AI_SERVICES).join(", ")}).`
        },
        probeUrls: {
          type: "array",
          items: { type: "string" },
          description: "Optional custom HTTP/HTTPS URLs to test."
        },
        timeoutMs: {
          type: "integer",
          minimum: 100,
          description: "Timeout per service in ms (default: 8000)."
        }
      }
    }
  },
  {
    name: "filter_proxies",
    description:
      "Batch-check and filter proxies by residential/home broadband (家宽), native IP, low risk/cleanliness, country codes, max latency, and required AI service reachability, returning ranked results (passwords masked as ***).",
    annotations: {
      title: "Batch Check & Filter Proxies by Criteria",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      properties: {
        proxies: {
          type: "array",
          items: { type: "string" },
          minItems: 1,
          description: "Proxy specs to test and filter."
        },
        defaultProtocol: {
          type: "string",
          enum: ["socks5", "socks4", "socks4a", "http", "https"],
          description: "Default protocol for bare host:port specs (default: socks5)."
        },
        onlyResidential: {
          type: "boolean",
          description: "Keep only residential or mobile proxies."
        },
        onlyHomeBroadband: {
          type: "boolean",
          description: "Keep only residential home broadband (家宽) proxies."
        },
        onlyNative: {
          type: "boolean",
          description: "Keep only native-origin IPs (RIR country matches geo country)."
        },
        cleanOnly: {
          type: "boolean",
          description: "Keep only low-risk clean proxies (risk score <= 30, non-proxy/VPN/Tor/abuser)."
        },
        maxRisk: {
          type: "integer",
          minimum: 0,
          maximum: 100,
          description: "Maximum allowed risk score (0..100)."
        },
        countries: {
          type: "array",
          items: { type: "string" },
          description: "Allowed 2-letter ISO country codes (e.g. [\"US\", \"JP\"])."
        },
        maxLatencyMs: {
          type: "integer",
          minimum: 1,
          description: "Maximum allowed total latency in milliseconds."
        },
        requireAi: {
          type: "array",
          items: { type: "string" },
          description: "AI services that must all pass through the proxy."
        },
        sortBy: {
          type: "string",
          enum: ["latency", "risk", "status"],
          description: "Sort order for matched results (default: latency)."
        },
        timeoutMs: {
          type: "integer",
          minimum: 100,
          description: "Per-proxy timeout in ms (default: 8000)."
        },
        concurrency: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          description: "Max concurrent checks (default: 5)."
        }
      },
      required: ["proxies"]
    }
  },
  {
    name: "scan_local_proxies",
    description:
      "Scan common local proxy ports (Clash, Mihomo, v2rayN, sing-box, Surge, ShadowsocksX-NG) and compare their egress IPs, residential/native grades, and AI/media unlocks against the direct baseline.",
    annotations: {
      title: "Scan Local Proxy Client Ports vs Direct IP",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    inputSchema: {
      type: "object",
      properties: {
        aiServices: {
          type: "array",
          items: { type: "string" },
          description: `Optional AI services to test (supported: ${Object.keys(AI_SERVICES).join(", ")}, or ["all"]).`
        },
        mediaServices: {
          type: "array",
          items: { type: "string" },
          description: "Optional streaming media services to test (netflix, youtube, disney, tiktok, spotify, or [\"all\"])."
        },
        timeoutMs: {
          type: "integer",
          minimum: 100,
          description: "Per-check timeout in ms (default: 8000)."
        }
      }
    }
  }
];

async function mapWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let nextIndex = 0;
  const count = Math.max(1, Math.min(limit, items.length));

  await Promise.all(
    Array.from({ length: count }, async () => {
      while (nextIndex < items.length) {
        const idx = nextIndex;
        nextIndex += 1;
        results[idx] = await worker(items[idx], idx);
      }
    })
  );

  return results;
}

function normalizeAiServicesInput(services) {
  if (!services || (Array.isArray(services) && services.length === 0)) {
    return [];
  }
  if (Array.isArray(services)) {
    return parseAiServicesArg(services.join(","));
  }
  return parseAiServicesArg(services);
}

/**
 * Create a JSON-RPC 2.0 message handler for the built-in MCP server.
 */
export function createMcpHandler({ toolDeps = {} } = {}) {
  const deps = {
    checkDirect: toolDeps.checkDirect || checkDirect,
    checkIp: toolDeps.checkIp || checkIp,
    checkProxy: toolDeps.checkProxy || checkProxy,
    checkAiAccess: toolDeps.checkAiAccess || checkAiAccess,
    scanLocalProxies: toolDeps.scanLocalProxies || scanLocalProxies
  };

  async function callTool(name, args = {}) {
    if (name === "check_ip") {
      if (args.ips !== undefined && !Array.isArray(args.ips)) {
        throw new Error("Parameter 'ips' must be an array of IP addresses when provided");
      }
      if (!args.ips || args.ips.length === 0) {
        const res = await deps.checkDirect({
          provider: args.provider || "anbolink",
          deep: args.deep !== false,
          timeoutMs: args.timeoutMs ?? 8000
        });
        return {
          summary: { total: 1, passed: res.ok ? 1 : 0, failed: res.ok ? 0 : 1 },
          results: [res]
        };
      }
      const results = await mapWithConcurrency(args.ips, 5, (ip) =>
        deps.checkIp(ip, {
          provider: args.provider || "anbolink",
          deep: args.deep !== false,
          timeoutMs: args.timeoutMs ?? 8000
        })
      );
      const passed = results.filter((r) => r.ok).length;
      return {
        summary: { total: results.length, passed, failed: results.length - passed },
        results
      };
    }

    if (name === "check_proxy") {
      if (!Array.isArray(args.proxies) || args.proxies.length === 0) {
        throw new Error("Parameter 'proxies' must be a non-empty array of proxy specs");
      }
      const defaultProtocol = args.defaultProtocol || "socks5";
      const specs = args.proxies.map((raw) => parseProxySpec(raw, defaultProtocol));
      const aiServices = normalizeAiServicesInput(args.aiServices);
      const concurrency = Math.max(1, Math.min(50, Number(args.concurrency ?? 5) || 5));

      const results = await mapWithConcurrency(specs, concurrency, (spec) =>
        deps.checkProxy(spec, {
          provider: args.provider || "anbolink",
          deep: Boolean(args.deep),
          checkRotation: Boolean(args.checkRotation),
          aiServices,
          probeUrls: Array.isArray(args.probeUrls) ? args.probeUrls : [],
          timeoutMs: args.timeoutMs ?? 8000,
          retries: args.retries ?? 0
        })
      );
      const passed = results.filter((r) => r.ok).length;
      const latency = computeLatencyStats(results);
      return {
        summary: {
          total: results.length,
          passed,
          failed: results.length - passed,
          ...(latency ? { latency } : {})
        },
        results
      };
    }

    if (name === "check_ai_access") {
      const proxySpec = args.proxy
        ? parseProxySpec(args.proxy, args.defaultProtocol || "socks5")
        : null;
      const services =
        args.services && args.services.length > 0
          ? normalizeAiServicesInput(args.services)
          : [...DEFAULT_AI_SERVICES];
      return deps.checkAiAccess({
        proxySpec,
        services,
        probeUrls: Array.isArray(args.probeUrls) ? args.probeUrls : [],
        timeoutMs: args.timeoutMs ?? 8000
      });
    }

    if (name === "filter_proxies") {
      if (!Array.isArray(args.proxies) || args.proxies.length === 0) {
        throw new Error("Parameter 'proxies' must be a non-empty array of proxy specs");
      }
      const defaultProtocol = args.defaultProtocol || "socks5";
      const specs = args.proxies.map((raw) => parseProxySpec(raw, defaultProtocol));
      const requireAi = normalizeAiServicesInput(args.requireAi);
      const concurrency = Math.max(1, Math.min(50, Number(args.concurrency ?? 5) || 5));
      const deep = Boolean(args.onlyNative);

      const rawResults = await mapWithConcurrency(specs, concurrency, (spec) =>
        deps.checkProxy(spec, {
          provider: "anbolink",
          deep,
          aiServices: requireAi,
          timeoutMs: args.timeoutMs ?? 8000
        })
      );

      const filters = {
        onlyResidential: Boolean(args.onlyResidential),
        onlyHomeBroadband: Boolean(args.onlyHomeBroadband),
        onlyNative: Boolean(args.onlyNative),
        cleanOnly: Boolean(args.cleanOnly),
        maxRisk: args.maxRisk ?? null,
        countries: Array.isArray(args.countries) ? args.countries : [],
        maxLatency: args.maxLatencyMs ?? null,
        requireAi
      };

      const filtered = filterCheckResults(rawResults, filters);
      const sorted = sortCheckResults(filtered.results, args.sortBy || "latency");
      const latency = computeLatencyStats(sorted);

      return {
        summary: {
          totalChecked: rawResults.length,
          matched: filtered.matchedCount,
          filteredOut: filtered.filteredOutCount,
          ...(latency ? { latency } : {})
        },
        results: sorted
      };
    }

    if (name === "scan_local_proxies") {
      const aiServices = normalizeAiServicesInput(args.aiServices);
      const mediaServices = Array.isArray(args.mediaServices)
        ? args.mediaServices
        : typeof args.mediaServices === "string" && args.mediaServices.trim()
          ? args.mediaServices.split(",").map((s) => s.trim()).filter(Boolean)
          : [];
      return deps.scanLocalProxies({
        checkOptions: {
          provider: "anbolink",
          deep: true,
          aiServices,
          mediaServices,
          timeoutMs: args.timeoutMs ?? 8000
        }
      });
    }

    throw new Error(`Unknown tool "${name}"`);
  }

  return async function handleMessage(msg) {
    if (!msg || typeof msg !== "object") {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request" }
      };
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
    const method = msg.method;

    if (method === "notifications/initialized" || !hasId) {
      return null;
    }

    try {
      if (method === "initialize") {
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            protocolVersion: negotiateProtocolVersion(msg.params),
            capabilities: { tools: {} },
            serverInfo: {
              name: "proxy-check-cli",
              version: pkg.version
            },
            instructions:
              "Use these local tools to inspect IP residential/home-broadband purity and fraud risk, test SOCKS5/SOCKS4/HTTP/HTTPS proxies (passwords are always redacted), check overseas AI platform unlock status, batch-filter proxies, and scan local proxy client ports."
          }
        };
      }

      if (method === "ping") {
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: {}
        };
      }

      if (method === "tools/list") {
        return {
          jsonrpc: "2.0",
          id: msg.id,
          result: { tools: MCP_TOOLS }
        };
      }

      if (method === "tools/call") {
        const toolName = msg.params?.name;
        const toolArgs = msg.params?.arguments || {};
        try {
          const payload = await callTool(toolName, toolArgs);
          return {
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
              isError: false
            }
          };
        } catch (err) {
          return {
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              content: [{ type: "text", text: `Error: ${err.message}` }],
              isError: true
            }
          };
        }
      }

      return {
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32601, message: `Method not found: ${method}` }
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id: msg.id,
        error: { code: -32603, message: err.message }
      };
    }
  };
}

/**
 * Start a zero-dependency newline-delimited JSON-RPC 2.0 MCP server over stdio.
 */
export function startMcpServer(input = process.stdin, output = process.stdout, options = {}) {
  const handleMessage = createMcpHandler(options);
  let buffer = "";
  let pending = Promise.resolve();

  const processLine = (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    pending = pending.then(async () => {
      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch {
        output.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" }
          })}\n`
        );
        return;
      }

      const response = await handleMessage(msg);
      if (response !== null) {
        output.write(`${JSON.stringify(response)}\n`);
      }
    });
  };

  return new Promise((resolve) => {
    input.setEncoding("utf8");
    input.on("data", (chunk) => {
      buffer += chunk;
      let nlIdx;
      while ((nlIdx = buffer.indexOf("\n")) !== -1) {
        const line = buffer.slice(0, nlIdx);
        buffer = buffer.slice(nlIdx + 1);
        processLine(line);
      }
    });

    input.on("end", async () => {
      if (buffer.trim()) {
        processLine(buffer);
        buffer = "";
      }
      await pending;
      resolve(0);
    });
  });
}
