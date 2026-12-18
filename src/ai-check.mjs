import { openDirectTcp, requestThroughSocket } from "./http-client.mjs";
import { connectViaProxy } from "./protocols.mjs";

export const AI_SERVICES = {
  openai: {
    key: "openai",
    label: "OpenAI",
    url: "https://api.openai.com/v1/models"
  },
  claude: {
    key: "claude",
    label: "Claude",
    url: "https://api.anthropic.com/v1/models"
  },
  gemini: {
    key: "gemini",
    label: "Gemini",
    url: "https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyInvalidTestKey00000000000000000"
  },
  grok: {
    key: "grok",
    label: "Grok/xAI",
    url: "https://api.x.ai/v1/models"
  },
  cursor: {
    key: "cursor",
    label: "Cursor",
    url: "https://api2.cursor.sh/"
  },
  deepseek: {
    key: "deepseek",
    label: "DeepSeek",
    url: "https://api.deepseek.com/models"
  },
  perplexity: {
    key: "perplexity",
    label: "Perplexity",
    url: "https://www.perplexity.ai/"
  },
  github: {
    key: "github",
    label: "GitHub",
    url: "https://api.github.com/zen"
  },
  huggingface: {
    key: "huggingface",
    label: "HuggingFace",
    url: "https://huggingface.co/api/whoami-v2"
  },
  chatgpt: {
    key: "chatgpt",
    label: "ChatGPT Web",
    url: "https://chatgpt.com/"
  }
};

export const DEFAULT_AI_SERVICES = ["openai", "claude", "gemini", "grok", "cursor"];

/**
 * Parse a comma-separated AI service list (or "default" / "all").
 * @param {string | boolean | undefined | null} raw
 * @returns {string[]}
 */
export function parseAiServicesArg(raw) {
  if (raw === undefined || raw === null || raw === true || raw === "" || String(raw).trim().toLowerCase() === "default") {
    return [...DEFAULT_AI_SERVICES];
  }
  const trimmed = String(raw).trim().toLowerCase();
  if (trimmed === "all") {
    return Object.keys(AI_SERVICES);
  }
  const items = trimmed
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (items.length === 0) {
    return [...DEFAULT_AI_SERVICES];
  }
  const deduped = [];
  for (const key of items) {
    if (!Object.prototype.hasOwnProperty.call(AI_SERVICES, key)) {
      throw new Error(
        `Unknown AI service "${key}" (supported: ${Object.keys(AI_SERVICES).join(", ")}, or all)`
      );
    }
    if (!deduped.includes(key)) {
      deduped.push(key);
    }
  }
  return deduped;
}

/**
 * Evaluate an HTTP response against expected AI platform reachability / geo-block / CF challenge signatures.
 * @param {string} serviceKey
 * @param {{ statusCode: number, headers?: Record<string, string>, body?: string }} response
 * @returns {{ ok: boolean, status: string, detail: string }}
 */
export function evaluateAiResponse(serviceKey, { statusCode, headers = {}, body = "" }) {
  const normalizedHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    normalizedHeaders[k.toLowerCase()] = String(v);
  }
  const bodyStr = String(body || "");
  const lowerBody = bodyStr.toLowerCase();

  if (
    (normalizedHeaders["cf-mitigated"] || "").toLowerCase().includes("challenge") ||
    (statusCode === 403 &&
      /just a moment|cf-browser-verification|challenge-platform/i.test(bodyStr))
  ) {
    return {
      ok: false,
      status: "cf_challenge",
      detail: "Cloudflare challenge (403)"
    };
  }

  if (statusCode === 429) {
    return {
      ok: false,
      status: "rate_limited",
      detail: "Rate limited (429)"
    };
  }

  const hasGeoKeywords =
    /unsupported_country|territory|not available in your country|location is not supported|country_code|geo|region is not supported/i.test(
      bodyStr
    );

  if (serviceKey === "openai") {
    if (
      statusCode === 200 ||
      (statusCode === 401 &&
        (lowerBody.includes("invalid_request_error") ||
          lowerBody.includes("bearer") ||
          lowerBody.includes("auth") ||
          lowerBody.includes("api key") ||
          lowerBody === ""))
    ) {
      return { ok: true, status: "ok", detail: `Reachable (${statusCode})` };
    }
    if (statusCode === 403) {
      return hasGeoKeywords
        ? { ok: false, status: "geo_blocked", detail: "Geo-blocked (403)" }
        : { ok: false, status: "blocked", detail: "Blocked (403)" };
    }
  } else if (serviceKey === "claude") {
    if (
      statusCode === 200 ||
      (statusCode === 401 &&
        (lowerBody.includes("authentication_error") ||
          lowerBody.includes("x-api-key") ||
          lowerBody.includes("auth") ||
          lowerBody === ""))
    ) {
      return { ok: true, status: "ok", detail: `Reachable (${statusCode})` };
    }
    if (statusCode === 403) {
      return hasGeoKeywords || lowerBody.includes("unavailable") || lowerBody.includes("not available")
        ? { ok: false, status: "geo_blocked", detail: "Geo-blocked (403)" }
        : { ok: false, status: "blocked", detail: "Blocked (403)" };
    }
  } else if (serviceKey === "gemini") {
    if (
      statusCode === 200 ||
      (statusCode === 400 &&
        (lowerBody.includes("api_key_invalid") || lowerBody.includes("api key not valid")))
    ) {
      return { ok: true, status: "ok", detail: `Reachable (${statusCode})` };
    }
    if (
      (statusCode === 400 || statusCode === 403) &&
      (hasGeoKeywords || lowerBody.includes("failed_precondition"))
    ) {
      return { ok: false, status: "geo_blocked", detail: `Geo-blocked (${statusCode})` };
    }
    if (statusCode === 403) {
      return { ok: false, status: "blocked", detail: "Blocked (403)" };
    }
  } else if (serviceKey === "grok" || serviceKey === "deepseek" || serviceKey === "huggingface") {
    if (statusCode === 200 || statusCode === 401) {
      return { ok: true, status: "ok", detail: `Reachable (${statusCode})` };
    }
    if (statusCode === 403) {
      return hasGeoKeywords
        ? { ok: false, status: "geo_blocked", detail: "Geo-blocked (403)" }
        : { ok: false, status: "blocked", detail: "Blocked (403)" };
    }
  } else if (serviceKey === "cursor") {
    if (statusCode === 200 || statusCode === 401 || statusCode === 404) {
      return { ok: true, status: "ok", detail: `Reachable (${statusCode})` };
    }
    if (statusCode === 403) {
      return { ok: false, status: "blocked", detail: "Blocked (403)" };
    }
  } else if (serviceKey === "perplexity") {
    if ([200, 301, 302, 307, 308].includes(statusCode)) {
      return { ok: true, status: "ok", detail: `Reachable (${statusCode})` };
    }
    if (statusCode === 403) {
      return { ok: false, status: "blocked", detail: "Blocked (403)" };
    }
  } else if (serviceKey === "chatgpt") {
    if ([200, 301, 302, 307, 308].includes(statusCode)) {
      return { ok: true, status: "ok", detail: `Reachable (${statusCode})` };
    }
    if (statusCode === 403) {
      return hasGeoKeywords
        ? { ok: false, status: "geo_blocked", detail: "Geo-blocked (403)" }
        : { ok: false, status: "blocked", detail: "Blocked (403)" };
    }
  } else if (serviceKey === "github") {
    if (statusCode === 200) {
      return { ok: true, status: "ok", detail: "Reachable (200)" };
    }
    if (statusCode === 403) {
      if (normalizedHeaders["x-ratelimit-remaining"] === "0") {
        return { ok: false, status: "rate_limited", detail: "GitHub rate limited (403)" };
      }
      return { ok: false, status: "blocked", detail: "Blocked (403)" };
    }
  } else {
    // Custom URL probe
    if ((statusCode >= 200 && statusCode < 400) || statusCode === 401) {
      return { ok: true, status: "ok", detail: `Reachable (${statusCode})` };
    }
    if (statusCode === 403) {
      return hasGeoKeywords
        ? { ok: false, status: "geo_blocked", detail: "Geo-blocked (403)" }
        : { ok: false, status: "blocked", detail: "Blocked (403)" };
    }
    if (statusCode >= 500) {
      return { ok: false, status: "error", detail: `HTTP ${statusCode}` };
    }
  }

  return {
    ok: false,
    status: "unexpected",
    detail: `Unexpected HTTP ${statusCode}`
  };
}

/**
 * Probe a single AI service or custom URL directly or via proxy.
 */
export async function checkAiService({
  service = "custom",
  url = null,
  label = null,
  proxySpec = null,
  timeoutMs = 8000,
  serviceOverrides = null,
  tlsOptions = null
}) {
  const def = AI_SERVICES[service];
  const resolvedUrl = serviceOverrides?.[service] || url || def?.url;
  const resolvedLabel = label || def?.label || resolvedUrl;
  const startedAt = Date.now();

  if (!resolvedUrl) {
    return {
      service,
      label: resolvedLabel,
      url: null,
      ok: false,
      status: "error",
      httpStatus: null,
      latencyMs: 0,
      detail: `No URL specified for service "${service}"`
    };
  }

  let urlObj;
  try {
    urlObj = new URL(resolvedUrl);
    if (urlObj.protocol !== "https:" && urlObj.protocol !== "http:") {
      throw new Error(`Unsupported scheme "${urlObj.protocol}"`);
    }
  } catch (err) {
    return {
      service,
      label: resolvedLabel,
      url: resolvedUrl,
      ok: false,
      status: "error",
      httpStatus: null,
      latencyMs: Date.now() - startedAt,
      detail: err.message
    };
  }

  const targetPort = urlObj.port
    ? Number(urlObj.port)
    : urlObj.protocol === "https:"
      ? 443
      : 80;

  try {
    let socket;
    if (proxySpec) {
      const conn = await connectViaProxy(
        proxySpec,
        urlObj.hostname,
        targetPort,
        timeoutMs,
        { tlsOptions }
      );
      socket = conn.socket;
    } else {
      socket = await openDirectTcp(urlObj.hostname, targetPort, timeoutMs);
    }

    const remaining = Math.max(500, timeoutMs - (Date.now() - startedAt));
    const resp = await requestThroughSocket(socket, urlObj, remaining, {
      headers: {
        "User-Agent": "Mozilla/5.0 (compatible; proxy-check-cli/0.4.0)"
      },
      tlsOptions: tlsOptions || undefined
    });

    const evalResult = evaluateAiResponse(service, resp);
    return {
      service,
      label: resolvedLabel,
      url: urlObj.href,
      ok: evalResult.ok,
      status: evalResult.status,
      httpStatus: resp.statusCode,
      latencyMs: Date.now() - startedAt,
      detail: evalResult.detail
    };
  } catch (err) {
    return {
      service,
      label: resolvedLabel,
      url: urlObj.href,
      ok: false,
      status: "error",
      httpStatus: null,
      latencyMs: Date.now() - startedAt,
      detail: err.message
    };
  }
}

/**
 * Probe multiple AI services and/or custom probe URLs concurrently (direct or via proxy).
 */
export async function checkAiAccess({
  proxySpec = null,
  services = DEFAULT_AI_SERVICES,
  probeUrls = [],
  timeoutMs = 8000,
  concurrency = 5,
  serviceOverrides = null,
  tlsOptions = null
} = {}) {
  const tasks = [];
  for (const service of services || []) {
    tasks.push({ service });
  }
  for (const customUrl of probeUrls || []) {
    let label = customUrl;
    try {
      label = new URL(customUrl).hostname;
    } catch {
      // Keep raw string as label; checkAiService will report invalid URL error cleanly.
    }
    tasks.push({ service: "custom", url: customUrl, label });
  }

  if (tasks.length === 0) {
    return {
      ok: true,
      passed: 0,
      total: 0,
      failedServices: [],
      services: []
    };
  }

  const results = new Array(tasks.length);
  let nextIdx = 0;
  const workerCount = Math.max(1, Math.min(concurrency, tasks.length));

  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (nextIdx < tasks.length) {
        const idx = nextIdx;
        nextIdx += 1;
        const item = tasks[idx];
        results[idx] = await checkAiService({
          ...item,
          proxySpec,
          timeoutMs,
          serviceOverrides,
          tlsOptions
        });
      }
    })
  );

  const passed = results.filter((r) => r.ok).length;
  const failedServices = results
    .filter((r) => !r.ok)
    .map((r) => (r.service === "custom" ? r.label : r.service));

  return {
    ok: passed === results.length,
    passed,
    total: results.length,
    failedServices,
    services: results
  };
}
