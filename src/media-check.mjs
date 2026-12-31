import { openDirectTcp, requestThroughSocket } from "./http-client.mjs";
import { connectViaProxy } from "./protocols.mjs";

export const MEDIA_SERVICES = {
  netflix: {
    key: "netflix",
    label: "Netflix",
    url: "https://www.netflix.com/title/70143836"
  },
  youtube: {
    key: "youtube",
    label: "YouTube",
    url: "https://www.youtube.com/premium"
  },
  disney: {
    key: "disney",
    label: "Disney+",
    url: "https://www.disneyplus.com/"
  },
  tiktok: {
    key: "tiktok",
    label: "TikTok",
    url: "https://www.tiktok.com/"
  },
  spotify: {
    key: "spotify",
    label: "Spotify",
    url: "https://www.spotify.com/"
  }
};

export const DEFAULT_MEDIA_SERVICES = ["netflix", "youtube", "disney", "tiktok", "spotify"];

/**
 * Parse a comma-separated media service list (or "default" / "all").
 * @param {string | boolean | undefined | null} raw
 * @returns {string[]}
 */
export function parseMediaServicesArg(raw) {
  if (
    raw === undefined ||
    raw === null ||
    raw === true ||
    raw === "" ||
    String(raw).trim().toLowerCase() === "default"
  ) {
    return [...DEFAULT_MEDIA_SERVICES];
  }
  const trimmed = String(raw).trim().toLowerCase();
  if (trimmed === "all") {
    return Object.keys(MEDIA_SERVICES);
  }
  const items = trimmed
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (items.length === 0) {
    return [...DEFAULT_MEDIA_SERVICES];
  }
  const deduped = [];
  for (const key of items) {
    if (!Object.prototype.hasOwnProperty.call(MEDIA_SERVICES, key)) {
      throw new Error(
        `Unknown media service "${key}" (supported: ${Object.keys(MEDIA_SERVICES).join(", ")}, or all)`
      );
    }
    if (!deduped.includes(key)) {
      deduped.push(key);
    }
  }
  return deduped;
}

const NON_COUNTRY_SEGMENTS = new Set([
  "en",
  "title",
  "watch",
  "login",
  "signup",
  "premium",
  "browse",
  "about",
  "home",
  "search",
  "account",
  "privacy",
  "legal",
  "terms",
  "support",
  "help",
  "intl"
]);

/**
 * Best-effort extraction of an ISO2 region code from streaming service headers or HTML body.
 * @param {string} serviceKey
 * @param {{ headers?: Record<string, string>, body?: string }} response
 * @returns {string | null}
 */
export function extractMediaRegion(serviceKey, { headers = {}, body = "" } = {}) {
  const normalizedHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    normalizedHeaders[k.toLowerCase()] = String(v);
  }
  const bodyStr = String(body || "");

  if (serviceKey === "netflix") {
    const locOrOrig = `${normalizedHeaders.location || ""} ${normalizedHeaders["x-originating-url"] || ""}`;
    const urlMatch = locOrOrig.match(/netflix\.com\/([a-z]{2})(?:-[a-z]+)?\/title/i);
    if (urlMatch) return urlMatch[1].toUpperCase();
    const reqCountry = bodyStr.match(/"requestCountry"\s*:\s*\{\s*"id"\s*:\s*"([A-Z]{2})"/);
    if (reqCountry) return reqCountry[1].toUpperCase();
    const countryMatch = bodyStr.match(/"country"\s*:\s*"([A-Z]{2})"/);
    if (countryMatch) return countryMatch[1].toUpperCase();
    return null;
  }

  if (serviceKey === "youtube") {
    const gl = bodyStr.match(/"GL"\s*:\s*"([A-Z]{2})"/);
    if (gl) return gl[1].toUpperCase();
    const cc = bodyStr.match(/"countryCode"\s*:\s*"([A-Z]{2})"/);
    if (cc) return cc[1].toUpperCase();
    return null;
  }

  if (serviceKey === "tiktok") {
    const reg = bodyStr.match(/"region"\s*:\s*"([A-Z]{2})"/);
    if (reg) return reg[1].toUpperCase();
    return null;
  }

  if (serviceKey === "disney" || serviceKey === "spotify") {
    const loc = normalizedHeaders.location || "";
    const m = loc.match(/^https?:\/\/[^/]+\/([a-z]{2})(?:-[a-z]{2})?(?:\/|$|\?)/i);
    if (m && !NON_COUNTRY_SEGMENTS.has(m[1].toLowerCase())) {
      return m[1].toUpperCase();
    }
    return null;
  }

  return null;
}

/**
 * Evaluate an HTTP response for streaming / media platform unlock status.
 */
export function evaluateMediaResponse(serviceKey, { statusCode, headers = {}, body = "" }) {
  const normalizedHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    normalizedHeaders[k.toLowerCase()] = String(v);
  }
  const bodyStr = String(body || "");
  const lowerBody = bodyStr.toLowerCase();
  const region = extractMediaRegion(serviceKey, { headers: normalizedHeaders, body: bodyStr });

  if (
    (normalizedHeaders["cf-mitigated"] || "").toLowerCase().includes("challenge") ||
    (statusCode === 403 &&
      /just a moment|cf-browser-verification|challenge-platform/i.test(bodyStr))
  ) {
    return {
      ok: false,
      status: "cf_challenge",
      region,
      detail: "Cloudflare challenge (403)"
    };
  }

  if (statusCode === 429) {
    return {
      ok: false,
      status: "rate_limited",
      region,
      detail: "Rate limited (429)"
    };
  }

  if (serviceKey === "netflix") {
    if (statusCode === 200 || statusCode === 301 || statusCode === 302) {
      return { ok: true, status: "ok", region, detail: "Full Unlock" };
    }
    if (statusCode === 404) {
      return { ok: true, status: "originals_only", region, detail: "Originals Only (404)" };
    }
    if (statusCode === 403) {
      return { ok: false, status: "geo_blocked", region, detail: "Blocked (403)" };
    }
  } else if (serviceKey === "youtube") {
    const geoBlocked =
      lowerBody.includes("not available in your country") ||
      lowerBody.includes("youtube premium is not available");
    if ((statusCode === 200 || statusCode === 301 || statusCode === 302) && !geoBlocked) {
      return { ok: true, status: "ok", region, detail: `Reachable (${statusCode})` };
    }
    if (geoBlocked || statusCode === 403 || statusCode === 451) {
      return { ok: false, status: "geo_blocked", region, detail: "Geo-blocked" };
    }
  } else {
    const geoBlocked =
      lowerBody.includes("not available in your country") ||
      lowerBody.includes("unavailable in your region") ||
      lowerBody.includes("not available in your region");
    if (
      [200, 301, 302, 307, 308].includes(statusCode) &&
      !geoBlocked
    ) {
      return { ok: true, status: "ok", region, detail: `Reachable (${statusCode})` };
    }
    if (statusCode === 403 || statusCode === 451 || geoBlocked) {
      return { ok: false, status: "geo_blocked", region, detail: `Geo-blocked (${statusCode})` };
    }
  }

  return {
    ok: false,
    status: "unexpected",
    region,
    detail: `Unexpected HTTP ${statusCode}`
  };
}

/**
 * Probe a single streaming/media service directly or via proxy.
 */
export async function checkMediaService({
  service,
  url = null,
  label = null,
  proxySpec = null,
  timeoutMs = 8000,
  serviceOverrides = null,
  tlsOptions = null
}) {
  const def = MEDIA_SERVICES[service];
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
      detail: `No URL specified for media service "${service}"`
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
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
      },
      tlsOptions: tlsOptions || undefined
    });

    const evalResult = evaluateMediaResponse(service, resp);
    return {
      service,
      label: resolvedLabel,
      url: urlObj.href,
      ok: evalResult.ok,
      status: evalResult.status,
      httpStatus: resp.statusCode,
      latencyMs: Date.now() - startedAt,
      region: evalResult.region || null,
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
 * Probe multiple streaming/media services concurrently (direct or via proxy).
 */
export async function checkMediaAccess({
  proxySpec = null,
  services = DEFAULT_MEDIA_SERVICES,
  timeoutMs = 8000,
  concurrency = 5,
  serviceOverrides = null,
  tlsOptions = null
} = {}) {
  const list = services || [];
  if (list.length === 0) {
    return {
      ok: true,
      passed: 0,
      total: 0,
      failedServices: [],
      services: []
    };
  }

  const results = new Array(list.length);
  let nextIdx = 0;
  const workerCount = Math.max(1, Math.min(concurrency, list.length));

  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (nextIdx < list.length) {
        const idx = nextIdx;
        nextIdx += 1;
        results[idx] = await checkMediaService({
          service: list[idx],
          proxySpec,
          timeoutMs,
          serviceOverrides,
          tlsOptions
        });
      }
    })
  );

  const passed = results.filter((r) => r.ok).length;
  const failedServices = results.filter((r) => !r.ok).map((r) => r.service);

  return {
    ok: passed === results.length,
    passed,
    total: results.length,
    failedServices,
    services: results
  };
}
