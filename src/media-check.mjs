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

  if (serviceKey === "netflix") {
    if (statusCode === 200 || statusCode === 301 || statusCode === 302) {
      return { ok: true, status: "ok", detail: "Full Unlock" };
    }
    if (statusCode === 404) {
      return { ok: true, status: "originals_only", detail: "Originals Only (404)" };
    }
    if (statusCode === 403) {
      return { ok: false, status: "geo_blocked", detail: "Blocked (403)" };
    }
  } else if (serviceKey === "youtube") {
    const geoBlocked =
      lowerBody.includes("not available in your country") ||
      lowerBody.includes("youtube premium is not available");
    if ((statusCode === 200 || statusCode === 301 || statusCode === 302) && !geoBlocked) {
      return { ok: true, status: "ok", detail: `Reachable (${statusCode})` };
    }
    if (geoBlocked || statusCode === 403 || statusCode === 451) {
      return { ok: false, status: "geo_blocked", detail: "Geo-blocked" };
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
      return { ok: true, status: "ok", detail: `Reachable (${statusCode})` };
    }
    if (statusCode === 403 || statusCode === 451 || geoBlocked) {
      return { ok: false, status: "geo_blocked", detail: `Geo-blocked (${statusCode})` };
    }
  }

  return {
    ok: false,
    status: "unexpected",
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
        "User-Agent": "Mozilla/5.0 (compatible; proxy-check-cli/0.4.1)"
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
