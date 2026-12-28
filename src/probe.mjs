import dns from "node:dns/promises";
import net from "node:net";
import { checkAiAccess } from "./ai-check.mjs";
import { openDirectTcp, requestThroughSocket } from "./http-client.mjs";
import {
  checkIp,
  classifyIpProfile,
  classifyIpType,
  computeIpGrade,
  DEFAULT_ENDPOINT,
  DEFAULT_RIR_ENDPOINT_BASE,
  extractGeoSummary,
  extractIpIntel,
  lookupRdns,
  lookupRirCountry,
  resolveProviderEndpoints
} from "./ip-intel.mjs";
import { checkMediaAccess } from "./media-check.mjs";
import { maskProxy } from "./parser.mjs";
import { connectViaProxy } from "./protocols.mjs";

export { DEFAULT_ENDPOINT, classifyIpType, extractGeoSummary, requestThroughSocket };

/**
 * Parse a `host:port` (or `[ipv6]:port`) target descriptor.
 * @param {string} raw
 * @returns {{ host: string, port: number }}
 */
export function parseTarget(raw) {
  const trimmed = (raw || "").trim();
  if (!trimmed) {
    throw new Error("Target cannot be empty");
  }

  let host = "";
  let portStr = "";

  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx === -1 || trimmed[closeIdx + 1] !== ":") {
      throw new Error(`Invalid IPv6 target "${raw}" (expected [ipv6]:port)`);
    }
    host = trimmed.slice(1, closeIdx);
    portStr = trimmed.slice(closeIdx + 2);
  } else {
    const idx = trimmed.lastIndexOf(":");
    if (idx === -1) {
      throw new Error(`Invalid target "${raw}" (expected host:port)`);
    }
    host = trimmed.slice(0, idx);
    portStr = trimmed.slice(idx + 1);
  }

  const port = Number(portStr);
  if (!host || !/^\d+$/.test(portStr) || port < 1 || port > 65535) {
    throw new Error(`Invalid target port in "${raw}"`);
  }
  return { host, port };
}

function buildProbeUrl(endpoint) {
  const url = new URL(endpoint);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`Unsupported probe endpoint scheme "${url.protocol}"`);
  }
  return url;
}

function resolveProbeCandidates(options = {}) {
  if (options.endpoint && options.endpoint !== "auto") {
    return [{ provider: "custom", urlObj: buildProbeUrl(options.endpoint) }];
  }
  return resolveProviderEndpoints(options.provider || "anbolink").map((entry) => ({
    provider: entry.provider,
    urlObj: buildProbeUrl(entry.url)
  }));
}

async function enrichAndClassify(parsed, options, timeoutMs) {
  const intel = extractIpIntel(parsed);
  if ((options.deep || options.checkNative) && intel.ip) {
    const rirBase = options.rirEndpointBase || DEFAULT_RIR_ENDPOINT_BASE;
    const [rdnsVal, rirVal] = await Promise.all([
      intel.rdns ? Promise.resolve(intel.rdns) : lookupRdns(intel.ip, Math.min(2000, timeoutMs)),
      intel.rirCountry || !rirBase
        ? Promise.resolve(intel.rirCountry)
        : lookupRirCountry(intel.ip, {
            timeoutMs: Math.min(3500, timeoutMs),
            rirEndpointBase: rirBase
          })
    ]);
    if (!intel.rdns && rdnsVal) intel.rdns = rdnsVal;
    if (!intel.rirCountry && rirVal) intel.rirCountry = rirVal;
  }

  const profile = classifyIpProfile(intel);
  return { intel, profile };
}

function emptyFailureFields() {
  return {
    ip: null,
    country: null,
    city: null,
    region: null,
    asn: null,
    isp: null,
    org: null,
    timezone: null,
    ipType: null,
    ipCategory: null,
    label: null,
    isResidential: null,
    isHomeBroadband: null,
    dualIsp: null,
    ipOrigin: null,
    isNative: null,
    rirCountry: null,
    rdns: null,
    risk: null,
    reasons: [],
    grade: null,
    rotation: null,
    dualStack: null,
    ai: null,
    media: null
  };
}

/**
 * Probe the complementary IP family (IPv4 or IPv6) to detect dual-stack egress country mismatches.
 * Never throws on single-stack hosts (e.g. IPv6 unavailable).
 */
export async function checkDualStack({
  primaryIp,
  primaryCountry = null,
  timeoutMs = 3000,
  v4Endpoint = "https://api4.ipify.org?format=json",
  v6Endpoint = "https://api6.ipify.org?format=json",
  lookupCountryFn = null,
  tlsOptions = null
} = {}) {
  const family = net.isIP(String(primaryIp || "").trim());
  const empty = { ipv4: null, ipv6: null, mismatch: false };
  if (family !== 4 && family !== 6) return empty;

  const primaryEntry = {
    ip: String(primaryIp).trim(),
    country: primaryCountry ? String(primaryCountry).toUpperCase() : null
  };
  const result =
    family === 4
      ? { ipv4: primaryEntry, ipv6: null, mismatch: false }
      : { ipv4: null, ipv6: primaryEntry, mismatch: false };

  const secondaryFamily = family === 4 ? 6 : 4;
  const secondaryEndpoint = secondaryFamily === 6 ? v6Endpoint : v4Endpoint;

  try {
    const urlObj = new URL(secondaryEndpoint);
    const port = urlObj.port ? Number(urlObj.port) : urlObj.protocol === "https:" ? 443 : 80;
    const probeTimeout = Math.min(3000, timeoutMs);
    const socket = await openDirectTcp(urlObj.hostname, port, probeTimeout, {
      family: secondaryFamily
    });
    const resp = await requestThroughSocket(socket, urlObj, probeTimeout, {
      tlsOptions: tlsOptions || undefined
    });
    if (resp.statusCode >= 200 && resp.statusCode < 300) {
      const parsed = JSON.parse(resp.body);
      const secIp = typeof parsed?.ip === "string" ? parsed.ip.trim() : null;
      if (secIp && net.isIP(secIp) === secondaryFamily) {
        let secCountry = null;
        try {
          if (typeof lookupCountryFn === "function") {
            secCountry = await lookupCountryFn(secIp);
          } else {
            const info = await checkIp(secIp, { deep: false, timeoutMs: probeTimeout });
            secCountry = info?.ok && info.country ? String(info.country).toUpperCase() : null;
          }
        } catch {
          secCountry = null;
        }
        const entry = { ip: secIp, country: secCountry };
        if (secondaryFamily === 6) result.ipv6 = entry;
        else result.ipv4 = entry;
      }
    }
  } catch {
    // Ignore when complementary IP family is unavailable.
  }

  result.mismatch = Boolean(
    result.ipv4?.country &&
      result.ipv6?.country &&
      result.ipv4.country.toUpperCase() !== result.ipv6.country.toUpperCase()
  );
  return result;
}

/**
 * Verify a single proxy specification either against an HTTP/HTTPS IP endpoint or a raw TCP target.
 */
async function checkProxyOnce(proxySpec, options = {}) {
  const timeoutMs = options.timeoutMs ?? 8000;
  const startedAt = Date.now();
  const masked = maskProxy(proxySpec);

  if (options.target) {
    const target = parseTarget(options.target);
    try {
      const { socket, tcpMs, handshakeMs } = await connectViaProxy(
        proxySpec,
        target.host,
        target.port,
        timeoutMs,
        { tlsOptions: options.tlsOptions }
      );
      socket.destroy();
      return {
        mode: "target",
        proxy: masked,
        protocol: proxySpec.protocol,
        ok: true,
        target: `${target.host}:${target.port}`,
        tcpMs,
        handshakeMs,
        totalMs: Date.now() - startedAt,
        statusCode: null,
        ...emptyFailureFields(),
        error: null
      };
    } catch (err) {
      return {
        mode: "target",
        proxy: masked,
        protocol: proxySpec.protocol,
        ok: false,
        target: `${target.host}:${target.port}`,
        tcpMs: null,
        handshakeMs: null,
        totalMs: Date.now() - startedAt,
        statusCode: null,
        ...emptyFailureFields(),
        error: err.message
      };
    }
  }

  const candidates = resolveProbeCandidates(options);
  let lastError = null;
  let successData = null;

  for (const candidate of candidates) {
    const endpointUrl = candidate.urlObj;
    const targetPort = endpointUrl.port
      ? Number(endpointUrl.port)
      : endpointUrl.protocol === "https:"
        ? 443
        : 80;

    try {
      const { socket, tcpMs, handshakeMs } = await connectViaProxy(
        proxySpec,
        endpointUrl.hostname,
        targetPort,
        timeoutMs,
        { tlsOptions: options.tlsOptions }
      );
      const resp = await requestThroughSocket(socket, endpointUrl, timeoutMs, {
        tlsOptions: options.tlsOptions
      });
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        throw new Error(`Probe endpoint returned HTTP ${resp.statusCode}`);
      }

      let parsed;
      try {
        parsed = JSON.parse(resp.body);
      } catch {
        throw new Error("Probe endpoint did not return valid JSON");
      }

      if (
        parsed &&
        (parsed.success === false ||
          parsed.status === "fail" ||
          (parsed.error && !parsed.purity && !parsed.countryCode && !parsed.country))
      ) {
        throw new Error(String(parsed.message || parsed.error || "Probe endpoint reported lookup failure"));
      }

      successData = {
        candidate,
        endpointUrl,
        targetPort,
        tcpMs,
        handshakeMs,
        resp,
        parsed
      };
      break;
    } catch (err) {
      lastError = err;
    }
  }

  if (!successData) {
    return {
      mode: "endpoint",
      proxy: masked,
      protocol: proxySpec.protocol,
      ok: false,
      target: candidates[0]?.urlObj.href || null,
      tcpMs: null,
      handshakeMs: null,
      totalMs: Date.now() - startedAt,
      statusCode: null,
      ...emptyFailureFields(),
      error: lastError?.message || "Proxy probe failed"
    };
  }

  const { candidate, endpointUrl, targetPort, tcpMs, handshakeMs, resp, parsed } = successData;
  const { intel, profile } = await enrichAndClassify(parsed, options, timeoutMs);
  const proxyLatencyMs = Date.now() - startedAt;

  let rotation = null;
  if (options.checkRotation) {
    try {
      const { socket: sock2 } = await connectViaProxy(
        proxySpec,
        endpointUrl.hostname,
        targetPort,
        timeoutMs,
        { tlsOptions: options.tlsOptions }
      );
      const resp2 = await requestThroughSocket(sock2, endpointUrl, timeoutMs, {
        tlsOptions: options.tlsOptions
      });
      if (resp2.statusCode < 200 || resp2.statusCode >= 300) {
        throw new Error(`HTTP ${resp2.statusCode}`);
      }
      const parsed2 = JSON.parse(resp2.body);
      const secondIp = extractGeoSummary(parsed2).ip;
      rotation = {
        checked: true,
        type:
          secondIp && intel.ip
            ? secondIp === intel.ip
              ? "static"
              : "rotating"
            : "unknown",
        firstIp: intel.ip,
        secondIp,
        error: null
      };
    } catch (err) {
      rotation = {
        checked: true,
        type: "unknown",
        firstIp: intel.ip,
        secondIp: null,
        error: err.message
      };
    }
  }

  let ai = null;
  let media = null;
  const runAi =
    (options.aiServices && options.aiServices.length > 0) ||
    (options.probeUrls && options.probeUrls.length > 0);
  const runMedia = options.mediaServices && options.mediaServices.length > 0;

  if (runAi || runMedia) {
    const [aiRes, mediaRes] = await Promise.all([
      runAi
        ? checkAiAccess({
            proxySpec,
            services: options.aiServices || [],
            probeUrls: options.probeUrls || [],
            timeoutMs,
            concurrency: options.aiConcurrency ?? 5,
            serviceOverrides: options.aiServiceOverrides,
            tlsOptions: options.tlsOptions
          })
        : Promise.resolve(null),
      runMedia
        ? checkMediaAccess({
            proxySpec,
            services: options.mediaServices || [],
            timeoutMs,
            concurrency: options.aiConcurrency ?? 5,
            serviceOverrides: options.mediaServiceOverrides,
            tlsOptions: options.tlsOptions
          })
        : Promise.resolve(null)
    ]);
    ai = aiRes;
    media = mediaRes;
  }

  const grade = computeIpGrade({ ...profile, ai });

  return {
    mode: "endpoint",
    proxy: masked,
    protocol: proxySpec.protocol,
    ok: true,
    target: endpointUrl.href,
    provider: candidate.provider,
    tcpMs,
    handshakeMs,
    totalMs: proxyLatencyMs,
    statusCode: resp.statusCode,
    ip: intel.ip,
    country: intel.country,
    city: intel.city,
    region: intel.region,
    asn: intel.asn,
    isp: intel.isp,
    org: intel.org,
    timezone: intel.timezone,
    ...profile,
    grade,
    rotation,
    dualStack: null,
    ai,
    media,
    error: null
  };
}

/**
 * Verify a single proxy specification with optional retries on failure.
 */
export async function checkProxy(proxySpec, options = {}) {
  const maxRetries = Math.max(0, Math.min(3, Number(options.retries ?? 0) || 0));
  let latest = null;
  let attempts = 0;

  for (let i = 0; i <= maxRetries; i += 1) {
    attempts += 1;
    latest = await checkProxyOnce(proxySpec, options);
    if (latest.ok) {
      break;
    }
  }

  return {
    ...latest,
    attempts
  };
}

/**
 * Perform a direct (non-proxied) baseline check for comparison against proxied traffic.
 */
export async function checkDirect(options = {}) {
  const timeoutMs = options.timeoutMs ?? 8000;
  const candidates = resolveProbeCandidates(options);
  const startedAt = Date.now();

  let dnsMs = null;
  let dnsIps = [];
  let lastError = null;
  let successData = null;

  for (const candidate of candidates) {
    const endpointUrl = candidate.urlObj;
    try {
      const dnsStart = Date.now();
      const resolved = await dns.lookup(endpointUrl.hostname, { all: true });
      dnsMs = Date.now() - dnsStart;
      dnsIps = resolved.map((entry) => entry.address);

      const port = endpointUrl.port
        ? Number(endpointUrl.port)
        : endpointUrl.protocol === "https:"
          ? 443
          : 80;

      const socket = await openDirectTcp(endpointUrl.hostname, port, timeoutMs);
      const resp = await requestThroughSocket(socket, endpointUrl, timeoutMs, {
        tlsOptions: options.tlsOptions
      });
      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        throw new Error(`Probe endpoint returned HTTP ${resp.statusCode}`);
      }

      const parsed = JSON.parse(resp.body);
      if (
        parsed &&
        (parsed.success === false ||
          parsed.status === "fail" ||
          (parsed.error && !parsed.purity && !parsed.countryCode && !parsed.country))
      ) {
        throw new Error(String(parsed.message || parsed.error || "Probe endpoint reported lookup failure"));
      }

      successData = { candidate, endpointUrl, resp, parsed };
      break;
    } catch (err) {
      lastError = err;
    }
  }

  if (!successData) {
    return {
      mode: "direct",
      proxy: "direct (no proxy)",
      protocol: "direct",
      ok: false,
      target: candidates[0]?.urlObj.href || null,
      dnsMs,
      dnsIps,
      totalMs: Date.now() - startedAt,
      statusCode: null,
      ...emptyFailureFields(),
      attempts: 1,
      error: lastError?.message || "Direct probe failed"
    };
  }

  const { candidate, endpointUrl, resp, parsed } = successData;
  const { intel, profile } = await enrichAndClassify(parsed, options, timeoutMs);
  const directMs = Date.now() - startedAt;

  let ai = null;
  let media = null;
  let dualStack = null;
  const runAi =
    (options.aiServices && options.aiServices.length > 0) ||
    (options.probeUrls && options.probeUrls.length > 0);
  const runMedia = options.mediaServices && options.mediaServices.length > 0;
  const runDualStack = options.checkDualStack === true && !options.endpoint && Boolean(intel.ip);

  if (runAi || runMedia || runDualStack) {
    const [aiRes, mediaRes, dualRes] = await Promise.all([
      runAi
        ? checkAiAccess({
            proxySpec: null,
            services: options.aiServices || [],
            probeUrls: options.probeUrls || [],
            timeoutMs,
            concurrency: options.aiConcurrency ?? 5,
            serviceOverrides: options.aiServiceOverrides,
            tlsOptions: options.tlsOptions
          })
        : Promise.resolve(null),
      runMedia
        ? checkMediaAccess({
            proxySpec: null,
            services: options.mediaServices || [],
            timeoutMs,
            concurrency: options.aiConcurrency ?? 5,
            serviceOverrides: options.mediaServiceOverrides,
            tlsOptions: options.tlsOptions
          })
        : Promise.resolve(null),
      runDualStack
        ? checkDualStack({
            primaryIp: intel.ip,
            primaryCountry: intel.country,
            timeoutMs: Math.min(3000, timeoutMs),
            tlsOptions: options.tlsOptions
          })
        : Promise.resolve(null)
    ]);
    ai = aiRes;
    media = mediaRes;
    dualStack = dualRes;
  }

  const grade = computeIpGrade({ ...profile, ai, dualStack });

  return {
    mode: "direct",
    proxy: "direct (no proxy)",
    protocol: "direct",
    ok: true,
    target: endpointUrl.href,
    provider: candidate.provider,
    dnsMs,
    dnsIps,
    totalMs: directMs,
    statusCode: resp.statusCode,
    ip: intel.ip,
    country: intel.country,
    city: intel.city,
    region: intel.region,
    asn: intel.asn,
    isp: intel.isp,
    org: intel.org,
    timezone: intel.timezone,
    ...profile,
    grade,
    rotation: null,
    dualStack,
    ai,
    media,
    attempts: 1,
    error: null
  };
}
