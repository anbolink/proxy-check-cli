import dns from "node:dns/promises";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import { maskProxy } from "./parser.mjs";
import { connectViaProxy } from "./protocols.mjs";

export const DEFAULT_ENDPOINT = "https://ipwho.is/";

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

function decodeChunkedBody(rawBuf) {
  const chunks = [];
  let offset = 0;

  while (offset < rawBuf.length) {
    const lineEnd = rawBuf.indexOf("\r\n", offset);
    if (lineEnd === -1) break;
    const sizeHex = rawBuf.subarray(offset, lineEnd).toString("ascii").split(";", 1)[0].trim();
    const chunkSize = Number.parseInt(sizeHex, 16);
    if (Number.isNaN(chunkSize) || chunkSize === 0) {
      break;
    }
    const start = lineEnd + 2;
    const end = start + chunkSize;
    if (end > rawBuf.length) {
      chunks.push(rawBuf.subarray(start));
      break;
    }
    chunks.push(rawBuf.subarray(start, end));
    offset = end + 2;
  }

  return Buffer.concat(chunks);
}

/**
 * Perform a minimal HTTP/HTTPS GET request over an already connected tunnel socket.
 * Avoids global HTTP agent/proxy env interference so measurements reflect the tunnel directly.
 */
export function requestThroughSocket(socket, urlObj, timeoutMs = 8000) {
  const startedAt = Date.now();
  const isHttps = urlObj.protocol === "https:";
  const path = `${urlObj.pathname || "/"}${urlObj.search || ""}`;

  return new Promise((resolve, reject) => {
    let settled = false;
    const chunks = [];

    const transport = isHttps
      ? tls.connect({
          socket,
          servername: net.isIP(urlObj.hostname) ? undefined : urlObj.hostname,
          minVersion: "TLSv1.2"
        })
      : socket;

    const finishError = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      transport.destroy();
      reject(err);
    };

    const timer = setTimeout(() => {
      finishError(new Error(`Probe request to ${urlObj.host} timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    const sendRequest = () => {
      const reqLines = [
        `GET ${path} HTTP/1.1`,
        `Host: ${urlObj.host}`,
        "User-Agent: anbolink-proxy-check/0.2.3",
        "Accept: application/json",
        "Accept-Encoding: identity",
        "Connection: close",
        "",
        ""
      ];
      transport.write(reqLines.join("\r\n"));
    };

    transport.on("data", (chunk) => {
      chunks.push(chunk);
    });

    transport.on("error", finishError);

    transport.on("end", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);

      const raw = Buffer.concat(chunks);
      const sep = raw.indexOf("\r\n\r\n");
      if (sep === -1) {
        reject(new Error("Incomplete HTTP response from probe endpoint"));
        return;
      }

      const headerLines = raw.subarray(0, sep).toString("latin1").split("\r\n");
      const statusMatch = (headerLines[0] || "").match(/^HTTP\/\d+\.\d+\s+(\d{3})/);
      if (!statusMatch) {
        reject(new Error(`Invalid HTTP status line: "${headerLines[0] || ""}"`));
        return;
      }

      const statusCode = Number(statusMatch[1]);
      const headers = {};
      for (let i = 1; i < headerLines.length; i += 1) {
        const colon = headerLines[i].indexOf(":");
        if (colon !== -1) {
          const name = headerLines[i].slice(0, colon).trim().toLowerCase();
          const val = headerLines[i].slice(colon + 1).trim();
          headers[name] = val;
        }
      }

      let bodyBuf = raw.subarray(sep + 4);
      if ((headers["transfer-encoding"] || "").toLowerCase().includes("chunked")) {
        bodyBuf = decodeChunkedBody(bodyBuf);
      } else if (headers["content-length"]) {
        const len = Number(headers["content-length"]);
        if (!Number.isNaN(len) && len >= 0 && bodyBuf.length > len) {
          bodyBuf = bodyBuf.subarray(0, len);
        }
      }

      transport.destroy();
      resolve({
        statusCode,
        headers,
        body: bodyBuf.toString("utf8"),
        probeMs: Date.now() - startedAt
      });
    });

    if (isHttps) {
      transport.once("secureConnect", sendRequest);
    } else {
      sendRequest();
    }
  });
}

const HOSTING_KEYWORDS = [
  "amazon",
  "aws",
  "google",
  "gcp",
  "microsoft",
  "azure",
  "digitalocean",
  "linode",
  "akamai connected",
  "vultr",
  "hetzner",
  "ovh",
  "contabo",
  "choopa",
  "leaseweb",
  "oracle",
  "alibaba",
  "aliyun",
  "tencent",
  "huawei cloud",
  "cloudflare",
  "fastly",
  "scaleway",
  "upcloud",
  "kamatera",
  "rackspace",
  "m247",
  "datacamp",
  "cdn77",
  "hostinger",
  "ionos",
  "datacenter",
  "data center",
  "hosting",
  "cloud",
  "vps",
  "colo"
];

const ISP_KEYWORDS = [
  "comcast",
  "xfinity",
  "verizon",
  "at&t",
  "charter",
  "spectrum",
  "cox",
  "t-mobile",
  "deutsche telekom",
  "vodafone",
  "orange",
  "telefonica",
  "british telecom",
  "bt group",
  "virgin media",
  "ntt",
  "kddi",
  "softbank",
  "rakuten",
  "chinanet",
  "china telecom",
  "china unicom",
  "china mobile",
  "bell canada",
  "rogers",
  "telus",
  "kpn",
  "swisscom",
  "bouygues",
  "fastweb",
  "broadband",
  "fiber",
  "fibre",
  "cable",
  "residential",
  "telecom",
  "isp"
];

/**
 * Heuristically classify exit IP type from ASN / ISP / org / hosting metadata.
 * @returns {"hosting" | "isp" | "unknown"}
 */
export function classifyIpType({ asn = null, isp = null, org = null, hosting = null } = {}) {
  if (hosting === true) {
    return "hosting";
  }
  const combined = [isp, org, asn]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  if (!combined) {
    return "unknown";
  }
  if (HOSTING_KEYWORDS.some((kw) => combined.includes(kw))) {
    return "hosting";
  }
  if (ISP_KEYWORDS.some((kw) => combined.includes(kw))) {
    return "isp";
  }
  return "unknown";
}

/**
 * Extract normalized IP, location, ASN and ISP fields from common IP inspection JSON payloads.
 */
export function extractGeoSummary(payload) {
  if (!payload || typeof payload !== "object") {
    return { ip: null, country: null, city: null, asn: null, isp: null };
  }

  const ip = payload.ip || payload.query || payload.ip_address || null;
  const country = payload.country_code || payload.country || payload.country_name || null;
  const city = payload.city || payload.region || null;

  let asn = null;
  let isp = null;

  if (payload.connection && typeof payload.connection === "object") {
    asn = payload.connection.asn ? `AS${String(payload.connection.asn).replace(/^AS/i, "")}` : null;
    isp = payload.connection.isp || payload.connection.org || null;
  } else {
    if (payload.asn) {
      asn = `AS${String(payload.asn).replace(/^AS/i, "")}`;
    } else if (typeof payload.org === "string" && /^AS\d+/i.test(payload.org)) {
      const m = payload.org.match(/^(AS\d+)\s*(.*)$/i);
      if (m) {
        asn = m[1].toUpperCase();
        isp = m[2] || null;
      }
    }
    if (!isp) {
      isp = payload.isp || payload.asn_org || payload.org || null;
    }
  }

  return { ip, country, city, asn, isp };
}

function buildProbeUrl(endpoint) {
  const url = new URL(endpoint);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`Unsupported probe endpoint scheme "${url.protocol}"`);
  }
  return url;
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
        timeoutMs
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
        ip: null,
        country: null,
        city: null,
        asn: null,
        isp: null,
        ipType: null,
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
        ip: null,
        country: null,
        city: null,
        asn: null,
        isp: null,
        ipType: null,
        error: err.message
      };
    }
  }

  const endpointUrl = buildProbeUrl(options.endpoint || DEFAULT_ENDPOINT);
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
      timeoutMs
    );
    const resp = await requestThroughSocket(socket, endpointUrl, timeoutMs);
    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      throw new Error(`Probe endpoint returned HTTP ${resp.statusCode}`);
    }

    let parsed;
    try {
      parsed = JSON.parse(resp.body);
    } catch {
      throw new Error("Probe endpoint did not return valid JSON");
    }

    if (parsed && parsed.success === false) {
      throw new Error(parsed.message || "Probe endpoint reported lookup failure");
    }

    const geo = extractGeoSummary(parsed);
    const ipType = classifyIpType({
      asn: geo.asn,
      isp: geo.isp,
      org: parsed.org || parsed.connection?.org || null,
      hosting: parsed.hosting ?? parsed.security?.hosting ?? null
    });
    return {
      mode: "endpoint",
      proxy: masked,
      protocol: proxySpec.protocol,
      ok: true,
      target: endpointUrl.href,
      tcpMs,
      handshakeMs,
      totalMs: Date.now() - startedAt,
      statusCode: resp.statusCode,
      ...geo,
      ipType,
      error: null
    };
  } catch (err) {
    return {
      mode: "endpoint",
      proxy: masked,
      protocol: proxySpec.protocol,
      ok: false,
      target: endpointUrl.href,
      tcpMs: null,
      handshakeMs: null,
      totalMs: Date.now() - startedAt,
      statusCode: null,
      ip: null,
      country: null,
      city: null,
      asn: null,
      isp: null,
      ipType: null,
      error: err.message
    };
  }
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
  const endpointUrl = buildProbeUrl(options.endpoint || DEFAULT_ENDPOINT);
  const startedAt = Date.now();

  try {
    const dnsStart = Date.now();
    const resolved = await dns.lookup(endpointUrl.hostname, { all: true });
    const dnsMs = Date.now() - dnsStart;
    const dnsIps = resolved.map((entry) => entry.address);

    const port = endpointUrl.port
      ? Number(endpointUrl.port)
      : endpointUrl.protocol === "https:"
        ? 443
        : 80;

    let socket;
    if (endpointUrl.protocol === "https:") {
      socket = net.createConnection({ host: endpointUrl.hostname, port });
    } else {
      socket = net.createConnection({ host: endpointUrl.hostname, port });
    }

    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new Error(`Direct TCP connect timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      socket.once("connect", () => {
        clearTimeout(timer);
        resolve();
      });
      socket.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });

    const resp = await requestThroughSocket(socket, endpointUrl, timeoutMs);
    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      throw new Error(`Probe endpoint returned HTTP ${resp.statusCode}`);
    }

    const parsed = JSON.parse(resp.body);
    const geo = extractGeoSummary(parsed);
    const ipType = classifyIpType({
      asn: geo.asn,
      isp: geo.isp,
      org: parsed.org || parsed.connection?.org || null,
      hosting: parsed.hosting ?? parsed.security?.hosting ?? null
    });

    return {
      mode: "direct",
      proxy: "direct (no proxy)",
      protocol: "direct",
      ok: true,
      target: endpointUrl.href,
      dnsMs,
      dnsIps,
      totalMs: Date.now() - startedAt,
      statusCode: resp.statusCode,
      ...geo,
      ipType,
      attempts: 1,
      error: null
    };
  } catch (err) {
    return {
      mode: "direct",
      proxy: "direct (no proxy)",
      protocol: "direct",
      ok: false,
      target: endpointUrl.href,
      dnsMs: null,
      dnsIps: [],
      totalMs: Date.now() - startedAt,
      statusCode: null,
      ip: null,
      country: null,
      city: null,
      asn: null,
      isp: null,
      ipType: null,
      attempts: 1,
      error: err.message
    };
  }
}

// Keep http import referenced for future plain-HTTP helpers if extended; unused lint guard.
void http;
