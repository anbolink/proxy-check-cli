import fs from "node:fs/promises";
import net from "node:net";

const SUPPORTED_PROTOCOLS = new Set(["socks5", "socks4", "socks4a", "http", "https"]);

/**
 * Validate and parse a port number string into an integer (1..65535).
 * @param {string} portText
 * @returns {number}
 */
function parsePort(portText) {
  if (!/^\d+$/.test(portText)) {
    throw new Error(`Invalid port "${portText}"`);
  }
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Port out of range (1-65535): "${portText}"`);
  }
  return port;
}

function parseBareHostPort(targetPart, raw) {
  let host = "";
  let rest = "";

  if (targetPart.startsWith("[")) {
    const closeIdx = targetPart.indexOf("]");
    if (closeIdx === -1) {
      throw new Error(`Unclosed IPv6 bracket in "${raw}"`);
    }
    host = targetPart.slice(1, closeIdx);
    if (!host || net.isIP(host) !== 6) {
      throw new Error(`Invalid IPv6 host in "${raw}"`);
    }
    if (targetPart[closeIdx + 1] !== ":") {
      throw new Error(`Missing port after IPv6 address in "${raw}"`);
    }
    rest = targetPart.slice(closeIdx + 2);
  } else {
    const firstColon = targetPart.indexOf(":");
    if (firstColon === -1) {
      throw new Error(`Expected host:port in "${raw}"`);
    }
    host = targetPart.slice(0, firstColon);
    rest = targetPart.slice(firstColon + 1);
  }

  if (!host) {
    throw new Error(`Missing host in "${raw}"`);
  }

  return { host, rest };
}

/**
 * Parse a proxy specification string into a normalized proxy descriptor.
 * Supports:
 *   - socks5://[user:pass@]host:port
 *   - socks5h://[user:pass@]host:port
 *   - socks4://[user@]host:port
 *   - socks4a://[user@]host:port
 *   - http://[user:pass@]host:port
 *   - https://[user:pass@]host:port
 *   - [user[:pass]@]host:port
 *   - [user[:pass]@][ipv6]:port
 *   - host:port[:user:pass]
 *   - [ipv6]:port[:user:pass]
 * @param {string} raw
 * @param {"socks5" | "socks4" | "socks4a" | "http" | "https"} [defaultProtocol="socks5"]
 */
export function parseProxySpec(raw, defaultProtocol = "socks5") {
  if (typeof raw !== "string") {
    throw new Error("Proxy specification must be a string");
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("Proxy specification cannot be empty");
  }

  const normalizedDefaultRaw = defaultProtocol.toLowerCase();
  const normalizedDefault = normalizedDefaultRaw === "socks5h" ? "socks5" : normalizedDefaultRaw;
  if (!SUPPORTED_PROTOCOLS.has(normalizedDefault)) {
    throw new Error(
      `Unsupported default protocol "${defaultProtocol}" (expected socks5, socks4, socks4a, http, or https)`
    );
  }

  if (trimmed.includes("://")) {
    let url;
    try {
      url = new URL(trimmed);
    } catch {
      throw new Error(`Invalid proxy URL "${trimmed}"`);
    }

    const rawScheme = url.protocol.replace(/:$/, "").toLowerCase();
    const protocol = rawScheme === "socks5h" ? "socks5" : rawScheme;
    if (!SUPPORTED_PROTOCOLS.has(protocol)) {
      throw new Error(
        `Unsupported proxy scheme "${rawScheme}://" (expected socks5://, socks5h://, socks4://, socks4a://, http://, or https://)`
      );
    }

    const host = url.hostname.replace(/^\[|\]$/g, "");
    if (!host) {
      throw new Error(`Missing host in proxy URL "${trimmed}"`);
    }
    if (!url.port) {
      throw new Error(`Missing explicit port in proxy URL "${trimmed}"`);
    }

    return {
      protocol,
      host,
      port: parsePort(url.port),
      username: url.username ? decodeURIComponent(url.username) : "",
      password: url.password ? decodeURIComponent(url.password) : ""
    };
  }

  if (trimmed.includes("@")) {
    const atIdx = trimmed.lastIndexOf("@");
    const authPart = trimmed.slice(0, atIdx);
    const targetPart = trimmed.slice(atIdx + 1);
    if (!authPart) {
      throw new Error(`Missing credentials before '@' in "${trimmed}"`);
    }
    const { host, rest } = parseBareHostPort(targetPart, trimmed);
    const port = parsePort(rest);
    const colonIdx = authPart.indexOf(":");
    const username = colonIdx === -1 ? authPart : authPart.slice(0, colonIdx);
    const password = colonIdx === -1 ? "" : authPart.slice(colonIdx + 1);
    if (!username) {
      throw new Error(`Empty username in "${trimmed}"`);
    }
    return {
      protocol: normalizedDefault,
      host,
      port,
      username,
      password
    };
  }

  const { host, rest } = parseBareHostPort(trimmed, trimmed);
  const parts = rest.split(":");
  const port = parsePort(parts[0]);

  if (parts.length === 1) {
    return { protocol: normalizedDefault, host, port, username: "", password: "" };
  }
  if (parts.length === 2) {
    throw new Error(`Incomplete credentials in "${trimmed}" (expected host:port:user:pass)`);
  }

  const username = parts[1];
  const password = parts.slice(2).join(":");
  if (!username) {
    throw new Error(`Empty username in "${trimmed}"`);
  }

  return {
    protocol: normalizedDefault,
    host,
    port,
    username,
    password
  };
}

/**
 * Parse newline-delimited proxy specifications from text, ignoring empty lines and `#` comments.
 * @param {string} content
 * @param {"socks5" | "http"} [defaultProtocol="socks5"]
 * @param {string} [sourceLabel="input"]
 */
export function parseProxyText(content, defaultProtocol = "socks5", sourceLabel = "input") {
  const lines = String(content || "").split(/\r?\n/);
  const specs = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    try {
      specs.push(parseProxySpec(line, defaultProtocol));
    } catch (error) {
      throw new Error(`${sourceLabel}:${i + 1}: ${error.message}`);
    }
  }

  return specs;
}

/**
 * Load proxy specifications from a text file, ignoring empty lines and `#` comments.
 * @param {string} filePath
 * @param {"socks5" | "http"} [defaultProtocol="socks5"]
 */
export async function loadProxyFile(filePath, defaultProtocol = "socks5") {
  const content = await fs.readFile(filePath, "utf8");
  return parseProxyText(content, defaultProtocol, filePath);
}

/**
 * Format a proxy descriptor as a full canonical URL (only for explicit local file export).
 * @param {{ protocol: string, host: string, port: number, username?: string, password?: string }} spec
 * @returns {string}
 */
export function formatProxyUrl(spec) {
  const hostDisplay = net.isIP(spec.host) === 6 ? `[${spec.host}]` : spec.host;
  const hasAuth = Boolean(spec.username || spec.password);
  const auth = hasAuth
    ? `${encodeURIComponent(spec.username || "")}${spec.password ? `:${encodeURIComponent(spec.password)}` : ""}@`
    : "";
  return `${spec.protocol}://${auth}${hostDisplay}:${spec.port}`;
}

/**
 * Format a proxy descriptor for display without exposing the plaintext password.
 * @param {{ protocol: string, host: string, port: number, username?: string, password?: string }} spec
 * @returns {string}
 */
export function maskProxy(spec) {
  const hostDisplay = net.isIP(spec.host) === 6 ? `[${spec.host}]` : spec.host;
  const hasAuth = Boolean(spec.username || spec.password);
  const auth = hasAuth
    ? `${encodeURIComponent(spec.username || "")}${spec.password ? ":***" : ""}@`
    : "";
  return `${spec.protocol}://${auth}${hostDisplay}:${spec.port}`;
}

/**
 * Format a proxy descriptor for export as canonical URL or bare host:port[:user:pass].
 * @param {{ protocol: string, host: string, port: number, username?: string, password?: string }} spec
 * @param {"url" | "hostport"} [format="url"]
 * @returns {string}
 */
export function formatProxyExport(spec, format = "url") {
  if (format === "hostport") {
    const hostDisplay = net.isIP(spec.host) === 6 ? `[${spec.host}]` : spec.host;
    if (spec.username || spec.password) {
      return `${hostDisplay}:${spec.port}:${spec.username || ""}:${spec.password || ""}`;
    }
    return `${hostDisplay}:${spec.port}`;
  }
  return formatProxyUrl(spec);
}

/**
 * Parse IP addresses from newline/comma/whitespace-delimited text, ignoring `#` comments.
 * @param {string} content
 * @param {string} [sourceLabel="input"]
 * @returns {string[]}
 */
export function parseIpListText(content, sourceLabel = "input") {
  const lines = String(content || "").split(/\r?\n/);
  const ips = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const tokens = line.split(/[\s,]+/).filter(Boolean);
    for (const token of tokens) {
      if (token.startsWith("#")) {
        break;
      }
      if (net.isIP(token) === 0) {
        throw new Error(`${sourceLabel}:${i + 1}: Invalid IP address "${token}"`);
      }
      ips.push(token);
    }
  }

  return ips;
}

/**
 * Load IP addresses from a text file, ignoring empty lines and `#` comments.
 * @param {string} filePath
 * @returns {Promise<string[]>}
 */
export async function loadIpFile(filePath) {
  const content = await fs.readFile(filePath, "utf8");
  return parseIpListText(content, filePath);
}
