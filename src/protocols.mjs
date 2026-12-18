import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";

const SOCKS5_ERRORS = new Map([
  [0x01, "General SOCKS server failure (0x01)"],
  [0x02, "Connection not allowed by ruleset (0x02)"],
  [0x03, "Network unreachable (0x03)"],
  [0x04, "Host unreachable (0x04)"],
  [0x05, "Connection refused by destination (0x05)"],
  [0x06, "TTL expired (0x06)"],
  [0x07, "Command not supported (0x07)"],
  [0x08, "Address type not supported (0x08)"]
]);

/**
 * Buffered socket reader with overall deadline enforcement so handshakes never hang
 * and any trailing bytes after handshake completion can be unshifted back to the socket.
 */
function createSocketReader(socket, deadlineAt) {
  let buffer = Buffer.alloc(0);
  let ended = false;
  let streamError = null;
  let waiter = null;

  const clearWaiter = () => {
    if (waiter) {
      clearTimeout(waiter.timer);
      const current = waiter;
      waiter = null;
      return current;
    }
    return null;
  };

  const onData = (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    if (waiter && waiter.canResolve()) {
      const current = clearWaiter();
      current.resolve();
    }
  };

  const onError = (err) => {
    streamError = err;
    const current = clearWaiter();
    if (current) {
      current.reject(err);
    }
  };

  const onClose = () => {
    ended = true;
    const current = clearWaiter();
    if (current) {
      current.reject(new Error("Socket closed unexpectedly during proxy handshake"));
    }
  };

  socket.on("data", onData);
  socket.on("error", onError);
  socket.on("close", onClose);

  const waitUntil = (canResolve) =>
    new Promise((resolve, reject) => {
      if (streamError) {
        reject(streamError);
        return;
      }
      if (canResolve()) {
        resolve();
        return;
      }
      if (ended) {
        reject(new Error("Socket closed unexpectedly during proxy handshake"));
        return;
      }

      const remaining = Math.max(1, deadlineAt - Date.now());
      const timer = setTimeout(() => {
        waiter = null;
        reject(new Error("Proxy handshake timed out"));
      }, remaining);

      waiter = { canResolve, resolve, reject, timer };
    });

  return {
    async readExact(n) {
      await waitUntil(() => buffer.length >= n);
      const out = buffer.subarray(0, n);
      buffer = buffer.subarray(n);
      return out;
    },

    async readUntil(delimiter, maxBytes = 16384) {
      let foundIndex = -1;
      await waitUntil(() => {
        foundIndex = buffer.indexOf(delimiter);
        if (foundIndex !== -1) {
          return true;
        }
        if (buffer.length > maxBytes) {
          throw new Error("Proxy HTTP response header exceeded maximum size");
        }
        return false;
      });
      const out = buffer.subarray(0, foundIndex);
      buffer = buffer.subarray(foundIndex + delimiter.length);
      return out;
    },

    detach() {
      clearWaiter();
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("close", onClose);
      if (buffer.length > 0) {
        socket.unshift(buffer);
        buffer = Buffer.alloc(0);
      }
    }
  };
}

/**
 * Open a raw TCP socket to the proxy server with strict timeout handling.
 */
function connectTcp(host, port, timeoutMs) {
  const startedAt = Date.now();
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error(`TCP connection to proxy ${host}:${port} timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    socket.once("connect", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ socket, tcpMs: Date.now() - startedAt });
    });

    socket.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      reject(err);
    });
  });
}

/**
 * Encode an IPv6 string (including "::" compression) into a 16-byte Buffer.
 * @param {string} address
 * @returns {Buffer}
 */
function encodeIpv6Bytes(address) {
  const zoneFree = address.split("%")[0];
  const halves = zoneFree.split("::");
  if (halves.length > 2) {
    throw new Error(`Invalid IPv6 address "${address}"`);
  }

  const parseGroups = (part) => {
    if (!part) return [];
    const items = part.split(":");
    const groups = [];
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      if (item.includes(".")) {
        const octets = item.split(".").map(Number);
        if (octets.length !== 4 || octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) {
          throw new Error(`Invalid IPv4-mapped IPv6 segment in "${address}"`);
        }
        groups.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        groups.push(Number.parseInt(item, 16));
      }
    }
    return groups;
  };

  const left = parseGroups(halves[0]);
  const right = halves.length === 2 ? parseGroups(halves[1]) : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || missing < 0) {
    throw new Error(`Invalid IPv6 address "${address}"`);
  }

  const full = [...left, ...new Array(missing).fill(0), ...right];
  const out = Buffer.alloc(16);
  for (let i = 0; i < 8; i += 1) {
    out.writeUInt16BE(full[i], i * 2);
  }
  return out;
}

/**
 * Encode target host + port for a SOCKS5 CONNECT packet (RFC 1928).
 */
function encodeSocks5Address(targetHost, targetPort) {
  const ipVersion = net.isIP(targetHost);
  const portBuf = Buffer.alloc(2);
  portBuf.writeUInt16BE(targetPort, 0);

  if (ipVersion === 4) {
    const octets = targetHost.split(".").map(Number);
    return Buffer.concat([Buffer.from([0x01, ...octets]), portBuf]);
  }
  if (ipVersion === 6) {
    return Buffer.concat([Buffer.from([0x04]), encodeIpv6Bytes(targetHost), portBuf]);
  }

  const hostBuf = Buffer.from(targetHost, "utf8");
  if (hostBuf.length === 0 || hostBuf.length > 255) {
    throw new Error(`Invalid target hostname length for SOCKS5: "${targetHost}"`);
  }
  return Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf, portBuf]);
}

/**
 * Establish a tunnel via a SOCKS5 proxy (RFC 1928 + RFC 1929 username/password auth).
 */
export async function connectSocks5({
  host,
  port,
  username = "",
  password = "",
  targetHost,
  targetPort,
  timeoutMs = 8000
}) {
  const startedAt = Date.now();
  const deadlineAt = startedAt + timeoutMs;
  const { socket, tcpMs } = await connectTcp(host, port, timeoutMs);
  const reader = createSocketReader(socket, deadlineAt);

  try {
    const hasCredentials = Boolean(username || password);
    const methods = hasCredentials ? [0x00, 0x02] : [0x00];
    socket.write(Buffer.from([0x05, methods.length, ...methods]));

    const greeting = await reader.readExact(2);
    if (greeting[0] !== 0x05) {
      throw new Error(`Unexpected SOCKS version 0x${greeting[0].toString(16)} in greeting`);
    }
    const chosenMethod = greeting[1];
    if (chosenMethod === 0xff) {
      throw new Error("SOCKS5 proxy rejected all offered authentication methods");
    }

    if (chosenMethod === 0x02) {
      if (!hasCredentials) {
        throw new Error("SOCKS5 proxy requires username/password authentication");
      }
      const userBuf = Buffer.from(username, "utf8");
      const passBuf = Buffer.from(password, "utf8");
      if (userBuf.length > 255 || passBuf.length > 255) {
        throw new Error("SOCKS5 username/password exceeds 255 bytes");
      }
      socket.write(
        Buffer.concat([
          Buffer.from([0x01, userBuf.length]),
          userBuf,
          Buffer.from([passBuf.length]),
          passBuf
        ])
      );
      const authReply = await reader.readExact(2);
      if (authReply[1] !== 0x00) {
        throw new Error(`SOCKS5 authentication failed (status 0x${authReply[1].toString(16)})`);
      }
    } else if (chosenMethod !== 0x00) {
      throw new Error(`SOCKS5 proxy requested unsupported auth method 0x${chosenMethod.toString(16)}`);
    }

    const addrPart = encodeSocks5Address(targetHost, targetPort);
    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrPart]));

    const head = await reader.readExact(4);
    if (head[0] !== 0x05) {
      throw new Error(`Unexpected SOCKS version 0x${head[0].toString(16)} in CONNECT reply`);
    }
    if (head[1] !== 0x00) {
      throw new Error(SOCKS5_ERRORS.get(head[1]) || `SOCKS5 CONNECT failed (reply 0x${head[1].toString(16)})`);
    }

    const atyp = head[3];
    if (atyp === 0x01) {
      await reader.readExact(6);
    } else if (atyp === 0x04) {
      await reader.readExact(18);
    } else if (atyp === 0x03) {
      const lenBuf = await reader.readExact(1);
      await reader.readExact(lenBuf[0] + 2);
    } else {
      throw new Error(`Unknown SOCKS5 address type 0x${atyp.toString(16)} in reply`);
    }

    reader.detach();
    return { socket, tcpMs, handshakeMs: Date.now() - startedAt };
  } catch (err) {
    reader.detach();
    socket.destroy();
    throw err;
  }
}

const SOCKS4_ERRORS = new Map([
  [0x5b, "SOCKS4 request rejected or failed (0x5b)"],
  [0x5c, "SOCKS4 request failed: client is not running identd (0x5c)"],
  [0x5d, "SOCKS4 request failed: identd user ID mismatch (0x5d)"]
]);

/**
 * Open a TLS socket to an HTTPS proxy server with strict timeout handling.
 */
function connectTls(host, port, timeoutMs, tlsOptions = {}) {
  const startedAt = Date.now();
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host,
      port,
      servername: net.isIP(host) ? undefined : host,
      minVersion: "TLSv1.2",
      ...tlsOptions
    });
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error(`TLS connection to proxy ${host}:${port} timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    socket.once("secureConnect", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ socket, tcpMs: Date.now() - startedAt });
    });

    socket.once("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      reject(err);
    });
  });
}

/**
 * Perform an HTTP CONNECT tunnel handshake over an already-connected TCP or TLS socket.
 */
async function negotiateHttpConnect(
  socket,
  { username = "", password = "", targetHost, targetPort, deadlineAt, tcpMs, startedAt }
) {
  const reader = createSocketReader(socket, deadlineAt);

  try {
    const authorityHost = net.isIP(targetHost) === 6 ? `[${targetHost}]` : targetHost;
    const authority = `${authorityHost}:${targetPort}`;
    const headers = [
      `CONNECT ${authority} HTTP/1.1`,
      `Host: ${authority}`,
      "Proxy-Connection: Keep-Alive"
    ];

    if (username || password) {
      const token = Buffer.from(`${username}:${password}`, "utf8").toString("base64");
      headers.push(`Proxy-Authorization: Basic ${token}`);
    }

    socket.write(`${headers.join("\r\n")}\r\n\r\n`);

    const rawHeader = (await reader.readUntil(Buffer.from("\r\n\r\n"))).toString("latin1");
    const statusLine = rawHeader.split("\r\n", 1)[0] || "";
    const match = statusLine.match(/^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/i);
    if (!match) {
      throw new Error(`Malformed HTTP proxy response: "${statusLine}"`);
    }

    const statusCode = Number(match[1]);
    const statusText = (match[2] || "").trim();

    if (statusCode === 407) {
      throw new Error("HTTP proxy authentication required or rejected (407)");
    }
    if (statusCode !== 200) {
      throw new Error(`HTTP CONNECT failed with status ${statusCode}${statusText ? ` ${statusText}` : ""}`);
    }

    reader.detach();
    return { socket, tcpMs, handshakeMs: Date.now() - startedAt };
  } catch (err) {
    reader.detach();
    socket.destroy();
    throw err;
  }
}

/**
 * Establish a tunnel via a SOCKS4 or SOCKS4a proxy.
 */
export async function connectSocks4({
  host,
  port,
  username = "",
  targetHost,
  targetPort,
  timeoutMs = 8000,
  socks4a = false
}) {
  const startedAt = Date.now();
  const deadlineAt = startedAt + timeoutMs;

  const ipVersion = net.isIP(targetHost);
  if (ipVersion === 6) {
    throw new Error("SOCKS4/SOCKS4a does not support IPv6 target addresses");
  }

  let ipv4Target = ipVersion === 4 ? targetHost : null;
  if (!ipv4Target && !socks4a) {
    const resolved = await dns.lookup(targetHost, { family: 4 });
    ipv4Target = resolved.address;
  }

  const remaining = Math.max(1, deadlineAt - Date.now());
  const { socket, tcpMs } = await connectTcp(host, port, remaining);
  const reader = createSocketReader(socket, deadlineAt);

  try {
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    const userBuf = Buffer.from(username || "", "utf8");

    let packet;
    if (ipv4Target) {
      const octets = ipv4Target.split(".").map(Number);
      packet = Buffer.concat([
        Buffer.from([0x04, 0x01]),
        portBuf,
        Buffer.from(octets),
        userBuf,
        Buffer.from([0x00])
      ]);
    } else {
      const hostBuf = Buffer.from(targetHost, "utf8");
      packet = Buffer.concat([
        Buffer.from([0x04, 0x01]),
        portBuf,
        Buffer.from([0x00, 0x00, 0x00, 0x01]),
        userBuf,
        Buffer.from([0x00]),
        hostBuf,
        Buffer.from([0x00])
      ]);
    }

    socket.write(packet);
    const reply = await reader.readExact(8);
    if (reply[0] !== 0x00) {
      throw new Error(`Unexpected SOCKS4 reply version 0x${reply[0].toString(16)}`);
    }
    if (reply[1] !== 0x5a) {
      throw new Error(
        SOCKS4_ERRORS.get(reply[1]) || `SOCKS4 CONNECT failed (status 0x${reply[1].toString(16)})`
      );
    }

    reader.detach();
    return { socket, tcpMs, handshakeMs: Date.now() - startedAt };
  } catch (err) {
    reader.detach();
    socket.destroy();
    throw err;
  }
}

/**
 * Establish a tunnel via an HTTP CONNECT proxy.
 */
export async function connectHttpProxy({
  host,
  port,
  username = "",
  password = "",
  targetHost,
  targetPort,
  timeoutMs = 8000
}) {
  const startedAt = Date.now();
  const deadlineAt = startedAt + timeoutMs;
  const { socket, tcpMs } = await connectTcp(host, port, timeoutMs);
  return negotiateHttpConnect(socket, {
    username,
    password,
    targetHost,
    targetPort,
    deadlineAt,
    tcpMs,
    startedAt
  });
}

/**
 * Establish a tunnel via an HTTPS (TLS-wrapped) CONNECT proxy.
 */
export async function connectHttpsProxy({
  host,
  port,
  username = "",
  password = "",
  targetHost,
  targetPort,
  timeoutMs = 8000,
  tlsOptions = {}
}) {
  const startedAt = Date.now();
  const deadlineAt = startedAt + timeoutMs;
  const { socket, tcpMs } = await connectTls(host, port, timeoutMs, tlsOptions);
  return negotiateHttpConnect(socket, {
    username,
    password,
    targetHost,
    targetPort,
    deadlineAt,
    tcpMs,
    startedAt
  });
}

/**
 * Dispatch tunnel establishment according to the parsed proxy protocol.
 */
export async function connectViaProxy(proxySpec, targetHost, targetPort, timeoutMs = 8000, options = {}) {
  const params = {
    host: proxySpec.host,
    port: proxySpec.port,
    username: proxySpec.username,
    password: proxySpec.password,
    targetHost,
    targetPort,
    timeoutMs
  };

  if (proxySpec.protocol === "socks5") {
    return connectSocks5(params);
  }
  if (proxySpec.protocol === "socks4") {
    return connectSocks4({ ...params, socks4a: false });
  }
  if (proxySpec.protocol === "socks4a") {
    return connectSocks4({ ...params, socks4a: true });
  }
  if (proxySpec.protocol === "http") {
    return connectHttpProxy(params);
  }
  if (proxySpec.protocol === "https") {
    return connectHttpsProxy({ ...params, tlsOptions: options.tlsOptions || {} });
  }
  throw new Error(`Unsupported proxy protocol "${proxySpec.protocol}"`);
}
