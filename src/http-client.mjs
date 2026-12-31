import net from "node:net";
import tls from "node:tls";

function parseChunkedBody(rawBuf, allowIncomplete = false) {
  const chunks = [];
  let offset = 0;

  while (offset < rawBuf.length) {
    const lineEnd = rawBuf.indexOf("\r\n", offset);
    if (lineEnd === -1) {
      return allowIncomplete ? Buffer.concat(chunks) : null;
    }
    const sizeHex = rawBuf.subarray(offset, lineEnd).toString("ascii").split(";", 1)[0].trim();
    const chunkSize = Number.parseInt(sizeHex, 16);
    if (Number.isNaN(chunkSize) || chunkSize < 0) {
      return allowIncomplete ? Buffer.concat(chunks) : null;
    }
    if (chunkSize === 0) {
      const afterZero = lineEnd + 2;
      if (rawBuf.length >= afterZero + 2 && rawBuf.subarray(afterZero, afterZero + 2).toString("ascii") === "\r\n") {
        return Buffer.concat(chunks);
      }
      if (rawBuf.indexOf("\r\n\r\n", lineEnd) !== -1) {
        return Buffer.concat(chunks);
      }
      return allowIncomplete ? Buffer.concat(chunks) : null;
    }
    const start = lineEnd + 2;
    const end = start + chunkSize;
    if (end + 2 > rawBuf.length) {
      if (allowIncomplete) {
        chunks.push(rawBuf.subarray(start, Math.min(end, rawBuf.length)));
        return Buffer.concat(chunks);
      }
      return null;
    }
    chunks.push(rawBuf.subarray(start, end));
    offset = end + 2;
  }

  return allowIncomplete ? Buffer.concat(chunks) : null;
}

function tryParseHttpResponse(raw, { allowCloseDelimited = false } = {}) {
  const sep = raw.indexOf("\r\n\r\n");
  if (sep === -1) {
    return null;
  }

  const headerLines = raw.subarray(0, sep).toString("latin1").split("\r\n");
  const statusMatch = (headerLines[0] || "").match(/^HTTP\/\d+\.\d+\s+(\d{3})/);
  if (!statusMatch) {
    return { error: new Error(`Invalid HTTP status line: "${headerLines[0] || ""}"`) };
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

  const bodyBuf = raw.subarray(sep + 4);
  const transferEncoding = (headers["transfer-encoding"] || "").toLowerCase();

  if (transferEncoding.includes("chunked")) {
    const decoded = parseChunkedBody(bodyBuf, allowCloseDelimited);
    if (decoded === null) {
      return null;
    }
    return { statusCode, headers, body: decoded.toString("utf8") };
  }

  if (headers["content-length"] !== undefined) {
    const len = Number(headers["content-length"]);
    if (Number.isInteger(len) && len >= 0) {
      if (bodyBuf.length >= len) {
        return { statusCode, headers, body: bodyBuf.subarray(0, len).toString("utf8") };
      }
      if (!allowCloseDelimited) {
        return null;
      }
      return { statusCode, headers, body: bodyBuf.toString("utf8") };
    }
  }

  if (!allowCloseDelimited) {
    return null;
  }
  return { statusCode, headers, body: bodyBuf.toString("utf8") };
}

/**
 * Open a direct TCP socket to targetHost:targetPort with timeout.
 */
export function openDirectTcp(host, port, timeoutMs = 8000, options = {}) {
  const startedAt = Date.now();
  return new Promise((resolve, reject) => {
    const connOpts = { host, port };
    if (options.family === 4 || options.family === 6) {
      connOpts.family = options.family;
    }
    const socket = net.createConnection(connOpts);
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error(`Direct TCP connect to ${host}:${port} timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    socket.once("connect", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.__tcpMs = Date.now() - startedAt;
      resolve(socket);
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
 * Perform a minimal HTTP/HTTPS GET request over an already connected tunnel socket.
 * Avoids global HTTP agent/proxy env interference so measurements reflect the tunnel directly.
 */
export function requestThroughSocket(socket, urlObj, timeoutMs = 8000, reqOptions = {}) {
  const startedAt = Date.now();
  const isHttps = urlObj.protocol === "https:";
  const path = `${urlObj.pathname || "/"}${urlObj.search || ""}`;
  const extraHeaders = reqOptions.headers || {};
  const tlsOptions = reqOptions.tlsOptions || {};

  return new Promise((resolve, reject) => {
    let settled = false;
    let tlsMs = null;
    let reqSentAt = null;
    let ttfbMs = null;
    const tlsStartedAt = isHttps ? Date.now() : null;
    const chunks = [];

    const transport = isHttps
      ? tls.connect({
          socket,
          servername: net.isIP(urlObj.hostname) ? undefined : urlObj.hostname,
          minVersion: "TLSv1.2",
          ALPNProtocols: ["http/1.1"],
          ...tlsOptions
        })
      : socket;

    const finishSuccess = (parsed) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      transport.destroy();
      resolve({
        statusCode: parsed.statusCode,
        headers: parsed.headers,
        body: parsed.body,
        probeMs: Date.now() - startedAt,
        tcpMs: typeof socket.__tcpMs === "number" ? socket.__tcpMs : null,
        tlsMs,
        ttfbMs
      });
    };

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
      if (isHttps && tlsStartedAt !== null && tlsMs === null) {
        tlsMs = Date.now() - tlsStartedAt;
      }
      const mergedHeaders = {
        Host: urlObj.host,
        "User-Agent": "anbolink-proxy-check/0.5.0",
        Accept: "application/json, text/html;q=0.9, */*;q=0.8",
        "Accept-Encoding": "identity",
        Connection: "close",
        ...extraHeaders
      };
      const reqLines = [`GET ${path} HTTP/1.1`];
      for (const [k, v] of Object.entries(mergedHeaders)) {
        if (v !== undefined && v !== null) {
          reqLines.push(`${k}: ${v}`);
        }
      }
      reqLines.push("", "");
      reqSentAt = Date.now();
      transport.write(reqLines.join("\r\n"));
    };

    transport.on("data", (chunk) => {
      if (settled) return;
      if (ttfbMs === null && reqSentAt !== null) {
        ttfbMs = Date.now() - reqSentAt;
      }
      chunks.push(chunk);
      const parsed = tryParseHttpResponse(Buffer.concat(chunks), { allowCloseDelimited: false });
      if (parsed) {
        if (parsed.error) {
          finishError(parsed.error);
        } else {
          finishSuccess(parsed);
        }
      }
    });

    transport.on("error", (err) => {
      if (settled) return;
      const parsed = tryParseHttpResponse(Buffer.concat(chunks), { allowCloseDelimited: false });
      if (parsed && !parsed.error) {
        finishSuccess(parsed);
        return;
      }
      finishError(err);
    });

    transport.on("end", () => {
      if (settled) return;
      const parsed = tryParseHttpResponse(Buffer.concat(chunks), { allowCloseDelimited: true });
      if (!parsed) {
        finishError(new Error("Incomplete HTTP response from probe endpoint"));
        return;
      }
      if (parsed.error) {
        finishError(parsed.error);
        return;
      }
      finishSuccess(parsed);
    });

    if (isHttps) {
      transport.once("secureConnect", sendRequest);
    } else {
      sendRequest();
    }
  });
}
