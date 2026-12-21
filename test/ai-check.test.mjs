import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { after, before, describe, it } from "node:test";
import {
  checkAiAccess,
  evaluateAiResponse,
  parseAiServicesArg,
  parseProxySpec
} from "../src/index.mjs";
import { openDirectTcp, requestThroughSocket } from "../src/http-client.mjs";

describe("ai-check argument parsing & response signatures", () => {
  it("parses default, all, and custom AI service lists", () => {
    assert.deepEqual(parseAiServicesArg(undefined), ["openai", "claude", "gemini", "grok", "muse", "cursor"]);
    const allServices = parseAiServicesArg("all");
    assert.ok(allServices.includes("deepseek"));
    assert.ok(allServices.includes("muse"));
    assert.ok(allServices.includes("grok-web"));
    assert.ok(allServices.includes("muse-web"));
    assert.ok(allServices.includes("copilot"));
    assert.ok(allServices.includes("mistral"));
    assert.ok(allServices.includes("openrouter"));
    assert.deepEqual(parseAiServicesArg("openai,claude,openai"), ["openai", "claude"]);
    assert.deepEqual(parseAiServicesArg("xai,meta,muse-spark"), ["grok", "muse"]);
    assert.throws(() => parseAiServicesArg("openai,nonexistent"), /Unknown AI service/i);
  });

  it("evaluates reachability, geo-blocks, Cloudflare challenges, and rate limits", () => {
    assert.equal(
      evaluateAiResponse("openai", {
        statusCode: 401,
        body: '{"error":{"type":"invalid_request_error","message":"Missing bearer authentication"}}'
      }).ok,
      true
    );
    assert.equal(
      evaluateAiResponse("openai", {
        statusCode: 403,
        body: '{"error":{"code":"unsupported_country_region_territory"}}'
      }).status,
      "geo_blocked"
    );
    assert.equal(
      evaluateAiResponse("claude", {
        statusCode: 401,
        body: '{"type":"error","error":{"type":"authentication_error"}}'
      }).ok,
      true
    );
    assert.equal(
      evaluateAiResponse("claude", {
        statusCode: 403,
        headers: { "cf-mitigated": "challenge" },
        body: "<html>Just a moment...</html>"
      }).status,
      "cf_challenge"
    );
    assert.equal(
      evaluateAiResponse("gemini", {
        statusCode: 400,
        body: '{"error":{"message":"API key not valid","details":[{"reason":"API_KEY_INVALID"}]}}'
      }).ok,
      true
    );
    assert.equal(
      evaluateAiResponse("gemini", {
        statusCode: 400,
        body: '{"error":{"message":"User location is not supported for the API use."}}'
      }).status,
      "geo_blocked"
    );
    assert.equal(
      evaluateAiResponse("github", {
        statusCode: 403,
        headers: { "x-ratelimit-remaining": "0" },
        body: "rate limit"
      }).status,
      "rate_limited"
    );
    assert.equal(evaluateAiResponse("muse", { statusCode: 401 }).ok, true);
    assert.equal(
      evaluateAiResponse("muse", {
        statusCode: 403,
        body: '{"error":"not available in your country"}'
      }).status,
      "geo_blocked"
    );
    assert.equal(evaluateAiResponse("grok-web", { statusCode: 200 }).ok, true);
    assert.equal(evaluateAiResponse("muse-web", { statusCode: 302 }).ok, true);
    assert.equal(evaluateAiResponse("copilot", { statusCode: 200 }).ok, true);
  });
});

describe("checkAiAccess end-to-end through local SOCKS5 proxy", () => {
  let aiMockServer;
  let aiMockPort;
  let socks5Server;
  let socks5Port;

  before(async () => {
    aiMockServer = http.createServer((req, res) => {
      if (req.url === "/openai") {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end('{"error":{"type":"invalid_request_error","message":"Missing bearer"}}');
        return;
      }
      if (req.url === "/claude") {
        res.writeHead(403, { "cf-mitigated": "challenge" });
        res.end("Just a moment...");
        return;
      }
      if (req.url === "/gemini") {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end('{"error":{"message":"API key not valid."}}');
        return;
      }
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("ok");
    });
    await new Promise((r) => aiMockServer.listen(0, "127.0.0.1", r));
    aiMockPort = aiMockServer.address().port;

    socks5Server = net.createServer((client) => {
      let stage = "greeting";
      let buf = Buffer.alloc(0);
      let upstream = null;
      client.on("data", (chunk) => {
        if (stage === "tunnel") {
          upstream.write(chunk);
          return;
        }
        buf = Buffer.concat([buf, chunk]);
        if (stage === "greeting" && buf.length >= 2) {
          const n = buf[1];
          if (buf.length < 2 + n) return;
          buf = buf.subarray(2 + n);
          client.write(Buffer.from([0x05, 0x00]));
          stage = "request";
        }
        if (stage === "request" && buf.length >= 4) {
          const atyp = buf[3];
          let offset = 4;
          let destHost = "";
          if (atyp === 0x01) {
            if (buf.length < 10) return;
            destHost = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
            offset = 8;
          } else if (atyp === 0x03) {
            if (buf.length < 5) return;
            const len = buf[4];
            if (buf.length < 5 + len + 2) return;
            destHost = buf.subarray(5, 5 + len).toString("utf8");
            offset = 5 + len;
          }
          const destPort = buf.readUInt16BE(offset);
          const leftover = buf.subarray(offset + 2);
          buf = Buffer.alloc(0);
          stage = "tunnel";
          upstream = net.createConnection({ host: destHost, port: destPort }, () => {
            client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            if (leftover.length > 0) upstream.write(leftover);
          });
          upstream.on("data", (d) => client.write(d));
          upstream.on("end", () => client.end());
          upstream.on("error", () => client.destroy());
        }
      });
      client.on("error", () => upstream?.destroy());
      client.on("close", () => upstream?.destroy());
    });
    await new Promise((r) => socks5Server.listen(0, "127.0.0.1", r));
    socks5Port = socks5Server.address().port;
  });

  after(async () => {
    await Promise.all([
      new Promise((r) => aiMockServer.close(r)),
      new Promise((r) => socks5Server.close(r))
    ]);
  });

  it("reports per-service unlock and CF challenge results over SOCKS5", async () => {
    const spec = parseProxySpec(`socks5://127.0.0.1:${socks5Port}`);
    const result = await checkAiAccess({
      proxySpec: spec,
      services: ["openai", "claude", "gemini"],
      probeUrls: [`http://127.0.0.1:${aiMockPort}/custom`],
      serviceOverrides: {
        openai: `http://127.0.0.1:${aiMockPort}/openai`,
        claude: `http://127.0.0.1:${aiMockPort}/claude`,
        gemini: `http://127.0.0.1:${aiMockPort}/gemini`
      },
      timeoutMs: 3000
    });

    assert.equal(result.ok, false);
    assert.equal(result.passed, 3);
    assert.equal(result.total, 4);
    assert.deepEqual(result.failedServices, ["claude"]);
    assert.equal(result.services.find((s) => s.service === "openai").status, "ok");
    assert.equal(result.services.find((s) => s.service === "claude").status, "cf_challenge");
    assert.equal(result.services.find((s) => s.service === "gemini").status, "ok");
  });
});

describe("requestThroughSocket early HTTP/1.1 framing settlement", () => {
  it("settles immediately on Content-Length and chunked responses without waiting for socket close", async () => {
    const keepAliveSockets = new Set();
    const rawServer = net.createServer((sock) => {
      keepAliveSockets.add(sock);
      sock.on("close", () => keepAliveSockets.delete(sock));
      sock.on("data", (reqBuf) => {
        const reqText = reqBuf.toString("utf8");
        if (reqText.includes("GET /cl ")) {
          const body = '{"framed":"content-length"}';
          sock.write(
            `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: keep-alive\r\n\r\n${body}`
          );
          // Intentionally keep socket open to verify early settlement!
        } else if (reqText.includes("GET /chunked ")) {
          const part1 = '{"framed":';
          const part2 = '"chunked"}';
          sock.write(
            `HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n` +
              `${Buffer.byteLength(part1).toString(16)}\r\n${part1}\r\n` +
              `${Buffer.byteLength(part2).toString(16)}\r\n${part2}\r\n0\r\n\r\n`
          );
          // Intentionally keep socket open to verify early settlement!
        }
      });
    });
    await new Promise((r) => rawServer.listen(0, "127.0.0.1", r));
    const port = rawServer.address().port;

    try {
      const sock1 = await openDirectTcp("127.0.0.1", port, 2000);
      const res1 = await requestThroughSocket(sock1, new URL(`http://127.0.0.1:${port}/cl`), 2000);
      assert.equal(res1.statusCode, 200);
      assert.equal(res1.body, '{"framed":"content-length"}');
      assert.ok(res1.probeMs < 1000);

      const sock2 = await openDirectTcp("127.0.0.1", port, 2000);
      const res2 = await requestThroughSocket(sock2, new URL(`http://127.0.0.1:${port}/chunked`), 2000);
      assert.equal(res2.statusCode, 200);
      assert.equal(res2.body, '{"framed":"chunked"}');
      assert.ok(res2.probeMs < 1000);
    } finally {
      for (const s of keepAliveSockets) s.destroy();
      await new Promise((r) => rawServer.close(r));
    }
  });
});
