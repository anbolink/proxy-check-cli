import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  computeIpGrade,
  evaluateAiResponse,
  evaluateMediaResponse,
  maskIpAddress,
  parseMediaServicesArg,
  scanLocalProxies
} from "../src/index.mjs";
import { formatDetailCard, parseCliArgs } from "../src/cli.mjs";

const CLI_BIN_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../bin/proxy-check.mjs");

describe("v0.4.0 grade, IP masking, ChatGPT Web & media helpers", () => {
  it("masks IPv4 and IPv6 addresses safely", () => {
    assert.equal(maskIpAddress("73.15.1.1"), "73.15.*.*");
    assert.equal(maskIpAddress("2001:db8:85a3::8a2e:370:7334"), "2001:db8:*:*");
    assert.equal(maskIpAddress("not-an-ip"), "not-an-ip");
  });

  it("computes S/A/B/C/D grades accurately", () => {
    const sGrade = computeIpGrade({
      ipCategory: "residential",
      isResidential: true,
      isHomeBroadband: true,
      isNative: true,
      risk: { score: 0, isTor: false },
      ai: { passed: 5, total: 5 }
    });
    assert.equal(sGrade.grade, "S");
    assert.equal(sGrade.score, 100);
    assert.match(sGrade.summary, /Clean Native Residential/);

    const torGrade = computeIpGrade({
      ipCategory: "vpn_proxy",
      isResidential: false,
      isHomeBroadband: false,
      isNative: false,
      risk: { score: 95, isTor: true },
      dualStack: { mismatch: true },
      ai: { passed: 0, total: 5 }
    });
    assert.equal(torGrade.grade, "D");
    assert.match(torGrade.summary, /Tor Exit Node/);
  });

  it("evaluates ChatGPT Web and streaming media responses", () => {
    assert.equal(evaluateAiResponse("chatgpt", { statusCode: 200 }).ok, true);
    assert.equal(
      evaluateAiResponse("chatgpt", {
        statusCode: 403,
        headers: { "cf-mitigated": "challenge" },
        body: "Just a moment"
      }).status,
      "cf_challenge"
    );

    assert.deepEqual(parseMediaServicesArg("netflix,youtube,netflix"), ["netflix", "youtube"]);
    assert.ok(parseMediaServicesArg("all").includes("disney"));
    assert.throws(() => parseMediaServicesArg("unknown_stream"), /Unknown media service/i);

    assert.equal(evaluateMediaResponse("netflix", { statusCode: 200 }).detail, "Full Unlock");
    assert.equal(evaluateMediaResponse("netflix", { statusCode: 404 }).status, "originals_only");
    assert.equal(evaluateMediaResponse("netflix", { statusCode: 403 }).status, "geo_blocked");
    assert.equal(
      evaluateMediaResponse("youtube", {
        statusCode: 200,
        body: "YouTube Premium is not available in your country"
      }).status,
      "geo_blocked"
    );
  });

  it("renders share card with masked IP, hidden rDNS/DNS, dual-stack warning & inline probes", () => {
    const card = formatDetailCard({
      mode: "direct",
      ok: true,
      ip: "73.15.1.1",
      country: "US",
      city: "Los Angeles",
      asn: "AS7922",
      isp: "Comcast",
      label: "Residential",
      isHomeBroadband: true,
      ipOrigin: "native",
      rirCountry: "US",
      risk: { score: 0, level: "low" },
      rdns: "secret.host.comcast.net",
      dnsIps: ["1.1.1.1"],
      totalMs: 120,
      dnsMs: 12,
      grade: { grade: "S", score: 100, summary: "Clean Native Residential" },
      dualStack: {
        ipv4: { ip: "73.15.1.1", country: "US" },
        ipv6: { ip: "2001:db8:abcd::1", country: "HK" },
        mismatch: true
      },
      ai: {
        ok: false,
        passed: 4,
        total: 5,
        services: [
          { service: "openai", label: "OpenAI", ok: true, status: "ok" },
          { service: "claude", label: "Claude", ok: false, status: "geo_blocked" },
          { service: "gemini", label: "Gemini", ok: true, status: "ok" },
          { service: "grok", label: "Grok/xAI", ok: true, status: "ok" },
          { service: "cursor", label: "Cursor", ok: true, status: "ok" }
        ]
      },
      media: {
        ok: true,
        passed: 2,
        total: 2,
        services: [
          { service: "netflix", label: "Netflix", ok: true, status: "originals_only" },
          { service: "youtube", label: "YouTube", ok: true, status: "ok" }
        ]
      }
    }, { share: true });

    assert.match(card, /73\.15\.\*\.\*/);
    assert.doesNotMatch(card, /73\.15\.1\.1/);
    assert.doesNotMatch(card, /secret\.host\.comcast\.net/);
    assert.doesNotMatch(card, /Local DNS/);
    assert.match(card, /2001:db8:\*:\* \(HK\)/);
    assert.match(card, /Dual-stack mismatch: IPv4 \(US\) != IPv6 \(HK\)/);
    assert.match(card, /AI Unlock\s+✓ OpenAI/);
    assert.match(card, /✗ Claude\(geo\)/);
    assert.match(card, /! Netflix\(orig\)/);
    assert.match(card, /Tested via npx @anbowork\/proxy-check-cli/);

    const nonNativeCard = formatDetailCard({
      mode: "ip",
      ok: true,
      ip: "8.8.8.8",
      country: "US",
      label: "Datacenter",
      ipCategory: "datacenter",
      ipOrigin: "non_native",
      isNative: false,
      risk: { score: 20, level: "low" }
    });
    assert.match(nonNativeCard, /Origin\s+Non-native/);
    assert.doesNotMatch(nonNativeCard, /Broadcast/);
  });

  it("parses new v0.4.0 CLI flags and subcommands", () => {
    const shareOpts = parseCliArgs(["--share", "--media=netflix,youtube", "--no-ai"]);
    assert.equal(shareOpts.share, true);
    assert.equal(shareOpts.maskIp, true);
    assert.equal(shareOpts.noAi, true);
    assert.deepEqual(shareOpts.media, ["netflix", "youtube"]);

    const scanOpts = parseCliArgs(["scan"]);
    assert.equal(scanOpts.subcommand, "scan");
    assert.equal(scanOpts.deep, true);

    const mediaOpts = parseCliArgs(["media", "netflix,disney"]);
    assert.equal(mediaOpts.subcommand, "media");
    assert.deepEqual(mediaOpts.media, ["netflix", "disney"]);
  });
});

describe("scanLocalProxies & CLI --share / scan", () => {
  it("discovers an active local mock HTTP proxy port and flags egress match", async () => {
    const endpointServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ip: "203.0.113.10",
          country_code: "US",
          city: "Seattle",
          connection: { asn: 7922, isp: "Comcast Cable Communications" }
        })
      );
    });
    await new Promise((r) => endpointServer.listen(0, "127.0.0.1", r));
    const endpointPort = endpointServer.address().port;

    const mockHttpProxy = http.createServer((_req, res) => res.writeHead(405).end());
    mockHttpProxy.on("connect", (req, clientSocket, head) => {
      const [host, portStr] = req.url.split(":");
      const upstream = net.createConnection({ host, port: Number(portStr) }, () => {
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length > 0) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.on("error", () => clientSocket.destroy());
    });
    await new Promise((r) => mockHttpProxy.listen(0, "127.0.0.1", r));
    const proxyPort = mockHttpProxy.address().port;

    try {
      const scanRes = await scanLocalProxies({
        ports: [{ port: proxyPort, protocol: "http", app: "Mock Proxy" }],
        checkOptions: {
          endpoint: `http://127.0.0.1:${endpointPort}/`,
          deep: false,
          timeoutMs: 3000
        }
      });
      assert.equal(scanRes.detectedPorts.length, 1);
      assert.equal(scanRes.proxies.length, 1);
      assert.equal(scanRes.proxies[0].ok, true);
      assert.equal(scanRes.proxies[0].leakedDirectIp, true);
      assert.equal(scanRes.direct.grade.grade, "S");

      const shareRun = await new Promise((resolve, reject) => {
        const cleanEnv = { ...process.env };
        for (const k of ["ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]) {
          delete cleanEnv[k];
        }
        const child = spawn(
          process.execPath,
          [CLI_BIN_PATH, "--share", "--no-ai", "--endpoint", `http://127.0.0.1:${endpointPort}/`],
          { stdio: ["ignore", "pipe", "pipe"], env: cleanEnv }
        );
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
        child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
        child.on("error", reject);
        child.on("close", (status) => resolve({ status, stdout, stderr }));
      });
      assert.equal(shareRun.status, 0, shareRun.stderr);
      assert.match(shareRun.stdout, /203\.0\.\*\.\*/);
      assert.doesNotMatch(shareRun.stdout, /203\.0\.113\.10/);
      assert.match(shareRun.stdout, /Tested via npx @anbowork\/proxy-check-cli/);
    } finally {
      await Promise.all([
        new Promise((r) => endpointServer.close(r)),
        new Promise((r) => mockHttpProxy.close(r))
      ]);
    }
  });
});
