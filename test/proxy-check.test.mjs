import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  checkProxy as checkProxyFromIndex,
  classifyIpType,
  computeLatencyStats,
  extractGeoSummary,
  parseProxySpec as parseProxyFromIndex,
  sortCheckResults
} from "../src/index.mjs";
import { loadProxyFile, maskProxy, parseProxySpec } from "../src/parser.mjs";
import { checkProxy } from "../src/probe.mjs";
import { connectViaProxy } from "../src/protocols.mjs";

const CLI_BIN_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../bin/proxy-check.mjs");

describe("parseProxySpec & maskProxy", () => {
  it("parses URL-style socks5, socks5h, and http proxies", () => {
    assert.deepEqual(parseProxySpec("socks5://alice:s3cr3t@127.0.0.1:1080"), {
      protocol: "socks5",
      host: "127.0.0.1",
      port: 1080,
      username: "alice",
      password: "s3cr3t"
    });

    assert.deepEqual(parseProxySpec("socks5h://proxy.example:1080"), {
      protocol: "socks5",
      host: "proxy.example",
      port: 1080,
      username: "",
      password: ""
    });

    assert.deepEqual(parseProxySpec("http://u%401:p%3A2@10.0.0.2:8080"), {
      protocol: "http",
      host: "10.0.0.2",
      port: 8080,
      username: "u@1",
      password: "p:2"
    });
  });

  it("parses bare host:port[:user:pass] and IPv6 specs", () => {
    assert.deepEqual(parseProxySpec("192.0.2.10:8080", "http"), {
      protocol: "http",
      host: "192.0.2.10",
      port: 8080,
      username: "",
      password: ""
    });

    assert.deepEqual(parseProxySpec("192.0.2.10:1080:user1:pa:ss:word", "socks5"), {
      protocol: "socks5",
      host: "192.0.2.10",
      port: 1080,
      username: "user1",
      password: "pa:ss:word"
    });

    assert.deepEqual(parseProxySpec("[::1]:1080:u:p", "socks5"), {
      protocol: "socks5",
      host: "::1",
      port: 1080,
      username: "u",
      password: "p"
    });
  });

  it("rejects malformed specs", () => {
    assert.throws(() => parseProxySpec(""));
    assert.throws(() => parseProxySpec("ftp://127.0.0.1:21"));
    assert.throws(() => parseProxySpec("127.0.0.1"));
    assert.throws(() => parseProxySpec("127.0.0.1:99999"));
    assert.throws(() => parseProxySpec("127.0.0.1:1080:onlyuser"));
  });

  it("masks plaintext passwords in display output", () => {
    const masked = maskProxy({
      protocol: "socks5",
      host: "198.51.100.5",
      port: 1080,
      username: "alice",
      password: "super-secret-password"
    });
    assert.equal(masked, "socks5://alice:***@198.51.100.5:1080");
    assert.equal(masked.includes("super-secret-password"), false);
  });

  it("loads proxy lists from file skipping comments and blanks", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "proxy-check-"));
    const listPath = path.join(tmpDir, "proxies.txt");
    await fs.writeFile(
      listPath,
      "# comment\n\n127.0.0.1:1080\nhttp://127.0.0.1:8080\n",
      "utf8"
    );

    const list = await loadProxyFile(listPath, "socks5");
    assert.equal(list.length, 2);
    assert.equal(list[0].protocol, "socks5");
    assert.equal(list[1].protocol, "http");
    await fs.rm(tmpDir, { recursive: true, force: true });
  });
});

describe("extractGeoSummary", () => {
  it("normalizes ipwho.is and ipinfo-style payloads", () => {
    assert.deepEqual(
      extractGeoSummary({
        ip: "203.0.113.42",
        country_code: "US",
        city: "Seattle",
        connection: { asn: 7922, isp: "Comcast Cable" }
      }),
      {
        ip: "203.0.113.42",
        country: "US",
        city: "Seattle",
        asn: "AS7922",
        isp: "Comcast Cable"
      }
    );

    assert.deepEqual(
      extractGeoSummary({
        ip: "198.51.100.9",
        country: "DE",
        region: "Frankfurt",
        org: "AS24940 Hetzner Online GmbH"
      }),
      {
        ip: "198.51.100.9",
        country: "DE",
        city: "Frankfurt",
        asn: "AS24940",
        isp: "Hetzner Online GmbH"
      }
    );
  });
});

describe("local loopback protocol handshakes", () => {
  let targetServer;
  let targetPort;
  let httpEndpointServer;
  let httpEndpointPort;
  let httpProxyServer;
  let httpProxyPort;
  let socks5OpenServer;
  let socks5OpenPort;
  let socks5AuthServer;
  let socks5AuthPort;

  function createMockSocks5Server({ requireAuth = false, user = "", pass = "" } = {}) {
    return net.createServer((client) => {
      let stage = "greeting";
      let buf = Buffer.alloc(0);
      let upstream = null;

      const onData = (chunk) => {
        if (stage === "tunnel") {
          upstream.write(chunk);
          return;
        }
        buf = Buffer.concat([buf, chunk]);

        if (stage === "greeting") {
          if (buf.length < 2) return;
          const nMethods = buf[1];
          if (buf.length < 2 + nMethods) return;
          const methods = buf.subarray(2, 2 + nMethods);
          buf = buf.subarray(2 + nMethods);

          if (requireAuth) {
            if (!methods.includes(0x02)) {
              client.end(Buffer.from([0x05, 0xff]));
              return;
            }
            client.write(Buffer.from([0x05, 0x02]));
            stage = "auth";
          } else {
            client.write(Buffer.from([0x05, 0x00]));
            stage = "request";
          }
        }

        if (stage === "auth") {
          if (buf.length < 2) return;
          const uLen = buf[1];
          if (buf.length < 2 + uLen + 1) return;
          const reqUser = buf.subarray(2, 2 + uLen).toString("utf8");
          const pLen = buf[2 + uLen];
          if (buf.length < 3 + uLen + pLen) return;
          const reqPass = buf.subarray(3 + uLen, 3 + uLen + pLen).toString("utf8");
          buf = buf.subarray(3 + uLen + pLen);

          if (reqUser !== user || reqPass !== pass) {
            client.end(Buffer.from([0x01, 0x01]));
            return;
          }
          client.write(Buffer.from([0x01, 0x00]));
          stage = "request";
        }

        if (stage === "request") {
          if (buf.length < 4) return;
          const atyp = buf[3];
          let addrLen = 0;
          let destHost = "";
          let offset = 4;

          if (atyp === 0x01) {
            addrLen = 4;
            if (buf.length < 4 + addrLen + 2) return;
            destHost = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
            offset = 8;
          } else if (atyp === 0x03) {
            if (buf.length < 5) return;
            addrLen = buf[4];
            if (buf.length < 5 + addrLen + 2) return;
            destHost = buf.subarray(5, 5 + addrLen).toString("utf8");
            offset = 5 + addrLen;
          } else {
            client.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            return;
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
      };

      client.on("data", onData);
      client.on("error", () => upstream?.destroy());
      client.on("close", () => upstream?.destroy());
    });
  }

  before(async () => {
    targetServer = net.createServer((sock) => {
      sock.on("data", (d) => sock.write(d));
    });
    await new Promise((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
    targetPort = targetServer.address().port;

    httpEndpointServer = http.createServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ip: "203.0.113.10",
          country_code: "JP",
          city: "Tokyo",
          connection: { asn: 17676, isp: "Mock ISP" }
        })
      );
    });
    await new Promise((resolve) => httpEndpointServer.listen(0, "127.0.0.1", resolve));
    httpEndpointPort = httpEndpointServer.address().port;

    httpProxyServer = http.createServer((_req, res) => {
      res.writeHead(405).end();
    });
    httpProxyServer.on("connect", (req, clientSocket, head) => {
      const expected = `Basic ${Buffer.from("demo:pass123").toString("base64")}`;
      if (req.headers["proxy-authorization"] !== expected) {
        clientSocket.end("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
        return;
      }
      const [destHost, destPortRaw] = req.url.split(":");
      const upstream = net.createConnection({ host: destHost, port: Number(destPortRaw) }, () => {
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length > 0) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.on("error", () => clientSocket.destroy());
    });
    await new Promise((resolve) => httpProxyServer.listen(0, "127.0.0.1", resolve));
    httpProxyPort = httpProxyServer.address().port;

    socks5OpenServer = createMockSocks5Server({ requireAuth: false });
    await new Promise((resolve) => socks5OpenServer.listen(0, "127.0.0.1", resolve));
    socks5OpenPort = socks5OpenServer.address().port;

    socks5AuthServer = createMockSocks5Server({ requireAuth: true, user: "anbo", pass: "secret" });
    await new Promise((resolve) => socks5AuthServer.listen(0, "127.0.0.1", resolve));
    socks5AuthPort = socks5AuthServer.address().port;
  });

  after(async () => {
    await Promise.all([
      new Promise((r) => targetServer.close(r)),
      new Promise((r) => httpEndpointServer.close(r)),
      new Promise((r) => httpProxyServer.close(r)),
      new Promise((r) => socks5OpenServer.close(r)),
      new Promise((r) => socks5AuthServer.close(r))
    ]);
  });

  it("tunnels data over authenticated HTTP CONNECT and rejects invalid credentials with 407", async () => {
    const valid = parseProxySpec(`http://demo:pass123@127.0.0.1:${httpProxyPort}`);
    const { socket } = await connectViaProxy(valid, "127.0.0.1", targetPort, 3000);
    const echoed = await new Promise((resolve, reject) => {
      socket.once("data", (d) => resolve(d.toString("utf8")));
      socket.once("error", reject);
      socket.write("ping-http");
    });
    socket.destroy();
    assert.equal(echoed, "ping-http");

    const invalid = parseProxySpec(`http://demo:wrong@127.0.0.1:${httpProxyPort}`);
    await assert.rejects(
      () => connectViaProxy(invalid, "127.0.0.1", targetPort, 3000),
      /407/
    );
  });

  it("tunnels data over SOCKS5 with and without username/password auth", async () => {
    const openSpec = parseProxySpec(`socks5://127.0.0.1:${socks5OpenPort}`);
    const openConn = await connectViaProxy(openSpec, "127.0.0.1", targetPort, 3000);
    openConn.socket.destroy();

    const authSpec = parseProxySpec(`127.0.0.1:${socks5AuthPort}:anbo:secret`, "socks5");
    const authRes = await checkProxy(authSpec, {
      endpoint: `http://127.0.0.1:${httpEndpointPort}/`,
      timeoutMs: 3000
    });
    assert.equal(authRes.ok, true);
    assert.equal(authRes.ip, "203.0.113.10");
    assert.equal(authRes.asn, "AS17676");
    assert.equal(authRes.isp, "Mock ISP");

    const badAuth = parseProxySpec(`127.0.0.1:${socks5AuthPort}:anbo:wrong`, "socks5");
    const badRes = await checkProxy(badAuth, {
      target: `127.0.0.1:${targetPort}`,
      timeoutMs: 3000
    });
    assert.equal(badRes.ok, false);
    assert.match(badRes.error, /authentication failed/i);
  });

  it("classifies ISP, Hosting, and Unknown IP types accurately", () => {
    assert.equal(
      classifyIpType({ asn: "AS7922", isp: "Comcast Cable Communications" }),
      "isp"
    );
    assert.equal(
      classifyIpType({ asn: "AS16509", isp: "Amazon.com, Inc.", hosting: false }),
      "hosting"
    );
    assert.equal(
      classifyIpType({ asn: "AS24940", org: "Hetzner Online GmbH" }),
      "hosting"
    );
    assert.equal(
      classifyIpType({ asn: "AS99999", isp: "Custom Local Lab Network" }),
      "unknown"
    );
  });

  it("computes min/p50/p95 latency stats and sorts results while pinning direct baseline", () => {
    const stats = computeLatencyStats([
      { ok: true, totalMs: 320 },
      { ok: false, totalMs: 10 },
      { ok: true, totalMs: 110 },
      { ok: true, totalMs: 210 }
    ]);
    assert.deepEqual(stats, { minMs: 110, p50Ms: 210, p95Ms: 320 });
    assert.equal(computeLatencyStats([{ ok: false, totalMs: 50 }]), null);

    const sorted = sortCheckResults(
      [
        { mode: "direct", ok: true, totalMs: 400 },
        { mode: "endpoint", proxy: "socks5://b", ok: false, totalMs: 5 },
        { mode: "endpoint", proxy: "socks5://slow", ok: true, totalMs: 300 },
        { mode: "endpoint", proxy: "socks5://fast", ok: true, totalMs: 80 }
      ],
      "latency"
    );
    assert.equal(sorted[0].mode, "direct");
    assert.equal(sorted[1].proxy, "socks5://fast");
    assert.equal(sorted[2].proxy, "socks5://slow");
    assert.equal(sorted[3].ok, false);
  });

  it("exports healthy proxies via --export-ok without leaking passwords in --json output", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "proxy-check-export-"));
    const exportPath = path.join(tmpDir, "ok.txt");
    try {
      const cliRun = await new Promise((resolve, reject) => {
        const child = spawn(
          process.execPath,
          [
            CLI_BIN_PATH,
            "--proxy",
            `127.0.0.1:${socks5AuthPort}:anbo:secret`,
            "--proxy",
            `127.0.0.1:${socks5AuthPort}:anbo:wrongpass`,
            "--endpoint",
            `http://127.0.0.1:${httpEndpointPort}/`,
            "--sort",
            "latency",
            "--export-ok",
            exportPath,
            "--json"
          ],
          { stdio: ["ignore", "pipe", "pipe"] }
        );
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
        child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
        child.on("error", reject);
        child.on("close", (status) => resolve({ status, stdout, stderr }));
      });
      assert.equal(cliRun.status, 1, `stderr: ${cliRun.stderr}\nstdout: ${cliRun.stdout}`);
      assert.equal(cliRun.stdout.includes("secret"), false);
      assert.equal(cliRun.stdout.includes("wrongpass"), false);

      const jsonOut = JSON.parse(cliRun.stdout);
      assert.equal(jsonOut.summary.total, 2);
      assert.equal(jsonOut.summary.passed, 1);
      assert.equal(jsonOut.summary.failed, 1);
      assert.equal(typeof jsonOut.summary.latency.p50Ms, "number");
      assert.equal(jsonOut.results[0].ok, true);

      const exported = await fs.readFile(exportPath, "utf8");
      assert.equal(exported.trim(), `socks5://anbo:secret@127.0.0.1:${socks5AuthPort}`);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("exposes programmatic ESM API from src/index.mjs", async () => {
    const spec = parseProxyFromIndex(`socks5://anbo:secret@127.0.0.1:${socks5AuthPort}`);
    const res = await checkProxyFromIndex(spec, {
      endpoint: `http://127.0.0.1:${httpEndpointPort}/`,
      timeoutMs: 3000
    });
    assert.equal(res.ok, true);
    assert.equal(res.ip, "203.0.113.10");
    assert.equal(res.ipType, "isp");
  });

  function spawnCli(args, extraEnv = {}) {
    const cleanEnv = { ...process.env };
    for (const k of [
      "ALL_PROXY",
      "all_proxy",
      "HTTPS_PROXY",
      "https_proxy",
      "HTTP_PROXY",
      "http_proxy",
      "NO_PROXY",
      "no_proxy"
    ]) {
      delete cleanEnv[k];
    }
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [CLI_BIN_PATH, ...args], {
        stdio: ["ignore", "pipe", "pipe"],
        env: { ...cleanEnv, ...extraEnv }
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
      child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
      child.on("error", reject);
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    });
  }

  it("checks current machine IP with zero args, 'me', and bare 'ip' and renders detail card", async () => {
    const endpoint = `http://127.0.0.1:${httpEndpointPort}/`;

    const cardRun = await spawnCli(["--endpoint", endpoint]);
    assert.equal(cardRun.status, 0, cardRun.stderr);
    assert.match(cardRun.stdout, /Current IP · Direct/);
    assert.match(cardRun.stdout, /203\.0\.113\.10/);
    assert.match(cardRun.stdout, /JP · Tokyo/);
    assert.match(cardRun.stdout, /DNS \d+ms/);

    const jsonRun = await spawnCli(["--endpoint", endpoint, "--json"]);
    assert.equal(jsonRun.status, 0, jsonRun.stderr);
    const parsed = JSON.parse(jsonRun.stdout);
    assert.equal(parsed.summary.passed, 1);
    assert.equal(parsed.results[0].mode, "direct");
    assert.equal(parsed.results[0].ip, "203.0.113.10");

    const meRun = await spawnCli(["me", "--endpoint", endpoint]);
    assert.equal(meRun.status, 0, meRun.stderr);
    assert.match(meRun.stdout, /Current IP · Direct/);

    const bareIpRun = await spawnCli(["ip", "--endpoint", endpoint]);
    assert.equal(bareIpRun.status, 0, bareIpRun.stderr);
    assert.match(bareIpRun.stdout, /Current IP · Direct/);
  });

  it("auto-detects bare positional IP without 'ip' subcommand or --ip flag", async () => {
    const res = await spawnCli(["73.15.1.1", "--endpoint", `http://127.0.0.1:${httpEndpointPort}/`]);
    assert.equal(res.status, 0, res.stderr);
    assert.match(res.stdout, /IP Inspection · 73\.15\.1\.1/);
    assert.match(res.stdout, /203\.0\.113\.10/);
  });

  it("detects env proxy in self-check mode and bypasses it with --direct", async () => {
    const endpoint = `http://127.0.0.1:${httpEndpointPort}/`;
    const envProxy = `socks5://127.0.0.1:${socks5OpenPort}`;

    const viaEnv = await spawnCli(["--endpoint", endpoint], { ALL_PROXY: envProxy });
    assert.equal(viaEnv.status, 0, viaEnv.stderr);
    assert.match(viaEnv.stdout, /Current IP · via \$ALL_PROXY/);
    assert.match(viaEnv.stdout, /Tip: pass --direct to bypass \$ALL_PROXY/);

    const viaEnvJson = await spawnCli(["--endpoint", endpoint, "--json"], { ALL_PROXY: envProxy });
    assert.equal(viaEnvJson.status, 0, viaEnvJson.stderr);
    const parsedEnv = JSON.parse(viaEnvJson.stdout);
    assert.equal(parsedEnv.results[0].viaEnvProxy, "ALL_PROXY");
    assert.equal(parsedEnv.results[0].mode, "endpoint");

    const bypassed = await spawnCli(["--endpoint", endpoint, "--direct"], { ALL_PROXY: envProxy });
    assert.equal(bypassed.status, 0, bypassed.stderr);
    assert.match(bypassed.stdout, /Current IP · Direct/);
    assert.doesNotMatch(bypassed.stdout, /via \$ALL_PROXY/);
  });
});
