import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  checkProxy,
  connectViaProxy,
  filterCheckResults,
  formatExport,
  formatProxyExport,
  parseIpListText,
  parseProxySpec
} from "../src/index.mjs";

const CLI_BIN_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../bin/proxy-check.mjs");

// Static localhost-only self-signed test fixture (avoids shelling out to openssl on Windows CI)
const TEST_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIIEugIBADANBgkqhkiG9w0BAQEFAASCBKQwggSgAgEAAoIBAQDVz7KXbwl2xSMs
wJGQiwegpraUV73YOL3uvyfINWE/UbSIJx3kTNz9Wn/GuVww7i7N94x3fCjVNSZn
c4GBvULqtiaRVtJWANPs8gSeLPnB4r3FXUT+F8dUBV9hh2mRTCx0a2fQiMWhvCK+
KHElMq3tO7wwNSqWk9BDezdIAfO9DPipe895/xgHVOhEHvVmHRSpmamR3AGZKrsV
tbga13AaXsw8pK9sL24EAEEBj7PKBdrMahwwlqwobEJCfYHREUxPXKOBZTIShzU9
CAqJCPOKJPVADAg6Wp9e0cOLCslw2I2wac6YUFbYNamSGptUps3L+VjqFpcLcK8x
a09ksg2DAgMBAAECgf8Ry8+Mha7nk6E6gk9GmvjC5LDrXw8mFjyA4/hYNRQfP31n
fC7H9JVdmoIO7F64Z5g9SmABzwGM4sOojhQApqyfvhSIrC+fY7zYizto93dHVLds
vaIVpgU8srhS2EFZcBLbv7Xm6ICCJgxb6x6jYIssIElQ01JKy2UjtIKl2BWNdJBB
2K8si05sPiIEuOW6Q6zU/j10nkv1hZE/ZrfBa+MPZn/g3Ixljb3TBLNkCQP0ERme
NXZlEphtgkrMXOmgQs5MngqUYv/alxHu8uSoeliXxb9pCVLflbOjjNqMGC+3FNKR
1eOjtE6Fegg0cpIZgmi5YjJdqYxIxzqw/qJMAhECgYEA9k2xWlUrVUyxTUYPT8OY
zVElIviPyFF/uPs4et7IGeGx2euadIbYOtGqKIjojj0i6iL1C0j4Ywkj5nFMK9j+
h2dkBQvvL6rlQamK4w/fXmjLSSRH/KdmTtojSxSLzTEqJ5whP54wl004Juyz4k1n
yOHFfVP+Vgu0+8iU8Sl021ECgYEA3jqKbz/XBTRNIBwWOljs6+vlej8Z+Kh90ODS
3kKK5ku9fr3DlK+FhG0x/ZiWfaVwUjdPVxGk7WEFtMdzvrrAhZrC1qbmXCC9FQd3
hRHiXIt1U7572l9r6dF/iXj9CKP6hupdECIOQP0F5hvhPmiqaBI1XXZzWziFl86x
/yYyvpMCgYBp27R49Zf9PkwJwS29g3x96f1DDX+GgfiaAWch7/Qio4zz8z3cDUSL
6ybt6wHAeGg0JzgYVJFkxz3lwhYR1l52xaoIPTvcyd9knEC0HFNNWU7drbk+zpe7
FigLEdaQJyxN/92OYSfTL34NxLf/cHNFtDtUBTCPvNJZULkq+T1fMQKBgDjWjDWs
BFjGabt+s4i02dP1f7nmjcP1hEh6WDSUnGYOlSbnbjCHPAUE0LZl4oe8WqAMmXRR
hPdZy1XTdZ0gssD5NkAka+LAVNweDsmwK080NAv5OkA+C6G//XixwzYEir0bEDZi
H3crv+h81P1bU8pObeu7sgFw0WpkaU4y/OOVAoGAVU76ntGRhYGuauE/MXefAqRj
hABUlfz2PUhQVp6o7qZ9jOQ8NM4dnFaqjvOyOcmF4MOLY8cv9SzB3EETmXMKuV1X
JEC13jLFLHKSSsMXhvD+p6EXvlYxp3gfJfN5mZzgWdMn1cC39iorKKihJFSkdfxm
vPvsHwqR1YCZTQTvyyk=
-----END PRIVATE KEY-----`;

const TEST_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIC6jCCAdKgAwIBAgIUH1+0IO+197K+tTBQP2cjHuCl24AwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMCAXDTI2MTIxODEzMTIxOFoYDzIxMjYx
MTI0MTMxMjE4WjAUMRIwEAYDVQQDDAkxMjcuMC4wLjEwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQDVz7KXbwl2xSMswJGQiwegpraUV73YOL3uvyfINWE/
UbSIJx3kTNz9Wn/GuVww7i7N94x3fCjVNSZnc4GBvULqtiaRVtJWANPs8gSeLPnB
4r3FXUT+F8dUBV9hh2mRTCx0a2fQiMWhvCK+KHElMq3tO7wwNSqWk9BDezdIAfO9
DPipe895/xgHVOhEHvVmHRSpmamR3AGZKrsVtbga13AaXsw8pK9sL24EAEEBj7PK
BdrMahwwlqwobEJCfYHREUxPXKOBZTIShzU9CAqJCPOKJPVADAg6Wp9e0cOLCslw
2I2wac6YUFbYNamSGptUps3L+VjqFpcLcK8xa09ksg2DAgMBAAGjMjAwMB0GA1Ud
DgQWBBRPnGa1Gb48jRkZFx2ExfM+I2ajEDAPBgNVHRMBAf8EBTADAQH/MA0GCSqG
SIb3DQEBCwUAA4IBAQACUaJ5IE+zpzh+lps2LVLYMlG3S3xSKb0WGSnWG0u3We/T
r/kl9qwvwmgxzwZDIeSWUL8hD2queVFFEY1qWpJYWTVMQANvmy2pgOQYGSSjcme0
wu/pKDoT5CrfUD6RVuebrLe+FlG9/iaqIxJ1gAjk9k81N24kwAQigC+Iv6Rd6RKm
mzfZam/VXsjtajs/VwoN8MWk9aNlEOYRtoFwCgYUKahBBkatcZ5xpPsrM/6MX/EW
MIxz6ddtxMwzHZBy8E3rmAxMW7Pubz/cwX/x3ruV6oJ9wgEccf7oeSFyZ03N3+IH
T74ktbaV49Z7B5vT0Pk/cuKA6jMawuHU99Hrbfjt
-----END CERTIFICATE-----`;

describe("expanded parser & export formatting", () => {
  it("parses https, socks4, socks4a, and user:pass@host:port specs", () => {
    assert.deepEqual(parseProxySpec("https://alice:s3cr3t@127.0.0.1:8443"), {
      protocol: "https",
      host: "127.0.0.1",
      port: 8443,
      username: "alice",
      password: "s3cr3t"
    });
    assert.deepEqual(parseProxySpec("socks4://alice@127.0.0.1:1080"), {
      protocol: "socks4",
      host: "127.0.0.1",
      port: 1080,
      username: "alice",
      password: ""
    });
    assert.deepEqual(parseProxySpec("socks4a://127.0.0.1:1080"), {
      protocol: "socks4a",
      host: "127.0.0.1",
      port: 1080,
      username: "",
      password: ""
    });
    assert.deepEqual(parseProxySpec("bob:p@ss@192.0.2.1:8080", "http"), {
      protocol: "http",
      host: "192.0.2.1",
      port: 8080,
      username: "bob",
      password: "p@ss"
    });
    assert.deepEqual(parseProxySpec("bob:pw@[::1]:1080", "socks5"), {
      protocol: "socks5",
      host: "::1",
      port: 1080,
      username: "bob",
      password: "pw"
    });

    const spec = parseProxySpec("socks5://alice:secret@127.0.0.1:1080");
    assert.equal(formatProxyExport(spec, "hostport"), "127.0.0.1:1080:alice:secret");
  });

  it("parses IP lists and rejects malformed IP entries", () => {
    assert.deepEqual(
      parseIpListText("# comment\n73.15.1.1, 172.58.1.1\n2001:db8::1\n"),
      ["73.15.1.1", "172.58.1.1", "2001:db8::1"]
    );
    assert.throws(() => parseIpListText("73.15.1.1\nbad-ip\n", "ips.txt"), /ips\.txt:2/);
  });
});

describe("SOCKS4/4a, HTTPS proxy, rotation, and filtering", () => {
  let echoServer;
  let echoPort;
  let socks4Server;
  let socks4Port;
  let httpsProxyServer;
  let httpsProxyPort;
  let rotatingEndpointServer;
  let rotatingEndpointPort;
  let socks5RelayServer;
  let socks5RelayPort;

  before(async () => {
    echoServer = net.createServer((sock) => {
      sock.on("data", (d) => sock.write(d));
    });
    await new Promise((r) => echoServer.listen(0, "127.0.0.1", r));
    echoPort = echoServer.address().port;

    // Minimal SOCKS4 + SOCKS4a mock server
    socks4Server = net.createServer((client) => {
      let buf = Buffer.alloc(0);
      let upstream = null;
      client.on("data", (chunk) => {
        if (upstream) {
          upstream.write(chunk);
          return;
        }
        buf = Buffer.concat([buf, chunk]);
        if (buf.length < 9) return;
        const userEnd = buf.indexOf(0x00, 8);
        if (userEnd === -1) return;
        const destPort = buf.readUInt16BE(2);
        const isSocks4a = buf[4] === 0 && buf[5] === 0 && buf[6] === 0 && buf[7] !== 0;
        let destHost = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
        let packetEnd = userEnd + 1;
        if (isSocks4a) {
          const hostEnd = buf.indexOf(0x00, userEnd + 1);
          if (hostEnd === -1) return;
          destHost = buf.subarray(userEnd + 1, hostEnd).toString("utf8");
          packetEnd = hostEnd + 1;
        }
        const leftover = buf.subarray(packetEnd);
        buf = Buffer.alloc(0);
        const connectHost = destHost === "localhost.mock" ? "127.0.0.1" : destHost;
        upstream = net.createConnection({ host: connectHost, port: destPort }, () => {
          client.write(Buffer.from([0x00, 0x5a, 0, 0, 0, 0, 0, 0]));
          if (leftover.length > 0) upstream.write(leftover);
        });
        upstream.on("data", (d) => client.write(d));
        upstream.on("end", () => client.end());
        upstream.on("error", () => client.destroy());
      });
      client.on("error", () => upstream?.destroy());
      client.on("close", () => upstream?.destroy());
    });
    await new Promise((r) => socks4Server.listen(0, "127.0.0.1", r));
    socks4Port = socks4Server.address().port;

    // TLS-wrapped HTTPS CONNECT proxy server
    httpsProxyServer = https.createServer({ key: TEST_KEY_PEM, cert: TEST_CERT_PEM }, (_req, res) => {
      res.writeHead(405).end();
    });
    httpsProxyServer.on("connect", (req, clientSocket, head) => {
      const expected = `Basic ${Buffer.from("tlsuser:tlspass").toString("base64")}`;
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
    await new Promise((r) => httpsProxyServer.listen(0, "127.0.0.1", r));
    httpsProxyPort = httpsProxyServer.address().port;

    let reqCounter = 0;
    rotatingEndpointServer = http.createServer((_req, res) => {
      reqCounter += 1;
      const ip = reqCounter % 2 === 1 ? "73.15.1.1" : "73.15.1.2";
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ip,
          country_code: "US",
          city: "Seattle",
          connection: { asn: 7922, isp: "Comcast Cable Communications" }
        })
      );
    });
    await new Promise((r) => rotatingEndpointServer.listen(0, "127.0.0.1", r));
    rotatingEndpointPort = rotatingEndpointServer.address().port;

    socks5RelayServer = net.createServer((client) => {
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
    await new Promise((r) => socks5RelayServer.listen(0, "127.0.0.1", r));
    socks5RelayPort = socks5RelayServer.address().port;
  });

  after(async () => {
    await Promise.all([
      new Promise((r) => echoServer.close(r)),
      new Promise((r) => socks4Server.close(r)),
      new Promise((r) => httpsProxyServer.close(r)),
      new Promise((r) => rotatingEndpointServer.close(r)),
      new Promise((r) => socks5RelayServer.close(r))
    ]);
  });

  it("tunnels data over SOCKS4 and SOCKS4a", async () => {
    const s4 = parseProxySpec(`socks4://user1@127.0.0.1:${socks4Port}`);
    const conn4 = await connectViaProxy(s4, "127.0.0.1", echoPort, 3000);
    const echoed4 = await new Promise((resolve, reject) => {
      conn4.socket.once("data", (d) => resolve(d.toString("utf8")));
      conn4.socket.once("error", reject);
      conn4.socket.write("ping-s4");
    });
    conn4.socket.destroy();
    assert.equal(echoed4, "ping-s4");

    const s4a = parseProxySpec(`socks4a://user1@127.0.0.1:${socks4Port}`);
    const conn4a = await connectViaProxy(s4a, "localhost.mock", echoPort, 3000);
    const echoed4a = await new Promise((resolve, reject) => {
      conn4a.socket.once("data", (d) => resolve(d.toString("utf8")));
      conn4a.socket.once("error", reject);
      conn4a.socket.write("ping-s4a");
    });
    conn4a.socket.destroy();
    assert.equal(echoed4a, "ping-s4a");
  });

  it("tunnels data over TLS-wrapped HTTPS CONNECT proxy", async () => {
    const httpsSpec = parseProxySpec(`https://tlsuser:tlspass@127.0.0.1:${httpsProxyPort}`);
    const conn = await connectViaProxy(httpsSpec, "127.0.0.1", echoPort, 3000, {
      tlsOptions: { rejectUnauthorized: false }
    });
    const echoed = await new Promise((resolve, reject) => {
      conn.socket.once("data", (d) => resolve(d.toString("utf8")));
      conn.socket.once("error", reject);
      conn.socket.write("ping-https");
    });
    conn.socket.destroy();
    assert.equal(echoed, "ping-https");
  });

  it("detects rotating exit IPs via checkRotation", async () => {
    const spec = parseProxySpec(`socks5://127.0.0.1:${socks5RelayPort}`);
    const res = await checkProxy(spec, {
      endpoint: `http://127.0.0.1:${rotatingEndpointPort}/`,
      checkRotation: true,
      timeoutMs: 3000
    });
    assert.equal(res.ok, true);
    assert.equal(res.rotation.checked, true);
    assert.equal(res.rotation.type, "rotating");
    assert.notEqual(res.rotation.firstIp, res.rotation.secondIp);
  });

  it("filters results by home broadband, native origin, cleanliness, country, latency, and AI, and exports CSV", () => {
    const rows = [
      { mode: "direct", ok: true, ip: "198.51.100.1", totalMs: 20 },
      {
        mode: "endpoint",
        proxy: "socks5://alice:***@1.1.1.1:1080",
        ok: true,
        ip: "73.15.1.1",
        country: "US",
        ipCategory: "residential",
        ipType: "isp",
        isResidential: true,
        isHomeBroadband: true,
        isNative: true,
        rirCountry: "US",
        risk: { score: 0, level: "low", isProxy: false, isVpn: false, isTor: false, isAbuser: false },
        totalMs: 120,
        ai: { passed: 2, total: 2, services: [{ service: "openai", ok: true }, { service: "claude", ok: true }] }
      },
      {
        mode: "endpoint",
        proxy: "socks5://bob:***@2.2.2.2:1080",
        ok: true,
        ip: "52.95.110.1",
        country: "US",
        ipCategory: "datacenter",
        ipType: "hosting",
        isResidential: false,
        isHomeBroadband: false,
        isNative: true,
        rirCountry: "US",
        risk: { score: 35, level: "medium", isProxy: false, isVpn: false, isTor: false, isAbuser: false },
        totalMs: 80,
        ai: { passed: 1, total: 2, services: [{ service: "openai", ok: true }, { service: "claude", ok: false }] }
      }
    ];

    const filtered = filterCheckResults(rows, {
      onlyHomeBroadband: true,
      onlyNative: true,
      cleanOnly: true,
      countries: ["US"],
      maxLatency: 200,
      requireAi: ["openai", "claude"]
    });
    assert.equal(filtered.matchedCount, 1);
    assert.equal(filtered.filteredOutCount, 1);
    assert.equal(filtered.results.length, 2); // direct baseline + 1 matched proxy

    const csv = formatExport(
      filtered.results.filter((r) => r.mode !== "direct"),
      new WeakMap(),
      "csv"
    );
    assert.match(csv, /^status,proxy,latency_ms,/);
    assert.match(csv, /socks5:\/\/alice:\*\*\*@1\.1\.1\.1:1080/);
  });

  it("supports CLI filtering, --direct leak detection, --jsonl, and CSV export", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "proxy-check-v3-"));
    const csvPath = path.join(tmpDir, "matched.csv");
    const fixedServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ip: "73.15.1.1",
          country_code: "US",
          city: "Seattle",
          connection: { asn: 7922, isp: "Comcast Cable Communications" }
        })
      );
    });
    await new Promise((r) => fixedServer.listen(0, "127.0.0.1", r));
    const fixedPort = fixedServer.address().port;

    try {
      const cliRun = await new Promise((resolve, reject) => {
        const child = spawn(
          process.execPath,
          [
            CLI_BIN_PATH,
            "--proxy",
            `socks5://user:supersecret@127.0.0.1:${socks5RelayPort}`,
            "--endpoint",
            `http://127.0.0.1:${fixedPort}/`,
            "--direct",
            "--only-home",
            "--export-ok",
            csvPath,
            "--export-format",
            "csv",
            "--jsonl"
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

      assert.equal(cliRun.status, 0, cliRun.stderr);
      assert.equal(cliRun.stdout.includes("supersecret"), false);
      const lines = cliRun.stdout.trim().split("\n").map((l) => JSON.parse(l));
      assert.equal(lines.length, 2);
      assert.equal(lines[0].mode, "direct");
      assert.equal(lines[1].leakedDirectIp, true);

      const csvContent = await fs.readFile(csvPath, "utf8");
      assert.equal(csvContent.includes("supersecret"), false);
      assert.match(csvContent, /73\.15\.1\.1/);
    } finally {
      await new Promise((r) => fixedServer.close(r));
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
