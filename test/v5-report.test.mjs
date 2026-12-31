import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildDiagnosticVerdict,
  computeIpGrade,
  evaluateAiResponse,
  evaluateMediaResponse,
  extractMediaRegion,
  generateHtmlReport,
  generatePdfReport,
  inspectTimezoneAlignment,
  REPORT_AI_SERVICES
} from "../src/index.mjs";
import { formatDetailCard, parseCliArgs } from "../src/cli.mjs";

const CLI_BIN_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../bin/proxy-check.mjs"
);
const ANSI_RE = /\x1b\[[0-9;]*m/g;

function buildSampleReportRow(overrides = {}) {
  return {
    mode: "direct",
    protocol: "direct",
    provider: "anbolink",
    ok: true,
    ip: "38.75.222.19",
    country: "US",
    countryName: "United States",
    city: "Los Angeles",
    region: "California",
    zip: "90013",
    latitude: 34.0549,
    longitude: -118.2426,
    asn: "AS174",
    asName: "Cogent Communications, LLC",
    isp: "Cogent Communications",
    asnType: "isp",
    companyType: "isp",
    usageType: "ISP",
    addressType: "Unicast",
    cidr: "38.75.216.0/21",
    domain: "cogentco.com",
    timezone: "America/Los_Angeles",
    timezoneOffset: "-08:00",
    timezoneCheck: {
      ipTimezone: "America/Los_Angeles",
      ipOffset: "-08:00",
      localTimezone: "Asia/Shanghai",
      localOffset: "+08:00",
      aligned: false
    },
    label: "Dual ISP Residential",
    ipCategory: "residential",
    isResidential: true,
    isHomeBroadband: false,
    dualIsp: true,
    ipOrigin: "native",
    isNative: true,
    rirCountry: "US",
    rdns: "host-38-75-222-19.example.net",
    purity: {
      purityPercent: 98,
      riskPercent: 0,
      tier: "very_clean",
      category: "dual_isp",
      nativeStatus: "native",
      isBroadcast: false,
      deductions: []
    },
    risk: {
      score: 0,
      level: "low",
      isDatacenter: false,
      isMobile: false,
      isProxy: false,
      isResidentialProxy: false,
      isVpn: false,
      isTor: false,
      isAbuser: false,
      isCrawler: false
    },
    grade: { grade: "S", score: 100, summary: "Clean Dual-ISP Residential" },
    totalMs: 420,
    dnsMs: 6,
    timings: { dnsMs: 6, tcpMs: 142, tlsMs: 158, ttfbMs: 280, httpMs: 414, totalMs: 420 },
    trace: { ip: "38.75.222.19", loc: "US", colo: "LAX", tls: "TLSv1.3", http: "http/1.1", warp: "off" },
    dualStack: { ipv4: { ip: "38.75.222.19", country: "US" }, ipv6: null, mismatch: false },
    dns: {
      status: "ok",
      exitIp: "172.253.1.19",
      exitGeo: "United States - Google LLC",
      exitCountry: "United States",
      exitOrg: "Google LLC",
      systemServers: ["127.0.0.1"]
    },
    detectedLocalProxies: [{ port: 7890, protocol: "http", app: "Clash / Mihomo" }],
    ai: {
      ok: false,
      passed: 9,
      total: 10,
      services: REPORT_AI_SERVICES.map((key) =>
        key === "claude-web"
          ? {
              service: "claude-web",
              label: "Claude Web",
              ok: false,
              status: "cf_challenge",
              httpStatus: 403,
              latencyMs: 210,
              colo: "LAX"
            }
          : {
              service: key,
              label: key === "chatgpt" ? "ChatGPT Web" : key,
              ok: true,
              status: "ok",
              httpStatus: key === "chatgpt" ? 200 : 401,
              latencyMs: 185,
              region: key === "chatgpt" ? "US" : null
            }
      )
    },
    media: {
      ok: true,
      passed: 5,
      total: 5,
      services: [
        { service: "netflix", label: "Netflix", ok: true, status: "ok", httpStatus: 200, latencyMs: 240, region: "US" },
        { service: "youtube", label: "YouTube", ok: true, status: "ok", httpStatus: 200, latencyMs: 195, region: "US" },
        { service: "disney", label: "Disney+", ok: true, status: "ok", httpStatus: 200, latencyMs: 260, region: null },
        { service: "tiktok", label: "TikTok", ok: true, status: "ok", httpStatus: 200, latencyMs: 230, region: "US" },
        { service: "spotify", label: "Spotify", ok: true, status: "ok", httpStatus: 301, latencyMs: 180, region: null }
      ]
    },
    ...overrides
  };
}

describe("v0.5 diagnostic report, region extraction & PDF/HTML export", () => {
  it("grades dual_isp accurately instead of falling back to Standard IP", () => {
    const grade = computeIpGrade({
      ipCategory: "residential",
      isResidential: true,
      isHomeBroadband: false,
      dualIsp: true,
      isNative: true,
      risk: { score: 0, isTor: false },
      ai: { passed: 10, total: 10 },
      media: { passed: 5, total: 5 }
    });
    assert.equal(grade.grade, "S");
    assert.equal(grade.summary, "Clean Dual-ISP Residential");

    const bcast = computeIpGrade({
      ipCategory: "residential",
      isResidential: true,
      isHomeBroadband: false,
      dualIsp: true,
      isNative: false,
      risk: { score: 10, isTor: false }
    });
    assert.equal(bcast.summary, "Broadcast Dual-ISP Residential");
  });

  it("supports claude-web CF detection and media region extraction", () => {
    assert.equal(evaluateAiResponse("claude-web", { statusCode: 200 }).ok, true);
    assert.equal(
      evaluateAiResponse("claude-web", {
        statusCode: 403,
        headers: { "cf-mitigated": "challenge" },
        body: "Just a moment"
      }).status,
      "cf_challenge"
    );

    assert.equal(
      extractMediaRegion("netflix", {
        headers: { "x-originating-url": "http://www.netflix.com/us/title/70143836" }
      }),
      "US"
    );
    assert.equal(
      extractMediaRegion("netflix", { body: '{"country":"JP"}' }),
      "JP"
    );
    assert.equal(
      extractMediaRegion("youtube", { body: '{"GL":"SG","other":1}' }),
      "SG"
    );
    assert.equal(
      extractMediaRegion("tiktok", { body: '{"region":"US"}' }),
      "US"
    );
    const nfRes = evaluateMediaResponse("netflix", {
      statusCode: 200,
      body: '{"country":"US"}'
    });
    assert.equal(nfRes.detail, "Full Unlock");
    assert.equal(nfRes.region, "US");
  });

  it("computes timezone alignment and diagnostic verdict", () => {
    const tz = inspectTimezoneAlignment("America/Los_Angeles", "-08:00");
    assert.equal(tz.ipTimezone, "America/Los_Angeles");
    assert.equal(typeof tz.localOffset, "string");
    assert.equal(typeof tz.aligned, "boolean");

    const row = buildSampleReportRow();
    const verdict = buildDiagnosticVerdict(row, { share: false });
    assert.match(verdict.suitability.aiApi, /Optimal/);
    assert.match(verdict.suitability.aiWeb, /CF Challenge/);
    assert.match(verdict.suitability.streaming, /Full Unlock/);
    assert.match(verdict.headline, /Claude Web/);

    const shareVerdict = buildDiagnosticVerdict(row, { share: true });
    assert.equal(
      shareVerdict.notices.some((n) => n.includes("System timezone")),
      false
    );
    assert.equal(
      shareVerdict.notices.some((n) => n.includes("local proxy")),
      false
    );
  });

  it("renders aligned 5-section terminal report box and masks secrets in --share mode", () => {
    const row = buildSampleReportRow();
    const card = formatDetailCard(row, { color: true, share: false });
    const plainLines = card.split("\n").map((l) => l.replace(ANSI_RE, ""));
    const lengths = new Set(plainLines.map((l) => l.length));
    assert.equal(lengths.size, 1, `Uneven box widths: ${[...lengths].join(", ")}\n${plainLines.join("\n")}`);
    assert.match(plainLines.join("\n"), /01 · IP & ROUTING INTELLIGENCE/);
    assert.match(plainLines.join("\n"), /02 · PURITY & FRAUD RISK ASSESSMENT/);
    assert.match(plainLines.join("\n"), /03 · NETWORK, DUAL-STACK & DNS DIAGNOSTICS/);
    assert.match(plainLines.join("\n"), /04 · AI & STREAMING UNLOCKS/);
    assert.match(plainLines.join("\n"), /05 · DIAGNOSTIC VERDICT/);
    assert.match(plainLines.join("\n"), /TCP 142ms · TLS 158ms · DNS 6ms/);
    assert.match(plainLines.join("\n"), /Clash \/ Mihomo/);
    // Ensure old duplicated table header is completely gone
    assert.doesNotMatch(plainLines.join("\n"), /SERVICE\s+STATUS\s+HTTP/);

    const shareCard = formatDetailCard(row, { color: false, share: true });
    assert.match(shareCard, /38\.75\.\*\.\*/);
    assert.match(shareCard, /172\.253\.\*\.\*/);
    assert.doesNotMatch(shareCard, /38\.75\.222\.19/);
    assert.doesNotMatch(shareCard, /172\.253\.1\.19/);
    assert.doesNotMatch(shareCard, /host-38-75-222-19\.example\.net/);
    assert.doesNotMatch(shareCard, /System DNS/);
    assert.doesNotMatch(shareCard, /90013/);
    assert.doesNotMatch(shareCard, /34\.0549/);
    assert.doesNotMatch(shareCard, /Asia\/Shanghai/);
    assert.doesNotMatch(shareCard, /Clash \/ Mihomo/);
    assert.match(shareCard, /Tested via npx @anbowork\/proxy-check-cli/);
  });

  it("generates valid vector PDF 1.4 and HTML reports without leaking IP/secrets", () => {
    const row = buildSampleReportRow({
      mode: "endpoint",
      proxy: "socks5://alice:***@38.75.222.19:1080"
    });
    const pdf = generatePdfReport([row], { share: true });
    const pdfText = pdf.toString("latin1");
    assert.ok(pdfText.startsWith("%PDF-1.4\n"));
    assert.ok(pdfText.includes("xref\n"));
    assert.ok(pdfText.trimEnd().endsWith("%%EOF"));
    assert.ok(pdfText.includes("PROXY-CHECK DIAGNOSTIC REPORT"));
    assert.ok(pdfText.includes("38.75.*.*"));
    assert.equal(pdfText.includes("38.75.222.19"), false);
    assert.equal(pdfText.includes("172.253.1.19"), false);

    // Verify exact xref byte offset integrity
    const startXrefMatch = pdfText.match(/startxref\n(\d+)\n%%EOF/);
    assert.ok(startXrefMatch);
    const xrefPos = Number(startXrefMatch[1]);
    assert.equal(pdf.subarray(xrefPos, xrefPos + 4).toString("latin1"), "xref");

    const html = generateHtmlReport([row], { share: true });
    assert.match(html, /<!doctype html>/i);
    assert.match(html, /38\.75\.\*\.\*/);
    assert.doesNotMatch(html, /38\.75\.222\.19/);
    assert.doesNotMatch(html, /90013/);
  });

  it("parses --no-media, --pdf, and --report flags and writes files via CLI", async () => {
    assert.equal(parseCliArgs(["--no-media"]).noMedia, true);
    assert.equal(parseCliArgs(["--pdf"]).pdf, "proxy-check-report.pdf");
    assert.equal(parseCliArgs(["--pdf", "out.pdf"]).pdf, "out.pdf");
    assert.equal(parseCliArgs(["--pdf=custom.pdf"]).pdf, "custom.pdf");
    assert.equal(parseCliArgs(["--report", "out.html"]).report, "out.html");

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "proxy-check-v5-"));
    const pdfPath = path.join(tmpDir, "diag.pdf");
    const htmlPath = path.join(tmpDir, "diag.html");
    const mockServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ip: "73.15.1.1",
          countryCode: "US",
          country: "United States",
          city: "Los Angeles",
          region: "California",
          asn: "AS7922",
          asName: "Comcast Cable Communications, LLC",
          isp: "Comcast",
          asnType: "isp",
          companyType: "isp",
          usageType: "HOME",
          purity: {
            purityPercent: 100,
            riskPercent: 0,
            tier: "very_clean",
            category: "home",
            nativeStatus: "native",
            isBroadcast: false,
            deductions: []
          }
        })
      );
    });
    await new Promise((r) => mockServer.listen(0, "127.0.0.1", r));
    const port = mockServer.address().port;

    try {
      const runCli = (args) =>
        new Promise((resolve, reject) => {
          const cleanEnv = { ...process.env };
          for (const k of ["ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]) {
            delete cleanEnv[k];
          }
          const child = spawn(process.execPath, [CLI_BIN_PATH, ...args], {
            stdio: ["ignore", "pipe", "pipe"],
            env: cleanEnv
          });
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
          child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
          child.on("error", reject);
          child.on("close", (status) => resolve({ status, stdout, stderr }));
        });

      const pdfRun = await runCli([
        "--endpoint",
        `http://127.0.0.1:${port}/`,
        "--no-ai",
        "--no-media",
        "--pdf",
        pdfPath
      ]);
      assert.equal(pdfRun.status, 0, pdfRun.stderr);
      assert.match(pdfRun.stdout, /Report saved \(PDF,/);
      const pdfBytes = await fs.readFile(pdfPath);
      assert.ok(pdfBytes.subarray(0, 8).toString("latin1").startsWith("%PDF-1.4"));

      const htmlRun = await runCli([
        "--endpoint",
        `http://127.0.0.1:${port}/`,
        "--no-ai",
        "--no-media",
        "--share",
        "--report",
        htmlPath
      ]);
      assert.equal(htmlRun.status, 0, htmlRun.stderr);
      const htmlText = await fs.readFile(htmlPath, "utf8");
      assert.match(htmlText, /73\.15\.\*\.\*/);
      assert.doesNotMatch(htmlText, /73\.15\.1\.1/);
    } finally {
      await new Promise((r) => mockServer.close(r));
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
