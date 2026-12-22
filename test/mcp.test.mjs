import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { createMcpHandler, MCP_TOOLS } from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN_PATH = path.resolve(__dirname, "../bin/proxy-check.mjs");
const PKG_PATH = path.resolve(__dirname, "../package.json");
const SERVER_JSON_PATH = path.resolve(__dirname, "../server.json");

describe("MCP server JSON-RPC 2.0 handler", () => {
  it("handles initialize, ping, notifications, tools/list, and unknown methods", async () => {
    const handle = createMcpHandler();

    const initRes = await handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    assert.equal(initRes.id, 1);
    assert.equal(initRes.result.protocolVersion, "2025-03-26");
    assert.equal(initRes.result.serverInfo.name, "proxy-check-cli");
    assert.ok(initRes.result.capabilities.tools);
    assert.equal(typeof initRes.result.instructions, "string");
    assert.ok(initRes.result.instructions.length > 0);

    const legacyInitRes = await handle({
      jsonrpc: "2.0",
      id: 11,
      method: "initialize",
      params: { protocolVersion: "2024-11-05" }
    });
    assert.equal(legacyInitRes.result.protocolVersion, "2024-11-05");

    const notifRes = await handle({ jsonrpc: "2.0", method: "notifications/initialized" });
    assert.equal(notifRes, null);

    const pingRes = await handle({ jsonrpc: "2.0", id: 2, method: "ping" });
    assert.deepEqual(pingRes.result, {});

    const listRes = await handle({ jsonrpc: "2.0", id: 3, method: "tools/list" });
    assert.equal(listRes.result.tools.length, MCP_TOOLS.length);
    assert.deepEqual(
      listRes.result.tools.map((t) => t.name),
      ["check_ip", "check_proxy", "check_ai_access", "filter_proxies", "scan_local_proxies"]
    );
    for (const tool of listRes.result.tools) {
      assert.ok(tool.annotations, `Missing annotations on ${tool.name}`);
      assert.equal(typeof tool.annotations.title, "string");
      assert.ok(tool.annotations.title.length > 0);
      assert.equal(tool.annotations.readOnlyHint, true);
      assert.equal(tool.annotations.destructiveHint, false);
      assert.equal(tool.annotations.idempotentHint, true);
      assert.equal(tool.annotations.openWorldHint, true);
    }

    const unknownRes = await handle({ jsonrpc: "2.0", id: 4, method: "unknown/method" });
    assert.equal(unknownRes.error.code, -32601);
  });

  it("keeps server.json aligned with package.json and MCP Registry schema constraints", () => {
    const pkg = JSON.parse(fs.readFileSync(PKG_PATH, "utf8"));
    const server = JSON.parse(fs.readFileSync(SERVER_JSON_PATH, "utf8"));
    const validMimeTypes = new Set([
      "image/png",
      "image/jpeg",
      "image/jpg",
      "image/svg+xml",
      "image/webp"
    ]);

    assert.equal(server.version, pkg.version);
    assert.equal(server.packages[0].version, pkg.version);
    assert.ok(server.description.length <= 100);
    assert.ok(Array.isArray(server.icons) && server.icons.length >= 1);
    for (const icon of server.icons) {
      assert.equal(typeof icon.src, "string");
      assert.ok(icon.src.startsWith("https://"));
      assert.ok(icon.src.length <= 255);
      assert.ok(validMimeTypes.has(icon.mimeType));
      assert.ok(Array.isArray(icon.sizes) && icon.sizes.length >= 1);
      for (const size of icon.sizes) {
        assert.match(size, /^(\d+x\d+|any)$/);
      }
    }
  });

  it("dispatches all 4 MCP tools cleanly and masks passwords", async () => {
    const handle = createMcpHandler({
      toolDeps: {
        checkDirect: async () => ({
          mode: "direct",
          proxy: "direct (no proxy)",
          ip: "203.0.113.99",
          ok: true,
          ipCategory: "residential",
          isHomeBroadband: true,
          isNative: true,
          risk: { score: 0, level: "low" }
        }),
        checkIp: async (ip) => ({
          mode: "ip",
          ip,
          ok: true,
          ipCategory: "residential",
          isHomeBroadband: true,
          isNative: true,
          risk: { score: 0, level: "low" }
        }),
        checkProxy: async (spec) => ({
          mode: "endpoint",
          proxy: `${spec.protocol}://${spec.username}:***@${spec.host}:${spec.port}`,
          ok: true,
          ip: "73.15.1.1",
          country: "US",
          ipCategory: spec.host === "home.example" ? "residential" : "datacenter",
          isResidential: spec.host === "home.example",
          isHomeBroadband: spec.host === "home.example",
          isNative: true,
          risk: { score: spec.host === "home.example" ? 5 : 40, level: "low" },
          totalMs: 120,
          ai: { ok: true, passed: 1, total: 1, services: [{ service: "openai", ok: true }] }
        }),
        checkAiAccess: async () => ({
          ok: true,
          passed: 2,
          total: 2,
          failedServices: [],
          services: [
            { service: "openai", ok: true, status: "ok" },
            { service: "claude", ok: true, status: "ok" }
          ]
        }),
        scanLocalProxies: async () => ({
          direct: { mode: "direct", ok: true, ip: "198.51.100.1", country: "JP" },
          detectedPorts: [{ port: 7890, protocol: "http", app: "Clash / Mihomo" }],
          proxies: [{ mode: "endpoint", ok: true, app: "Clash / Mihomo (:7890)", ip: "73.15.1.1", country: "US", leakedDirectIp: false }]
        })
      }
    });

    const ipCall = await handle({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "check_ip", arguments: { ips: ["73.15.1.1"] } }
    });
    assert.equal(ipCall.result.isError, false);
    const ipPayload = JSON.parse(ipCall.result.content[0].text);
    assert.equal(ipPayload.summary.passed, 1);
    assert.equal(ipPayload.results[0].isHomeBroadband, true);

    const selfIpCall = await handle({
      jsonrpc: "2.0",
      id: 101,
      method: "tools/call",
      params: { name: "check_ip", arguments: {} }
    });
    assert.equal(selfIpCall.result.isError, false);
    const selfIpPayload = JSON.parse(selfIpCall.result.content[0].text);
    assert.equal(selfIpPayload.summary.total, 1);
    assert.equal(selfIpPayload.summary.passed, 1);
    assert.equal(selfIpPayload.results[0].mode, "direct");
    assert.equal(selfIpPayload.results[0].ip, "203.0.113.99");

    const emptyIpCall = await handle({
      jsonrpc: "2.0",
      id: 102,
      method: "tools/call",
      params: { name: "check_ip", arguments: { ips: [] } }
    });
    assert.equal(emptyIpCall.result.isError, false);
    assert.equal(JSON.parse(emptyIpCall.result.content[0].text).results[0].mode, "direct");

    const proxyCall = await handle({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "check_proxy",
        arguments: { proxies: ["socks5://alice:topsecret@home.example:1080"] }
      }
    });
    assert.equal(proxyCall.result.content[0].text.includes("topsecret"), false);

    const aiCall = await handle({
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: { name: "check_ai_access", arguments: { services: ["openai", "claude"] } }
    });
    assert.equal(JSON.parse(aiCall.result.content[0].text).passed, 2);

    const filterCall = await handle({
      jsonrpc: "2.0",
      id: 13,
      method: "tools/call",
      params: {
        name: "filter_proxies",
        arguments: {
          proxies: ["socks5://u:p@home.example:1080", "socks5://u:p@dc.example:1080"],
          onlyHomeBroadband: true,
          cleanOnly: true
        }
      }
    });
    const filterPayload = JSON.parse(filterCall.result.content[0].text);
    assert.equal(filterPayload.summary.matched, 1);
    assert.equal(filterPayload.summary.filteredOut, 1);

    const scanCall = await handle({
      jsonrpc: "2.0",
      id: 14,
      method: "tools/call",
      params: { name: "scan_local_proxies", arguments: { aiServices: ["openai"] } }
    });
    assert.equal(scanCall.result.isError, false);
    const scanPayload = JSON.parse(scanCall.result.content[0].text);
    assert.equal(scanPayload.detectedPorts.length, 1);
    assert.equal(scanPayload.proxies[0].leakedDirectIp, false);
  });

  it("runs stdio MCP subprocess via `proxy-check mcp` without stdout pollution", async () => {
    const output = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [CLI_BIN_PATH, "mcp"], {
        stdio: ["pipe", "pipe", "pipe"]
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
      child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
      child.on("error", reject);
      child.on("close", (code) => resolve({ code, stdout, stderr }));

      child.stdin.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })}\n`
      );
      child.stdin.write(
        `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`
      );
      child.stdin.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })}\n`
      );
      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "check_ip", arguments: { ips: ["not-an-ip"] } }
        })}\n`
      );
      child.stdin.end();
    });

    assert.equal(output.code, 0, output.stderr);
    const lines = output.stdout.trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(lines.length, 3);
    assert.equal(lines[0].id, 1);
    assert.equal(lines[1].id, 2);
    assert.equal(lines[1].result.tools.length, 5);
    assert.equal(lines[2].id, 3);
    const parsedCheckIp = JSON.parse(lines[2].result.content[0].text);
    assert.equal(parsedCheckIp.summary.failed, 1);
  });
});
