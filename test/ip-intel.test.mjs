import assert from "node:assert/strict";
import http from "node:http";
import { after, before, describe, it } from "node:test";
import {
  DEFAULT_ENDPOINT,
  SUPPORTED_PROVIDERS,
  analyzeRdns,
  checkIp,
  classifyIpProfile,
  extractGeoSummary,
  extractIpIntel,
  resolveProviderEndpoints
} from "../src/index.mjs";

describe("single unified source (anbolink)", () => {
  it("resolves default and auto to anbolink and rejects deprecated third-party providers", () => {
    assert.equal(DEFAULT_ENDPOINT, "https://www.anbolink.com/ip?format=json");
    assert.deepEqual(SUPPORTED_PROVIDERS, ["anbolink"]);
    assert.deepEqual(resolveProviderEndpoints(), [
      { provider: "anbolink", url: "https://www.anbolink.com/ip?format=json" }
    ]);
    assert.deepEqual(resolveProviderEndpoints("auto", "8.8.8.8"), [
      { provider: "anbolink", url: "https://www.anbolink.com/ip?ip=8.8.8.8&format=json" }
    ]);
    for (const removed of ["ipquery", "ipwho", "ip-api", "ipapi", "ipinfo"]) {
      assert.throws(() => resolveProviderEndpoints(removed), /only single source "anbolink"/i);
    }
  });

  it("extracts and classifies real anbolink.com/ip?format=json payloads faithfully", () => {
    const dcPayload = {
      ip: "8.8.8.8",
      ipVersion: 4,
      countryCode: "US",
      region: "California",
      city: "Mountain View",
      timezone: { name: "America/Los_Angeles", offset: "-08:00" },
      asn: "AS15169",
      asName: "Google LLC",
      asnType: "hosting",
      isp: "Google LLC",
      companyType: "isp",
      usageType: "DCH",
      addressType: "Anycast",
      isAbuser: false,
      security: {
        isProxy: false,
        isVpn: false,
        isTor: false,
        isDatacenter: true,
        isResidentialProxy: false,
        proxyType: "DCH"
      },
      sources: ["ipregistry"],
      purity: {
        purityPercent: 80,
        riskPercent: 20,
        tier: "clean",
        category: "datacenter",
        nativeStatus: "non_native",
        isBroadcast: false,
        deductions: [{ key: "datacenter", delta: -15 }, { key: "anycast", delta: -5 }]
      }
    };
    assert.deepEqual(extractGeoSummary(dcPayload), {
      ip: "8.8.8.8",
      country: "US",
      city: "Mountain View",
      asn: "AS15169",
      isp: "Google LLC"
    });
    const dcProfile = classifyIpProfile(extractIpIntel(dcPayload));
    assert.equal(dcProfile.ipCategory, "datacenter");
    assert.equal(dcProfile.ipOrigin, "non_native");
    assert.equal(dcProfile.isNative, false);
    assert.equal(dcProfile.risk.score, 20);
    assert.equal(dcProfile.risk.level, "low");

    const homeProfile = classifyIpProfile(
      extractIpIntel({
        ip: "73.15.1.1",
        countryCode: "US",
        city: "Los Angeles",
        asn: "AS7922",
        asnType: "isp",
        companyType: "isp",
        isp: "Comcast",
        usageType: "HOME",
        security: { isProxy: false, isVpn: false, isTor: false, isDatacenter: false },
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
    assert.equal(homeProfile.ipCategory, "residential");
    assert.equal(homeProfile.isHomeBroadband, true);
    assert.equal(homeProfile.isResidential, true);
    assert.equal(homeProfile.isNative, true);
    assert.equal(homeProfile.ipOrigin, "native");

    const dualIspProfile = classifyIpProfile(
      extractIpIntel({
        ip: "38.75.222.19",
        countryCode: "US",
        asn: "AS174",
        asnType: "isp",
        companyType: "isp",
        security: { isProxy: false, isVpn: false, isTor: false, isDatacenter: false },
        purity: {
          purityPercent: 94,
          riskPercent: 6,
          tier: "very_clean",
          category: "dual_isp",
          nativeStatus: "broadcast",
          isBroadcast: true,
          deductions: [{ key: "broadcast", delta: -6 }]
        }
      })
    );
    assert.equal(dualIspProfile.ipCategory, "residential");
    assert.equal(dualIspProfile.dualIsp, true);
    assert.equal(dualIspProfile.ipOrigin, "broadcast");
    assert.equal(dualIspProfile.isNative, false);
    assert.equal(dualIspProfile.risk.score, 6);
  });
});

describe("ip-intel extraction & classification", () => {
  it("extracts geo summary (5 legacy keys) and rich intel across provider schemas", () => {
    const ipqueryPayload = {
      ip: "73.15.1.1",
      isp: {
        asn: "AS7922",
        org: "Comcast Cable Communications, LLC",
        isp: "Comcast Cable Communications, LLC"
      },
      location: {
        country: "United States",
        country_code: "US",
        city: "Los Angeles",
        state: "California",
        timezone: "America/Los_Angeles"
      },
      risk: {
        is_mobile: false,
        is_vpn: false,
        is_tor: false,
        is_proxy: false,
        is_datacenter: false,
        risk_score: 0
      }
    };

    assert.deepEqual(extractGeoSummary(ipqueryPayload), {
      ip: "73.15.1.1",
      country: "US",
      city: "Los Angeles",
      asn: "AS7922",
      isp: "Comcast Cable Communications, LLC"
    });

    const intel = extractIpIntel(ipqueryPayload);
    assert.equal(intel.region, "California");
    assert.equal(intel.timezone, "America/Los_Angeles");
    assert.equal(intel.providerRiskScore, 0);
    assert.equal(intel.flags.isDatacenter, false);
    assert.equal(intel.flags.isTor, false);

    const ipApiPayload = {
      status: "success",
      countryCode: "US",
      regionName: "Georgia",
      city: "Atlanta",
      isp: "T-Mobile USA, Inc.",
      org: "T-Mobile USA",
      as: "AS21928 T-Mobile USA, Inc.",
      reverse: "sub.spmode.ne.jp",
      mobile: true,
      proxy: false,
      hosting: false,
      query: "172.58.1.1"
    };
    const mobileIntel = extractIpIntel(ipApiPayload);
    assert.equal(mobileIntel.ip, "172.58.1.1");
    assert.equal(mobileIntel.asn, "AS21928");
    assert.equal(mobileIntel.flags.isMobile, true);
    assert.equal(mobileIntel.rdns, "sub.spmode.ne.jp");
  });

  it("analyzes rDNS PTR patterns accurately", () => {
    assert.equal(analyzeRdns("c-73-15-1-1.hsd1.ca.comcast.net").signal, "residential");
    assert.equal(analyzeRdns("ec2-52-95-110-1.compute-1.amazonaws.com").signal, "datacenter");
    assert.equal(analyzeRdns("berlin01.tor-exit.artikel10.org").signal, "tor_proxy");
    assert.equal(analyzeRdns("user-123.spmode.ne.jp").signal, "mobile");
    assert.equal(analyzeRdns("unknown-host.example.org").signal, "unknown");
  });

  it("distinguishes home broadband, mobile, datacenter, transit, Tor, and native vs broadcast", () => {
    const homeProfile = classifyIpProfile({
      country: "US",
      asn: "AS7922",
      isp: "Comcast Cable Communications",
      rdns: "c-73-15-1-1.hsd1.ca.comcast.net",
      rirCountry: "US",
      providerRiskScore: 0,
      flags: { isDatacenter: false, isMobile: false, isProxy: false, isVpn: false, isTor: false }
    });
    assert.equal(homeProfile.ipCategory, "residential");
    assert.equal(homeProfile.isResidential, true);
    assert.equal(homeProfile.isHomeBroadband, true);
    assert.equal(homeProfile.dualIsp, true);
    assert.equal(homeProfile.ipOrigin, "native");
    assert.equal(homeProfile.isNative, true);
    assert.equal(homeProfile.risk.level, "low");

    const cogentProfile = classifyIpProfile({
      country: "US",
      asn: "AS174",
      isp: "Cogent Communications, LLC",
      rirCountry: "US",
      providerRiskScore: 0,
      flags: { isDatacenter: false }
    });
    assert.equal(cogentProfile.ipCategory, "datacenter");
    assert.equal(cogentProfile.isHomeBroadband, false);
    assert.equal(cogentProfile.ipType, "hosting");

    const mobileProfile = classifyIpProfile({
      country: "US",
      asn: "AS21928",
      isp: "T-Mobile USA, Inc.",
      rirCountry: "US",
      flags: { isMobile: true, isDatacenter: false }
    });
    assert.equal(mobileProfile.ipCategory, "mobile");
    assert.equal(mobileProfile.isResidential, true);
    assert.equal(mobileProfile.isHomeBroadband, false);

    const broadcastTorProfile = classifyIpProfile({
      country: "JP",
      asn: "AS60729",
      isp: "Stiftung Erneuerbare Freiheit",
      rdns: "berlin01.tor-exit.artikel10.org",
      rirCountry: "DE",
      providerRiskScore: 100,
      flags: { isTor: true, isDatacenter: true }
    });
    assert.equal(broadcastTorProfile.ipCategory, "vpn_proxy");
    assert.equal(broadcastTorProfile.ipOrigin, "broadcast");
    assert.equal(broadcastTorProfile.isNative, false);
    assert.equal(broadcastTorProfile.risk.level, "high");
    assert.ok(broadcastTorProfile.risk.score >= 85);
  });
});

describe("checkIp local loopback", () => {
  let mockServer;
  let port;

  before(async () => {
    mockServer = http.createServer((req, res) => {
      if (req.url === "/err/73.15.1.1") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "rate_limited" }));
        return;
      }
      if (req.url.startsWith("/rir/")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            data: { located_resources: [{ resource: "73.0.0.0/8", location: "US" }] }
          })
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ip: "73.15.1.1",
          isp: {
            asn: "AS7922",
            org: "Comcast Cable Communications",
            isp: "Comcast Cable Communications"
          },
          location: { country_code: "US", city: "Los Angeles" },
          reverse: "c-73-15-1-1.hsd1.ca.comcast.net",
          risk: {
            is_mobile: false,
            is_vpn: false,
            is_tor: false,
            is_proxy: false,
            is_datacenter: false,
            risk_score: 0
          }
        })
      );
    });
    await new Promise((r) => mockServer.listen(0, "127.0.0.1", r));
    port = mockServer.address().port;
  });

  after(async () => {
    await new Promise((r) => mockServer.close(r));
  });

  it("inspects a valid IP via custom endpoint + RIR endpoint and rejects invalid IPs", async () => {
    const res = await checkIp("73.15.1.1", {
      endpoint: `http://127.0.0.1:${port}/ip/{ip}`,
      rirEndpointBase: `http://127.0.0.1:${port}/rir/`,
      deep: true,
      timeoutMs: 3000
    });
    assert.equal(res.ok, true);
    assert.equal(res.mode, "ip");
    assert.equal(res.ipCategory, "residential");
    assert.equal(res.isHomeBroadband, true);
    assert.equal(res.isNative, true);
    assert.equal(res.rirCountry, "US");

    const invalid = await checkIp("not-an-ip");
    assert.equal(invalid.ok, false);
    assert.match(invalid.error, /Invalid IP address/i);

    const errPayload = await checkIp("73.15.1.1", {
      endpoint: `http://127.0.0.1:${port}/err/{ip}`,
      deep: false,
      timeoutMs: 3000
    });
    assert.equal(errPayload.ok, false);
    assert.match(errPayload.error, /rate_limited/i);
  });
});
