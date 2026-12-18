import assert from "node:assert/strict";
import http from "node:http";
import { after, before, describe, it } from "node:test";
import {
  analyzeRdns,
  checkIp,
  classifyIpProfile,
  extractGeoSummary,
  extractIpIntel
} from "../src/index.mjs";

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
  });
});
