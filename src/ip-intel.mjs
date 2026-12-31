import dns from "node:dns/promises";
import net from "node:net";

export const DEFAULT_ENDPOINT = "https://www.anbolink.com/ip?format=json";
export const DEFAULT_RIR_ENDPOINT_BASE = null;

export const PROVIDERS = {
  anbolink: {
    name: "anbolink",
    selfUrl: () => "https://www.anbolink.com/ip?format=json",
    ipUrl: (ip) => `https://www.anbolink.com/ip?ip=${encodeURIComponent(ip)}&format=json`
  }
};

export const SUPPORTED_PROVIDERS = ["anbolink"];

/**
 * Resolve ordered IP intelligence endpoint URLs for a provider name.
 * Defaults to the single unified AnboVPN Ipregistry source (`anbolink`).
 * @param {string} [provider="anbolink"]
 * @param {string | null} [targetIp=null]
 * @returns {Array<{ provider: string, url: string }>}
 */
export function resolveProviderEndpoints(provider = "anbolink", targetIp = null) {
  const key = (provider || "anbolink").toLowerCase();
  if (key === "auto" || key === "anbolink") {
    return [
      {
        provider: "anbolink",
        url: targetIp ? PROVIDERS.anbolink.ipUrl(targetIp) : PROVIDERS.anbolink.selfUrl()
      }
    ];
  }
  const entry = PROVIDERS[key];
  if (!entry) {
    throw new Error(
      `Unsupported IP provider "${provider}" (only single source "anbolink" is supported; use --endpoint for custom URLs)`
    );
  }
  return [
    {
      provider: entry.name,
      url: targetIp ? entry.ipUrl(targetIp) : entry.selfUrl()
    }
  ];
}

const HOSTING_KEYWORDS = [
  "amazon",
  "aws",
  "google",
  "gcp",
  "microsoft",
  "azure",
  "digitalocean",
  "linode",
  "akamai connected",
  "vultr",
  "hetzner",
  "ovh",
  "contabo",
  "choopa",
  "leaseweb",
  "oracle",
  "alibaba",
  "aliyun",
  "tencent",
  "huawei cloud",
  "cloudflare",
  "fastly",
  "scaleway",
  "upcloud",
  "kamatera",
  "rackspace",
  "m247",
  "datacamp",
  "cdn77",
  "hostinger",
  "ionos",
  "cogent",
  "hurricane electric",
  "equinix",
  "dmit",
  "zenlayer",
  "bandwagon",
  "it7",
  "buyvm",
  "frantech",
  "clouvider",
  "datapacket",
  "xtom",
  "misaka",
  "teraswitch",
  "gcore",
  "g-core",
  "quadranet",
  "psychz",
  "racknerd",
  "colocrossing",
  "stark industries",
  "datacenter",
  "data center",
  "hosting",
  "cloud",
  "vps",
  "colo",
  "server",
  "dedicated"
];

const MOBILE_CARRIER_KEYWORDS = [
  "t-mobile",
  "tmobile",
  "verizon wireless",
  "at&t mobility",
  "sprint",
  "mint mobile",
  "cricket wireless",
  "docomo",
  "ntt docomo",
  "softbank mobile",
  "uq mobile",
  "sk telecom",
  "kt mobile",
  "singtel mobile",
  "cellular",
  "wireless",
  "mobility",
  "mobile"
];

const RESIDENTIAL_ISP_KEYWORDS = [
  "comcast",
  "xfinity",
  "verizon",
  "at&t",
  "charter",
  "spectrum",
  "cox",
  "centurylink",
  "frontier",
  "google fiber",
  "sonic",
  "optimum",
  "altice",
  "windstream",
  "mediacom",
  "earthlink",
  "deutsche telekom",
  "vodafone",
  "orange",
  "telefonica",
  "movistar",
  "british telecom",
  "bt group",
  "bt ",
  "sky uk",
  "talktalk",
  "virgin media",
  "proxad",
  "free sas",
  "sfr",
  "bouygues",
  "fastweb",
  "telecom italia",
  "swisscom",
  "kpn",
  "ziggo",
  "telia",
  "telenor",
  "ntt",
  "kddi",
  "softbank",
  "rakuten",
  "sony network",
  "nuro",
  "biglobe",
  "ocn",
  "chinanet",
  "china telecom",
  "china unicom",
  "china mobile",
  "china broadnet",
  "hinet",
  "chunghwa",
  "korea telecom",
  "sk broadband",
  "lg uplus",
  "singtel",
  "starhub",
  "myrepublic",
  "viewqwest",
  "bell canada",
  "rogers",
  "telus",
  "shaw",
  "telstra",
  "optus",
  "tpg",
  "rostelecom",
  "broadband",
  "fiber",
  "fibre",
  "cable",
  "residential",
  "home",
  "ftth",
  "fios",
  "adsl",
  "vdsl",
  "dsl",
  "telecom",
  "isp"
];

const EDUCATION_KEYWORDS = ["university", "college", "edu", "academic", "research network"];
const BUSINESS_KEYWORDS = ["corp", "enterprise", "bank", "financial", "insurance", "inc.", "llc"];

const RDNS_TOR_PROXY_PATTERNS = ["tor-exit", "torexit", "tor.", "proxy", "vpn", "exit-node"];
const RDNS_DATACENTER_PATTERNS = [
  "amazonaws.com",
  "googleusercontent.com",
  "bc.googleusercontent",
  "cloudapp",
  "azure",
  "vultrusercontent",
  "linodeusercontent",
  "digitalocean",
  "hetzner",
  "your-server.de",
  "ovh.",
  "contabo",
  "scaleway",
  "choopa",
  "m247",
  "leaseweb",
  "cloudflare",
  "fastly",
  "vps",
  "colo",
  "dedicated",
  "hosting",
  "datacenter"
];
const RDNS_MOBILE_PATTERNS = [
  "mobile",
  "cellular",
  "lte",
  "5g",
  "4g",
  "wireless",
  "spmode.ne.jp",
  "myvzw.com",
  "t-mobile",
  "tmobile"
];
const RDNS_RESIDENTIAL_PATTERNS = [
  "hsd1.",
  ".hsd.",
  "dynamic",
  "dyn-",
  "dhcp",
  "pool",
  "adsl",
  "vdsl",
  "ftth",
  "fios",
  "fiber",
  "fibre",
  "cable",
  "broadband",
  "home",
  "res.",
  "residential",
  "cpe",
  "pppoe",
  "bbtec.net",
  "ocn.ne.jp",
  "dion.ne.jp",
  "mesh.ad.jp",
  "home.ne.jp",
  "so-net.ne.jp",
  "t-ipconnect.de",
  "dip0.",
  "rev.sfr.net",
  "abo.wanadoo.fr",
  "fbx.proxad.net",
  "btcentralplus.com",
  "virginm.net",
  "comcast.net",
  "verizon.net",
  "sbcglobal.net",
  "rr.com",
  "charter.com",
  "cox.net",
  "shawcable.net",
  "rogers.com",
  "bell.ca",
  "telus.net",
  "optusnet.com.au",
  "telstra.net",
  "hinet.net",
  "kornet.net",
  "skbroadband"
];

/**
 * Analyze reverse DNS PTR hostname for residential, mobile, datacenter, or proxy/Tor signals.
 * @param {string | null | undefined} hostname
 * @returns {{ signal: "tor_proxy" | "datacenter" | "mobile" | "residential" | "unknown", matched: string | null }}
 */
export function analyzeRdns(hostname) {
  if (!hostname || typeof hostname !== "string") {
    return { signal: "unknown", matched: null };
  }
  const lower = hostname.trim().toLowerCase();
  if (!lower) {
    return { signal: "unknown", matched: null };
  }

  for (const pat of RDNS_TOR_PROXY_PATTERNS) {
    if (lower.includes(pat)) return { signal: "tor_proxy", matched: pat };
  }
  for (const pat of RDNS_DATACENTER_PATTERNS) {
    if (lower.includes(pat)) return { signal: "datacenter", matched: pat };
  }
  for (const pat of RDNS_MOBILE_PATTERNS) {
    if (lower.includes(pat)) return { signal: "mobile", matched: pat };
  }
  for (const pat of RDNS_RESIDENTIAL_PATTERNS) {
    if (lower.includes(pat)) return { signal: "residential", matched: pat };
  }
  return { signal: "unknown", matched: null };
}

/**
 * Heuristically classify exit IP type from ASN / ISP / org / hosting metadata.
 * Preserved for backwards compatibility.
 * @returns {"hosting" | "isp" | "unknown"}
 */
export function classifyIpType({ asn = null, isp = null, org = null, hosting = null } = {}) {
  if (hosting === true) {
    return "hosting";
  }
  const combined = [isp, org, asn]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  if (!combined) {
    return "unknown";
  }
  if (HOSTING_KEYWORDS.some((kw) => combined.includes(kw))) {
    return "hosting";
  }
  if (RESIDENTIAL_ISP_KEYWORDS.some((kw) => combined.includes(kw)) || MOBILE_CARRIER_KEYWORDS.some((kw) => combined.includes(kw))) {
    return "isp";
  }
  return "unknown";
}

function parseAsnAndOrg(rawAsn, rawOrg) {
  let asn = null;
  let orgFromAsn = null;

  if (typeof rawAsn === "number") {
    asn = `AS${rawAsn}`;
  } else if (typeof rawAsn === "string" && rawAsn.trim()) {
    const m = rawAsn.trim().match(/^(?:AS)?(\d+)\s*(.*)$/i);
    if (m) {
      asn = `AS${m[1]}`;
      orgFromAsn = m[2]?.trim() || null;
    } else {
      asn = rawAsn.trim();
    }
  } else if (rawAsn && typeof rawAsn === "object") {
    if (rawAsn.asn) {
      asn = `AS${String(rawAsn.asn).replace(/^AS/i, "")}`;
    }
    orgFromAsn = rawAsn.org || rawAsn.descr || null;
  }

  let orgFromOrg = null;
  if (!asn && typeof rawOrg === "string" && /^AS\d+/i.test(rawOrg)) {
    const m = rawOrg.match(/^(AS\d+)\s*(.*)$/i);
    if (m) {
      asn = m[1].toUpperCase();
      orgFromOrg = m[2]?.trim() || null;
    }
  }

  return { asn, orgFromAsn, orgFromOrg };
}

/**
 * Extract normalized IP, location, ASN and ISP fields from common IP inspection JSON payloads.
 * Strictly returns `{ ip, country, city, asn, isp }` for backwards compatibility.
 */
export function extractGeoSummary(payload) {
  if (!payload || typeof payload !== "object") {
    return { ip: null, country: null, city: null, asn: null, isp: null };
  }

  const ip = payload.ip || payload.query || payload.ip_address || null;
  const loc = payload.location && typeof payload.location === "object" ? payload.location : null;
  const country =
    payload.countryCode ||
    loc?.country_code ||
    payload.country_code ||
    (typeof payload.country === "string" && payload.country.length === 2 ? payload.country : null) ||
    loc?.country ||
    payload.country ||
    payload.country_name ||
    null;
  const city = loc?.city || payload.city || loc?.state || payload.regionName || payload.region || null;

  let asn = null;
  let isp = null;

  if (payload.connection && typeof payload.connection === "object") {
    asn = payload.connection.asn ? `AS${String(payload.connection.asn).replace(/^AS/i, "")}` : null;
    isp = payload.connection.isp || payload.connection.org || null;
  } else if (payload.isp && typeof payload.isp === "object") {
    const parsed = parseAsnAndOrg(payload.isp.asn, payload.isp.org);
    asn = parsed.asn;
    isp = payload.isp.isp || payload.isp.org || parsed.orgFromAsn || null;
  } else {
    const parsed = parseAsnAndOrg(payload.asn || payload.as, payload.org);
    asn = parsed.asn;
    const companyName =
      typeof payload.company === "string"
        ? payload.company
        : payload.company?.name || null;
    isp =
      (typeof payload.isp === "string" ? payload.isp : null) ||
      payload.asName ||
      companyName ||
      payload.asn_org ||
      parsed.orgFromOrg ||
      parsed.orgFromAsn ||
      payload.org ||
      null;
  }

  return { ip, country, city, asn, isp };
}

/**
 * Extract rich IP intelligence (geo + rDNS + risk flags + ASN/company metadata) from provider payloads.
 */
export function extractIpIntel(payload) {
  const geo = extractGeoSummary(payload);
  if (!payload || typeof payload !== "object") {
    return {
      ...geo,
      countryName: null,
      region: null,
      org: null,
      asName: null,
      zip: null,
      latitude: null,
      longitude: null,
      timezone: null,
      timezoneOffset: null,
      rdns: null,
      asnType: null,
      companyType: null,
      rirCountry: null,
      usageType: null,
      addressType: null,
      cidr: null,
      domain: null,
      isNativeHint: null,
      sources: null,
      purity: null,
      providerRiskScore: null,
      flags: {
        isDatacenter: null,
        isMobile: null,
        isProxy: null,
        isResidentialProxy: null,
        isVpn: null,
        isTor: null,
        isAbuser: null,
        isCrawler: null,
        isBogon: null
      }
    };
  }

  const loc = payload.location && typeof payload.location === "object" ? payload.location : null;
  const riskObj = payload.risk && typeof payload.risk === "object" ? payload.risk : null;
  const secObj = payload.security && typeof payload.security === "object" ? payload.security : null;
  const asnObj = payload.asn && typeof payload.asn === "object" ? payload.asn : null;
  const companyObj = payload.company && typeof payload.company === "object" ? payload.company : null;

  const countryName =
    (typeof payload.country === "string" && payload.country.trim().length > 2
      ? payload.country.trim()
      : null) ||
    (typeof loc?.country === "string" && loc.country.trim().length > 2
      ? loc.country.trim()
      : null) ||
    (typeof payload.country_name === "string" && payload.country_name.trim()
      ? payload.country_name.trim()
      : null) ||
    null;
  const region = loc?.state || payload.regionName || payload.region || null;
  const asName = typeof payload.asName === "string" && payload.asName.trim()
    ? payload.asName.trim()
    : null;
  const org =
    payload.connection?.org ||
    asName ||
    (typeof payload.isp === "object" ? payload.isp?.org : null) ||
    companyObj?.name ||
    (typeof payload.company === "string" ? payload.company : null) ||
    payload.org ||
    geo.isp ||
    null;
  const zip =
    (typeof payload.zip === "string" && payload.zip.trim() ? payload.zip.trim() : null) ||
    (typeof payload.postal === "string" && payload.postal.trim() ? payload.postal.trim() : null) ||
    (typeof loc?.zip === "string" && loc.zip.trim() ? loc.zip.trim() : null) ||
    (typeof loc?.postal_code === "string" && loc.postal_code.trim() ? loc.postal_code.trim() : null) ||
    null;
  const numOrNull = (val) =>
    typeof val === "number" && Number.isFinite(val) ? val : null;
  const latitude = numOrNull(payload.latitude ?? loc?.latitude);
  const longitude = numOrNull(payload.longitude ?? loc?.longitude);
  const timezone =
    loc?.timezone ||
    (typeof payload.timezone === "string"
      ? payload.timezone
      : payload.timezone?.name || payload.timezone?.id || payload.timezone?.offset) ||
    null;
  const timezoneOffset =
    (payload.timezone && typeof payload.timezone === "object" && typeof payload.timezone.offset === "string"
      ? payload.timezone.offset.trim() || null
      : null) ||
    (typeof loc?.timezone_offset === "string" ? loc.timezone_offset.trim() || null : null) ||
    null;
  const rdns = payload.reverse || payload.hostname || payload.rdns || null;
  const asnType =
    typeof payload.asnType === "string"
      ? payload.asnType.toLowerCase()
      : asnObj?.type
        ? String(asnObj.type).toLowerCase()
        : null;
  const companyType =
    typeof payload.companyType === "string"
      ? payload.companyType.toLowerCase()
      : companyObj?.type
        ? String(companyObj.type).toLowerCase()
        : null;
  const rirCountry =
    typeof payload.asnCountry === "string" && payload.asnCountry.trim()
      ? payload.asnCountry.trim().toUpperCase()
      : asnObj?.country
        ? String(asnObj.country).toUpperCase()
        : null;
  const usageType = typeof payload.usageType === "string" ? payload.usageType : null;
  const addressType = typeof payload.addressType === "string" ? payload.addressType : null;
  const cidr = typeof payload.cidr === "string" ? payload.cidr : null;
  const domain = typeof payload.domain === "string" ? payload.domain : null;
  const isNativeHint = typeof payload.isNative === "boolean" ? payload.isNative : null;
  const sources = Array.isArray(payload.sources) ? payload.sources : null;
  const purity = payload.purity && typeof payload.purity === "object" ? payload.purity : null;
  const providerRiskScore =
    typeof purity?.riskPercent === "number" && Number.isFinite(purity.riskPercent)
      ? purity.riskPercent
      : typeof secObj?.fraudScore === "number" && Number.isFinite(secObj.fraudScore)
        ? secObj.fraudScore
        : typeof riskObj?.risk_score === "number" && Number.isFinite(riskObj.risk_score)
          ? riskObj.risk_score
          : null;

  const boolOrNull = (...vals) => {
    for (const v of vals) {
      if (typeof v === "boolean") return v;
    }
    return null;
  };

  const flags = {
    isDatacenter: boolOrNull(
      secObj?.isDatacenter,
      riskObj?.is_datacenter,
      payload.is_datacenter,
      payload.hosting,
      secObj?.hosting
    ),
    isMobile: boolOrNull(
      riskObj?.is_mobile,
      payload.is_mobile,
      payload.mobile,
      usageType ? usageType.toUpperCase() === "MOB" : null
    ),
    isProxy: boolOrNull(
      secObj?.isProxy,
      riskObj?.is_proxy,
      payload.is_proxy,
      payload.proxy,
      secObj?.proxy
    ),
    isResidentialProxy: boolOrNull(secObj?.isResidentialProxy),
    isVpn: boolOrNull(secObj?.isVpn, riskObj?.is_vpn, payload.is_vpn, secObj?.vpn),
    isTor: boolOrNull(secObj?.isTor, riskObj?.is_tor, payload.is_tor, secObj?.tor),
    isAbuser: boolOrNull(payload.isAbuser, riskObj?.is_abuser, payload.is_abuser),
    isCrawler: boolOrNull(payload.isCrawler, riskObj?.is_crawler, payload.is_crawler),
    isBogon: boolOrNull(payload.is_bogon)
  };

  return {
    ...geo,
    countryName,
    region,
    org,
    asName,
    zip,
    latitude,
    longitude,
    timezone,
    timezoneOffset,
    rdns,
    asnType,
    companyType,
    rirCountry,
    usageType,
    addressType,
    cidr,
    domain,
    isNativeHint,
    sources,
    purity,
    providerRiskScore,
    flags
  };
}

/**
 * Classify an IP into detailed residential / home broadband / mobile / datacenter / VPN / native / risk profile.
 * When `intel.purity` is present (unified AnboVPN `anbolink.com/ip?format=json` source), uses the server verdict directly.
 */
export function classifyIpProfile(intel = {}) {
  const {
    country = null,
    asn = null,
    isp = null,
    org = null,
    rdns = null,
    asnType = null,
    companyType = null,
    rirCountry = null,
    purity = null,
    providerRiskScore = null,
    flags = {}
  } = intel;

  if (purity && typeof purity === "object") {
    const reasons = [];
    const isTor = flags.isTor === true;
    const isVpn = flags.isVpn === true;
    const isProxy = flags.isProxy === true || flags.isResidentialProxy === true;
    const isAbuser = flags.isAbuser === true;
    const isDatacenter = flags.isDatacenter === true || purity.category === "datacenter";
    const isMobile = !isDatacenter && purity.category === "mobile";

    if (isTor) reasons.push("Tor exit node flag");
    if (isVpn) reasons.push("VPN flag");
    if (isProxy) reasons.push("Proxy flag");
    if (isAbuser) reasons.push("Abuse history flag");
    if (isDatacenter) reasons.push("Datacenter / hosting");
    if (asnType) reasons.push(`ASN type: ${asnType}`);
    if (companyType && companyType !== asnType) reasons.push(`Company type: ${companyType}`);

    let ipCategory = "unknown";
    let label = "Unknown";
    let isResidential = false;
    let isHomeBroadband = false;
    let dualIsp = null;
    let ipType = "unknown";

    if (isTor || isVpn || isProxy) {
      ipCategory = "vpn_proxy";
      label = isTor ? "Tor Exit" : "VPN/Proxy";
      dualIsp = false;
      ipType = "hosting";
    } else if (purity.category === "home") {
      ipCategory = "residential";
      label = "Home Broadband";
      isResidential = true;
      isHomeBroadband = true;
      dualIsp = true;
      ipType = "isp";
    } else if (purity.category === "dual_isp") {
      ipCategory = "residential";
      label = "Dual ISP Residential";
      isResidential = true;
      isHomeBroadband = false;
      dualIsp = true;
      ipType = "isp";
    } else if (purity.category === "mobile") {
      ipCategory = "mobile";
      label = "Mobile";
      isResidential = true;
      isHomeBroadband = false;
      dualIsp = false;
      ipType = "isp";
    } else if (purity.category === "isp") {
      ipCategory = "isp";
      label = "Static ISP";
      isResidential = false;
      isHomeBroadband = false;
      dualIsp = false;
      ipType = "isp";
    } else if (purity.category === "business") {
      ipCategory = "business";
      label = "Residential (Business)";
      isResidential = true;
      isHomeBroadband = false;
      dualIsp = false;
      ipType = "isp";
    } else if (purity.category === "datacenter") {
      ipCategory = "datacenter";
      label = "Datacenter";
      isResidential = false;
      isHomeBroadband = false;
      dualIsp = false;
      ipType = "hosting";
    }

    let ipOrigin = "unknown";
    let isNative = null;
    if (purity.nativeStatus === "native") {
      ipOrigin = "native";
      isNative = true;
      reasons.push("Native IP (AnboVPN Ipregistry)");
    } else if (purity.nativeStatus === "broadcast") {
      ipOrigin = "broadcast";
      isNative = false;
      reasons.push(
        rirCountry && country
          ? `Broadcast IP (RIR=${rirCountry.toUpperCase()} != Geo=${country.toUpperCase()})`
          : "Broadcast IP (AnboVPN Ipregistry)"
      );
    } else if (purity.nativeStatus === "non_native") {
      ipOrigin = "non_native";
      isNative = false;
      reasons.push("Non-native IP (AnboVPN Ipregistry)");
    }

    const rawScore = Number(purity.riskPercent ?? 0);
    const score = Math.max(0, Math.min(100, Number.isFinite(rawScore) ? Math.round(rawScore) : 0));
    const riskLevel = score > 50 ? "high" : score > 30 ? "medium" : "low";

    return {
      ipType,
      ipCategory,
      label,
      isResidential,
      isHomeBroadband,
      dualIsp,
      ipOrigin,
      isNative,
      rirCountry,
      rdns,
      asnType: asnType || null,
      companyType: companyType || null,
      usageType: intel.usageType || null,
      addressType: intel.addressType || null,
      cidr: intel.cidr || null,
      domain: intel.domain || null,
      purity: {
        purityPercent: typeof purity.purityPercent === "number" ? purity.purityPercent : 100 - score,
        riskPercent: score,
        tier: purity.tier || null,
        category: purity.category || null,
        nativeStatus: purity.nativeStatus || null,
        isBroadcast: Boolean(purity.isBroadcast),
        deductions: Array.isArray(purity.deductions) ? purity.deductions : []
      },
      risk: {
        score,
        level: riskLevel,
        isDatacenter: Boolean(isDatacenter),
        isMobile: Boolean(isMobile),
        isProxy: Boolean(isProxy),
        isResidentialProxy: Boolean(flags.isResidentialProxy),
        isVpn: Boolean(isVpn),
        isTor: Boolean(isTor),
        isAbuser: Boolean(isAbuser),
        isCrawler: Boolean(flags.isCrawler)
      },
      reasons
    };
  }

  const reasons = [];
  const rdnsAnalysis = analyzeRdns(rdns);
  const combinedText = [isp, org, asn].filter(Boolean).join(" ").toLowerCase();

  const hasHostingKeyword = combinedText ? HOSTING_KEYWORDS.some((kw) => combinedText.includes(kw)) : false;
  const hasMobileKeyword = combinedText
    ? MOBILE_CARRIER_KEYWORDS.some((kw) => combinedText.includes(kw))
    : false;
  const hasResidentialKeyword = combinedText
    ? RESIDENTIAL_ISP_KEYWORDS.some((kw) => combinedText.includes(kw))
    : false;
  const hasEduKeyword = combinedText ? EDUCATION_KEYWORDS.some((kw) => combinedText.includes(kw)) : false;
  const hasBusinessKeyword = combinedText
    ? BUSINESS_KEYWORDS.some((kw) => combinedText.includes(kw))
    : false;

  const isTor = flags.isTor === true || rdnsAnalysis.signal === "tor_proxy";
  const isVpnOrProxy = flags.isVpn === true || flags.isProxy === true;
  const isAbuser = flags.isAbuser === true;
  const isDatacenter =
    flags.isDatacenter === true ||
    asnType === "hosting" ||
    companyType === "hosting" ||
    rdnsAnalysis.signal === "datacenter" ||
    hasHostingKeyword;
  const isMobile =
    !isDatacenter &&
    (flags.isMobile === true ||
      asnType === "mobile" ||
      companyType === "mobile" ||
      rdnsAnalysis.signal === "mobile" ||
      hasMobileKeyword);

  if (flags.isTor === true) reasons.push("Tor exit node flag");
  if (flags.isVpn === true) reasons.push("VPN flag");
  if (flags.isProxy === true) reasons.push("Proxy flag");
  if (flags.isAbuser === true) reasons.push("Abuse history flag");
  if (flags.isDatacenter === true) reasons.push("Provider datacenter flag");
  if (asnType) reasons.push(`ASN type: ${asnType}`);
  if (companyType && companyType !== asnType) reasons.push(`Company type: ${companyType}`);
  if (rdnsAnalysis.signal !== "unknown") {
    reasons.push(`rDNS ${rdnsAnalysis.signal} (${rdnsAnalysis.matched})`);
  }
  if (hasHostingKeyword) reasons.push("Hosting/transit ASN keyword");
  if (isMobile && hasMobileKeyword) reasons.push("Mobile carrier keyword");
  if (!isDatacenter && !isMobile && hasResidentialKeyword) reasons.push("Residential/ISP keyword");

  let ipCategory = "unknown";
  if (isTor || isVpnOrProxy) {
    ipCategory = "vpn_proxy";
  } else if (isDatacenter) {
    ipCategory = "datacenter";
  } else if (isMobile) {
    ipCategory = "mobile";
  } else if (
    rdnsAnalysis.signal === "residential" ||
    hasResidentialKeyword ||
    (asnType === "isp" && companyType === "isp")
  ) {
    ipCategory = "residential";
  } else if (asnType === "isp" || companyType === "isp") {
    ipCategory = "isp";
  } else if (asnType === "education" || hasEduKeyword) {
    ipCategory = "education";
  } else if (asnType === "business" || hasBusinessKeyword) {
    ipCategory = "business";
  }

  let ipOrigin = "unknown";
  let isNative = null;
  if (rirCountry && country) {
    if (rirCountry.toUpperCase() === country.toUpperCase()) {
      ipOrigin = "native";
      isNative = true;
      reasons.push(`Native IP (RIR=${rirCountry.toUpperCase()} matches Geo=${country.toUpperCase()})`);
    } else {
      ipOrigin = "broadcast";
      isNative = false;
      reasons.push(`Broadcast IP (RIR=${rirCountry.toUpperCase()} != Geo=${country.toUpperCase()})`);
    }
  }

  let score = typeof providerRiskScore === "number" ? providerRiskScore : 0;
  if (isTor) score = Math.max(score, 85);
  if (isVpnOrProxy) score = Math.max(score + 20, 55);
  if (isAbuser) score = Math.max(score + 25, 60);
  if (isDatacenter) score = Math.max(score + 10, 30);
  if (isNative === false) score += 10;
  score = Math.max(0, Math.min(100, Math.round(score)));

  const riskLevel = score >= 60 ? "high" : score >= 25 ? "medium" : "low";

  const isResidential = ipCategory === "residential" || ipCategory === "mobile";
  const isHomeBroadband = ipCategory === "residential";

  let dualIsp = null;
  if (asnType && companyType) {
    dualIsp = asnType === "isp" && companyType === "isp";
  } else if (asnType === "hosting" || companyType === "hosting" || isDatacenter || isVpnOrProxy) {
    dualIsp = false;
  } else if (ipCategory === "residential" && rdnsAnalysis.signal === "residential" && !isDatacenter) {
    dualIsp = true;
  }

  let ipType = "unknown";
  if (ipCategory === "datacenter" || ipCategory === "vpn_proxy") {
    ipType = "hosting";
  } else if (ipCategory === "residential" || ipCategory === "mobile" || ipCategory === "isp") {
    ipType = "isp";
  }

  const labelMap = {
    residential: "Residential",
    mobile: "Mobile",
    isp: "Static ISP",
    datacenter: "Datacenter",
    vpn_proxy: flags.isTor ? "Tor Exit" : "VPN/Proxy",
    education: "Education",
    business: "Business",
    unknown: "Unknown"
  };

  return {
    ipType,
    ipCategory,
    label: labelMap[ipCategory] || "Unknown",
    isResidential,
    isHomeBroadband,
    dualIsp,
    ipOrigin,
    isNative,
    rirCountry,
    rdns,
    asnType: asnType || null,
    companyType: companyType || null,
    usageType: intel.usageType || null,
    addressType: intel.addressType || null,
    cidr: intel.cidr || null,
    domain: intel.domain || null,
    risk: {
      score,
      level: riskLevel,
      isDatacenter: Boolean(isDatacenter),
      isMobile: Boolean(isMobile),
      isProxy: Boolean(flags.isProxy),
      isResidentialProxy: Boolean(flags.isResidentialProxy),
      isVpn: Boolean(flags.isVpn),
      isTor: Boolean(isTor),
      isAbuser: Boolean(isAbuser),
      isCrawler: Boolean(flags.isCrawler)
    },
    reasons
  };
}

/**
 * Reverse DNS (PTR) lookup with strict timeout and handle cancellation so the event loop never hangs.
 */
export async function lookupRdns(ip, timeoutMs = 1500) {
  if (!ip || net.isIP(ip) === 0) return null;
  const resolver = new dns.Resolver();
  let timer;
  try {
    const hostnames = await Promise.race([
      resolver.reverse(ip),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          try {
            resolver.cancel();
          } catch {
            // Ignore cancel errors if already settled.
          }
          reject(new Error("rDNS timeout"));
        }, timeoutMs);
      })
    ]);
    return Array.isArray(hostnames) && hostnames.length > 0 ? hostnames[0] : null;
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Query RIPEstat RIR geo registry to determine the IP allocation's native country.
 */
export async function lookupRirCountry(
  ip,
  { timeoutMs = 3000, rirEndpointBase = DEFAULT_RIR_ENDPOINT_BASE } = {}
) {
  if (!ip || net.isIP(ip) === 0 || !rirEndpointBase) return null;
  try {
    const url = `${rirEndpointBase}${encodeURIComponent(ip)}`;
    const res = await fetch(url, {
      headers: { Accept: "application/json", "User-Agent": "anbolink-proxy-check/0.5.0" },
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) return null;
    const data = await res.json();
    const loc = data?.data?.located_resources?.[0]?.location;
    return typeof loc === "string" && loc.trim() ? loc.trim().toUpperCase() : null;
  } catch {
    return null;
  }
}

/**
 * Mask an IPv4 or IPv6 address for safe screenshot/social sharing.
 * IPv4: `a.b.c.d` -> `a.b.*.*`
 * IPv6: keeps first 2 colon segments + `:*:*`
 */
export function maskIpAddress(ip) {
  if (!ip || typeof ip !== "string") return ip;
  const trimmed = ip.trim();
  const family = net.isIP(trimmed);
  if (family === 4) {
    const parts = trimmed.split(".");
    if (parts.length === 4) {
      return `${parts[0]}.${parts[1]}.*.*`;
    }
  } else if (family === 6) {
    const parts = trimmed.split(":").filter((p) => p.length > 0);
    if (parts.length >= 2) {
      return `${parts[0]}:${parts[1]}:*:*`;
    }
    return "*:*";
  }
  return trimmed;
}

/**
 * Compute an overall human-readable IP quality grade (S/A/B/C/D) and score (0..100).
 */
export function computeIpGrade(row = {}) {
  const riskScore = typeof row.risk?.score === "number" ? row.risk.score : 25;
  let score = 100 - riskScore;

  if (row.isHomeBroadband) {
    score += 10;
  } else if (row.ipCategory === "mobile") {
    score += 8;
  } else if (row.ipCategory === "isp") {
    score += 4;
  } else if (row.ipCategory === "datacenter") {
    score -= 12;
  } else if (row.ipCategory === "vpn_proxy") {
    score -= 30;
  }

  if (row.isNative === true) {
    score += 6;
  } else if (row.isNative === false) {
    score -= 10;
  }

  if (row.dualStack?.mismatch) {
    score -= 8;
  }

  if (row.ai && typeof row.ai.total === "number" && row.ai.total > 0) {
    if (row.ai.passed === row.ai.total) {
      score += 5;
    } else if (row.ai.passed === 0) {
      score -= 15;
    } else {
      score -= 5;
    }
  }

  if (row.media && typeof row.media.total === "number" && row.media.total > 0) {
    if (row.media.passed === row.media.total) {
      score += 2;
    } else if (row.media.passed === 0) {
      score -= 4;
    }
  }

  score = Math.max(0, Math.min(100, Math.round(score)));

  let grade;
  if (
    score >= 90 &&
    (row.isResidential || row.ipCategory === "isp") &&
    (row.risk?.score ?? 100) <= 15 &&
    row.isNative !== false
  ) {
    grade = "S";
  } else if (score >= 75) {
    grade = "A";
  } else if (score >= 55) {
    grade = "B";
  } else if (score >= 35) {
    grade = "C";
  } else {
    grade = "D";
  }

  let summary;
  if (row.risk?.isTor) {
    summary = "Tor Exit Node";
  } else if (row.ipCategory === "vpn_proxy") {
    summary = "High-Risk VPN/Proxy";
  } else if (row.isHomeBroadband) {
    if (row.isNative === false) summary = "Broadcast Residential";
    else if (riskScore <= 15) summary = "Clean Native Residential";
    else summary = "Residential Broadband";
  } else if (row.dualIsp || row.ipCategory === "residential") {
    if (row.isNative === false) summary = "Broadcast Dual-ISP Residential";
    else if (riskScore <= 15) summary = "Clean Dual-ISP Residential";
    else summary = "Dual-ISP Residential";
  } else if (row.ipCategory === "mobile") {
    summary = row.isNative === false ? "Broadcast Mobile" : "Native Mobile";
  } else if (row.ipCategory === "isp") {
    summary = row.isNative === false ? "Broadcast Static ISP" : "Native Static ISP";
  } else if (row.ipCategory === "datacenter") {
    summary = row.isNative === false ? "Broadcast Datacenter" : "Native Datacenter";
  } else if (row.ipCategory === "education") {
    summary = "Education Network";
  } else if (row.ipCategory === "business") {
    summary = "Business Network";
  } else {
    summary = "Standard IP";
  }

  return { grade, score, summary };
}

function formatUtcOffset(offsetMinutesEast) {
  const sign = offsetMinutesEast >= 0 ? "+" : "-";
  const abs = Math.abs(Math.round(offsetMinutesEast));
  const hh = String(Math.floor(abs / 60)).padStart(2, "0");
  const mm = String(abs % 60).padStart(2, "0");
  return `${sign}${hh}:${mm}`;
}

function parseUtcOffsetMinutes(offsetStr) {
  if (!offsetStr || typeof offsetStr !== "string") return null;
  const m = offsetStr.trim().match(/^([+-])(\d{1,2})(?::?(\d{2}))?$/);
  if (!m) return null;
  const sign = m[1] === "-" ? -1 : 1;
  const hours = Number(m[2]);
  const mins = Number(m[3] || "0");
  if (!Number.isFinite(hours) || !Number.isFinite(mins)) return null;
  return sign * (hours * 60 + mins);
}

/**
 * Compare the egress IP timezone/offset against the local system timezone.
 */
export function inspectTimezoneAlignment(ipTimezone = null, ipOffset = null) {
  let localTimezone = null;
  let localOffset = null;
  try {
    localTimezone = Intl.DateTimeFormat().resolvedOptions().timeZone || null;
  } catch {
    localTimezone = null;
  }
  const localMinutesEast = -new Date().getTimezoneOffset();
  localOffset = formatUtcOffset(localMinutesEast);

  let aligned = null;
  const ipMinutesEast = parseUtcOffsetMinutes(ipOffset);
  if (ipMinutesEast !== null) {
    aligned = ipMinutesEast === localMinutesEast;
  } else if (ipTimezone && localTimezone) {
    aligned = ipTimezone.toLowerCase() === localTimezone.toLowerCase();
  }

  return {
    ipTimezone: ipTimezone || null,
    ipOffset: ipOffset || null,
    localTimezone,
    localOffset,
    aligned
  };
}

const AI_API_KEYS = new Set(["openai", "claude", "gemini", "grok", "muse", "mistral", "openrouter", "groq", "cohere", "deepseek"]);
const AI_WEB_KEYS = new Set(["chatgpt", "claude-web", "perplexity", "grok-web", "muse-web"]);

/**
 * Synthesize a structured diagnostic verdict and suitability matrix for reports.
 */
export function buildDiagnosticVerdict(row = {}, { share = false } = {}) {
  const aiServices = Array.isArray(row.ai?.services) ? row.ai.services : [];
  const apiList = aiServices.filter((s) => AI_API_KEYS.has(s.service));
  const webList = aiServices.filter((s) => AI_WEB_KEYS.has(s.service));

  let aiApi = "Untested";
  if (apiList.length > 0) {
    const okCount = apiList.filter((s) => s.ok).length;
    if (okCount === apiList.length) aiApi = `Optimal (${okCount}/${apiList.length})`;
    else if (okCount > 0) aiApi = `Partial (${okCount}/${apiList.length})`;
    else aiApi = `Blocked (0/${apiList.length})`;
  }

  let aiWeb = "Untested";
  const cfBlocked = webList.filter((s) => !s.ok && s.status === "cf_challenge");
  if (webList.length > 0) {
    const okCount = webList.filter((s) => s.ok).length;
    if (okCount === webList.length) aiWeb = `Optimal (${okCount}/${webList.length})`;
    else if (cfBlocked.length > 0) aiWeb = `CF Challenge (${okCount}/${webList.length})`;
    else aiWeb = `Restricted (${okCount}/${webList.length})`;
  }

  let streaming = "Untested";
  if (row.media && typeof row.media.total === "number" && row.media.total > 0) {
    const hasOrig = (row.media.services || []).some((s) => s.status === "originals_only");
    if (row.media.passed === row.media.total && !hasOrig) {
      streaming = `Full Unlock (${row.media.passed}/${row.media.total})`;
    } else if (row.media.passed > 0) {
      streaming = `Partial (${row.media.passed}/${row.media.total})`;
    } else {
      streaming = `Restricted (0/${row.media.total})`;
    }
  }

  const riskScore = typeof row.risk?.score === "number" ? row.risk.score : 25;
  const hasSevereFlag = Boolean(row.risk?.isTor || row.risk?.isVpn || row.risk?.isProxy || row.risk?.isAbuser);
  let accountSafety = "Moderate";
  if (hasSevereFlag || riskScore > 50) {
    accountSafety = "Low (Flagged Risk)";
  } else if ((row.isResidential || row.ipCategory === "isp") && riskScore <= 20) {
    accountSafety = row.isNative === false ? "Good (Broadcast ISP)" : "High (Clean Native)";
  } else if (row.ipCategory === "datacenter") {
    accountSafety = "Moderate (Datacenter)";
  } else if (riskScore <= 20) {
    accountSafety = "Good (Low Risk)";
  }

  const notices = [];
  if (cfBlocked.length > 0) {
    notices.push(`${cfBlocked.map((s) => s.label || s.service).join(", ")} triggered Cloudflare challenge.`);
  }
  const otherAiBlocked = aiServices.filter((s) => !s.ok && s.status !== "cf_challenge");
  if (otherAiBlocked.length > 0) {
    notices.push(`${otherAiBlocked.map((s) => s.label || s.service).join(", ")} reported blocked/restricted.`);
  }
  if (row.dualStack?.mismatch) {
    notices.push(
      `Dual-stack country mismatch: IPv4 (${row.dualStack.ipv4?.country}) != IPv6 (${row.dualStack.ipv6?.country}).`
    );
  }
  if (row.dns?.status === "mismatch") {
    notices.push("DNS exit differs from IP country (potential DNS leak).");
  }
  if (!share && row.timezoneCheck?.aligned === false) {
    notices.push(
      `System timezone (${row.timezoneCheck.localTimezone || row.timezoneCheck.localOffset}) differs from IP timezone (${row.timezoneCheck.ipTimezone || row.timezoneCheck.ipOffset}).`
    );
  }
  if (!share && Array.isArray(row.detectedLocalProxies) && row.detectedLocalProxies.length > 0) {
    const first = row.detectedLocalProxies[0];
    notices.push(
      `Active local proxy detected (${first.app} :${first.port}); run 'proxy-check scan' to compare.`
    );
  }

  const gradeSummary = row.grade?.summary || row.label || "IP egress";
  const parts = [];
  if (row.isNative === true && (row.isResidential || row.dualIsp || row.ipCategory === "isp")) {
    parts.push(`Native ${gradeSummary.toLowerCase()} egress`);
  } else {
    parts.push(`${gradeSummary} egress`);
  }

  if (row.ai?.total > 0 && row.ai.passed === row.ai.total) {
    parts.push("full AI unlock");
  } else if (row.ai?.total > 0) {
    parts.push(`AI ${row.ai.passed}/${row.ai.total} reachable`);
  }

  if (row.media?.total > 0 && row.media.passed === row.media.total) {
    parts.push("streaming unlocked");
  } else if (row.media?.total > 0) {
    parts.push(`streaming ${row.media.passed}/${row.media.total}`);
  }

  let headline = `${parts.join(", ")}.`;
  if (cfBlocked.length > 0) {
    headline += ` Note: ${cfBlocked.map((s) => s.label || s.service).join(", ")} hit CF challenge.`;
  } else if (row.dns?.status === "mismatch") {
    headline += " Note: DNS exit differs from IP country.";
  } else if (row.dualStack?.mismatch) {
    headline += " Note: dual-stack IPv4/IPv6 country mismatch.";
  } else if (!share && row.timezoneCheck?.aligned === false) {
    headline += " Note: local timezone offset differs from IP.";
  }

  return {
    headline,
    suitability: {
      aiApi,
      aiWeb,
      streaming,
      accountSafety
    },
    notices
  };
}

function buildCustomIpUrl(endpoint, ip) {
  if (endpoint.includes("{ip}")) {
    return endpoint.replaceAll("{ip}", encodeURIComponent(ip));
  }
  const url = new URL(endpoint);
  if (url.hostname === "api.ipapi.is" && !url.searchParams.has("q")) {
    url.searchParams.set("q", ip);
    return url.href;
  }
  if (!url.pathname.includes(ip)) {
    url.pathname = `${url.pathname.replace(/\/$/, "")}/${encodeURIComponent(ip)}`;
  }
  return url.href;
}

/**
 * Inspect an arbitrary IPv4/IPv6 address directly (no proxy tunnel needed) for residential/broadband,
 * mobile, datacenter, native vs broadcast, rDNS, and risk classification.
 */
export async function checkIp(ip, options = {}) {
  const trimmed = String(ip || "").trim();
  const startedAt = Date.now();
  const timeoutMs = options.timeoutMs ?? 8000;

  if (net.isIP(trimmed) === 0) {
    return {
      mode: "ip",
      proxy: trimmed || String(ip),
      protocol: "ip",
      ok: false,
      target: null,
      totalMs: Date.now() - startedAt,
      provider: null,
      ip: null,
      country: null,
      city: null,
      region: null,
      asn: null,
      isp: null,
      org: null,
      timezone: null,
      ipType: null,
      ipCategory: null,
      label: null,
      isResidential: null,
      isHomeBroadband: null,
      dualIsp: null,
      ipOrigin: null,
      isNative: null,
      rirCountry: null,
      rdns: null,
      risk: null,
      reasons: [],
      attempts: 1,
      error: `Invalid IP address "${ip}"`
    };
  }

  const candidates =
    options.endpoint && options.endpoint !== "auto"
      ? [{ provider: "custom", url: buildCustomIpUrl(options.endpoint, trimmed) }]
      : resolveProviderEndpoints(options.provider || "anbolink", trimmed);

  let parsedPayload = null;
  let usedCandidate = null;
  let lastError = null;

  for (const candidate of candidates) {
    try {
      const res = await fetch(candidate.url, {
        headers: { Accept: "application/json", "User-Agent": "anbolink-proxy-check/0.5.0" },
        signal: AbortSignal.timeout(timeoutMs)
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} from ${candidate.provider}`);
      }
      const data = await res.json();
      if (
        data &&
        (data.success === false ||
          data.status === "fail" ||
          (data.error && !data.purity && !data.countryCode && !data.country))
      ) {
        throw new Error(String(data.message || data.error || `Lookup failed on ${candidate.provider}`));
      }
      parsedPayload = data;
      usedCandidate = candidate;
      break;
    } catch (err) {
      lastError = err;
    }
  }

  if (!parsedPayload) {
    return {
      mode: "ip",
      proxy: trimmed,
      protocol: "ip",
      ok: false,
      target: candidates[0]?.url || null,
      totalMs: Date.now() - startedAt,
      provider: candidates[0]?.provider || null,
      ip: trimmed,
      country: null,
      city: null,
      region: null,
      asn: null,
      isp: null,
      org: null,
      timezone: null,
      ipType: null,
      ipCategory: null,
      label: null,
      isResidential: null,
      isHomeBroadband: null,
      dualIsp: null,
      ipOrigin: null,
      isNative: null,
      rirCountry: null,
      rdns: null,
      risk: null,
      reasons: [],
      attempts: 1,
      error: lastError?.message || "IP lookup failed"
    };
  }

  const intel = extractIpIntel(parsedPayload);
  if (!intel.ip) {
    intel.ip = trimmed;
  }

  const deep = options.deep !== false;
  if (deep) {
    const rirBase = options.rirEndpointBase || DEFAULT_RIR_ENDPOINT_BASE;
    const [rdnsVal, rirVal] = await Promise.all([
      intel.rdns ? Promise.resolve(intel.rdns) : lookupRdns(trimmed, Math.min(2000, timeoutMs)),
      intel.rirCountry || !rirBase
        ? Promise.resolve(intel.rirCountry)
        : lookupRirCountry(trimmed, {
            timeoutMs: Math.min(3500, timeoutMs),
            rirEndpointBase: rirBase
          })
    ]);
    if (!intel.rdns && rdnsVal) intel.rdns = rdnsVal;
    if (!intel.rirCountry && rirVal) intel.rirCountry = rirVal;
  }

  const profile = classifyIpProfile(intel);
  const timezoneCheck = inspectTimezoneAlignment(intel.timezone, intel.timezoneOffset);
  const grade = computeIpGrade(profile);

  const result = {
    mode: "ip",
    proxy: trimmed,
    protocol: "ip",
    ok: true,
    target: usedCandidate.url,
    totalMs: Date.now() - startedAt,
    provider: usedCandidate.provider,
    ip: intel.ip,
    country: intel.country,
    countryName: intel.countryName,
    city: intel.city,
    region: intel.region,
    zip: intel.zip,
    latitude: intel.latitude,
    longitude: intel.longitude,
    asn: intel.asn,
    asName: intel.asName,
    isp: intel.isp,
    org: intel.org,
    timezone: intel.timezone,
    timezoneOffset: intel.timezoneOffset,
    timezoneCheck,
    ...profile,
    grade,
    attempts: 1,
    error: null
  };
  result.verdict = buildDiagnosticVerdict(result);
  return result;
}
