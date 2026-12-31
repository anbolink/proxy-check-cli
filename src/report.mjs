import fs from "node:fs/promises";
import net from "node:net";
import path from "node:path";
import { buildDiagnosticVerdict, maskIpAddress } from "./ip-intel.mjs";

const PAGE_W = 595.28; // A4 width in pt
const PAGE_H = 841.89; // A4 height in pt
const MARGIN = 28;
const CONTENT_W = PAGE_W - MARGIN * 2;

const COLORS = {
  brandDark: [0.059, 0.09, 0.165], // #0F172A
  brandBlue: [0.02, 0.506, 0.98], // #0581FA
  pageBg: [0.973, 0.98, 0.988], // #F8FAFC
  cardBg: [1, 1, 1],
  cardBorder: [0.886, 0.91, 0.941], // #E2E8F0
  rowAlt: [0.953, 0.965, 0.98], // #F3F6FA
  textDark: [0.059, 0.09, 0.165], // #0F172A
  textBody: [0.2, 0.255, 0.333], // #334155
  textMuted: [0.392, 0.455, 0.545], // #64748B
  white: [1, 1, 1],
  green: [0.063, 0.725, 0.506], // #10B981
  greenBg: [0.925, 0.992, 0.961], // #ECFDF5
  greenText: [0.024, 0.373, 0.275], // #065F46
  cyan: [0.024, 0.714, 0.831], // #06B6D4
  amber: [0.961, 0.62, 0.043], // #F59E0B
  amberBg: [1, 0.984, 0.922], // #FFFBEB
  amberText: [0.573, 0.251, 0.055], // #92400E
  red: [0.937, 0.267, 0.267], // #EF4444
  redBg: [0.996, 0.949, 0.949], // #FEF2F2
  redText: [0.6, 0.106, 0.106], // #991B1B
  slateBg: [0.945, 0.961, 0.976], // #F1F5F9
  slateText: [0.278, 0.333, 0.412] // #475569
};

function rgbStr(rgb) {
  return rgb.map((v) => v.toFixed(3)).join(" ");
}

function pdfSafeText(raw, maxLen = 0) {
  let str = String(raw ?? "")
    .replaceAll("·", " - ")
    .replaceAll("—", " - ")
    .replaceAll("–", "-")
    .replaceAll("✓", "OK")
    .replaceAll("✗", "X")
    .replaceAll("⚠", "!")
    .replaceAll("≠", "!=")
    .replaceAll("→", "->")
    .replaceAll("…", "...");
  // Keep strictly printable ASCII so Helvetica/Courier WinAnsi metrics remain exact
  str = str.replace(/[^\x20-\x7E]/g, " ");
  str = str.replace(/\s+/g, " ").trim();
  if (maxLen > 0 && str.length > maxLen) {
    str = `${str.slice(0, Math.max(0, maxLen - 3))}...`;
  }
  return str.replaceAll("\\", "\\\\").replaceAll("(", "\\(").replaceAll(")", "\\)");
}

function truncateStr(raw, maxLen) {
  const s = String(raw ?? "");
  return s.length > maxLen ? `${s.slice(0, Math.max(0, maxLen - 3))}...` : s;
}

function fmtDate(d) {
  const dt = d instanceof Date ? d : new Date(d || Date.now());
  return dt.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

function gradePalette(grade) {
  if (grade === "S" || grade === "A") {
    return { bar: COLORS.green, bg: COLORS.greenBg, text: COLORS.greenText };
  }
  if (grade === "B") {
    return { bar: COLORS.cyan, bg: COLORS.slateBg, text: COLORS.brandBlue };
  }
  if (grade === "C") {
    return { bar: COLORS.amber, bg: COLORS.amberBg, text: COLORS.amberText };
  }
  return { bar: COLORS.red, bg: COLORS.redBg, text: COLORS.redText };
}

function tierLabel(tier) {
  if (!tier) return null;
  const map = {
    very_clean: "Very Clean",
    clean: "Clean",
    moderate: "Moderate",
    suspicious: "Suspicious",
    risky: "Risky",
    high_risk: "High Risk"
  };
  return map[String(tier).toLowerCase()] || String(tier).replaceAll("_", " ");
}

function formatSignals(row) {
  const r = row.risk || {};
  return [
    { label: r.isProxy ? "Proxy" : "No Proxy", flagged: r.isProxy === true, sev: "high" },
    { label: r.isVpn ? "VPN" : "No VPN", flagged: r.isVpn === true, sev: "high" },
    { label: r.isTor ? "Tor Exit" : "No Tor", flagged: r.isTor === true, sev: "high" },
    {
      label: r.isResidentialProxy ? "Resi-Proxy" : "No Resi-Proxy",
      flagged: r.isResidentialProxy === true,
      sev: "high"
    },
    { label: r.isAbuser ? "Abuse" : "No Abuse", flagged: r.isAbuser === true, sev: "high" },
    {
      label: r.isDatacenter ? "Hosting" : "Non-Hosting",
      flagged: r.isDatacenter === true,
      sev: "warn"
    }
  ];
}

function normalizeDisplayData(row, { share = false, maskIp = false } = {}) {
  const shouldMask = Boolean(share || maskIp);
  const ipDisp = (ip) => (!ip ? "-" : shouldMask ? maskIpAddress(ip) : ip);

  let modeLabel = "Current IP - Direct";
  if (row.mode === "ip") {
    modeLabel = `IP Inspection - ${ipDisp(row.proxy || row.ip)}`;
  } else if (row.mode === "endpoint") {
    const proxyDisplay = shouldMask && row.proxy
      ? String(row.proxy).replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, (m) => maskIpAddress(m))
      : row.proxy;
    modeLabel = row.viaEnvProxy
      ? `Current IP via $${row.viaEnvProxy} (${proxyDisplay})`
      : `Proxy Inspection - ${proxyDisplay}`;
  }

  const family = net.isIP(row.ip || "");
  const primaryIpLabel = family === 6 ? "IPv6" : "IPv4";
  let ipValue = ipDisp(row.ip);
  if (row.cidr && row.ip) {
    ipValue = `${ipDisp(row.ip)} (${row.cidr}${row.addressType ? `, ${row.addressType}` : ""})`;
  } else if (row.addressType && row.ip) {
    ipValue = `${ipDisp(row.ip)} (${row.addressType})`;
  }

  let secondaryIpLabel = family === 6 ? "IPv4" : "IPv6";
  let secondaryIpValue = "Not probed";
  if (row.dualStack) {
    const other = family === 6 ? row.dualStack.ipv4 : row.dualStack.ipv6;
    if (other?.ip) {
      secondaryIpValue = `${ipDisp(other.ip)}${other.country ? ` (${other.country})` : ""}`;
    } else {
      secondaryIpValue = family === 6 ? "Disabled (IPv6-only)" : "Disabled (IPv4-only)";
    }
  } else if (row.mode === "ip") {
    secondaryIpValue = "N/A (static lookup)";
  } else {
    secondaryIpValue = family === 6 ? "IPv6-only" : "IPv4-only";
  }

  const locParts = [];
  for (const part of [row.country, row.city, row.region]) {
    if (part && !locParts.includes(part)) locParts.push(part);
  }
  let location = locParts.join(" - ") || "-";
  const extras = [];
  if (row.countryName && row.countryName !== row.country) extras.push(row.countryName);
  if (!shouldMask && row.zip) extras.push(`ZIP ${row.zip}`);
  if (extras.length > 0) location = `${location} (${extras.join(", ")})`;

  const coordinates =
    !shouldMask && typeof row.latitude === "number" && typeof row.longitude === "number"
      ? `${row.latitude.toFixed(4)}, ${row.longitude.toFixed(4)}`
      : null;

  let timezone = row.timezone || "-";
  if (row.timezone && row.timezoneOffset) {
    timezone = `${row.timezone} (UTC${row.timezoneOffset})`;
  }
  if (!shouldMask && row.timezoneCheck) {
    if (row.timezoneCheck.aligned === true) {
      timezone = `${timezone} [Matches local]`;
    } else if (row.timezoneCheck.aligned === false) {
      const localRef = row.timezoneCheck.localTimezone || row.timezoneCheck.localOffset || "local";
      timezone = `${timezone} [Local: ${localRef}]`;
    }
  }

  let asnIsp = [row.asn, row.asName || row.isp].filter(Boolean).join(" ") || "-";
  if (row.domain) asnIsp = `${asnIsp} (${row.domain})`;

  let category = row.label || "Unknown";
  if (row.isHomeBroadband && !category.toLowerCase().includes("home")) {
    category = `${category} (Home Broadband)`;
  }
  const typeMeta = [];
  if (row.asnType) typeMeta.push(`ASN: ${row.asnType.toUpperCase()}`);
  if (row.companyType) typeMeta.push(`Company: ${row.companyType.toUpperCase()}`);
  if (row.usageType) typeMeta.push(`Usage: ${row.usageType.toUpperCase()}`);
  if (typeMeta.length > 0) category = `${category} [${typeMeta.join(" / ")}]`;

  let origin = "Unknown";
  if (row.ipOrigin === "native") {
    origin = row.rirCountry ? `Native IP (RIR: ${row.rirCountry})` : "Native IP";
  } else if (row.ipOrigin === "non_native") {
    origin = "Non-native IP";
  } else if (row.ipOrigin === "broadcast") {
    origin =
      row.rirCountry && row.country
        ? `Broadcast IP (RIR: ${row.rirCountry} -> ${row.country})`
        : "Broadcast IP";
  }

  const rdns = shouldMask
    ? null
    : row.rdns || (row.mode !== "ip" || row.provider ? "None (no PTR record)" : null);

  const purityPct =
    typeof row.purity?.purityPercent === "number"
      ? Math.max(0, Math.min(100, Math.round(row.purity.purityPercent)))
      : typeof row.risk?.score === "number"
        ? Math.max(0, Math.min(100, 100 - Math.round(row.risk.score)))
        : 75;
  const riskScore =
    typeof row.risk?.score === "number" ? Math.round(row.risk.score) : 100 - purityPct;
  const riskLevel = row.risk?.level || (riskScore > 50 ? "high" : riskScore > 30 ? "medium" : "low");
  const purityTier = tierLabel(row.purity?.tier) || (purityPct >= 90 ? "Very Clean" : purityPct >= 75 ? "Clean" : purityPct >= 55 ? "Moderate" : "Risky");

  const t = row.timings || {};
  const rttParts = [];
  if (Number.isFinite(t.tcpMs)) rttParts.push(`TCP ${t.tcpMs}ms`);
  if (Number.isFinite(t.tlsMs)) rttParts.push(`TLS ${t.tlsMs}ms`);
  if (Number.isFinite(t.handshakeMs)) rttParts.push(`Handshake ${t.handshakeMs}ms`);
  if (Number.isFinite(t.dnsMs ?? row.dnsMs)) rttParts.push(`DNS ${t.dnsMs ?? row.dnsMs}ms`);
  let rtt = rttParts.length > 0 ? rttParts.join(" | ") : row.totalMs != null ? `${row.totalMs}ms` : "-";
  if (Number.isFinite(t.httpMs) && rttParts.length > 0) {
    rtt = `${rtt} (API ${t.httpMs}ms)`;
  }

  const transportParts = [];
  if (row.trace?.tls) transportParts.push(row.trace.tls);
  if (row.trace?.http) transportParts.push(row.trace.http.toUpperCase());
  if (row.trace?.colo) transportParts.push(`PoP: ${row.trace.colo}`);
  if (row.trace?.warp) transportParts.push(`WARP: ${row.trace.warp}`);
  const transport = transportParts.length > 0 ? transportParts.join(" | ") : null;

  let dnsExit = "Not checked";
  if (row.dns?.exitIp) {
    const dnsOrg = row.dns.exitOrg || row.dns.exitGeo || "";
    const statusTxt = row.dns.status === "mismatch" ? "MISMATCH (Leak risk)" : "No DNS Leak";
    dnsExit = `${ipDisp(row.dns.exitIp)}${dnsOrg ? ` (${dnsOrg})` : ""} - ${statusTxt}`;
  } else if (row.dns?.status === "unavailable") {
    dnsExit = "Unavailable / Blocked";
  }

  const systemDns =
    !shouldMask && Array.isArray(row.dns?.systemServers) && row.dns.systemServers.length > 0
      ? row.dns.systemServers.join(", ")
      : null;

  const localProxy =
    !shouldMask && Array.isArray(row.detectedLocalProxies) && row.detectedLocalProxies.length > 0
      ? row.detectedLocalProxies.map((p) => `${p.app} (:${p.port})`).join(", ")
      : null;

  const deductions = [];
  if (Array.isArray(row.purity?.deductions) && row.purity.deductions.length > 0) {
    for (const d of row.purity.deductions) {
      deductions.push(`${d.key} (${d.delta > 0 ? `+${d.delta}` : d.delta})`);
    }
  } else if (Array.isArray(row.reasons) && row.reasons.length > 0 && riskScore > 0) {
    deductions.push(...row.reasons.slice(0, 4));
  }

  const verdict = row.verdict || buildDiagnosticVerdict(row, { share: shouldMask });

  return {
    shouldMask,
    modeLabel,
    primaryIpLabel,
    ipValue,
    secondaryIpLabel,
    secondaryIpValue,
    location,
    coordinates,
    timezone,
    asnIsp,
    category,
    origin,
    rdns,
    purityPct,
    purityTier,
    riskScore,
    riskLevel,
    signals: formatSignals(row),
    deductions,
    rtt,
    transport,
    dnsExit,
    systemDns,
    localProxy,
    verdict,
    grade: row.grade || { grade: "B", score: purityPct, summary: row.label || "Standard IP" },
    ai: row.ai || null,
    media: row.media || null,
    dualStackMismatch: Boolean(row.dualStack?.mismatch),
    dualStack: row.dualStack || null,
    viaEnvProxy: row.viaEnvProxy || null
  };
}

class PdfPageBuilder {
  constructor() {
    this.ops = [];
  }

  // Convert top-down Y coordinate to PDF bottom-up Y
  y(topY) {
    return PAGE_H - topY;
  }

  fillRect(x, topY, w, h, rgb) {
    this.ops.push(`${rgbStr(rgb)} rg ${x.toFixed(2)} ${this.y(topY + h).toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re f`);
  }

  strokeRect(x, topY, w, h, rgb, lineWidth = 0.6) {
    this.ops.push(
      `${lineWidth.toFixed(2)} w ${rgbStr(rgb)} RG ${x.toFixed(2)} ${this.y(topY + h).toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re S`
    );
  }

  fillAndStrokeRect(x, topY, w, h, fillRgb, strokeRgb, lineWidth = 0.6) {
    this.ops.push(
      `${lineWidth.toFixed(2)} w ${rgbStr(fillRgb)} rg ${rgbStr(strokeRgb)} RG ${x.toFixed(2)} ${this.y(topY + h).toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re B`
    );
  }

  text(x, topY, str, { font = "F1", size = 9, color = COLORS.textDark, maxLen = 0 } = {}) {
    const safe = pdfSafeText(str, maxLen);
    this.ops.push(
      `BT /${font} ${size.toFixed(1)} Tf ${rgbStr(color)} rg ${x.toFixed(2)} ${this.y(topY).toFixed(2)} Td (${safe}) Tj ET`
    );
  }

  textRight(rightX, topY, str, { font = "F1", size = 9, color = COLORS.textDark, maxLen = 0 } = {}) {
    const safe = pdfSafeText(str, maxLen);
    const unescaped = safe.replaceAll("\\(", "(").replaceAll("\\)", ")").replaceAll("\\\\", "\\");
    const widthFactor = font === "F3" ? 0.6 : font === "F2" ? 0.56 : 0.51;
    const estW = unescaped.length * size * widthFactor;
    this.text(Math.max(MARGIN, rightX - estW), topY, unescaped, { font, size, color });
  }

  sectionHeader(x, topY, w, title, badgeText = null) {
    this.fillRect(x, topY, 3, 12, COLORS.brandBlue);
    this.text(x + 8, topY + 9.5, title, { font: "F2", size: 8.5, color: COLORS.textDark });
    if (badgeText) {
      this.textRight(x + w, topY + 9.5, badgeText, { font: "F2", size: 7.5, color: COLORS.brandBlue });
    }
  }

  drawProbeTable(x, topY, w, title, probeResult) {
    const services = Array.isArray(probeResult?.services) ? probeResult.services : [];
    const headerCount = probeResult ? `${probeResult.passed}/${probeResult.total}` : "0/0";
    this.fillRect(x, topY, w, 18, COLORS.slateBg);
    this.text(x + 6, topY + 12, title, { font: "F2", size: 7.5, color: COLORS.textDark });
    this.textRight(x + w - 6, topY + 12, headerCount, {
      font: "F2",
      size: 7.5,
      color: probeResult?.ok ? COLORS.greenText : COLORS.amberText
    });

    const rowH = 18;
    let curY = topY + 18;
    const maxRows = Math.min(services.length, 10);
    for (let i = 0; i < maxRows; i += 1) {
      const s = services[i];
      if (i % 2 === 1) {
        this.fillRect(x, curY, w, rowH, COLORS.rowAlt);
      }
      this.text(x + 6, curY + 12, truncateStr(s.label || s.service, 16), {
        font: "F2",
        size: 7.8,
        color: COLORS.textBody
      });

      let statusLabel = "BLOCK";
      let pillBg = COLORS.redBg;
      let pillTxt = COLORS.redText;
      if (s.ok && s.status === "originals_only") {
        statusLabel = "ORIG";
        pillBg = COLORS.amberBg;
        pillTxt = COLORS.amberText;
      } else if (s.ok) {
        statusLabel = s.region ? `OK [${s.region}]` : "UNLOCK";
        pillBg = COLORS.greenBg;
        pillTxt = COLORS.greenText;
      } else if (s.status === "cf_challenge") {
        statusLabel = "CF 403";
        pillBg = COLORS.amberBg;
        pillTxt = COLORS.amberText;
      } else if (s.status === "geo_blocked") {
        statusLabel = "GEO";
      } else if (s.status === "rate_limited") {
        statusLabel = "429";
      }

      const pillW = Math.max(40, statusLabel.length * 4.4 + 10);
      const pillX = x + w - 102;
      this.fillRect(pillX, curY + 3, pillW, 12, pillBg);
      this.text(pillX + 4, curY + 11.5, statusLabel, { font: "F2", size: 6.5, color: pillTxt });

      const metaParts = [];
      if (s.httpStatus != null) metaParts.push(String(s.httpStatus));
      if (Number.isFinite(s.latencyMs)) metaParts.push(`${s.latencyMs}ms`);
      this.textRight(x + w - 6, curY + 12, metaParts.join(" "), {
        font: "F3",
        size: 7.0,
        color: COLORS.textMuted
      });

      curY += rowH;
    }

    if (services.length === 0) {
      this.text(x + 6, curY + 13, "No probes executed", {
        font: "F1",
        size: 7.5,
        color: COLORS.textMuted
      });
      curY += rowH;
    }
    this.strokeRect(x, topY, w, curY - topY, COLORS.cardBorder, 0.5);
    return curY;
  }

  toStream() {
    return this.ops.join("\n");
  }
}

function renderReportPage(row, options, generatedAt) {
  const data = normalizeDisplayData(row, options);
  const pb = new PdfPageBuilder();

  // Page background
  pb.fillRect(0, 0, PAGE_W, PAGE_H, COLORS.pageBg);

  // Header banner
  const bannerH = 92;
  pb.fillRect(0, 0, PAGE_W, bannerH, COLORS.brandDark);
  pb.fillRect(0, bannerH - 4, PAGE_W, 4, COLORS.brandBlue);

  pb.text(MARGIN, 30, "PROXY-CHECK DIAGNOSTIC REPORT", {
    font: "F2",
    size: 16,
    color: COLORS.white
  });
  pb.text(MARGIN, 50, data.modeLabel, {
    font: "F1",
    size: 9.5,
    color: [0.796, 0.835, 0.882],
    maxLen: 68
  });
  pb.text(MARGIN, 68, `Generated: ${fmtDate(generatedAt)}${data.shouldMask ? "  |  Privacy Mode: IP Masked" : ""}`, {
    font: "F1",
    size: 8,
    color: [0.58, 0.639, 0.722]
  });

  // Grade badge in header
  const gPal = gradePalette(data.grade.grade);
  const badgeW = 148;
  const badgeH = 56;
  const badgeX = PAGE_W - MARGIN - badgeW;
  const badgeY = 18;
  pb.fillAndStrokeRect(badgeX, badgeY, badgeW, badgeH, [0.118, 0.161, 0.231], gPal.bar, 1.2);
  pb.text(badgeX + 12, badgeY + 34, String(data.grade.grade || "-"), {
    font: "F2",
    size: 28,
    color: gPal.bar
  });
  pb.text(badgeX + 42, badgeY + 23, `${data.grade.score}/100 SCORE`, {
    font: "F2",
    size: 9.5,
    color: COLORS.white
  });
  pb.text(badgeX + 42, badgeY + 39, truncateStr(data.grade.summary || "Standard IP", 20), {
    font: "F1",
    size: 7.5,
    color: [0.796, 0.835, 0.882]
  });

  // Row 1: Two-column cards (01 IP & Routing | 02 Network & DNS)
  let curY = 108;
  const gap = 12;
  const halfW = (CONTENT_W - gap) / 2;
  const card1H = 190;

  // Card 01
  pb.fillAndStrokeRect(MARGIN, curY, halfW, card1H, COLORS.cardBg, COLORS.cardBorder, 0.6);
  pb.sectionHeader(MARGIN + 10, curY + 10, halfW - 20, "01  IP & ROUTING INTELLIGENCE");
  const ipRows = [
    [data.primaryIpLabel, data.ipValue],
    [data.secondaryIpLabel, data.secondaryIpValue],
    ["Location", data.location],
    ...(data.coordinates ? [["Coords", data.coordinates]] : []),
    ["Timezone", data.timezone],
    ["ASN / ISP", data.asnIsp],
    ["Category", data.category],
    ["Origin", data.origin],
    ...(data.rdns ? [["rDNS", data.rdns]] : [])
  ];
  let rY = curY + 36;
  for (const [k, v] of ipRows.slice(0, 9)) {
    pb.text(MARGIN + 12, rY, k, { font: "F2", size: 7.5, color: COLORS.textMuted });
    pb.text(MARGIN + 64, rY, v, { font: "F1", size: 7.6, color: COLORS.textDark, maxLen: 42 });
    rY += 16.5;
  }

  // Card 02
  const c2X = MARGIN + halfW + gap;
  pb.fillAndStrokeRect(c2X, curY, halfW, card1H, COLORS.cardBg, COLORS.cardBorder, 0.6);
  pb.sectionHeader(c2X + 10, curY + 10, halfW - 20, "02  NETWORK, DUAL-STACK & DNS");
  const netRows = [
    ["RTT", data.rtt],
    ...(data.transport ? [["Transport", data.transport]] : []),
    ["DNS Exit", data.dnsExit],
    ...(data.systemDns ? [["Sys DNS", data.systemDns]] : []),
    ["Dual-Stack", data.dualStackMismatch ? "MISMATCH (Country differs!)" : data.dualStack?.ipv6 ? "Aligned / Active" : "Single-stack"],
    ...(data.localProxy ? [["Local App", data.localProxy]] : []),
    ["Protocol", row.protocol ? row.protocol.toUpperCase() : "DIRECT"],
    ["Provider", row.provider || "anbolink (Ipregistry)"]
  ];
  let nY = curY + 36;
  for (const [k, v] of netRows.slice(0, 8)) {
    const valColor =
      k === "DNS Exit" && row.dns?.status === "mismatch"
        ? COLORS.redText
        : k === "Dual-Stack" && data.dualStackMismatch
          ? COLORS.amberText
          : COLORS.textDark;
    pb.text(c2X + 12, nY, k, { font: "F2", size: 7.5, color: COLORS.textMuted });
    pb.text(c2X + 64, nY, v, { font: "F1", size: 7.6, color: valColor, maxLen: 42 });
    nY += 17.5;
  }

  // Row 2: Card 03 Purity & Risk Assessment
  curY += card1H + 12;
  const card3H = data.deductions.length > 0 ? 104 : 88;
  pb.fillAndStrokeRect(MARGIN, curY, CONTENT_W, card3H, COLORS.cardBg, COLORS.cardBorder, 0.6);
  pb.sectionHeader(
    MARGIN + 10,
    curY + 10,
    CONTENT_W - 20,
    "03  PURITY & FRAUD RISK ASSESSMENT",
    `Risk ${data.riskScore}/100 (${data.riskLevel})`
  );

  // Purity bar
  const barX = MARGIN + 12;
  const barY = curY + 34;
  const barW = CONTENT_W - 180;
  const barH = 12;
  pb.fillRect(barX, barY, barW, barH, COLORS.slateBg);
  const fillColor =
    data.purityPct >= 80 ? COLORS.green : data.purityPct >= 60 ? COLORS.amber : COLORS.red;
  pb.fillRect(barX, barY, Math.max(2, (barW * data.purityPct) / 100), barH, fillColor);
  pb.text(barX + barW + 10, barY + 9.5, `${data.purityPct}%  (${data.purityTier})`, {
    font: "F2",
    size: 9,
    color: COLORS.textDark
  });

  // 6 risk signal pills
  const sigY = curY + 56;
  const sigGap = 6;
  const sigW = (CONTENT_W - 24 - sigGap * 5) / 6;
  for (let i = 0; i < data.signals.length; i += 1) {
    const s = data.signals[i];
    const sx = MARGIN + 12 + i * (sigW + sigGap);
    const bg = !s.flagged ? COLORS.greenBg : s.sev === "high" ? COLORS.redBg : COLORS.amberBg;
    const fg = !s.flagged ? COLORS.greenText : s.sev === "high" ? COLORS.redText : COLORS.amberText;
    pb.fillRect(sx, sigY, sigW, 18, bg);
    const prefix = !s.flagged ? "OK " : "! ";
    pb.text(sx + 6, sigY + 12, `${prefix}${s.label}`, { font: "F2", size: 6.8, color: fg, maxLen: 16 });
  }

  if (data.deductions.length > 0) {
    pb.text(MARGIN + 12, curY + 90, `Deductions: ${data.deductions.join(" | ")}`, {
      font: "F1",
      size: 7.4,
      color: COLORS.textMuted,
      maxLen: 112
    });
  }

  // Row 3: Card 04 AI & Streaming Unlock Matrix
  curY += card3H + 12;
  const aiCount = data.ai?.services?.length || 0;
  const mediaCount = data.media?.services?.length || 0;
  const tableRows = Math.max(Math.min(aiCount, 10), Math.min(mediaCount, 10), 1);
  const card4H = 38 + 18 + tableRows * 18 + 12;
  pb.fillAndStrokeRect(MARGIN, curY, CONTENT_W, card4H, COLORS.cardBg, COLORS.cardBorder, 0.6);
  const aiBadge = data.ai ? `AI ${data.ai.passed}/${data.ai.total}` : "";
  const mediaBadge = data.media ? `Media ${data.media.passed}/${data.media.total}` : "";
  pb.sectionHeader(
    MARGIN + 10,
    curY + 10,
    CONTENT_W - 20,
    "04  AI & STREAMING UNLOCK MATRIX",
    [aiBadge, mediaBadge].filter(Boolean).join("  |  ")
  );

  const tblTop = curY + 32;
  pb.drawProbeTable(MARGIN + 10, tblTop, halfW - 10, "AI PLATFORMS", data.ai);
  pb.drawProbeTable(c2X, tblTop, halfW - 10, "STREAMING & MEDIA", data.media);

  // Row 4: Card 05 Diagnostic Verdict & Suitability
  curY += card4H + 12;
  const card5H = Math.min(130, PAGE_H - 36 - curY);
  pb.fillAndStrokeRect(MARGIN, curY, CONTENT_W, card5H, COLORS.brandDark, COLORS.brandBlue, 0.8);
  pb.fillRect(MARGIN + 10, curY + 10, 3, 12, COLORS.brandBlue);
  pb.text(MARGIN + 18, curY + 19.5, "05  DIAGNOSTIC VERDICT & SUITABILITY", {
    font: "F2",
    size: 8.5,
    color: COLORS.white
  });

  const suit = data.verdict.suitability || {};
  const suitItems = [
    ["AI APIs", suit.aiApi || "Untested"],
    ["AI Web", suit.aiWeb || "Untested"],
    ["Streaming", suit.streaming || "Untested"],
    ["Safety", suit.accountSafety || "Moderate"]
  ];
  const suitW = (CONTENT_W - 24 - 18) / 4;
  for (let i = 0; i < suitItems.length; i += 1) {
    const sx = MARGIN + 12 + i * (suitW + 6);
    pb.fillRect(sx, curY + 30, suitW, 28, [0.118, 0.161, 0.231]);
    pb.text(sx + 6, curY + 41, suitItems[i][0], {
      font: "F1",
      size: 6.5,
      color: [0.58, 0.639, 0.722]
    });
    pb.text(sx + 6, curY + 53, suitItems[i][1], {
      font: "F2",
      size: 7.4,
      color: COLORS.white,
      maxLen: 22
    });
  }

  pb.text(MARGIN + 12, curY + 76, data.verdict.headline || "Diagnostic complete.", {
    font: "F2",
    size: 8.5,
    color: [0.925, 0.992, 0.961],
    maxLen: 100
  });
  if (data.verdict.notices?.length && card5H >= 100) {
    pb.text(MARGIN + 12, curY + 92, `Notices: ${data.verdict.notices.slice(0, 2).join(" | ")}`, {
      font: "F1",
      size: 7.2,
      color: [0.796, 0.835, 0.882],
      maxLen: 112
    });
  }

  // Footer
  pb.text(MARGIN, PAGE_H - 16, "Generated by @anbowork/proxy-check-cli (Zero-dependency local diagnostics)", {
    font: "F1",
    size: 7,
    color: COLORS.textMuted
  });
  pb.textRight(PAGE_W - MARGIN, PAGE_H - 16, "https://www.anbolink.com/tools/proxy-check-cli", {
    font: "F1",
    size: 7,
    color: COLORS.brandBlue
  });

  return pb.toStream();
}

/**
 * Generate a zero-dependency vector PDF 1.4 diagnostic report buffer.
 */
export function generatePdfReport(results, options = {}) {
  const list = Array.isArray(results) ? results : results ? [results] : [];
  const rows = list.length > 0 ? list : [{ mode: "direct", ok: false, error: "No results" }];
  const generatedAt = options.generatedAt || new Date();

  const objects = [];
  const addObj = (content) => {
    objects.push(content);
    return objects.length;
  };

  const catalogId = addObj("");
  const pagesId = addObj("");
  const f1Id = addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
  const f2Id = addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");
  const f3Id = addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>");

  const pageIds = [];
  for (const row of rows) {
    const stream = renderReportPage(row, options, generatedAt);
    const streamLen = Buffer.byteLength(stream, "latin1");
    const contentId = addObj(`<< /Length ${streamLen} >>\nstream\n${stream}\nendstream`);
    const pageId = addObj(
      `<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 ${f1Id} 0 R /F2 ${f2Id} 0 R /F3 ${f3Id} 0 R >> >> /Contents ${contentId} 0 R >>`
    );
    pageIds.push(pageId);
  }

  objects[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`;
  objects[pagesId - 1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageIds.length} >>`;

  const chunks = [];
  const offsets = [0];
  let byteOffset = 0;
  const pushStr = (s) => {
    const buf = Buffer.from(s, "latin1");
    chunks.push(buf);
    byteOffset += buf.length;
  };

  pushStr("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
  for (let i = 0; i < objects.length; i += 1) {
    offsets.push(byteOffset);
    pushStr(`${i + 1} 0 obj\n${objects[i]}\nendobj\n`);
  }

  const xrefOffset = byteOffset;
  pushStr(`xref\n0 ${objects.length + 1}\n`);
  pushStr("0000000000 65535 f \n");
  for (let i = 1; i <= objects.length; i += 1) {
    pushStr(`${String(offsets[i]).padStart(10, "0")} 00000 n \n`);
  }
  pushStr(
    `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`
  );

  return Buffer.concat(chunks);
}

function escapeHtml(raw) {
  return String(raw ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderHtmlProbeRows(probeResult) {
  const services = Array.isArray(probeResult?.services) ? probeResult.services : [];
  if (services.length === 0) {
    return `<tr><td colspan="4" class="muted">No probes executed</td></tr>`;
  }
  return services
    .map((s) => {
      let badgeCls = "badge-err";
      let badgeTxt = "BLOCKED";
      if (s.ok && s.status === "originals_only") {
        badgeCls = "badge-warn";
        badgeTxt = "ORIG";
      } else if (s.ok) {
        badgeCls = "badge-ok";
        badgeTxt = s.region ? `UNLOCK [${escapeHtml(s.region)}]` : "UNLOCK";
      } else if (s.status === "cf_challenge") {
        badgeCls = "badge-warn";
        badgeTxt = "CF 403";
      } else if (s.status === "geo_blocked") {
        badgeTxt = "GEO";
      } else if (s.status === "rate_limited") {
        badgeTxt = "429";
      }
      return `<tr>
        <td>${escapeHtml(s.label || s.service)}</td>
        <td><span class="badge ${badgeCls}">${badgeTxt}</span></td>
        <td class="mono">${escapeHtml(s.httpStatus ?? "-")}</td>
        <td class="mono">${Number.isFinite(s.latencyMs) ? `${s.latencyMs}ms` : "-"}</td>
      </tr>`;
    })
    .join("");
}

/**
 * Generate a self-contained print-ready HTML diagnostic report.
 */
export function generateHtmlReport(results, options = {}) {
  const list = Array.isArray(results) ? results : results ? [results] : [];
  const rows = list.length > 0 ? list : [{ mode: "direct", ok: false, error: "No results" }];
  const generatedAt = fmtDate(options.generatedAt || new Date());

  const cardsHtml = rows
    .map((row) => {
      const data = normalizeDisplayData(row, options);
      const signalsHtml = data.signals
        .map((s) => {
          const cls = !s.flagged ? "pill-ok" : s.sev === "high" ? "pill-err" : "pill-warn";
          return `<span class="pill ${cls}">${!s.flagged ? "✓" : "!"} ${escapeHtml(s.label)}</span>`;
        })
        .join("");
      const suit = data.verdict.suitability || {};
      const gradeCls =
        data.grade.grade === "S" || data.grade.grade === "A"
          ? "grade-good"
          : data.grade.grade === "B"
            ? "grade-mid"
            : "grade-bad";

      return `<section class="report-page">
  <header class="banner">
    <div>
      <h1>PROXY-CHECK DIAGNOSTIC REPORT</h1>
      <p class="sub">${escapeHtml(data.modeLabel)}</p>
      <p class="meta">Generated: ${escapeHtml(generatedAt)}${data.shouldMask ? " · Privacy Mode: IP Masked" : ""}</p>
    </div>
    <div class="grade-box ${gradeCls}">
      <span class="grade-letter">${escapeHtml(data.grade.grade)}</span>
      <div>
        <div class="grade-score">${escapeHtml(data.grade.score)}/100</div>
        <div class="grade-sum">${escapeHtml(data.grade.summary)}</div>
      </div>
    </div>
  </header>

  <div class="grid-2">
    <div class="card">
      <h2>01 · IP &amp; Routing Intelligence</h2>
      <dl class="kv">
        <dt>${escapeHtml(data.primaryIpLabel)}</dt><dd class="mono">${escapeHtml(data.ipValue)}</dd>
        <dt>${escapeHtml(data.secondaryIpLabel)}</dt><dd class="mono">${escapeHtml(data.secondaryIpValue)}</dd>
        <dt>Location</dt><dd>${escapeHtml(data.location)}</dd>
        ${data.coordinates ? `<dt>Coords</dt><dd class="mono">${escapeHtml(data.coordinates)}</dd>` : ""}
        <dt>Timezone</dt><dd>${escapeHtml(data.timezone)}</dd>
        <dt>ASN / ISP</dt><dd>${escapeHtml(data.asnIsp)}</dd>
        <dt>Category</dt><dd>${escapeHtml(data.category)}</dd>
        <dt>Origin</dt><dd>${escapeHtml(data.origin)}</dd>
        ${data.rdns ? `<dt>rDNS</dt><dd class="mono">${escapeHtml(data.rdns)}</dd>` : ""}
      </dl>
    </div>

    <div class="card">
      <h2>02 · Network, Dual-Stack &amp; DNS</h2>
      <dl class="kv">
        <dt>RTT</dt><dd class="mono">${escapeHtml(data.rtt)}</dd>
        ${data.transport ? `<dt>Transport</dt><dd class="mono">${escapeHtml(data.transport)}</dd>` : ""}
        <dt>DNS Exit</dt><dd>${escapeHtml(data.dnsExit)}</dd>
        ${data.systemDns ? `<dt>System DNS</dt><dd class="mono">${escapeHtml(data.systemDns)}</dd>` : ""}
        <dt>Dual-Stack</dt><dd>${data.dualStackMismatch ? "Mismatch (country differs)" : data.dualStack?.ipv6 ? "Aligned / Active" : "Single-stack"}</dd>
        ${data.localProxy ? `<dt>Local Proxy</dt><dd>${escapeHtml(data.localProxy)}</dd>` : ""}
      </dl>
    </div>
  </div>

  <div class="card">
    <div class="card-head">
      <h2>03 · Purity &amp; Fraud Risk Assessment</h2>
      <span class="risk-tag">Risk ${escapeHtml(data.riskScore)}/100 (${escapeHtml(data.riskLevel)})</span>
    </div>
    <div class="bar-wrap">
      <div class="bar-track"><div class="bar-fill" style="width:${data.purityPct}%"></div></div>
      <div class="bar-label">${data.purityPct}% (${escapeHtml(data.purityTier)})</div>
    </div>
    <div class="pill-row">${signalsHtml}</div>
    ${data.deductions.length > 0 ? `<p class="deduct">Deductions: ${escapeHtml(data.deductions.join(" · "))}</p>` : ""}
  </div>

  <div class="card">
    <h2>04 · AI &amp; Streaming Unlock Matrix</h2>
    <div class="grid-2">
      <table>
        <thead><tr><th>AI Platform</th><th>Status</th><th>HTTP</th><th>Latency</th></tr></thead>
        <tbody>${renderHtmlProbeRows(data.ai)}</tbody>
      </table>
      <table>
        <thead><tr><th>Streaming &amp; Media</th><th>Status</th><th>HTTP</th><th>Latency</th></tr></thead>
        <tbody>${renderHtmlProbeRows(data.media)}</tbody>
      </table>
    </div>
  </div>

  <div class="verdict-card">
    <h2>05 · Diagnostic Verdict &amp; Suitability</h2>
    <div class="suit-grid">
      <div><span>AI APIs</span><strong>${escapeHtml(suit.aiApi || "Untested")}</strong></div>
      <div><span>AI Web</span><strong>${escapeHtml(suit.aiWeb || "Untested")}</strong></div>
      <div><span>Streaming</span><strong>${escapeHtml(suit.streaming || "Untested")}</strong></div>
      <div><span>Safety</span><strong>${escapeHtml(suit.accountSafety || "Moderate")}</strong></div>
    </div>
    <p class="headline">${escapeHtml(data.verdict.headline || "")}</p>
    ${data.verdict.notices?.length ? `<ul class="notices">${data.verdict.notices.map((n) => `<li>${escapeHtml(n)}</li>`).join("")}</ul>` : ""}
  </div>
</section>`;
    })
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>proxy-check Diagnostic Report</title>
<style>
  :root { --bg:#0b1120; --panel:#111827; --card:#1e293b; --line:#334155; --text:#f8fafc; --muted:#94a3b8; --blue:#0581fa; --green:#10b981; --amber:#f59e0b; --red:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; padding:24px; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; font-size:13px; }
  .report-page { max-width:960px; margin:0 auto 24px; background:var(--panel); border:1px solid var(--line); border-radius:12px; overflow:hidden; page-break-after:always; }
  .banner { display:flex; justify-content:space-between; align-items:center; gap:16px; padding:20px 24px; background:#0f172a; border-bottom:3px solid var(--blue); }
  .banner h1 { margin:0 0 4px; font-size:20px; letter-spacing:0.03em; }
  .banner .sub { margin:0 0 4px; color:#cbd5e1; font-size:13px; }
  .banner .meta { margin:0; color:var(--muted); font-size:11px; }
  .grade-box { display:flex; align-items:center; gap:12px; padding:10px 16px; border-radius:10px; background:#1e293b; border:1px solid var(--green); }
  .grade-bad { border-color:var(--red); }
  .grade-mid { border-color:var(--blue); }
  .grade-letter { font-size:32px; font-weight:800; color:var(--green); }
  .grade-bad .grade-letter { color:var(--red); }
  .grade-mid .grade-letter { color:#38bdf8; }
  .grade-score { font-weight:700; font-size:14px; }
  .grade-sum { color:#cbd5e1; font-size:11px; }
  .grid-2 { display:grid; grid-template-columns:1fr 1fr; gap:14px; }
  .card { margin:14px 20px; padding:14px 16px; background:var(--card); border:1px solid var(--line); border-radius:8px; }
  .grid-2 > .card { margin:0; }
  .report-page > .grid-2 { margin:14px 20px; }
  .card h2 { margin:0 0 10px; font-size:12px; text-transform:uppercase; letter-spacing:0.05em; color:#e2e8f0; border-left:3px solid var(--blue); padding-left:8px; }
  .card-head { display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; }
  .card-head h2 { margin:0; }
  .risk-tag { font-weight:700; color:#38bdf8; font-size:12px; }
  .kv { display:grid; grid-template-columns:92px 1fr; gap:6px 10px; margin:0; }
  .kv dt { color:var(--muted); font-weight:600; font-size:12px; }
  .kv dd { margin:0; color:#f1f5f9; word-break:break-word; }
  .mono { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; }
  .bar-wrap { display:flex; align-items:center; gap:12px; margin-bottom:12px; }
  .bar-track { flex:1; height:12px; background:#0f172a; border-radius:999px; overflow:hidden; }
  .bar-fill { height:100%; background:linear-gradient(90deg,var(--blue),var(--green)); }
  .bar-label { font-weight:700; white-space:nowrap; }
  .pill-row { display:flex; flex-wrap:wrap; gap:8px; }
  .pill { padding:4px 10px; border-radius:999px; font-size:11px; font-weight:600; }
  .pill-ok { background:rgba(16,185,129,0.16); color:#6ee7b7; }
  .pill-warn { background:rgba(245,158,11,0.18); color:#fcd34d; }
  .pill-err { background:rgba(239,68,68,0.18); color:#fca5a5; }
  .deduct { margin:10px 0 0; font-size:11px; color:var(--muted); }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th { text-align:left; color:var(--muted); font-size:11px; padding:6px; border-bottom:1px solid var(--line); }
  td { padding:6px; border-bottom:1px solid rgba(51,65,85,0.5); }
  .badge { display:inline-block; padding:2px 7px; border-radius:4px; font-size:10px; font-weight:700; }
  .badge-ok { background:rgba(16,185,129,0.18); color:#6ee7b7; }
  .badge-warn { background:rgba(245,158,11,0.2); color:#fcd34d; }
  .badge-err { background:rgba(239,68,68,0.2); color:#fca5a5; }
  .verdict-card { margin:14px 20px 20px; padding:16px; background:#0f172a; border:1px solid var(--blue); border-radius:8px; }
  .verdict-card h2 { margin:0 0 10px; font-size:12px; text-transform:uppercase; color:#e2e8f0; border-left:3px solid var(--blue); padding-left:8px; }
  .suit-grid { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin-bottom:10px; }
  .suit-grid > div { background:#1e293b; border-radius:6px; padding:8px 10px; }
  .suit-grid span { display:block; font-size:10px; color:var(--muted); }
  .suit-grid strong { font-size:12px; color:#fff; }
  .headline { margin:0; font-weight:600; color:#a7f3d0; }
  .notices { margin:8px 0 0; padding-left:18px; color:#cbd5e1; font-size:12px; }
  .muted { color:var(--muted); }
  @media print { body { background:#fff; color:#0f172a; padding:0; } .report-page { border:none; border-radius:0; margin:0; } }
</style>
</head>
<body>
${cardsHtml}
</body>
</html>
`;
}

/**
 * Write a diagnostic report file as PDF (default) or HTML (when extension is .html/.htm).
 */
export async function writeReportFile(filePath, results, options = {}) {
  const ext = path.extname(String(filePath || "")).toLowerCase();
  if (ext === ".html" || ext === ".htm") {
    const html = generateHtmlReport(results, options);
    await fs.writeFile(filePath, html, "utf8");
    return { format: "html", bytes: Buffer.byteLength(html, "utf8") };
  }
  const pdf = generatePdfReport(results, options);
  await fs.writeFile(filePath, pdf);
  return { format: "pdf", bytes: pdf.length };
}
