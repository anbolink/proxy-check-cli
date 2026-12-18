import { formatProxyExport } from "./parser.mjs";

/**
 * Compute min, p50, and p95 latency in ms across successful probes.
 */
export function computeLatencyStats(results) {
  const values = results
    .filter((r) => r && r.ok && Number.isFinite(r.totalMs))
    .map((r) => r.totalMs)
    .sort((a, b) => a - b);
  if (values.length === 0) {
    return null;
  }
  const pickPercentile = (p) => {
    const idx = Math.max(0, Math.min(values.length - 1, Math.ceil(p * values.length) - 1));
    return values[idx];
  };
  return {
    minMs: values[0],
    p50Ms: pickPercentile(0.5),
    p95Ms: pickPercentile(0.95)
  };
}

/**
 * Sort proxy results by latency, status, or risk while keeping a leading direct baseline first.
 */
export function sortCheckResults(results, sortBy) {
  if (!sortBy) {
    return results;
  }
  const directRows = results.filter((r) => r.mode === "direct");
  const proxyRows = results.filter((r) => r.mode !== "direct");

  proxyRows.sort((a, b) => {
    if (a.ok !== b.ok) {
      return a.ok ? -1 : 1;
    }
    if (sortBy === "risk") {
      const aRisk = a.risk?.score ?? 100;
      const bRisk = b.risk?.score ?? 100;
      if (aRisk !== bRisk) {
        return aRisk - bRisk;
      }
      const aLat = Number.isFinite(a.totalMs) ? a.totalMs : Number.POSITIVE_INFINITY;
      const bLat = Number.isFinite(b.totalMs) ? b.totalMs : Number.POSITIVE_INFINITY;
      return aLat - bLat;
    }
    if (sortBy === "latency") {
      const aLat = Number.isFinite(a.totalMs) ? a.totalMs : Number.POSITIVE_INFINITY;
      const bLat = Number.isFinite(b.totalMs) ? b.totalMs : Number.POSITIVE_INFINITY;
      return aLat - bLat;
    }
    return 0;
  });

  return [...directRows, ...proxyRows];
}

/**
 * Determine whether any result filter constraint is active.
 * @param {object} [filters={}]
 * @returns {boolean}
 */
export function hasActiveFilters(filters = {}) {
  return Boolean(
    filters.onlyResidential ||
      filters.onlyHomeBroadband ||
      (Array.isArray(filters.ipTypes) && filters.ipTypes.length > 0) ||
      filters.onlyNative ||
      filters.cleanOnly ||
      (filters.maxRisk !== null && filters.maxRisk !== undefined) ||
      (Array.isArray(filters.countries) && filters.countries.length > 0) ||
      (filters.maxLatency !== null && filters.maxLatency !== undefined) ||
      (Array.isArray(filters.requireAi) && filters.requireAi.length > 0)
  );
}

/**
 * Evaluate whether a single probe result satisfies all active filter criteria.
 */
export function matchesFilters(row, filters = {}) {
  if (!row || !row.ok) {
    return false;
  }
  if (filters.onlyResidential && row.isResidential !== true) {
    return false;
  }
  if (filters.onlyHomeBroadband && row.isHomeBroadband !== true) {
    return false;
  }
  if (Array.isArray(filters.ipTypes) && filters.ipTypes.length > 0) {
    const allowed = new Set(filters.ipTypes.map((t) => String(t).trim().toLowerCase()));
    const cat = row.ipCategory ? String(row.ipCategory).toLowerCase() : "";
    const legacy = row.ipType ? String(row.ipType).toLowerCase() : "";
    const homeMatch =
      (allowed.has("home") || allowed.has("broadband")) && row.isHomeBroadband === true;
    const resMatch = allowed.has("residential") && row.isResidential === true;
    if (!allowed.has(cat) && !allowed.has(legacy) && !homeMatch && !resMatch) {
      return false;
    }
  }
  if (filters.onlyNative && row.isNative !== true) {
    return false;
  }
  if (filters.cleanOnly) {
    const risk = row.risk;
    const score = risk?.score ?? 100;
    if (
      score > 30 ||
      risk?.isProxy === true ||
      risk?.isVpn === true ||
      risk?.isTor === true ||
      risk?.isAbuser === true
    ) {
      return false;
    }
  }
  if (filters.maxRisk !== null && filters.maxRisk !== undefined) {
    const score = row.risk?.score ?? 100;
    if (score > filters.maxRisk) {
      return false;
    }
  }
  if (Array.isArray(filters.countries) && filters.countries.length > 0) {
    const allowedCountries = new Set(
      filters.countries.map((c) => String(c).trim().toUpperCase())
    );
    const country = row.country ? String(row.country).trim().toUpperCase() : "";
    if (!country || !allowedCountries.has(country)) {
      return false;
    }
  }
  if (filters.maxLatency !== null && filters.maxLatency !== undefined) {
    if (!Number.isFinite(row.totalMs) || row.totalMs > filters.maxLatency) {
      return false;
    }
  }
  if (Array.isArray(filters.requireAi) && filters.requireAi.length > 0) {
    const services = row.ai?.services || [];
    for (const reqSvc of filters.requireAi) {
      const target = String(reqSvc).trim().toLowerCase();
      const matched = services.find(
        (s) =>
          s.ok === true &&
          (s.service?.toLowerCase() === target || s.label?.toLowerCase() === target)
      );
      if (!matched) {
        return false;
      }
    }
  }
  return true;
}

/**
 * Filter non-direct probe results while preserving a leading direct baseline row if present.
 */
export function filterCheckResults(results, filters = {}) {
  const directRows = results.filter((r) => r.mode === "direct");
  const targetRows = results.filter((r) => r.mode !== "direct");

  if (!hasActiveFilters(filters)) {
    return {
      results,
      totalBeforeFilter: targetRows.length,
      matchedCount: targetRows.filter((r) => r.ok).length,
      filteredOutCount: 0
    };
  }

  const matched = targetRows.filter((r) => matchesFilters(r, filters));
  return {
    results: [...directRows, ...matched],
    totalBeforeFilter: targetRows.length,
    matchedCount: matched.length,
    filteredOutCount: targetRows.length - matched.length
  };
}

function escapeCsvCell(value) {
  if (value === null || value === undefined) return "";
  const str = String(value);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replaceAll('"', '""')}"`;
  }
  return str;
}

/**
 * Format exported healthy results into `url`, `hostport`, `json`, or `csv`.
 */
export function formatExport(rows, specRegistry, format = "url") {
  const fmt = (format || "url").toLowerCase();

  if (fmt === "json") {
    return `${JSON.stringify(rows, null, 2)}\n`;
  }

  if (fmt === "csv") {
    const header = [
      "status",
      "proxy",
      "latency_ms",
      "exit_ip",
      "country",
      "city",
      "asn",
      "isp",
      "category",
      "residential",
      "home_broadband",
      "native",
      "rir_country",
      "risk_score",
      "risk_level",
      "rotation",
      "ai_passed",
      "ai_total",
      "error"
    ].join(",");

    const csvRows = rows.map((r) =>
      [
        r.ok ? "OK" : "FAIL",
        r.proxy,
        r.totalMs ?? "",
        r.ip ?? "",
        r.country ?? "",
        r.city ?? "",
        r.asn ?? "",
        r.isp ?? "",
        r.ipCategory ?? "",
        r.isResidential ?? "",
        r.isHomeBroadband ?? "",
        r.isNative ?? "",
        r.rirCountry ?? "",
        r.risk?.score ?? "",
        r.risk?.level ?? "",
        r.rotation?.type ?? "",
        r.ai ? r.ai.passed : "",
        r.ai ? r.ai.total : "",
        r.error ?? ""
      ]
        .map(escapeCsvCell)
        .join(",")
    );

    return `${[header, ...csvRows].join("\n")}\n`;
  }

  if (fmt === "url" || fmt === "hostport") {
    const lines = rows
      .filter((r) => r.ok && specRegistry && specRegistry.has(r))
      .map((r) => formatProxyExport(specRegistry.get(r), fmt));
    return lines.length > 0 ? `${lines.join("\n")}\n` : "";
  }

  throw new Error(`Unsupported export format "${format}" (expected url, hostport, json, or csv)`);
}
