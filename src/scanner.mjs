import net from "node:net";
import { checkDirect, checkProxy } from "./probe.mjs";

export const COMMON_LOCAL_PORTS = [
  { port: 7890, protocol: "http", app: "Clash / Mihomo" },
  { port: 7891, protocol: "socks5", app: "Clash SOCKS5" },
  { port: 7897, protocol: "http", app: "Clash Verge" },
  { port: 10808, protocol: "socks5", app: "v2rayN / Xray" },
  { port: 10809, protocol: "http", app: "v2rayN HTTP" },
  { port: 2080, protocol: "socks5", app: "sing-box / Nekoray" },
  { port: 6152, protocol: "http", app: "Surge HTTP" },
  { port: 6153, protocol: "socks5", app: "Surge SOCKS5" },
  { port: 1080, protocol: "socks5", app: "Local SOCKS5" },
  { port: 1087, protocol: "http", app: "ShadowsocksX-NG" },
  { port: 8080, protocol: "http", app: "Local HTTP Proxy" }
];

/**
 * Check whether a local TCP port is currently accepting connections.
 * @param {number} port
 * @param {{ host?: string, timeoutMs?: number }} [options]
 * @returns {Promise<boolean>}
 */
export function probeLocalPort(port, { host = "127.0.0.1", timeoutMs = 250 } = {}) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let settled = false;

    const finish = (open) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(open);
    };

    const timer = setTimeout(() => finish(false), timeoutMs);
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}

/**
 * Discover active local proxy ports (Clash, v2rayN, sing-box, Surge, etc.)
 * and compare their egress IPs against the direct baseline.
 */
export async function scanLocalProxies({
  ports = COMMON_LOCAL_PORTS,
  host = "127.0.0.1",
  portTimeoutMs = 250,
  envProxy = null,
  checkOptions = {}
} = {}) {
  const probeResults = await Promise.all(
    ports.map(async (entry) => ({
      ...entry,
      open: await probeLocalPort(entry.port, { host, timeoutMs: portTimeoutMs })
    }))
  );

  const detectedPorts = probeResults.filter((p) => p.open);
  const targets = detectedPorts.map((entry) => ({
    app: `${entry.app} (:${entry.port})`,
    spec: {
      protocol: entry.protocol,
      host,
      port: entry.port,
      username: "",
      password: ""
    }
  }));

  if (envProxy?.spec) {
    const alreadyListed = targets.some(
      (t) =>
        (t.spec.host === envProxy.spec.host ||
          (t.spec.host === "127.0.0.1" && envProxy.spec.host === "localhost")) &&
        t.spec.port === envProxy.spec.port
    );
    if (!alreadyListed) {
      targets.push({
        app: `$${envProxy.envVar} (:${envProxy.spec.port})`,
        spec: envProxy.spec
      });
    }
  }

  const [direct, rawProxies] = await Promise.all([
    checkDirect(checkOptions),
    Promise.all(
      targets.map(async (t) => {
        const res = await checkProxy(t.spec, checkOptions);
        return { ...res, app: t.app };
      })
    )
  ]);

  const proxies = rawProxies.map((res) => ({
    ...res,
    leakedDirectIp: Boolean(direct?.ok && direct.ip && res.ok && res.ip === direct.ip)
  }));

  return {
    direct,
    detectedPorts: detectedPorts.map(({ port, protocol, app }) => ({ port, protocol, app })),
    proxies
  };
}
