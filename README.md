<div align="center">

# proxy-check-cli

**零依赖 Node.js 代理检测 CLI — 并发验证 HTTP CONNECT / SOCKS5 连通性、延迟分位、出口 ISP/机房归属与可用节点筛选**

<p>
  <a href="https://www.npmjs.com/package/@anbowork/proxy-check-cli"><img src="https://img.shields.io/npm/v/@anbowork/proxy-check-cli?style=flat-square&color=0581FA&labelColor=0F172A" alt="npm version" /></a>
  <img src="https://img.shields.io/badge/node-%3E%3D20-0581FA?style=flat-square&labelColor=0F172A" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/dependencies-0-0581FA?style=flat-square&labelColor=0F172A" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-0581FA?style=flat-square&labelColor=0F172A" alt="MIT License" />
</p>

<p>
  <strong>简体中文</strong> ·
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/README.en.md">English</a> ·
  <a href="https://www.anbolink.com/zh/tools/proxy-check-cli">专项工具页</a> ·
  <a href="https://www.anbolink.com/zh/tools/socks5-proxy-test">网页版检测</a> ·
  <a href="https://www.anbolink.com/zh">AnBoLink 官网</a>
</p>

<p>
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/demo.gif?v=2" alt="proxy-check-cli 批量测速与健康筛选演示" width="900" />
</p>

</div>

---

## 为什么选择 `proxy-check-cli`（对比主流工具）

<p align="center">
  <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/vs-mainstream.png?v=2" alt="proxy-check-cli 对比 curl、Python 脚本与在线检测站" width="900" />
</p>

- **账密纯本地验证、全链路脱敏 `***`** — 所有代理账号密码仅在本地完成 SOCKS5（RFC 1929）或 HTTP `Basic` 握手，不上传任何第三方在线检测站；终端与 `--json` 输出密码一律脱敏为 `***`。
- **测速排序 + 分位统计 + 一键导出健康节点** — 支持 `--sort latency` 自动把最快可用节点排在最前，输出 `min / p50 / p95` 延迟分布，并通过 `--export-ok ok.txt` 只保留健康节点落盘。
- **自动区分 ISP 住宅 IP 与 Hosting 机房段** — 结合出口 ASN / 运营商信息直接标出 `ISP` 或 `Hosting`，一眼核对代理真实属性。
- **支持管道 STDIN 与失败重试** — 支持 `cat proxies.txt | proxy-check` 流式批量接入 CI/Shell 脚本，支持 `--retries` 自动重试抖动节点。

---

## 3 秒快速开始

无需克隆仓库，直接通过 `npx` 检测单条代理：

```bash
npx @anbowork/proxy-check-cli \
  -p "socks5://user:pass@198.51.100.10:1080"
```

从文件批量测速、与直连对比、按延迟排序并只导出可用代理：

```bash
npx @anbowork/proxy-check-cli -f proxies.txt \
  --direct --sort latency --export-ok ok.txt
```

通过 STDIN 管道读取并输出 JSON（适合自动化脚本）：

```bash
cat proxies.txt | npx @anbowork/proxy-check-cli \
  --concurrency 10 --retries 1 --json
```

或全局安装后随时调用 `proxy-check`：

```bash
npm install -g @anbowork/proxy-check-cli
proxy-check -p "http://user:pass@198.51.100.10:8080" --direct
```

---

## Node.js 编程调用

除了命令行，也可以直接作为零依赖 ESM 模块导入到测试脚本或后端健康检查任务中：

```js
import {
  parseProxySpec,
  checkProxy,
  computeLatencyStats
} from "@anbowork/proxy-check-cli";

const spec = parseProxySpec("socks5://user:pass@198.51.100.10:1080");
const res = await checkProxy(spec, { timeoutMs: 5000, retries: 1 });

console.log({
  ok: res.ok,
  ip: res.ip,
  ipType: res.ipType, // "isp" | "hosting" | "unknown"
  stats: computeLatencyStats([res])
});
```

---

## 核心能力

- **零第三方依赖** — 仅依赖 Node.js `>= 20` 内置模块（`node:net`、`node:tls`、`node:dns`），一行 `npx` 秒级启动。
- **双协议完整握手** — 原生实现 SOCKS5（RFC 1928 + RFC 1929 账密认证）与 HTTP `CONNECT`（Basic 认证），不依赖系统全局代理环境。
- **灵活输入与 STDIN 管道** — 支持 `socks5://`、`socks5h://`、`http://`、批量 `host:port:user:pass`、文件（`-f`）及标准输入（`-f -` 或管道）。
- **ISP / 机房识别与延迟分位** — 输出 `IP TYPE`（`ISP` / `Hosting`）与整体 `min / p50 / p95` 延迟统计。
- **可用节点筛选与安全脱敏** — `--sort latency`、`--retries` 与 `--export-ok` 一条龙清洗节点，同时确保终端和 JSON 绝不泄露明文密码。
- **直连基线与纯隧道模式** — `--direct` 同屏对照本机 DNS 与直连出口 IP；`--target host:port` 离线仅测原始隧道握手，不请求任何外部 IP 接口。

---

## 常用参数

- `-p, --proxy <spec>` — 代理地址，可重复传入多条
- `-f, --file <path>` — 从文本文件读取代理列表，传入 `-` 时从 STDIN 读取（自动忽略空行与 `#` 注释）
- `-t, --type <proto>` — `host:port[:user:pass]` 格式默认协议，`socks5` 或 `http`（默认 `socks5`）
- `--target <host:port>` — 仅测原始隧道可达性，跳过外部 IP/ASN 查询
- `--endpoint <url>` — 自定义出口 IP / ASN 查询接口（默认 `https://ipwho.is/`）
- `--direct` — 附带本机直连与本地 DNS 解析对照（默认关闭）
- `--sort <mode>` — 结果排序方式：`latency`（延迟升序）或 `status`（成功优先），若开启 `--direct` 则直连行保持首行
- `--retries <n>` — 失败自动重试次数，范围 `0`–`3`（默认 `0`）
- `--export-ok <path>` — 仅将检测通过的代理写入指定文件（每行一条规范化地址）
- `--timeout <ms>` — 单个代理超时毫秒数（默认 `8000`）
- `-c, --concurrency <n>` — 最大并发检测数，范围 `1`–`100`（默认 `5`）
- `--json` — 输出结构化 JSON（`summary` 内含 `latency: { minMs, p50Ms, p95Ms }`）
- `--no-color` — 关闭终端 ANSI 彩色输出（管道下自动关闭）

<details>
<summary>点击查看终端输出示例与批量文件格式（v0.2.3）</summary>

`proxies.txt` 示例：

```text
# 支持混写标准 URL 与 host:port:user:pass
socks5://alice:secret@198.51.100.10:1080
http://alice:secret@198.51.100.11:8080
203.0.113.45:1080:nodex:pass123
```

终端输出示例：

```text
STATUS  PROXY                                   LATENCY  EXIT IP         COUNTRY  IP TYPE  DETAIL
------  --------------------------------------  -------  --------------  -------  -------  ---------------
OK      socks5://alice:***@198.51.100.10:1080   148ms    198.51.100.10   US       ISP      handshake 42ms
OK      http://alice:***@198.51.100.11:8080     186ms    198.51.100.11   US       ISP      handshake 51ms
OK      socks5://nodex:***@203.0.113.45:1080    312ms    203.0.113.45    DE       Hosting  handshake 94ms
FAIL    socks5://bob:***@203.0.113.99:1080      -        -               -        -        SOCKS5 authentication failed

Summary: 3 passed, 1 failed (4 total)
Latency: min 148ms | p50 186ms | p95 312ms
Exported 3 healthy proxies -> ok.txt
```

</details>

---

## 配套浏览器在线工具（AnBoLink 免费免登录）

由 **[AnBoLink（安泊 VPN）](https://www.anbolink.com/zh)** 提供全套免费网页端网络与代理诊断工具，适合配合终端排查或分享给团队成员使用：

<p align="center">
  <a href="https://www.anbolink.com/zh/tools/socks5-proxy-test">
    <img src="https://raw.githubusercontent.com/anbolink/proxy-check-cli/main/assets/web-checker.png?v=2" alt="AnBoLink 网页版 SOCKS5 代理批量检测工具" width="900" />
  </a>
</p>

- **[命令行专项介绍页（命令生成器与本地格式校验）](https://www.anbolink.com/zh/tools/proxy-check-cli)** — 图形化拼装 CLI/ESM 参数，纯浏览器检查代理格式与 `***` 脱敏预览
- **[SOCKS5 代理批量检测](https://www.anbolink.com/zh/tools/socks5-proxy-test)** — 网页端一次检测多条 SOCKS5 代理连通性与出口 IP
- **[HTTP 代理检测](https://www.anbolink.com/zh/tools/http-proxy-test)** — 检查 HTTP 代理可达性、响应状态与出口归属
- **[DNS 泄漏检测](https://www.anbolink.com/zh/tools/dns-leak)** — 核对实际 DNS 解析服务器与代理出口是否一致
- **[WebRTC 泄漏检测](https://www.anbolink.com/zh/tools/webrtc-leak)** — 检查浏览器 WebRTC 是否暴露内网或真实公网 IP
- **[ASN 与出口归属查询](https://www.anbolink.com/zh/tools/asn-lookup)** — 核对 IP 所属 ASN 运营商类型（家宽 / 机房）
- **[独享住宅 IP 与代理 IP](https://www.anbolink.com/zh/proxy-ip)** — 需要纯净 ISP 独享固定 IP 或 HTTP/SOCKS5 代理时查看

---

<div align="center">
  <a href="https://github.com/anbolink/proxy-check-cli/blob/main/LICENSE">MIT License</a> · Maintained for <a href="https://www.anbolink.com">AnBoLink</a>
</div>
