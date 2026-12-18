# proxy-check-cli

[简体中文](./README.md) · [English](./README.en.md)

零外部依赖的 Node.js 命令行工具，用于检测 **HTTP CONNECT** 和 **SOCKS5**（`socks5://` / `socks5h://`）代理连通性、测量握手耗时，并核对出口 IP、国家地区与 ASN 归属信息。

适合在配置指纹浏览器、自动化脚本或本地服务之前，先在终端快速排查代理账号与协议是否正常。

## 特性

- **零第三方依赖**：仅使用 Node.js `>= 20` 内置模块（`node:net`、`node:tls`、`node:dns`）。
- **双协议完整握手**：支持 SOCKS5（RFC 1928 + RFC 1929 用户名密码认证）与 HTTP `CONNECT`（Basic 认证）。
- **兼容常见代理格式**：支持标准 URL（`socks5://user:pass@host:port`、`http://...`）及批量 `host:port:user:pass`。
- **密码自动脱敏**：终端表格和 JSON 输出中一律隐藏明文密码（显示为 `***`）。
- **支持直连对照**：加 `--direct` 可同时输出本机 DNS 解析和直连出口 IP，方便排查分流或 DNS 泄漏。
- **纯连通模式**：通过 `--target host:port` 仅测试隧道握手与目标端口连通性，不依赖任何第三方 IP 查询接口。

## 快速开始

无需克隆仓库，直接通过 `npx` 运行：

```bash
npx @anbowork/proxy-check-cli --proxy socks5://user:pass@198.51.100.10:1080
```

或全局安装：

```bash
npm install -g @anbowork/proxy-check-cli
proxy-check --proxy http://user:pass@198.51.100.10:8080 --direct
```

也可以从源码目录运行：

```bash
git clone https://github.com/anbolink/proxy-check-cli.git
cd proxy-check-cli
node ./bin/proxy-check.mjs --proxy socks5://user:pass@198.51.100.10:1080
```

如需全局命令：

```bash
npm install -g .
proxy-check --proxy http://user:pass@198.51.100.10:8080 --direct
```

### 从文件批量检测

准备 `proxies.txt`（空行和 `#` 注释自动跳过）：

```text
# 支持混写 URL 与 host:port:user:pass
socks5://alice:secret@198.51.100.10:1080
http://alice:secret@198.51.100.10:8080
203.0.113.20:1080:bob:pass123
```

运行检测：

```bash
node ./bin/proxy-check.mjs --file proxies.txt --type socks5 --concurrency 5
```

## 常用参数

| 参数 | 说明 | 默认值 |
|---|---|---|
| `-p, --proxy <spec>` | 代理地址（可重复传入多个） | — |
| `-f, --file <path>` | 从文件批量读取代理列表 | — |
| `-t, --type <proto>` | `host:port[:user:pass]` 格式的默认协议（`socks5` \| `http`） | `socks5` |
| `--target <host:port>` | 仅测原始隧道连通性，不请求外部 IP 查询接口 | — |
| `--endpoint <url>` | 自定义出口 IP/ASN 查询接口 | `https://ipwho.is/` |
| `--direct` | 额外执行一次本机直连与本地 DNS 对照 | `false` |
| `--timeout <ms>` | 单个代理超时时间（毫秒） | `8000` |
| `-c, --concurrency <n>` | 最大并发检测数（`1`–`100`） | `5` |
| `--json` | 输出 JSON 供脚本解析 | `false` |

## 配套浏览器在线检测工具

如果更习惯在浏览器里直观查看，或需要检测 WebRTC 与 DNS 泄漏，可配合使用 [anbolink.com/zh/tools](https://www.anbolink.com/zh/tools) 上的免费工具：

| 在线工具 | 用途 | 链接 |
|---|---|---|
| SOCKS5 代理检测 | 在线验证 SOCKS5 连通性与出口地址 | [anbolink.com/zh/tools/socks5-proxy-test](https://www.anbolink.com/zh/tools/socks5-proxy-test) |
| HTTP 代理检测 | 检查 HTTP 代理可达性与响应状态 | [anbolink.com/zh/tools/http-proxy-test](https://www.anbolink.com/zh/tools/http-proxy-test) |
| DNS 泄漏检测 | 核对 DNS 解析出口与代理出口是否一致 | [anbolink.com/zh/tools/dns-leak](https://www.anbolink.com/zh/tools/dns-leak) |
| WebRTC 泄漏检测 | 检查浏览器 WebRTC 是否暴露真实 IP | [anbolink.com/zh/tools/webrtc-leak](https://www.anbolink.com/zh/tools/webrtc-leak) |
| ASN 查询 | 查看 IP 所属自治系统（ASN）与运营商类型 | [anbolink.com/zh/tools/asn-lookup](https://www.anbolink.com/zh/tools/asn-lookup) |
| Who Am I | 查看当前公网 IP 与请求头环境信息 | [anbolink.com/zh/tools/who-am-i](https://www.anbolink.com/zh/tools/who-am-i) |

## 文档与排错指南

- [简体中文工程文档](https://anbolink.github.io/zh/cli/getting-started)
- [English Documentation](https://anbolink.github.io/cli/getting-started)

## 运行测试

```bash
npm test
```

## 开源协议

[MIT](./LICENSE) © 2026 安泊 VPN
