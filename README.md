<div align="center">

# dubhe-tui

**面向 [`Dubhe`](https://github.com/NyxAuden/Dubhe) 代理内核的多节点控制平面、单二进制内嵌 WebUI、HTTPS 订阅服务、远端 Agent 与异步终端 TUI**

[![CI](https://github.com/NyxAuden/Dubhe-tui/actions/workflows/ci.yml/badge.svg)](https://github.com/NyxAuden/Dubhe-tui/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-dea584.svg)](Cargo.toml)
[![Kernel](https://img.shields.io/badge/Target%20Kernel-Dubhe%20Schema%20v2-0ea5e9.svg)](https://github.com/NyxAuden/Dubhe)
[![Storage](https://img.shields.io/badge/Storage-Embedded%20SQLite%20WAL-336791.svg)](Cargo.toml)
[![License](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg)](LICENSE)

[概述与角色](#概述与运行角色) · [系统架构](#系统架构) · [协议与订阅矩阵](#协议支持与订阅引擎) · [WebUI 与安全模型](#内嵌-webui-与安全模型) · [安装与部署](#安装配置与部署) · [命令行与配置参考](#命令行与配置参考) · [TUI 快捷键](#tui-交互与快捷键参考) · [开发与许可](#开发测试与许可证)

</div>

---

## 概述与运行角色

`dubhe-tui` 是 [`NyxAuden/Dubhe`](https://github.com/NyxAuden/Dubhe) 代理内核的官方配套控制平面，以单个静态/原生 Rust 可执行文件集成完整的多节点编排、账期计费、安全订阅分发与多端交互能力，无需部署外部数据库、反向代理或 Node.js 前端构建链。

单二进制支持以下 5 种协作角色：

| 角色 / 子命令 | 核心职责 |
| :--- | :--- |
| **控制平面守护进程 (`serve`)** | 运行回环 Admin REST API（`/api/v1/*`）、Prometheus 指标（`/metrics`）、内嵌 WebUI、后台对账同步引擎（`SyncEngine`）以及独立端口的 HTTP/HTTPS 订阅服务（`/sub/{token}`） |
| **内嵌零构建 WebUI** | 通过 `include_str!` 编译进单二进制的 9 模块原生 ES Module 深/浅双主题响应式控制台（`src/web/js/*.js`），支持在管理口 `/` 与公网 HTTPS 订阅口隐藏路径 `/<web_secret_path>/` 双模式挂载 |
| **远端节点代理 (`agent`)** | 默认安全回环监听（`127.0.0.1:9290`，非回环明文监听须显式 `--allow-insecure-listen`），经 Bearer 认证与原生 Rustls HTTPS（支持控制面逐节点 CA 钉扎）桥接目标机 `dubhe` Admin API、原子校验热更新（`dubhe check` + `SIGHUP`）、实时日志采集与可选子进程托管（`--manage`） |
| **交互式终端 TUI (`ui`)** | 基于 `ratatui` + `crossterm` 的全异步非阻塞终端界面（默认子命令），支持连接运行中的控制面或以 `--standalone` 单进程模式直启 |
| **运维命令行 (`node` / `inbound` / `user` / `cert` / `deploy` / `backup` / `probe-reality` / `keygen`)** | 面向脚本与自动化运维的非交互 CLI 工具集 |

---

## 系统架构

```mermaid
flowchart TB
    ADMIN_CLI["管理员入口<br/>Terminal TUI (ui) · CLI · Prometheus Scraper"]
    ADMIN_WEB["浏览器管理员<br/>内嵌 WebUI (管理口 / 或公网隐藏路径 /&lt;secret&gt;/)"]
    CLIENTS["代理客户端<br/>FlClash / Mihomo · sing-box 1.12+ · Anywhere · Xray · WireGuard"]

    subgraph CP["dubhe-tui serve (单二进制控制平面)"]
        API["Admin API (/api/v1/*, /metrics)<br/>Bearer Auth · HttpOnly Session · CSRF Guard"]
        WEB["Embedded WebUI SPA<br/>HTML / CSS / JS · SVG QR (/api/v1/qr.svg)"]
        SUB["Subscription Listener (HTTP / Rustls HTTPS)<br/>/sub/{token} · Optional /&lt;secret&gt;/ · Neutral 404"]
        SYNC["SyncEngine (Per-Node Mutex)<br/>Config Compiler · Delta Billing · ECH Auto-Rotate · REALITY Prober"]
        DB[("Embedded SQLite WAL<br/>Nodes · Inbounds · Users · Cursors · Daily Traffic · Deployments · Audit")]

        API <--> DB
        WEB --> API
        SUB --> DB
        SUB -. "仅匹配 /&lt;secret&gt;/ 时" .-> WEB
        SYNC <--> DB
    end

    subgraph NODES["Dubhe 数据面节点集群"]
        L["Local 节点<br/>127.0.0.1:9090 Admin API + SIGHUP"]
        R["Remote 节点<br/>dubhe-tui agent (HTTPS + CA Pinning)"]
    end

    ADMIN_CLI --> API
    ADMIN_WEB --> WEB
    CLIENTS --> SUB
    SYNC --> L
    SYNC --> R
```

### 数据持久化与可靠性设计

- **内嵌 SQLite WAL（`rusqlite` bundled）**：默认开启 `WAL`、`PRAGMA foreign_keys = ON`、`busy_timeout = 5000` 及基于 `PRAGMA user_version` 的幂等 Schema 迁移；收到 `SIGTERM` / `SIGINT` 优雅退出时自动执行 `PRAGMA wal_checkpoint(TRUNCATE)`。
- **跨重启增量计费**：维护独立游标表 `traffic_cursors`，在内核重启导致计数器归零时自动识别并无缝衔接，支持节点级计费倍率（`traffic_multiplier`，`0.0..=100.0`）、月度账期自动重置（`reset_day` `1..=28`）、每日流量归档（7/30/90 天）及超额/到期自动断连。
- **配置编排与安全回滚**：每个节点拥有独立 `tokio::sync::Mutex`，先经 `dubhe check` 校验再 `0600` 原子落盘并 `SIGHUP` 热重载；自动保留最近 30 次部署快照，支持一键回滚并将当前编译哈希钉住，避免后续后台巡检覆盖回滚状态。
- **在线热备份**：通过 `VACUUM INTO` 写入同目录 `0700` 临时目录、收敛权限为 `0600` 后原子替换目标文件，并拒绝覆盖当前活跃数据库文件。

---

## 协议支持与订阅引擎

### 协议覆盖范围（18 种 Dubhe 入站协议 / 19 种入站模板）

`dubhe-tui` 完整覆盖 Dubhe Schema v2 全部 18 种入站协议（在模板层将 `VLESS+REALITY` 与 `VLESS+TLS` 拆分为独立预设，共 19 种 `InboundProtocol` 模板）：

| 类别 | 入站模板 (`protocol`) | 关键特性支持 |
| :--- | :--- | :--- |
| **VLESS / VMess / Trojan** | `vless_reality` · `vless_tls` · `trojan_tls` · `vmess_ws` | 7 种具名正交传输（`ws` / `grpc` / `xhttp`(含 H3) / `httpupgrade` / `kcp` / `http` / `quic`）+ `raw` TCP；Vision、VLESS PQ Encryption、REALITY ML-DSA-65、`strict_fallback_sni: true`、XUDP、RAW TLS `fallbacks` |
| **QUIC 与现代混淆** | `hysteria2` · `tuic` · `anytls` · `naive` · `trusttunnel` · `sudoku` | Hysteria2 Salamander/Gecko + Brutal/BBR + 端口跳跃 + Masquerade；TUIC v5 0-RTT & ALPN；AnyTLS 填充方案与回落；NaiveProxy H2/H3 & H1 填充；**TrustTunnel** H2/H3 + `_udp2` + ECH/kTLS；**Sudoku** 4×4 隐写表 + PackedDownlink + HTTPMask (`legacy`/`stream`/`poll`/`auto`/`ws`) |
| **经典与专用协议** | `shadowsocks` · `wireguard` · `nw3` · `snell` · `shadowtls` | SS AEAD 2017 / SS2022 EIH；WireGuard & **AmneziaWG (AWG v1.0 / v1.5 / v2.0)**；Nowhere NW3 v3.6（`grade`/`cipher`）；Snell v4/v5（obfs）/v6（per-user `userkey`）；ShadowTLS v3（detour / strict / wildcard SNI） |
| **通用转发入站** | `socks5` · `http` · `mixed` · `dokodemo_door` | 多用户认证、可选 TLS（HTTP/Mixed）、固定目标转发与首包嗅探 |
| **TLS 扩展与节点级覆写** | 全支持协议 & `NodeExtraConfig` | **RFC 9849 服务端 ECH**（10 种 TLS/QUIC 协议支持生成、平滑轮换 `previous_keys` 与 `ech_rotate_days` 定时轮换）、**Linux kTLS**（8 种 TCP+TLS 协议）、节点级 `outbounds`/`route`/`dns`/`sniffing`/`limits`/`services`/`geo` 原样透传 |

### 多格式 URL 订阅服务 (`/sub/{token}`)

客户端请求 `https://<sub-host>/sub/<token>` 时按 `User-Agent` 自动适配格式，或通过 `?format=` 显式指定（`?compat=legacy` 同时启用 **sing-box ≤ 1.10 WireGuard 兼容** 与 **旧版 Clash Meta / Clash Verge / Stash 降级模式**：自动跳过 TrustTunnel、Sudoku、Snell v6、XHTTP、Hy2 Gecko、AmneziaWG、VLESS Encryption 节点并剥离 `ech-opts` / `mldsa65-verify` / `ip-version`）：

| `?format=` | 适用客户端 | 输出特性 |
| :--- | :--- | :--- |
| `clash`（别名 `mihomo` / `yaml`） | FlClash / Mihomo / Clash Verge Rev / Stash | 覆盖 VLESS (Vision/XHTTP/PQ)、AnyTLS、Hy2 (Salamander/Gecko/跳跃端口)、TUIC、**TrustTunnel**（H2/H3 + `health-check` + ECH）、**Sudoku**（完整 `httpmask` 块）、SS2022、Trojan、VMess、WG/AWG v2 (`amnezia-wg-option`)、Snell v4–v6（v6 含 `userkey`/`mode`）、ShadowTLS→SS；内置 `fake-ip` 防泄露 DNS、`ip-version: ipv4-prefer`、ECH `ech-opts` 与 MetaCubeX `.mrs` 规则集 |
| `singbox`（别名 `sing-box` / `sb`） | sing-box 1.11 / 1.12+ / SFA / SFI / Hiddify | 原生顶层 `endpoints[]` WireGuard、typed DNS + `default_domain_resolver`、ECH、Hy2 `server_ports`、Snell v4–v6、Naive H2/H3、ShadowTLS detour 与 `.srs` 规则集 |
| `anywhere`（别名 `ajson`） | Anywhere | 完整对齐 `dubhe export --target anywhere`，原生支持 Nowhere NW3 v3.6、VLESS XHTTP/PQ、Hy2 Gecko、AnyTLS 与 ECH |
| `xray`（别名 `v2ray`） | Xray-core / v2rayN | 支持全部 7 种正交传输、VLESS Encryption、REALITY `mldsa65Verify` 与 ECH `echConfigList` |
| `base64` / `raw` | Shadowrocket / TrustTunnel / 通用导入 | 标准分享 URI 列表（含 `vless://`、`trojan://`、`hysteria2://`、`tuic://`、`ss://`、`anytls://`、`vmess://`、`nowhere://`、`naive+https://`、`naive+quic://` 及官方 **`tt://?<TLV>`** Deep Link） |
| `wg`（别名 `wireguard`） | WireGuard / AmneziaWG 客户端 | 自动分配子网 IP 并渲染 `.conf`（含 AWG 混淆参数段） |

- **标准响应头**：`Subscription-Userinfo`、`Profile-Title: base64:...`、`Profile-Update-Interval: 12`、`Cache-Control: no-store`、`Content-Disposition`。
- **原生 HTTPS 与热轮换**：订阅端口与 Agent 端口内置 Rustls（HTTP/1.1 + HTTP/2，单监听并发上限 512），支持 `SIGHUP` 与 60 秒文件变更自动热重载 TLS 证书，无需重启服务。

### REALITY 伪装目标优选 (`probe-reality`)

控制面与远端 Agent 均内置基于真实 TLS 1.3 + X25519 + ALPN `h2` + `webpki-roots` 公共 CA 校验 + 禁用重定向 `HTTPS HEAD /` 的多维度探测引擎：

- 严格过滤非公网地址（含 IPv4-mapped IPv6）、GFW 高干扰域名、30x 跨域跳转站点、403/429/503 反爬拦截站点以及 Cloudflare CDN（通过 IPv4/IPv6 CIDR、证书与响应头识别）；
- 对其他多租户 CDN 进行降权排序，并自动避开同节点其他入站已使用的伪装域名；
- 创建 REALITY / ShadowTLS 入站时将目标填写为 `auto` 即可在保存时自动完成优选。

---

## 内嵌 WebUI 与安全模型

### 双模式隐身挂载

1. **本地管理口**：始终挂载于 `api_listen`（默认 `127.0.0.1:9190/`），适合 SSH 端口转发或内网管理。
2. **公网隐藏路径**：在 `panel.toml` 中设置 `web_secret_path`（或 `--web-secret-path` / `DUBHE_TUI_WEB_SECRET_PATH`，长度 8–96 ASCII 字符，拒绝 `sub`/`api`/`assets`/`metrics`/`admin`/`login` 等易猜前缀）后，控制面会将 WebUI 与管理 API 挂载至 HTTPS 订阅端口的 `/<web_secret_path>/` 下：
   - 访问 `/<web_secret_path>` 自动 `308` 补齐尾斜杠；
   - 访问 `/`、`/admin`、`/login`、`/api/v1/*` 及任意无效路径或无效订阅 Token 均统一返回中性 `404 page not found\n`，不暴露控制面指纹；
   - 启动日志仅记录布尔字段 `web_hidden_mount=true`，不会在日志中泄露密钥路径。

### 浏览器与 API 安全机制

- **认证隔离**：WebUI 使用 `admin_token` 调用 `POST /api/v1/auth/login` 换取 256-bit 内存会话令牌（24 小时滑动过期、上限 256 会话淘汰），下发严格路径隔离的 `HttpOnly; SameSite=Strict`（HTTPS 下强制 `; Secure`）Cookie；`GET /api/v1/auth/session` 仅校验 Cookie，不接受 Bearer 令牌；显式携带 `Authorization` 头时严格校验 Bearer，禁止回退到 Cookie。
- **防爆破、限流与订阅泄露检测**：Admin API 与 Remote Agent 均内置每 IP 鉴权失败限流（20 次/分钟触发 `429 Retry-After: 60`）；订阅端点内置每 IP 60 次/分钟限流（超限请求快速返回 `429` 且不写 SQLite，防止审计日志驱逐与写放大）以及**滑动窗口订阅泄露检测**（单用户 15 分钟内被 ≥ 5 个不同来源 IP 拉取订阅时自动写入去重 `sub_leak` 警告审计日志，轮换 `sub_token` 后自动重置窗口）；仅当对端来自回环地址时才信任 `X-Forwarded-For` / `X-Real-IP` / `X-Forwarded-Proto`。
- **TLS 三态与严格 ECH 校验**：`ProtocolSpec.tls_mode` 区分 `required` / `optional` / `none` 三态语义；ECH 公开域名严格校验为合法 DNS 名（拒绝空白字符、超长与 IP 字面量），`POST /api/v1/inbounds/keygen?public_name=...` 默认占位域名为 `ech.example.net` 且 HTTPS RR 域名与 `ech_public_name` 严格一致；`HTTP` / `Mixed` 能力矩阵已对齐客户端实际渲染（`supports_ech = false`）。
- **CSRF、脱敏与响应头加固**：控制面显式挂载 2 MiB `DefaultBodyLimit`，内部 500 错误仅写结构化日志并向客户端返回脱敏短消息 `"internal server error"`；节点配置预览（`GET /api/v1/nodes/{id}/config`）与部署历史（`GET /api/v1/nodes/{id}/deployments`）在服务端自动脱敏所有密钥/Token/UUID/私钥；非 Bearer 发起的所有 `/api/v1/*` 状态变更请求（`POST`/`PUT`/`DELETE`/`PATCH`）必须携带 `X-Requested-With: dubhe-web`；WebUI 静态资源强制下发 `Content-Security-Policy`（`script-src 'self'`、`frame-ancestors 'none'`、`base-uri 'none'`）、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer` 与 `Cache-Control: no-store`；矢量二维码支持 **`POST /api/v1/qr.svg`**（WebUI 已全面迁移至 POST + `Blob` ObjectURL，彻底避免订阅 Token 进入 URL query 与访问日志；保留 `GET /api/v1/qr.svg` 兼容既有调用），并附加 `Content-Security-Policy: default-src 'none'; sandbox`。

---

## 安装、配置与部署

### 方式一：预构建静态 Linux musl 二进制

GitHub Releases 提供由 `cargo-zigbuild` 构建的 `x86_64-unknown-linux-musl` 与 `aarch64-unknown-linux-musl` 静态发布包（含 `.sha256` 校验文件）：

```bash
sha256sum -c dubhe-tui-*.sha256
tar -xzf dubhe-tui-*.tar.gz
install -m 0755 dubhe-tui /usr/local/bin/dubhe-tui
```

### 方式二：从源码构建

```bash
git clone https://github.com/NyxAuden/Dubhe-tui.git
cd Dubhe-tui
cargo build --locked --release --bin dubhe-tui
```

### 快速初始化与生产启动

```bash
# 1. 生成默认 panel.toml（含随机高强度 admin_token，权限 0600）
dubhe-tui init --sub-base-url https://sub.example.com:8443

# 2. 启动控制平面 + 原生 HTTPS 订阅 + 可选公网隐藏 WebUI
dubhe-tui serve \
  --api-listen 127.0.0.1:9190 \
  --sub-listen [::]:8443 \
  --sub-tls-cert /etc/dubhe/certs/cert.pem \
  --sub-tls-key /etc/dubhe/certs/key.pem \
  --web-secret-path p/replace-with-random-20-chars

# 3. 启动交互式终端 TUI（连接后台控制面或使用 --standalone 免配置直启）
dubhe-tui ui --theme mocha
```

### 远端 HTTPS Agent 部署

<details>
<summary>展开查看远端节点受管 Agent 启动示例</summary>

```bash
dubhe-tui agent \
  --listen 127.0.0.1:9290 \
  --token-file /etc/dubhe-tui/agent.token \
  --dubhe-bin /usr/local/bin/dubhe \
  --dubhe-config /etc/dubhe/config.json \
  --dubhe-api 127.0.0.1:9090 \
  --dubhe-api-token-file /etc/dubhe/api.token \
  --tls-cert /etc/dubhe/certs/cert.pem \
  --tls-key /etc/dubhe/certs/key.pem \
  --manage
```

若需在私网或 Tailscale 等受信任网络上以非回环明文 HTTP 监听（未配 TLS），需显式追加 `--allow-insecure-listen`。

在控制面 WebUI 或 TUI 中新增节点时选择 `Agent` 模式，填入 `agent_url`（如 `https://node.example.com:9290`）、`agent_token` 及可选自签 CA PEM 路径即可纳管。

</details>

---

## 命令行与配置参考

### `panel.toml` 配置文件

默认路径为 `$XDG_CONFIG_HOME/dubhe-tui/panel.toml`（回退 `~/.config/dubhe-tui/panel.toml`，可通过 `--config` 或 `DUBHE_TUI_CONFIG` 覆盖）：

```toml
db_path         = "/var/lib/dubhe-tui/panel.db"
api_listen      = "127.0.0.1:9190"
sub_listen      = "[::]:8443"
admin_token     = "<32-char-random-secret>"
sub_base_url    = "https://sub.example.com:8443"
sub_tls_cert    = "/etc/dubhe/certs/cert.pem"
sub_tls_key     = "/etc/dubhe/certs/key.pem"
web_secret_path = "p/<random-secret-path>" # 可选：留空则仅在 api_listen 提供 WebUI
```

**常用环境变量**：`DUBHE_TUI_CONFIG`、`DUBHE_TUI_SERVER`、`DUBHE_TUI_TOKEN`、`DUBHE_TUI_WEB_SECRET_PATH`、`DUBHE_AGENT_TOKEN`、`DUBHE_API_TOKEN`。

### 命令行子命令总览

| 子命令 | 说明 |
| :--- | :--- |
| `dubhe-tui init` | 初始化 `panel.toml`（`--api-listen` / `--sub-listen` / `--sub-base-url` / `--db` / `--force`） |
| `dubhe-tui serve` | 启动控制面、WebUI 与订阅服务（`--sub-tls-cert` / `--sub-tls-key` / `--web-secret-path`） |
| `dubhe-tui agent` | 启动远端节点 Agent（支持原生 HTTPS、Auth 限流、串行化原子部署与 `--manage` 托管） |
| `dubhe-tui ui` | 启动异步终端 TUI（`--server` / `--token` / `--standalone` / `--theme mocha\|tokyo\|nord\|hc`） |
| `dubhe-tui node <list\|add\|sync\|logs\|rollback\|set-extras>` | 节点 CRUD、同步、实时日志、历史快照回滚与 `NodeExtraConfig` 管理 |
| `dubhe-tui inbound <list\|add>` | 协议入站查询与创建（支持 `--transport` 与 `--params-json`） |
| `dubhe-tui user <list\|add\|renew\|reset-traffic\|sub>` | 用户配额/到期管理与终端二维码订阅输出（`--qr`） |
| `dubhe-tui probe-reality` | 从指定节点或本机实测 REALITY / ShadowTLS 候选伪装目标，支持 `--apply-inbound` 与 `--json` |
| `dubhe-tui keygen <reality\|wireguard\|ss2022\|nw3\|snell\|uuid\|token>` | 本地离线生成各协议密钥材料 |
| `dubhe-tui cert <self-signed\|status\|acme-issue>` | 纯 Rust 自签 ECDSA P-256 证书、X.509 有效期巡检及 `acme.sh`/`certbot` 自动化签发与 `SIGHUP` 轮换 |
| `dubhe-tui backup --out <path>` | 执行 SQLite `VACUUM INTO` 原子一致热备份 |
| `dubhe-tui deploy <systemd\|caddy\|nginx>` | 生成加固版 `systemd` 单元文件与 Caddy / Nginx 订阅反向代理模板 |

---

## TUI 交互与快捷键参考

内置 4 套 24-bit 语义主题（`Catppuccin Mocha` / `Tokyo Night` / `Nord` / `High Contrast`）与 6 个功能标签页：

| 作用域 | 按键 | 功能 |
| :--- | :--- | :--- |
| **全局导航** | `1`–`6` · `Tab` / `Shift+Tab` · `:` / `Ctrl+P` · `T` · `R` · `?` · `q` | 切换 6 个标签页 · 打开模糊命令面板 · 切换主题 · 手动刷新 · 帮助 · 退出 |
| **列表通用** | `j`/`k` 或 `↑`/`↓` · `/` · `<`/`>`（或 `,`/`.`）· `Space` · `Ctrl+A` · `Esc` | 导航 · 实时搜索 · 切换排序列 · 多选 · 全选 · 清除搜索/多选 |
| **1. 总览** | `c` · `b` · `S` | 编辑全局设置 · 执行在线热备份 · 全量同步节点 |
| **2. 节点** | `a` · `e` · `s` · `S` · `t` · `v` · `l` · `H` · `i` · `d` | 新增 · 编辑 · 同步所选 · 全量同步 · 健康测活 · 脱敏配置预览 · 实时日志 · 部署历史与回滚 · 查看 Agent 启动命令 · 删除 |
| **3. 入站** | `a` · `e` · `t` · `p` · `P` · `E` · `K` · `A` · `g` · `d` | 新增 · 编辑 · 启停 · 探测 REALITY 排行 · 探测并应用最优目标 · 平滑轮换 ECH · 切换 kTLS · 切换 AmneziaWG · 签发自签证书 · 删除 |
| **4. 用户** | `a` · `e` · `+` / `w` · `r` · `t` · `s` / `Enter` · `c` · `K` · `I` · `F` · `B` · `d` | 新增 · 编辑 · 续期 · 清零流量 · 启停 · 订阅与二维码 · 复制订阅链接 · 踢下线 · 审查侧栏 · 状态筛选 · 批量操作 · 删除 |
| **5. 订阅** | `f` / `←` / `→` · `c` · `C` · `o` · `Enter` · `x` · `g` | 切换格式 · 复制链接 · 复制配置正文 · 导出至 `./exports/` · 查看全文 · 重置订阅 Token · 全局设置 |
| **6. 连接** | `r` · `d` · `D` | 刷新连接 · 断开选中连接 · 断开所属节点全部连接 |

---

## 开发、测试与许可证

### 本地验证基线

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib
cargo deny check

# 若同级目录存在 ../Dubhe（或设置 DUBHE_BIN=/path/to/dubhe），可运行真实内核端到端集成测试
cargo test --locked --all-targets
```

### 持续集成（[`.github/workflows/ci.yml`](.github/workflows/ci.yml)）

- `check`（`ubuntu-24.04` & `macos-15`）：格式检查、`clippy -D warnings`、单元测试与 Release 构建；
- `supply-chain`（`ubuntu-24.04`）：`cargo-deny 0.20.2` 供应链漏洞与许可证审计；
- `release`（[`.github/workflows/release.yml`](.github/workflows/release.yml)）：标签触发 `x86_64` / `aarch64` Linux musl 静态构建与校验和发布。

### 安全披露与许可证

- **安全披露**：发现安全漏洞请**勿**在公开 Issue 中披露，请通过 GitHub Security Advisories 私密联系维护者。
- **关联内核**：[`NyxAuden/Dubhe`](https://github.com/NyxAuden/Dubhe)
- **开源许可**：本项目以 **[GNU General Public License v3.0 only (GPL-3.0-only)](LICENSE)** 许可发布。
