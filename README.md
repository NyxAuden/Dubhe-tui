<div align="center">

# dubhe-tui

**面向 [`Dubhe`](https://github.com/NyxAuden/Dubhe) 代理内核的多节点控制面、单二进制内嵌 WebUI、HTTPS 订阅服务、远端 Agent 与全异步终端 TUI**

*Single Rust binary · Embedded SQLite WAL · Zero external database · Full Dubhe Schema v2 parity.*

[![CI](https://github.com/NyxAuden/Dubhe-tui/actions/workflows/ci.yml/badge.svg)](https://github.com/NyxAuden/Dubhe-tui/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-edition%202024-orange.svg?logo=rust)](Cargo.toml)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)
[![Kernel](https://img.shields.io/badge/kernel-Dubhe%20Schema%20v2-0ea5e9.svg)](https://github.com/NyxAuden/Dubhe)

[核心特性](#核心特性) · [架构概览](#架构概览) · [订阅矩阵](#多格式客户端订阅引擎) · [REALITY 动态优选](#reality-伪装目标动态优选) · [快速开始](#快速开始) · [快捷键](#tui-快捷键速查)

</div>

---

## 核心特性

### 1. 全异步非阻塞 TEA 终端 TUI
- **零阻塞事件循环**：`tokio::select!` 融合键盘事件流、后台异步任务通道、120ms 动画帧与 2s 状态巡检，按需重绘（`dirty` 标记），空闲 CPU 趋近于 0%；RAII `TerminalGuard` + Panic Hook 确保任何异常退出均自动恢复终端状态。
- **4 套 24-bit 语义主题**：内置 `Catppuccin Mocha` / `Tokyo Night` / `Nord` / `High Contrast`，按 `T` 实时切换或通过 `--theme` 启动。
- **高效运维交互**：命令面板（`:` / `Ctrl+P`）模糊跳转、多选批量运维（`Space` / `Ctrl+A` / `B`）、列排序（`<` / `>`）、搜索（`/`）、状态过滤（`F`）、近 7 天流量 `BarChart` + 实时吞吐 `Sparkline`、用户审查侧栏（`I`）、实时 Agent 日志（`l`）、部署快照一键热回滚（`H`）与脱敏配置预览（`v`）。

### 2. 完整 Dubhe Schema v2 控制面与多节点协同
- **16 种入站协议 + 7 种正交传输全覆盖**：完整支持 `VLESS (REALITY/TLS)`、`Trojan`、`VMess`、`Shadowsocks 2022`、`Hysteria2`、`TUIC v5`、`AnyTLS`、`WireGuard`、`Nowhere NW3 v3.6 (grade/cipher)`、`Snell v4/v5/v6`、`NaiveProxy (H2/H3)`、`ShadowTLS v3 (detour)`、`SOCKS5`、`HTTP`、`Mixed`、`Dokodemo-door`，以及 `ws`/`grpc`/`xhttp(H3)`/`httpupgrade`/`kcp`/`http`/`quic`、`VLESS Encryption`、`ML-DSA-65`、`kTLS`、`ProxyProtocol`、`Fallbacks`、`strict_fallback_sni` 与节点级 `extra_config`（出站/路由/DNS/嗅探/限额/服务/Geo）。
- **单节点互斥锁对账 + 跨重启零丢账**：每节点独立 `tokio::sync::Mutex` 杜绝并发部署竞态；支持节点计费流量倍率（`traffic_multiplier`）、月度账期自动清零（`reset_day`）、到期自动下线与超额自动断连。
- **远端 HTTPS Agent 与自定义 CA 钉扎**：原生 Rustls HTTPS 远端代理（可选 `--manage` 托管 `dubhe` 子进程），控制面支持逐节点独立 PEM CA 严格校验与实时日志拉取。
- **零外部依赖持久化与监控**：内嵌 SQLite WAL（`PRAGMA user_version` 幂等迁移、`VACUUM INTO` 在线一致热备、优雅停机自动 `WAL checkpoint`）与 Bearer 认证的 `GET /metrics` Prometheus 暴露。

### 3. REALITY 伪装目标动态优选与防偷流量
- **严格对齐 XTLS/REALITY + RealiTLScanner 社区标准**：真机强制仅 `X25519` + `TLSv1.3` + `ALPN h2` + `webpki-roots` 公共 CA 校验 + 禁用跳转的 `HTTPS HEAD /` 探测（硬淘汰 `30x` 跨域跳转与 `403/429/503` 反爬拦截）。
- **三重安全硬拦截 + 分级 CDN 策略**：
  - 硬淘汰 **GFW 被墙/高干扰域名**（防出国口 SNI RST）；
  - 硬淘汰 **国内站及大陆本土节点大厂**（防 SNI 与海外 IP 归属矛盾）；
  - 硬淘汰 **Cloudflare CDN**（全量 15 IPv4 + 7 IPv6 CIDR + 证书 + HTTP `cf-ray`/`server` 响应头，连 BYOIP CF 一并识破，彻底杜绝 CF 隧道偷流量与 Issue #5807 回源暴露）；
  - 其他共享 CDN（Fastly / CloudFront / Akamai / Netlify / Imperva 等）**自动降权**保留作为偏远地区兜底。
- **服务端原生防偷流量**：编译 REALITY 入站时自动开启 Dubhe 的 `strict_fallback_sni: true`，拒绝非白名单 SNI 的盲转回落；创建入站填 `auto` 即自动避重优选当前节点实测最近的目标。

### 4. 单二进制内嵌零构建 WebUI（双模式隐身挂载）
- **零外部前端依赖**：`include_str!` 将深/浅双主题响应式控制台直接编译进单二进制，内置 7/30 天 SVG 流量趋势图、矢量 SVG 二维码（`/api/v1/qr.svg`）、实时节点日志终端、部署回滚、REALITY 探测、17 种协议入站表单 + 一键密钥生成与用户批量运维。
- **双模式隐身入口**：默认挂载于管理口（`127.0.0.1:9190/`）；配置 `web_secret_path`（`panel.toml` 或 `--web-secret-path`）后可在公网 HTTPS 订阅口 `/<secret>/` 隐身开放，其余任意路径（含 `/`、`/admin`、`/login`、`/api/v1/*`）仍统一返回中性 `404 page not found`。
- **生产级浏览器安全加固**：沿用 `admin_token` 登录换取 256-bit `HttpOnly; SameSite=Strict; Secure`（HTTPS）路径隔离 Cookie，内置严格 CSP、防爆破限流与 `X-Requested-With: dubhe-web` CSRF 拦截，同时保持 `Authorization: Bearer` 100% 向后兼容。

### 5. 多格式现代客户端 URL 订阅引擎 (`/sub/{token}`)
- 根据 `User-Agent` 或 `?format=` 自动输出 **Clash / Mihomo (FlClash / Clash Verge Rev)**、**sing-box 1.12+**、**Anywhere AJSON**、**Xray JSON**、**Base64 / Raw URI** 与 **WireGuard `.conf`**。
- 吸收活跃开源分流与防泄露最佳实践：Clash/Mihomo 内置 `fake-ip` + 代理 DNS 隔离（`#{select_group}` / `#DIRECT`）+ MetaCubeX 二进制 `.mrs` 规则集；sing-box 1.12+ 原生顶层 `endpoints[]` WireGuard + `default_domain_resolver` + `.srs` 规则集。
- 标准 `Subscription-Userinfo`、`Profile-Title: base64:...`、`Profile-Update-Interval` 响应头，内置每 IP 限流（`429`）与拉取审计日志。

---

## 架构概览

```mermaid
flowchart TB
    OP["管理员终端<br/>TUI (dubhe-tui ui) / CLI / Admin API"]
    CLIENTS["代理客户端<br/>FlClash · Mihomo · sing-box · Anywhere · Xray"]

    subgraph CP["dubhe-tui serve (单二进制控制面)"]
        API["Admin API (/api/v1/*, /metrics)"]
        SUB["HTTPS/HTTP 订阅服务 (/sub/{token})"]
        SYNC["SyncEngine + REALITY Prober"]
        DB[("SQLite WAL<br/>节点 / 入站 / 用户 / 账期 / 审计")]
        API <--> DB
        SUB --> DB
        SYNC <--> DB
    end

    subgraph NODES["Dubhe 数据面节点集群"]
        L["Local 节点<br/>回环 Admin API + SIGHUP"]
        R["Remote VPS<br/>dubhe-tui agent (HTTPS + CA 钉扎)"]
    end

    OP --> API
    CLIENTS --> SUB
    SYNC --> L
    SYNC --> R
```

---

## 多格式客户端订阅引擎

访问 `https://<sub-host>/sub/<token>` 可自动按客户端 `User-Agent` 适配，或通过 `?format=` 显式指定：

| `?format=` | 目标客户端 | 关键支持与亮点 |
| :--- | :--- | :--- |
| `clash` | FlClash / Mihomo / Clash Verge Rev / Stash | VLESS (Vision / **XHTTP** / Encryption) · AnyTLS · Hy2 (Salamander/**Gecko**) · TUIC · SS2022 · Trojan · VMess · WG · Snell v4/v5 · ShadowTLS v3；内置零泄露 DNS + 二进制 `.mrs` 分流 |
| `singbox` | sing-box 1.11 / 1.12+ / SFA / SFI / Hiddify | 顶层 `endpoints[]` WireGuard（`?compat=legacy` 兼容 ≤1.10）· `default_domain_resolver` 防 DNS 死锁 · Snell v4–v6 · Naive (H2/H3) · ShadowTLS detour · `.srs` 分流 |
| `anywhere` | Anywhere (AJSON) | 完整对齐 `dubhe export --target anywhere`，原生支持 **Nowhere NW3 v3.6** (`grade`/`cipher`)、VLESS XHTTP/Encryption、Hy2 Gecko |
| `xray` | Xray-core / v2rayN | 全 7 种正交传输（含 XHTTP/H3、mKCP、QUIC）· VLESS Encryption · REALITY `mldsa65Verify` |
| `base64` / `raw` | Shadowrocket / 通用导入 | 标准单行分享链接（含 `nowhere://`、`naive+quic://`） |
| `wg` | WireGuard 官方客户端 | 按用户自动分配子网 IP 并渲染 `.conf` |

---

## REALITY 伪装目标动态优选

```bash
# 在控制面指定节点上执行安全探测（默认仅测精选纯国外站点，绝不在云 VPS 上扫网段）
dubhe-tui probe-reality --node 1 --top 15

# 一键将实测最优且不与同节点其他入站重复的目标应用到指定入站并热更新
dubhe-tui probe-reality --node 1 --apply-inbound 1

# 在本地电脑（非云 VPS）扫描目标机房同 /24 邻居发掘独享低延迟源站
dubhe-tui probe-reality --host 203.0.113.10 --scan-neighbors --top 20
```

在 TUI 入站页中，新建 REALITY/ShadowTLS 入站默认填写 `auto` 即可自动优选；也可直接按 **`p`** 实时查看节点测速排行，按 **`P` (`Shift+P`)** 为选中入站一键优选并热更新。

---

## 快速开始

### 1. 构建安装

```bash
git clone https://github.com/NyxAuden/Dubhe-tui.git
cd Dubhe-tui
cargo build --locked --release --bin dubhe-tui
```

### 2. 初始化并启动控制面与原生 HTTPS 订阅

```bash
dubhe-tui init --sub-base-url https://sub.example.com:8443

# 原生 Rustls HTTPS 订阅 + 公网隐藏路径 WebUI（可选 --web-secret-path）
dubhe-tui serve \
  --sub-listen [::]:8443 \
  --sub-tls-cert /etc/dubhe/certs/fullchain.pem \
  --sub-tls-key /etc/dubhe/certs/privkey.pem \
  --web-secret-path p/your-random-secret-path
```

### 3. 启动交互式终端 TUI

```bash
# 连接后台控制面（主题可选 mocha / tokyo / nord / hc）
dubhe-tui ui --theme mocha

# 或单进程免配置直启模式（内置拉起控制面与订阅服务）
dubhe-tui ui --standalone
```

### 4. 证书管理、在线热备与生产部署模板

```bash
# 纯 Rust 签发自签名 ECDSA 证书（0600 私钥）
dubhe-tui cert self-signed --domains hk.example.com,127.0.0.1 --out-dir /etc/dubhe/certs

# 调用 acme.sh / certbot 签发 Let's Encrypt 证书并 SIGHUP 轮换 dubhe
dubhe-tui cert acme-issue --domain sub.example.com --email ops@example.com --out-dir /etc/dubhe/certs

# 零锁一致热备份 SQLite（VACUUM INTO）
dubhe-tui backup --out /var/backups/dubhe-tui.db

# 一键生成加固版 systemd / Caddy / Nginx 部署文件
dubhe-tui deploy systemd --role all --out-dir /etc/systemd/system
dubhe-tui deploy caddy   --sub-domain sub.example.com --sub-upstream 127.0.0.1:8080 --out-dir /etc/caddy
```

<details>
<summary><b>展开查看：接入远端 HTTPS Agent 节点</b></summary>

在远端 VPS 上启动受管 Agent：

```bash
dubhe-tui agent \
  --listen 0.0.0.0:9290 \
  --token-file /etc/dubhe-tui/agent.token \
  --dubhe-bin /usr/local/bin/dubhe \
  --dubhe-config /etc/dubhe/config.json \
  --dubhe-api 127.0.0.1:9090 \
  --dubhe-api-token-file /etc/dubhe/api.token \
  --tls-cert /etc/dubhe/certs/cert.pem \
  --tls-key /etc/dubhe/certs/key.pem \
  --manage
```

在控制面新增节点时填入 `Agent URL`（如 `https://jp.example.com:9290`）、`Agent Token`、可选计费倍率及自定义 CA PEM 路径即可纳管。

</details>

---

## TUI 快捷键速查

| 作用域 | 按键 | 功能 |
| :--- | :--- | :--- |
| **全局** | `1`–`6` · `Tab` · `:` / `Ctrl+P` · `T` · `?` · `q` | 切换 6 个标签页 · 打开命令面板 · 切换 4 套主题 · 帮助 · 退出 |
| **列表通用** | `j`/`k` / `↑`/`↓` · `/` · `<`/`>` · `F` · `Space` | 上下选择 · 实时搜索 · 列排序 · 状态筛选 · 多选 |
| **节点页** | `a` `e` `s` `S` `x` `v` `l` `H` `d` | 新增 · 编辑 · 同步 · 批量同步 · 测活 · 预览配置 · 实时日志 · 历史回滚 · 删除 |
| **入站页** | `a` `e` `t` **`p`** **`P`** `g` `d` | 新增 · 编辑 · 启停 · **探测 REALITY 排行** · **一键优选应用** · 生成证书 · 删除 |
| **用户页** | `a` `e` `r` `z` `k` `I` `B` `Enter` `d` | 新增 · 编辑 · 续期 · 清零流量 · 踢线 · 审查侧栏 · 批量操作 · 订阅与二维码 · 删除 |

---

## 开发与测试

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib

# 若同级目录存在 ../Dubhe，可运行包含真实 `dubhe check` 与多节点 Agent 的端到端测试
cargo test --locked --all-targets
```

---

## 关联项目与许可

- **底层代理内核**：[`NyxAuden/Dubhe`](https://github.com/NyxAuden/Dubhe)
- **开源许可**：本项目采用 **[GPL-3.0-only](LICENSE)** 许可。
