/* Dubhe Control Plane WebUI — 入站配置表单模态框（声明式 Schema 驱动） */

import {
  $, $$, apiFetch, applySchemaToParams, closeModal, esc, getProtocols,
  openModal, protoSpec, protoSupports, readFields, refreshActiveTab,
  renderField, renderRow, state, toast,
} from "./core.js";

const ECH_KEYS = ["ech_public_name", "ech_rotate_days", "ech_config", "ech_private_key", "ech_previous_config", "ech_previous_private_key", "ech_rotated_at_ms"];
const KTLS_KEYS = ["tls_kernel_tx", "tls_kernel_rx"];
const TLS_COMMON_KEYS = ["tls_cert_path", "tls_key_path", "sni", "allow_insecure"];
const XHTTP_EXTRA_KEYS = ["xhttp_mode", "xhttp_path", "xhttp_host", "xhttp_h3", "xhttp_x_padding_bytes", "xhttp_no_sse_header", "xhttp_sc_max_each_post_bytes", "xhttp_sc_max_buffered_posts", "xhttp_sc_stream_up_server_secs"];
const TRANSPORT_KEYS = ["transport_type", "vless_flow", "vless_decryption", "vless_encryption", "xudp", "packetaddr", "allow_insecure_transport", "ws_path", "ws_host", "grpc_path", "grpc_multi_path", ...XHTTP_EXTRA_KEYS, "httpupgrade_path", "httpupgrade_host", "kcp_mtu", "kcp_tti", "kcp_seed", "kcp_header", "http_path", "http_hosts"];
const SUDOKU_HM_KEYS = ["sudoku_httpmask_mode", "sudoku_httpmask_path_root", "sudoku_httpmask_host", "sudoku_httpmask_tls"];
const TRANSPORTS = ["", "raw", "ws", "grpc", "xhttp", "httpupgrade", "kcp", "http", "quic"];

const f = (name, label, opts = {}) => ({ name, label, ...opts });
const sel = (name, label, options, opts = {}) => ({ name, label, type: "select", options, ...opts });
const num = (name, label, opts = {}) => ({ name, label, type: "number", ...opts });
const chk = (name, label, opts = {}) => ({ name, label, type: "checkbox", ...opts });

// ============================================================================
// Declarative Section & Protocol Field Schemas (Single Source of Truth)
// ============================================================================

const TLS_INPUT_SPECS = [
  f("tls_cert_path", "证书路径 cert.pem", { placeholder: "/etc/letsencrypt/live/.../fullchain.pem" }),
  f("tls_key_path", "私钥路径 key.pem", { placeholder: "/etc/letsencrypt/live/.../privkey.pem" }),
  f("sni", "SNI（可选）", { placeholder: "默认同节点域名" }),
];
const TLS_CHK_SPECS = [chk("allow_insecure", "客户端允许自签证书 (skip-cert-verify)"), chk("tls_kernel_tx", "kTLS TX", { cap: "ktls" }), chk("tls_kernel_rx", "kTLS RX", { cap: "ktls" })];
const ECH_ROWS = [
  [2, [f("ech_public_name", "ECH 外层公开域名（留空禁用 ECH）", { placeholder: "例如 ech.example.net（填自己控制的域名）" }), num("ech_rotate_days", "ECH 自动轮换周期（天，0=手动）", { min: 0, max: 365, placeholder: "推荐 14" })]],
  [2, [f("ech_config", "ECH Config (Base64)", { placeholder: "填公开域名后自动生成或点击一键生成" }), f("ech_private_key", "ECH Private Key (Base64)")]],
];
const TRANSPORT_ROWS = [
  [3, [sel("transport_type", "传输层 Transport", TRANSPORTS.map((t) => [t, t || "默认 (raw)"])), f("vless_flow", "VLESS Flow", { placeholder: "xtls-rprx-vision" }), f("xhttp_mode", "XHTTP Mode", { placeholder: "auto / stream-one / packet-up" })]],
  [3, [f("transport_path", "WS / XHTTP / HU / HTTP Path", { placeholder: "/xhttp 或 /ws" }), f("transport_host", "Host Header", { placeholder: "可选" }), f("grpc_path", "gRPC Path", { placeholder: "/grpc/Tun" })]],
  ["group", [chk("xhttp_h3", "XHTTP/3 (仅 TLS 生效，REALITY 不支持)"), chk("xhttp_no_sse_header", "禁用 SSE 响应头 (noSSEHeader)")]],
  [2, [f("xhttp_x_padding_bytes", "XHTTP xPaddingBytes", { placeholder: "100-1000" }), num("xhttp_sc_max_each_post_bytes", "XHTTP scMaxEachPostBytes", { min: 1, placeholder: "1000000" })]],
  [2, [num("xhttp_sc_max_buffered_posts", "XHTTP scMaxBufferedPosts", { min: 1, placeholder: "30" }), f("xhttp_sc_stream_up_server_secs", "XHTTP scStreamUpServerSecs", { placeholder: "20-80" })]],
  [2, [f("vless_decryption", "VLESS PQ Decryption（服务端）", { placeholder: "mlkem768x25519plus..." }), f("vless_encryption", "VLESS PQ Encryption（客户端导出）", { placeholder: "mlkem768x25519plus..." })]],
];

const PROTO_SECTIONS = [
  { proto: "vless_reality", title: "REALITY 伪装与后量子签名", rows: [
    [3, [f("reality_target", "伪装目标 Target（填 auto 自动择优）", { def: "auto" }), num("reality_target_port", "Target 端口", { def: 443 }), f("reality_server_name", "Server Name (SNI)", { placeholder: "留空同 Target" })]],
    [3, [f("reality_short_id", "Short ID"), f("reality_private_key", "Private Key"), f("reality_public_key", "Public Key")]],
    [2, [f("reality_mldsa65_seed", "ML-DSA-65 Seed（可选）"), f("reality_mldsa65_verify", "ML-DSA-65 Verify（可选）")]],
  ]},
  { proto: "hysteria2", title: "Hysteria2 拥塞控制、跳跃端口与混淆", rows: [
    [3, [sel("obfs_type", "混淆类型", [["", "默认 (salamander)"], "salamander", "gecko"]), f("obfs_password", "混淆密码"), sel("bbr_profile", "BBR 档位", [["", "默认"], "conservative", "standard", "aggressive"])]],
    [3, [num("up_mbps", "客户端上传 / 服务端RX (Mbps)", { placeholder: "例如 100" }), num("down_mbps", "客户端下载 / 服务端TX (Mbps)", { placeholder: "例如 500" }), f("hy2_ports", "UDP 端口跳跃范围", { placeholder: "20000-25000" })]],
    [2, [num("hy2_hop_interval", "跳跃间隔 (秒)", { placeholder: "30" }), f("masquerade", "Masquerade 伪装 JSON（可选）", { parse: "json", jsonLabel: "Masquerade", placeholder: '{"type":"proxy","url":"https://www.openssl.org","rewrite_host":true}' })]],
  ]},
  { proto: "tuic", title: "TUIC v5 参数", rows: [
    [3, [f("congestion_control", "拥塞控制", { def: "bbr", placeholder: "bbr / cubic / new_reno" }), f("tuic_bbr_profile", "BBR 档位", { key: "bbr_profile", placeholder: "standard / aggressive" }), f("tuic_alpn", "ALPN（逗号分隔）", { parse: "csv", placeholder: "h3" })]],
  ]},
  { proto: "anytls", title: "AnyTLS 填充与会话参数", rows: [[2, [f("anytls_padding_scheme", "Padding Scheme（可选）"), num("anytls_idle_session_timeout_ms", "空闲会话超时 (ms)")]]] },
  { proto: "shadowsocks", title: "Shadowsocks / SS2022 参数", rows: [[2, [f("ss_method", "加密方法", { def: "2022-blake3-aes-128-gcm" }), f("ss_server_password", "服务端 PSK")]]] },
  { proto: "wireguard", title: "WireGuard / AmneziaWG 参数", rows: [
    [2, [f("wg_private_key", "WG Private Key"), f("wg_public_key", "WG Public Key")]],
    [2, [f("wg_subnet", "内网子网", { def: "10.88.0.1/24" }), num("wg_mtu", "MTU", { def: 1420 })]],
    [0, [f("wg_amnezia", "AmneziaWG 混淆参数 JSON（可选）", { type: "textarea", rows: 3, parse: "json", jsonLabel: "AmneziaWG" })]],
  ]},
  { proto: "nw3", title: "NW3 (Nowhere v3.6) 参数", rows: [
    [3, [f("nw3_key", "32位 Hex Key"), sel("nw3_grade", "Morph Grade", ["full", "core"], { def: "full" }), sel("nw3_cipher", "Cipher", ["chacha", "aes"], { def: "chacha" })]],
    [2, [f("nw3_out", "出口模式 nw3_out", { def: "direct" }), f("nw3_dial", "Dial（可选）")]],
  ]},
  { proto: "snell", title: "Snell v4/v5/v6 参数", rows: [
    [3, [num("snell_version", "版本 (4/5/6)", { min: 4, max: 6, def: 6 }), f("snell_psk", "共享 PSK"), f("snell_mode", "v6 记录模式 (default/unshaped/unsafe-raw)", { def: "default" })]],
    [0, [sel("snell_obfs_mode", "v4/v5 混淆模式 (obfs)", [["", "无混淆"], "http", "tls"])]],
  ]},
  { proto: "naive", title: "NaiveProxy 参数", rows: [["group", [chk("naive_h3", "同端口启用 HTTP/3 (QUIC)"), chk("naive_h1_padding", "H1 首八块填充与 UoT")]]] },
  { proto: "shadowtls", title: "ShadowTLS v3 参数", rows: [[3, [f("shadowtls_handshake_server", "握手目标域名（可填 auto）", { def: "auto" }), num("shadowtls_handshake_port", "握手端口", { def: 443 }), f("shadowtls_detour", "内层 Detour 入站 Tag")]]] },
  { proto: "dokodemo_door", title: "Dokodemo-Door 转发参数", rows: [[3, [f("dokodemo_address", "目标地址"), num("dokodemo_port", "目标端口"), f("dokodemo_network", "网络 (tcp/udp/tcp,udp)", { def: "tcp,udp" })]]] },
  { proto: "trusttunnel", title: "TrustTunnel 参数", rows: [[2, [chk("tt_h3", "同端口启用 HTTP/3 (QUIC)"), num("tt_udp_idle_timeout_secs", "_udp2 UDP 空闲超时 (秒，默认 120)", { min: 1, placeholder: "120" })]]] },
  { proto: "sudoku", title: "Sudoku 参数", rows: [
    [2, [f("sudoku_key", "服务端密钥 sudoku_key（空时自动生成 UUID）", { placeholder: "点击上方「一键生成密钥」或留空自动生成" }), f("sudoku_client_key", "客户端密钥覆写（可选，订阅下发用）")]],
    [3, [sel("sudoku_aead", "AEAD 算法", ["chacha20-poly1305", "aes-128-gcm", "none"], { def: "chacha20-poly1305" }), sel("sudoku_table_type", "Table 类型", ["prefer_entropy", "prefer_ascii", "up_ascii_down_entropy", "up_entropy_down_ascii"], { def: "prefer_entropy" }), f("sudoku_custom_table", "自定义表 custom_table（8位 x/p/v）", { placeholder: "xpxvvpvv" })]],
    [3, [num("sudoku_padding_min", "Padding Min", { min: 0, max: 100, placeholder: "10" }), num("sudoku_padding_max", "Padding Max", { min: 0, max: 100, placeholder: "30" }), sel("sudoku_pure_downlink", "Pure Downlink", [["", "默认 (true)"], ["true", "true"], ["false", "false"]], { parse: "tribool" })]],
    [3, [sel("sudoku_httpmask_mode", "HTTPMask 模式", ["legacy", "stream", "poll", "auto", "ws"], { def: "legacy" }), f("sudoku_httpmask_path_root", "HTTPMask Path Root（可选）", { placeholder: "mask" }), f("sudoku_httpmask_host", "HTTPMask Host（订阅可选）", { placeholder: "cdn.example.com" })]],
    [3, [chk("sudoku_httpmask_disable", "禁用 HTTPMask"), chk("sudoku_httpmask_tls", "订阅拨号 HTTPMask TLS"), sel("sudoku_multiplex", "订阅多路复用 Multiplex", ["off", "auto", "on"], { def: "off" })]],
  ]},
];
const PROTO_SEC_MAP = Object.fromEntries(PROTO_SECTIONS.map((s) => [s.proto, s]));
const flatSpecs = (rows) => rows.flatMap(([, specs]) => specs);
const renderRows = (rows, p) => rows.map(([cols, specs]) => cols === 0 ? renderField(specs[0], p[specs[0].key || specs[0].name]) : renderRow(specs, p, cols)).join("");

// ============================================================================
// Pure Template Builders
// ============================================================================

function renderBaseFields(nodes, ib, curSpec) {
  return `<div class="toolbar">
      <span class="muted" id="ib-proto-hint" style="font-size:12.5px;">根据所选协议动态展示参数；点击右侧按钮一键生成加密密钥对</span>
      <button type="button" class="btn btn-secondary btn-xs" id="ib-keygen-btn">⚡ 一键生成密钥</button>
    </div>
    ${renderRow([sel("node_id", "所属节点 *", nodes.map((n) => [n.id, n.name])), f("tag", "入站 Tag *", { placeholder: curSpec?.default_tag || "例如 reality-443", required: true }), sel("protocol", "入站协议 *", getProtocols().map((pr) => [pr.id, pr.label]), { id: "ib-proto-select" })], ib, 3)}
    ${renderRow([f("listen_ip", "监听 IP", { def: "0.0.0.0" }), num("listen_port", "监听端口 *", { min: 1, max: 65535, def: 443, required: true }), num("public_port", "公网映射端口（可选）", { min: 1, max: 65535, placeholder: "默认同监听端口" })], ib, 3)}
    ${renderField(chk("enabled", "启用此入站"), ib.enabled)}`;
}

export function renderSecurityFields(p) {
  return `<div class="stack-md" data-cap="tls">
      <hr class="divider"><div class="section-label">TLS 证书、kTLS 卸载与 RFC 9849 ECH <span id="ib-tls-mode-hint" class="muted"></span></div>
      ${renderRow(TLS_INPUT_SPECS, p, 3)}
      <div class="toolbar-group">${renderField(TLS_CHK_SPECS[0], p.allow_insecure)}<span style="display:contents" data-cap="ktls">${renderField(TLS_CHK_SPECS[1], p.tls_kernel_tx)}${renderField(TLS_CHK_SPECS[2], p.tls_kernel_rx)}</span></div>
      <div class="stack-md" data-cap="ech">${renderRows(ECH_ROWS, p)}</div>
    </div>`;
}

export function renderTransportFields(p) {
  const values = { ...p, transport_path: p.xhttp_path || p.ws_path || p.httpupgrade_path || p.http_path || "", transport_host: p.xhttp_host || p.ws_host || p.httpupgrade_host || "" };
  return `<div class="stack-md" data-cap="transport"><hr class="divider"><div class="section-label">传输层与 VLESS / VMess 扩展</div>${renderRows(TRANSPORT_ROWS, values)}</div>`;
}

const renderProtoSection = (sec, p) =>
  `<div class="proto-sec stack-md" data-protos="${esc(sec.proto)}"><hr class="divider"><div class="section-label">${esc(sec.title)}</div>${renderRows(sec.rows, p)}</div>`;

export function renderProtocolSpecificFields(p, fallbackProtoLabels) {
  const [reality, hy2, ...rest] = PROTO_SECTIONS;
  return `${renderProtoSection(reality, p)}${renderSecurityFields(p)}${renderTransportFields(p)}${renderProtoSection(hy2, p)}${rest.map((s) => renderProtoSection(s, p)).join("")}
    <details class="details-box" data-cap="fallbacks">
      <summary>Fallbacks 回落配置 JSON（${esc(fallbackProtoLabels || "支持回落的协议")} 伪装站点回落）</summary>
      <div style="margin-top:10px;"><textarea name="fallbacks" rows="4" placeholder='[{"dest":"127.0.0.1:8088"}]'>${esc(p.fallbacks && p.fallbacks.length ? JSON.stringify(p.fallbacks, null, 2) : "")}</textarea></div>
    </details>`;
}

// ============================================================================
// Visibility Sync & Keygen Binding
// ============================================================================

function applyCreateDefaults(form, fromProto, toProto, isEdit) {
  if (isEdit) return;
  const prevSpec = protoSpec(fromProto);
  const nextSpec = protoSpec(toProto);
  if (!nextSpec) return;
  const tagEl = form.elements.tag;
  if (tagEl) {
    const cur = tagEl.value.trim();
    if (!cur || cur === (prevSpec?.default_tag || "")) tagEl.value = nextSpec.default_tag || "";
    tagEl.placeholder = nextSpec.default_tag || "例如 reality-443";
  }
  const portEl = form.elements.listen_port;
  if (portEl && nextSpec.default_port && (!portEl.value.trim() || Number(portEl.value) === Number(prevSpec?.default_port))) portEl.value = String(nextSpec.default_port);
  const sniEl = form.elements.sni;
  if (sniEl && (!sniEl.value.trim() || sniEl.value.trim() === (prevSpec?.default_sni || ""))) sniEl.value = nextSpec.tls_mode !== "none" ? nextSpec.default_sni || "" : "";
}

export function syncInboundFieldVisibility(form, body, proto) {
  const spec = protoSpec(proto);
  $$(".proto-sec", body).forEach((sec) => {
    const allowed = (sec.dataset.protos || "").split(",").map((s) => s.trim()).filter(Boolean);
    sec.classList.toggle("hidden", !allowed.includes(proto));
  });
  $$("[data-cap]", body).forEach((el) => el.classList.toggle("hidden", !protoSupports(proto, el.dataset.cap)));
  const hintEl = $("#ib-proto-hint", body);
  if (hintEl) hintEl.textContent = spec?.extra_hint ? `${spec.extra_hint}；点击右侧按钮一键生成加密密钥对` : "根据所选协议动态展示参数；点击右侧按钮一键生成加密密钥对";
  const tlsHintEl = $("#ib-tls-mode-hint", body);
  if (tlsHintEl) tlsHintEl.textContent = spec?.tls_mode === "required" ? "（此协议证书必填）" : spec?.tls_mode === "optional" ? "（此协议证书可选）" : "";
  if (form.elements.tag && spec?.default_tag) form.elements.tag.placeholder = spec.default_tag;
}

function syncSudokuHttpmaskState(form) {
  const disabled = Boolean(form.elements.sudoku_httpmask_disable?.checked);
  SUDOKU_HM_KEYS.forEach((name) => {
    const el = form.elements[name];
    if (!el) return;
    el.disabled = disabled;
    const wrapper = el.closest(".field, .check-line");
    if (wrapper) wrapper.style.opacity = disabled ? "0.45" : "";
  });
}

export function bindInboundKeygenButtons(form, body, protoSel) {
  const btn = $("#ib-keygen-btn", body);
  if (!btn) return;
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      const keys = await apiFetch("/inbounds/keygen", { method: "POST" });
      const proto = protoSel.value;
      const set = (name, val) => { const el = form.elements[name]; if (el && val != null) el.value = String(val); };
      const setEch = () => ["ech_public_name", "ech_config", "ech_private_key"].forEach((k) => set(k, keys[k]));
      const simple = { nw3: "nw3_key", snell: "snell_psk", sudoku: "sudoku_key" };
      if (proto === "vless_reality") {
        ["reality_private_key", "reality_public_key", "reality_short_id", "vless_decryption", "vless_encryption"].forEach((k) => set(k, keys[k]));
        if (keys.reality_mldsa65_seed) { set("reality_mldsa65_seed", keys.reality_mldsa65_seed); set("reality_mldsa65_verify", keys.reality_mldsa65_verify); }
      } else if (proto === "wireguard") {
        set("wg_private_key", keys.wg_private_key); set("wg_public_key", keys.wg_public_key);
        if (keys.amnezia_wg) set("wg_amnezia", JSON.stringify(keys.amnezia_wg));
      } else if (proto === "shadowsocks") {
        const m = (form.elements.ss_method.value || "").toLowerCase();
        set("ss_server_password", m.includes("256") || m.includes("chacha20") ? keys.ss2022_psk_32 : keys.ss2022_psk_16);
      } else if (simple[proto]) {
        set(simple[proto], keys[simple[proto]]);
      } else if (proto === "hysteria2") {
        set("obfs_password", keys.password); setEch();
      } else if (protoSupports(proto, "ech")) {
        if (proto === "vless_tls") { set("vless_decryption", keys.vless_decryption); set("vless_encryption", keys.vless_encryption); }
        setEch();
      } else {
        toast("当前协议无需预生成服务端密钥", "info"); return;
      }
      toast("已自动生成并填入协议密钥", "ok");
    } catch (err) {
      toast(err.message || "密钥生成失败", "err");
    } finally {
      btn.disabled = false;
    }
  });
}

// ============================================================================
// Form Data Collection & Pruning (Schema-driven)
// ============================================================================

export function pruneInactiveParams(rawParams, proto, protoChanged) {
  const caps = Object.fromEntries(["tls", "ech", "ktls", "transport", "fallbacks", "proxy_protocol"].map((c) => [c, protoSupports(proto, c)]));
  let params;
  if (protoChanged) {
    params = {};
    const keepKeys = [...(caps.proxy_protocol ? ["proxy_protocol_trusted"] : []), ...(caps.fallbacks ? ["fallbacks"] : []), ...(caps.tls ? TLS_COMMON_KEYS : [])];
    for (const k of keepKeys) if (rawParams && rawParams[k] !== undefined) params[k] = JSON.parse(JSON.stringify(rawParams[k]));
  } else {
    params = JSON.parse(JSON.stringify(rawParams || {}));
  }
  if (!caps.ech) ECH_KEYS.forEach((k) => delete params[k]);
  if (!caps.ktls) KTLS_KEYS.forEach((k) => delete params[k]);
  if (!caps.transport) TRANSPORT_KEYS.forEach((k) => delete params[k]);
  if (!caps.tls) TLS_COMMON_KEYS.forEach((k) => delete params[k]);
  if (!caps.fallbacks) delete params.fallbacks;
  if (!caps.proxy_protocol) delete params.proxy_protocol_trusted;
  return { params, allowTls: caps.tls, allowEch: caps.ech, allowKtls: caps.ktls, allowTransport: caps.transport, allowFallbacks: caps.fallbacks };
}

function collectTransportParams(fd, params, proto) {
  const all = flatSpecs(TRANSPORT_ROWS);
  applySchemaToParams(fd, params, all.filter((s) => !["transport_path", "transport_host", ...XHTTP_EXTRA_KEYS].includes(s.name)));
  const { transport_type: tt, transport_path: tPath, transport_host: tHost } = readFields(fd, [f("transport_type", ""), f("transport_path", ""), f("transport_host", "")]);
  const del = (keys) => keys.forEach((k) => delete params[k]);
  const setOrDel = (k, v) => (v ? (params[k] = v) : delete params[k]);
  if (tt === "xhttp") {
    applySchemaToParams(fd, params, all.filter((s) => XHTTP_EXTRA_KEYS.includes(s.name) && s.type !== "checkbox"));
    setOrDel("xhttp_path", tPath); setOrDel("xhttp_host", tHost);
    if (proto !== "vless_reality" && fd.get("xhttp_h3") === "on") params.xhttp_h3 = true; else delete params.xhttp_h3;
    if (fd.get("xhttp_no_sse_header") === "on") params.xhttp_no_sse_header = true; else delete params.xhttp_no_sse_header;
    del(["ws_path", "ws_host", "httpupgrade_path", "httpupgrade_host", "http_path"]);
  } else if (tt === "httpupgrade") {
    setOrDel("httpupgrade_path", tPath); setOrDel("httpupgrade_host", tHost);
    del(["ws_path", "ws_host", ...XHTTP_EXTRA_KEYS, "http_path"]);
  } else if (tt === "http") {
    setOrDel("http_path", tPath);
    if (tHost) params.http_hosts = tHost.split(",").map((s) => s.trim()).filter(Boolean); else delete params.http_hosts;
    del(["ws_path", "ws_host", ...XHTTP_EXTRA_KEYS, "httpupgrade_path", "httpupgrade_host"]);
  } else if (tt === "ws" || (!tt && proto === "vmess_ws")) {
    setOrDel("ws_path", tPath); setOrDel("ws_host", tHost);
    del([...XHTTP_EXTRA_KEYS, "httpupgrade_path", "httpupgrade_host", "http_path", "http_hosts"]);
  } else {
    del(["ws_path", "ws_host", ...XHTTP_EXTRA_KEYS, "httpupgrade_path", "httpupgrade_host", "http_path", "http_hosts"]);
  }
}

function collectSudokuParams(fd, params, protoChanged) {
  const allSpecs = flatSpecs(PROTO_SEC_MAP.sudoku.rows);
  const v = readFields(fd, allSpecs);
  const [effMin, effMax] = [v.sudoku_padding_min ?? 10, v.sudoku_padding_max ?? 30];
  if (effMin < 0 || effMin > 100 || effMax < 0 || effMax > 100 || effMin > effMax) throw new Error(`Sudoku Padding 必须满足 0 <= min <= max <= 100（当前生效 ${effMin}..=${effMax}）`);
  if (v.sudoku_custom_table) {
    const cleaned = v.sudoku_custom_table.replace(/\s+/g, "").toLowerCase();
    if (cleaned.length !== 8 || /[^xpv]/.test(cleaned)) throw new Error("Sudoku custom_table 必须是恰好 8 个字符且仅含 x/p/v");
    const cnt = (ch) => (cleaned.match(new RegExp(ch, "g")) || []).length;
    if (cnt("x") !== 2 || cnt("p") !== 2 || cnt("v") !== 4) throw new Error("Sudoku custom_table 必须恰好包含 2 个 x、2 个 p 和 4 个 v");
  }
  const hmDisable = v.sudoku_httpmask_disable;
  if (!hmDisable && v.sudoku_httpmask_path_root) {
    const trimmed = v.sudoku_httpmask_path_root.replace(/^\/+|\/+$/g, "");
    if (trimmed && !/^[A-Za-z0-9_-]+$/.test(trimmed)) throw new Error("Sudoku HTTPMask Path Root 必须是仅含 [A-Za-z0-9_-] 的单段路径（不能包含 /）");
  }
  applySchemaToParams(fd, params, allSpecs.filter((s) => s.name !== "sudoku_multiplex" && (!SUDOKU_HM_KEYS.includes(s.name) || !hmDisable)));
  if (hmDisable && protoChanged) {
    ["sudoku_httpmask_mode", "sudoku_httpmask_path_root", "sudoku_httpmask_host"].forEach((k) => delete params[k]);
    params.sudoku_httpmask_tls = false;
  }
  if (v.sudoku_multiplex && v.sudoku_multiplex !== "off") params.sudoku_multiplex = v.sudoku_multiplex; else delete params.sudoku_multiplex;
}

export function collectInboundParams(fd, rawParams, proto, protoChanged) {
  const { params, allowTls, allowEch, allowKtls, allowTransport, allowFallbacks } = pruneInactiveParams(rawParams, proto, protoChanged);
  if (allowFallbacks) {
    const fbRaw = String(fd.get("fallbacks") || "").trim();
    if (fbRaw) {
      try { params.fallbacks = JSON.parse(fbRaw); } catch (e) { throw new Error(`Fallbacks JSON 格式错误: ${e.message}`); }
    } else delete params.fallbacks;
  }
  if (allowTls) {
    applySchemaToParams(fd, params, [...TLS_INPUT_SPECS, TLS_CHK_SPECS[0]]);
    if (allowKtls) applySchemaToParams(fd, params, TLS_CHK_SPECS.slice(1)); else KTLS_KEYS.forEach((k) => delete params[k]);
    if (allowEch) {
      const ech = applySchemaToParams(fd, params, flatSpecs(ECH_ROWS));
      if (!ech.ech_public_name && !ech.ech_config && !ech.ech_private_key) ["ech_previous_config", "ech_previous_private_key", "ech_rotated_at_ms"].forEach((k) => delete params[k]);
    }
  }
  if (allowTransport) collectTransportParams(fd, params, proto);
  const sec = PROTO_SEC_MAP[proto];
  if (proto === "sudoku") collectSudokuParams(fd, params, protoChanged);
  else if (proto === "snell") {
    const vals = applySchemaToParams(fd, params, flatSpecs(sec.rows));
    params.snell_version = vals.snell_version ?? 6;
    delete params[params.snell_version >= 6 ? "snell_obfs_mode" : "snell_mode"];
  } else if (proto === "trusttunnel") {
    const vals = readFields(fd, flatSpecs(sec.rows));
    if (vals.tt_udp_idle_timeout_secs !== undefined && vals.tt_udp_idle_timeout_secs <= 0) throw new Error("TrustTunnel UDP 空闲超时必须大于 0 秒");
    applySchemaToParams(fd, params, flatSpecs(sec.rows));
  } else if (sec) applySchemaToParams(fd, params, flatSpecs(sec.rows));
  return { params, numOpt: (k) => readFields(fd, [num(k, "")])[k] };
}

// ============================================================================
// Modal Entrypoint
// ============================================================================

export function openInboundModal(existing = null, preselectedNodeId = null) {
  const nodes = state.overview.nodes || [];
  if (nodes.length === 0) { toast("请先创建一个节点", "warn"); return; }
  const isEdit = Boolean(existing);
  const defaultProto = "vless_reality";
  const matchedNode = preselectedNodeId != null ? nodes.find((n) => String(n.id) === String(preselectedNodeId)) : null;
  const ib = existing || { node_id: matchedNode ? matchedNode.id : nodes[0].id, tag: "", protocol: defaultProto, listen_ip: "0.0.0.0", listen_port: protoSpec(defaultProto)?.default_port || 443, public_port: null, enabled: true, params: {} };
  const p = ib.params || {};
  const fallbackProtoLabels = getProtocols().filter((pr) => pr.supports_fallbacks).map((pr) => pr.label).join(" / ");

  openModal({
    title: isEdit ? `编辑入站 · ${ib.tag}` : "新建协议入站",
    large: true,
    bodyHtml: `<form id="inbound-form" class="stack-md">${renderBaseFields(nodes, ib, protoSpec(ib.protocol))}${renderProtocolSpecificFields(p, fallbackProtoLabels)}</form>`,
    footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>取消</button><button type="submit" form="inbound-form" class="btn btn-primary" id="ib-save-btn">${isEdit ? "保存入站" : "创建入站"}</button>`,
    onMount: (body) => {
      const form = $("#inbound-form", body);
      const protoSel = $("#ib-proto-select", body);
      let prevProto = protoSel.value;
      protoSel.addEventListener("change", () => {
        applyCreateDefaults(form, prevProto, protoSel.value, isEdit);
        prevProto = protoSel.value;
        syncInboundFieldVisibility(form, body, protoSel.value);
      });
      syncInboundFieldVisibility(form, body, protoSel.value);
      form.elements.sudoku_httpmask_disable?.addEventListener("change", () => syncSudokuHttpmaskState(form));
      syncSudokuHttpmaskState(form);
      bindInboundKeygenButtons(form, body, protoSel);

      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const btn = $("#ib-save-btn");
        btn.disabled = true;
        try {
          const fd = new FormData(form);
          const proto = String(fd.get("protocol"));
          const { params, numOpt } = collectInboundParams(fd, p, proto, isEdit && ib.protocol !== proto);
          const payload = {
            node_id: Number(fd.get("node_id")), tag: String(fd.get("tag") || "").trim(), protocol: proto,
            listen_ip: String(fd.get("listen_ip") || "0.0.0.0").trim() || "0.0.0.0",
            listen_port: Number(fd.get("listen_port")), public_port: numOpt("public_port") ?? null,
            enabled: fd.get("enabled") === "on", params,
          };
          if (isEdit) {
            await apiFetch(`/inbounds/${ib.id}`, { method: "PUT", body: payload });
            toast(`入站 ${payload.tag} 已更新并触发同步`, "ok");
          } else {
            await apiFetch("/inbounds", { method: "POST", body: payload });
            toast(`入站 ${payload.tag} 已创建并触发同步`, "ok");
          }
          closeModal();
          await refreshActiveTab(true);
        } catch (err) {
          toast(err.message || "保存入站失败", "err");
          btn.disabled = false;
        }
      });
    },
  });
}
