/* Dubhe Control Plane WebUI — 核心状态、协议元信息、API 客户端、通用工具与模态框引擎 */

export const API_BASE = "./api/v1";
export const POLL_INTERVAL_MS = 10000;
export const LOG_POLL_INTERVAL_MS = 4000;

export const FALLBACK_PROTOCOLS = [
  { id: "vless_reality", label: "VLESS+REALITY", default_tag: "reality-443", default_port: 443, default_sni: "auto", extra_hint: "REALITY 密钥与 ShortID 留空自动生成；目标填 auto 自动实测最近站点", tls_mode: "none", supports_ech: false, supports_ktls: false, supports_transport: true, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: true },
  { id: "vless_tls", label: "VLESS+TLS", default_tag: "vless-tls", default_port: 443, default_sni: "example.com", extra_hint: "可选 WS 路径（如 /vless），留空走 Vision TCP", tls_mode: "optional", supports_ech: true, supports_ktls: true, supports_transport: true, supports_proxy_protocol: true, supports_fallbacks: true, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: true },
  { id: "trojan_tls", label: "Trojan+TLS", default_tag: "trojan-443", default_port: 443, default_sni: "example.com", extra_hint: "无需额外参数", tls_mode: "optional", supports_ech: true, supports_ktls: true, supports_transport: true, supports_proxy_protocol: true, supports_fallbacks: true, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: true },
  { id: "hysteria2", label: "Hysteria2", default_tag: "hy2-8443", default_port: 8443, default_sni: "example.com", extra_hint: "可选 Salamander 混淆密码（留空不混淆）", tls_mode: "required", supports_ech: true, supports_ktls: false, supports_transport: false, supports_proxy_protocol: false, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: true },
  { id: "tuic", label: "TUIC v5", default_tag: "tuic-8443", default_port: 8443, default_sni: "example.com", extra_hint: "拥塞控制（默认 bbr）", tls_mode: "required", supports_ech: true, supports_ktls: false, supports_transport: false, supports_proxy_protocol: false, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: false, supports_anywhere: false },
  { id: "shadowsocks", label: "Shadowsocks", default_tag: "ss2022-8388", default_port: 8388, default_sni: "", extra_hint: "加密方式（默认 2022-blake3-aes-128-gcm）", tls_mode: "none", supports_ech: false, supports_ktls: false, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: true },
  { id: "wireguard", label: "WireGuard", default_tag: "wg-51820", default_port: 51820, default_sni: "", extra_hint: "服务端内网子网 CIDR（默认 10.88.0.1/24）", tls_mode: "none", supports_ech: false, supports_ktls: false, supports_transport: false, supports_proxy_protocol: false, supports_fallbacks: false, supports_uri: false, supports_clash: true, supports_singbox: true, supports_xray: false, supports_anywhere: false },
  { id: "anytls", label: "AnyTLS", default_tag: "anytls-9443", default_port: 9443, default_sni: "example.com", extra_hint: "无需额外参数", tls_mode: "required", supports_ech: true, supports_ktls: true, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: true, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: false, supports_anywhere: true },
  { id: "vmess_ws", label: "VMess", default_tag: "vmess-ws", default_port: 10086, default_sni: "example.com", extra_hint: "传输路径（默认 /ws，可切 grpc/xhttp 等）", tls_mode: "optional", supports_ech: true, supports_ktls: true, supports_transport: true, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: false },
  { id: "nw3", label: "NW3 (Nowhere)", default_tag: "nw3-8443", default_port: 8443, default_sni: "", extra_hint: "默认 full:chacha（兼容 Anywhere），配 TLS 证书启用 CA 校验，密钥自动生成", tls_mode: "optional", supports_ech: false, supports_ktls: false, supports_transport: false, supports_proxy_protocol: false, supports_fallbacks: false, supports_uri: true, supports_clash: false, supports_singbox: false, supports_xray: false, supports_anywhere: true },
  { id: "snell", label: "Snell v4/v5/v6", default_tag: "snell-6160", default_port: 6160, default_sni: "", extra_hint: "版本:模式（如 6:default / 5:tls / 4:http），PSK 自动生成", tls_mode: "none", supports_ech: false, supports_ktls: false, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: false, supports_clash: true, supports_singbox: true, supports_xray: false, supports_anywhere: false },
  { id: "naive", label: "NaiveProxy", default_tag: "naive-8443", default_port: 8443, default_sni: "example.com", extra_hint: "填 h3 启用 HTTP/3 QUIC，留空走 HTTP/2", tls_mode: "required", supports_ech: true, supports_ktls: true, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: false, supports_singbox: true, supports_xray: false, supports_anywhere: false },
  { id: "shadowtls", label: "ShadowTLS v3", default_tag: "shadowtls-443", default_port: 443, default_sni: "auto", extra_hint: "必填：同节点后端 detour 入站 Tag（如 ss2022-8388）；目标填 auto 自动优选", tls_mode: "none", supports_ech: false, supports_ktls: false, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: false, supports_clash: true, supports_singbox: true, supports_xray: false, supports_anywhere: false },
  { id: "socks5", label: "SOCKS5", default_tag: "socks5-1080", default_port: 1080, default_sni: "", extra_hint: "无需额外参数", tls_mode: "none", supports_ech: false, supports_ktls: false, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: false },
  { id: "http", label: "HTTP", default_tag: "http-8081", default_port: 8081, default_sni: "", extra_hint: "无需额外参数", tls_mode: "optional", supports_ech: false, supports_ktls: true, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: false },
  { id: "mixed", label: "Mixed", default_tag: "mixed-1080", default_port: 1080, default_sni: "", extra_hint: "SOCKS5+HTTP 混合入站（可选填证书开启 TLS）", tls_mode: "optional", supports_ech: false, supports_ktls: true, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: false },
  { id: "dokodemo_door", label: "Dokodemo-Door", default_tag: "doko-12345", default_port: 12345, default_sni: "", extra_hint: "转发目标 host:port（如 127.0.0.1:80）", tls_mode: "none", supports_ech: false, supports_ktls: false, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: false, supports_clash: false, supports_singbox: false, supports_xray: false, supports_anywhere: false },
  { id: "trusttunnel", label: "TrustTunnel", default_tag: "tt-in", default_port: 443, default_sni: "example.com", extra_hint: "h3=true/false idle=120", tls_mode: "required", supports_ech: true, supports_ktls: true, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: false, supports_xray: false, supports_anywhere: false },
  { id: "sudoku", label: "Sudoku", default_tag: "sudoku-in", default_port: 8443, default_sni: "", extra_hint: "mode=legacy aead=chacha20-poly1305 table=prefer_entropy [custom= pad= pure= path= tls= mux= disable=]", tls_mode: "optional", supports_ech: false, supports_ktls: false, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: true, supports_uri: false, supports_clash: true, supports_singbox: false, supports_xray: false, supports_anywhere: false },
];

let PROTOCOLS = FALLBACK_PROTOCOLS.slice();
let PROTO_MAP = Object.fromEntries(PROTOCOLS.map((p) => [p.id, p]));
let protocolsLoaded = false;

export const TAB_META = {
  dashboard: { title: "总览仪表盘", desc: "实时运行态、流量趋势与安全审计" },
  nodes: { title: "节点管理", desc: "节点健康监测、配置预览、实时日志、部署回滚与 REALITY 探测" },
  inbounds: {
    title: "入站协议",
    get desc() {
      return `${PROTOCOLS.length} 种代理协议入站管理、一键密钥生成与 ECH 平滑轮换`;
    },
  },
  users: { title: "用户与订阅", desc: "流量配额、到期续期、批量操作与多客户端订阅二维码中心" },
  connections: { title: "实时连接", desc: "跨节点活跃代理会话观测与强制断开控制" },
  settings: { title: "系统与审计", desc: "全局参数、TLS 证书巡检、在线热备与访问审计日志" },
};

export const state = {
  authenticated: false,
  tab: "dashboard",
  overview: null,
  dailyDays: 7,
  dailySeries: [],
  connections: [],
  subLogs: [],
  events: [],
  inboundNodeFilter: "all",
  userSearch: "",
  userStatusFilter: "all",
  selectedUserIds: new Set(),
  connSearch: "",
  autoRefresh: true,
  pollTimer: null,
  logPollTimer: null,
  isRefreshing: false,
  lastCertResult: null,
  modalSeq: 0,
  isComposing: false,
};

// ============================================================================
// Protocol Metadata Helpers
// ============================================================================

export function getProtocols() {
  return PROTOCOLS;
}

export function protoSpec(proto) {
  return PROTO_MAP[proto] || null;
}

export function protoSupports(proto, cap) {
  const spec = protoSpec(proto);
  if (!spec) return false;
  switch (cap) {
    case "tls":
      return spec.tls_mode !== "none";
    case "ech":
      return Boolean(spec.supports_ech);
    case "ktls":
      return Boolean(spec.supports_ktls);
    case "transport":
      return Boolean(spec.supports_transport);
    case "fallbacks":
      return Boolean(spec.supports_fallbacks);
    case "proxy_protocol":
      return Boolean(spec.supports_proxy_protocol);
    default:
      return false;
  }
}

export function applyProtocolSpecs(specs) {
  if (!Array.isArray(specs) || specs.length === 0) return false;
  const valid = specs.filter((s) => s && typeof s.id === "string" && s.id.trim());
  if (valid.length === 0) return false;
  PROTOCOLS = valid.slice();
  PROTO_MAP = Object.fromEntries(PROTOCOLS.map((p) => [p.id, p]));
  protocolsLoaded = true;
  const descEl = $("#page-desc");
  if (descEl && state.tab === "inbounds") {
    descEl.textContent = TAB_META.inbounds.desc;
  }
  return true;
}

export async function loadProtocolMeta() {
  if (protocolsLoaded || !state.authenticated) return;
  try {
    const specs = await apiFetch("/meta/protocols");
    applyProtocolSpecs(specs);
  } catch {
    // 保留内置兜底元信息，下次刷新时重试
  }
}

// ============================================================================
// DOM Helpers, Escaping & Formatters
// ============================================================================

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

export function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function safeDecodeURIComponent(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function fmtBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  const exp = Math.max(0, Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1));
  const val = n / Math.pow(1024, exp);
  return `${val >= 100 || exp === 0 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[exp]}`;
}

export function fmtTime(ms) {
  if (!ms) return "-";
  const d = new Date(Number(ms));
  if (Number.isNaN(d.getTime())) return "-";
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function fmtShortTime(ms) {
  if (!ms) return "-";
  const d = new Date(Number(ms));
  if (Number.isNaN(d.getTime())) return "-";
  const pad = (n) => String(n).padStart(2, "0");
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatDateInput(ms) {
  if (!ms || ms <= 0) return "";
  const d = new Date(Number(ms));
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

export function parseDateEndMs(str) {
  const t = String(str || "").trim();
  if (!t) return null;
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(t);
  if (!m) return null;
  return Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59);
}

export function formatDurationMs(ms) {
  const s = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return `${h}h ${m}m`;
}

export function userEffectiveStatus(user, nowMs) {
  if (!user.enabled) return "disabled";
  if (user.expires_at_ms && user.expires_at_ms > 0 && nowMs >= user.expires_at_ms) return "expired";
  const used = (user.used_uplink || 0) + (user.used_downlink || 0);
  if (user.quota_bytes > 0 && used >= user.quota_bytes) return "over_quota";
  return "active";
}

export function statusBadgeHtml(status) {
  switch (status) {
    case "active":
      return '<span class="badge badge-ok">正常</span>';
    case "disabled":
      return '<span class="badge badge-muted">已禁用</span>';
    case "expired":
      return '<span class="badge badge-warn">已到期</span>';
    case "over_quota":
      return '<span class="badge badge-err">已超额</span>';
    default:
      return `<span class="badge badge-muted">${esc(status)}</span>`;
  }
}

export function levelBadgeHtml(level) {
  const lv = String(level || "info").toLowerCase();
  if (lv === "error" || lv === "err") return '<span class="badge badge-err">ERROR</span>';
  if (lv === "warn" || lv === "warning") return '<span class="badge badge-warn">WARN</span>';
  return '<span class="badge badge-accent">INFO</span>';
}

export function toast(message, kind = "info") {
  const root = $("#toast-root");
  const el = document.createElement("div");
  el.className = `toast ${kind === "ok" ? "toast-ok" : kind === "err" ? "toast-err" : kind === "warn" ? "toast-warn" : ""}`;
  el.textContent = String(message || "");
  root.appendChild(el);
  window.setTimeout(() => el.remove(), 3600);
}

export async function copyText(text, label = "内容") {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    toast(`已复制${label}`, "ok");
  } catch {
    toast("复制失败，请手动复制", "err");
  }
}

export function downloadFile(filename, content, mime = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function findNode(id) {
  return (state.overview?.nodes || []).find((n) => String(n.id) === String(id));
}

export function findInbound(id) {
  return (state.overview?.inbounds || []).find((i) => String(i.id) === String(id));
}

export function findUser(id) {
  return (state.overview?.users || []).find((u) => String(u.id) === String(id));
}

// ============================================================================
// Theme & Mobile Navigation
// ============================================================================

export function initTheme() {
  const saved = localStorage.getItem("dubhe-theme");
  const prefersLight = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches;
  const theme = saved === "light" || saved === "dark" ? saved : prefersLight ? "light" : "dark";
  applyTheme(theme);
}

export function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("dubhe-theme", theme);
  $$(".theme-toggle").forEach((btn) => {
    btn.textContent = theme === "dark" ? "浅色" : "深色";
  });
}

export function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme") || "dark";
  applyTheme(cur === "dark" ? "light" : "dark");
}

export function setSidebarOpen(open) {
  $("#sidebar").classList.toggle("open", open);
  $("#sidebar-backdrop").classList.toggle("hidden", !open);
}

// ============================================================================
// API Client
// ============================================================================

export async function apiFetch(path, options = {}) {
  const method = options.method || "GET";
  const headers = {
    "X-Requested-With": "dubhe-web",
    ...(options.headers || {}),
  };
  let body = options.body;
  if (body !== undefined && typeof body !== "string") {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(body);
  }

  const resp = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body,
    credentials: "same-origin",
  });

  if (resp.status === 401 && !options.ignoreAuthRedirect) {
    handleLoggedOut("会话已失效，请重新登录");
    throw new Error("未登录或会话已过期");
  }

  if (resp.status === 204) return null;

  const ct = resp.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await resp.json() : await resp.text();
  if (!resp.ok) {
    const msg = (data && typeof data === "object" && data.error) || (typeof data === "string" && data) || `HTTP ${resp.status}`;
    throw new Error(msg);
  }
  return data;
}

// ============================================================================
// Modal Engine
// ============================================================================

export function stopLogPolling() {
  if (state.logPollTimer) {
    window.clearInterval(state.logPollTimer);
    state.logPollTimer = null;
  }
}

export function openModal({ title, bodyHtml, footHtml = "", large = false, onMount = null }) {
  stopLogPolling();
  state.modalSeq += 1;
  const seq = state.modalSeq;
  const root = $("#modal-root");
  const dialog = $("#modal-dialog");
  dialog.classList.toggle("modal-lg", Boolean(large));
  $("#modal-title").textContent = title || "对话框";
  $("#modal-body").innerHTML = bodyHtml || "";
  const foot = $("#modal-foot");
  if (footHtml) {
    foot.innerHTML = footHtml;
    foot.classList.remove("hidden");
  } else {
    foot.innerHTML = "";
    foot.classList.add("hidden");
  }
  root.classList.remove("hidden");
  if (typeof onMount === "function") {
    onMount($("#modal-body"), foot);
  }
  return seq;
}

export function closeModal() {
  stopLogPolling();
  state.modalSeq += 1;
  $("#modal-root").classList.add("hidden");
  $("#modal-body").innerHTML = "";
  $("#modal-foot").innerHTML = "";
  $("#modal-foot").classList.add("hidden");
}

export function confirmModal({ title, message, confirmText = "确认执行", danger = true, onConfirm }) {
  openModal({
    title,
    bodyHtml: `<p style="margin:0;line-height:1.65;">${esc(message)}</p>`,
    footHtml: `
      <button type="button" class="btn btn-ghost" data-modal-cancel>取消</button>
      <button type="button" class="btn ${danger ? "btn-danger" : "btn-primary"}" id="confirm-ok-btn">${esc(confirmText)}</button>
    `,
    onMount: (_body, foot) => {
      const okBtn = $("#confirm-ok-btn", foot);
      okBtn.addEventListener("click", async () => {
        okBtn.disabled = true;
        try {
          await onConfirm();
          closeModal();
        } catch (err) {
          toast(err.message || "操作失败", "err");
          okBtn.disabled = false;
        }
      });
    },
  });
}

// ============================================================================
// Auth Lifecycle
// ============================================================================

export function showLoginView(errMsg = "") {
  $("#app-shell").classList.add("hidden");
  $("#login-view").classList.remove("hidden");
  const errEl = $("#login-error");
  if (errMsg) {
    errEl.textContent = errMsg;
    errEl.classList.remove("hidden");
  } else {
    errEl.textContent = "";
    errEl.classList.add("hidden");
  }
  $("#login-token").focus();
}

export function showAppShell() {
  $("#login-view").classList.add("hidden");
  $("#app-shell").classList.remove("hidden");
}

export function handleLoggedOut(msg = "") {
  state.authenticated = false;
  protocolsLoaded = false;
  stopPolling();
  closeModal();
  showLoginView(msg);
}

export async function checkSession() {
  try {
    const res = await apiFetch("/auth/session", { ignoreAuthRedirect: true });
    if (res && res.authenticated) {
      state.authenticated = true;
      showAppShell();
      startPolling();
      await refreshActiveTab(true);
    } else {
      showLoginView();
    }
  } catch {
    showLoginView();
  }
}

export async function handleLoginSubmit(ev) {
  ev.preventDefault();
  const tokenInput = $("#login-token");
  const submitBtn = $("#login-submit");
  const errEl = $("#login-error");
  const token = tokenInput.value.trim();
  if (!token) return;

  submitBtn.disabled = true;
  errEl.classList.add("hidden");
  try {
    await apiFetch("/auth/login", {
      method: "POST",
      body: { token },
      ignoreAuthRedirect: true,
    });
    tokenInput.value = "";
    state.authenticated = true;
    showAppShell();
    startPolling();
    toast("登录成功", "ok");
    await refreshActiveTab(true);
  } catch (err) {
    errEl.textContent = err.message || "Token 校验失败";
    errEl.classList.remove("hidden");
  } finally {
    submitBtn.disabled = false;
  }
}

export async function handleLogout() {
  try {
    await apiFetch("/auth/logout", { method: "POST", ignoreAuthRedirect: true });
  } catch {
    // ignore
  }
  handleLoggedOut();
  toast("已安全退出控制台", "info");
}

// ============================================================================
// Polling, Data Refresh & Tab Registry
// ============================================================================

const tabRenderers = Object.create(null);

export function registerTabRenderer(tab, renderer) {
  tabRenderers[tab] = renderer;
}

export function startPolling() {
  stopPolling();
  if (!state.autoRefresh) return;
  state.pollTimer = window.setInterval(() => {
    if (!document.hidden && state.authenticated && $("#modal-root").classList.contains("hidden")) {
      refreshActiveTab(false);
    }
  }, POLL_INTERVAL_MS);
}

export function stopPolling() {
  if (state.pollTimer) {
    window.clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

export function updateLiveIndicator(ok, text) {
  const dot = $("#live-dot");
  dot.className = `dot ${ok ? "dot-ok" : "dot-err"}`;
  $("#live-label").textContent = text;
}

export async function refreshActiveTab(showErrorToast = false) {
  if (!state.authenticated || state.isRefreshing) return;
  state.isRefreshing = true;
  try {
    const [ov] = await Promise.all([apiFetch("/overview"), loadProtocolMeta()]);
    state.overview = ov;
    if (state.dailyDays === 7) {
      state.dailySeries = ov.daily_traffic || [];
    } else {
      state.dailySeries = await apiFetch(`/analytics/daily?days=${state.dailyDays}`);
    }

    if (state.tab === "connections") {
      state.connections = await apiFetch("/connections");
    } else if (state.tab === "settings") {
      const [subLogs, events] = await Promise.all([
        apiFetch("/sub-logs?limit=100"),
        apiFetch("/events"),
      ]);
      state.subLogs = subLogs || [];
      state.events = events || [];
    }

    // Sync selectedUserIds against current users
    const validIds = new Set((ov.users || []).map((u) => u.id));
    for (const id of Array.from(state.selectedUserIds)) {
      if (!validIds.has(id)) state.selectedUserIds.delete(id);
    }

    updateChrome(ov);
    renderCurrentTab();
    const nowStr = new Date().toLocaleTimeString([], { hour12: false });
    updateLiveIndicator(true, state.autoRefresh ? `同步于 ${nowStr}` : `已暂停 · ${nowStr}`);
  } catch (err) {
    updateLiveIndicator(false, "连接异常");
    if (showErrorToast) toast(err.message || "刷新数据失败", "err");
  } finally {
    state.isRefreshing = false;
  }
}

export function updateChrome(ov) {
  $("#nav-badge-nodes").textContent = `${ov.online_nodes}/${ov.total_nodes}`;
  $("#nav-badge-inbounds").textContent = String(ov.total_inbounds || 0);
  $("#nav-badge-users").textContent = String(ov.total_users || 0);
  $("#nav-badge-conns").textContent = String(ov.active_connections || 0);
  if (ov.settings && ov.settings.profile_title) {
    $("#sidebar-subtitle").textContent = ov.settings.profile_title;
  }
}

export function switchTab(tab) {
  if (!TAB_META[tab]) return;
  state.tab = tab;
  $$(".nav-item").forEach((el) => {
    el.classList.toggle("active", el.dataset.tab === tab);
  });
  $("#page-title").textContent = TAB_META[tab].title;
  $("#page-desc").textContent = TAB_META[tab].desc;
  setSidebarOpen(false);
  renderCurrentTab();
  refreshActiveTab(false);
}

export function renderCurrentTab() {
  const main = $("#main-content");
  if (!state.overview) {
    main.innerHTML = '<div class="card"><div class="empty-state">正在加载控制平面数据…</div></div>';
    return;
  }
  const render = tabRenderers[state.tab];
  if (typeof render === "function") {
    render(main);
  }
}

// ============================================================================
// Declarative Form Schema Primitives & Shared Quota Helper
// ============================================================================

export function quotaToDisplay(quotaBytes, defaultUnit = "GB") {
  const q = quotaBytes || 0;
  if (q <= 0) return { val: 0, unit: defaultUnit };
  const tb = q / 1099511627776;
  if (tb >= 1 && Math.abs(tb * 10 - Math.round(tb * 10)) < 0.01) return { val: Number(tb.toFixed(2)), unit: "TB" };
  return q < 1073741824
    ? { val: Number((q / 1048576).toFixed(2)), unit: "MB" }
    : { val: Number((q / 1073741824).toFixed(2)), unit: "GB" };
}

export function renderField(spec, val) {
  const { name, label, type = "text", placeholder, min, max, step, required, readonly, id, rows, cap, hint, autocomplete, options, def, parse } = spec;
  const raw = val !== undefined && val !== null ? val : (def ?? "");
  const attrs = [
    id ? `id="${esc(id)}"` : "",
    `name="${esc(name)}"`,
    placeholder !== undefined ? `placeholder="${esc(placeholder)}"` : "",
    min !== undefined ? `min="${min}"` : "",
    max !== undefined ? `max="${max}"` : "",
    step !== undefined ? `step="${step}"` : "",
    autocomplete ? `autocomplete="${esc(autocomplete)}"` : "",
    required ? "required" : "",
    readonly ? "readonly" : "",
  ].filter(Boolean).join(" ");
  const capAttr = cap ? ` data-cap="${esc(cap)}"` : "";
  const hintHtml = hint ? `<small class="muted">${esc(hint)}</small>` : "";
  if (type === "checkbox") {
    return `<label class="check-line"${capAttr}><input type="checkbox" ${attrs} ${raw ? "checked" : ""}><span>${esc(label)}</span>${hintHtml}</label>`;
  }
  const fv = parse === "csv" && Array.isArray(raw) ? raw.join(", ") : parse === "json" && raw && typeof raw === "object" ? JSON.stringify(raw) : raw;
  let ctrl;
  if (type === "select") {
    const cur = raw === true ? "true" : raw === false ? "false" : String(raw);
    ctrl = `<select ${attrs}>${(options || []).map((o) => {
      const [ov, ol] = Array.isArray(o) ? o : [o, o];
      return `<option value="${esc(ov)}" ${cur === String(ov) ? "selected" : ""}>${esc(ol)}</option>`;
    }).join("")}</select>`;
  } else if (type === "textarea") {
    ctrl = `<textarea ${attrs}${rows ? ` rows="${rows}"` : ""}>${esc(fv)}</textarea>`;
  } else {
    ctrl = `<input type="${type}" ${attrs} value="${esc(fv)}">`;
  }
  return `<label class="field"${capAttr}><span>${esc(label)}</span>${ctrl}${hintHtml}</label>`;
}

export function renderRow(specs, values = {}, cols = 2) {
  const cls = cols === "group" ? "toolbar-group" : cols === 3 ? "field-row-3" : "field-row";
  return `<div class="${cls}">${specs.map((s) => renderField(s, s.val !== undefined ? s.val : values[s.key || s.name])).join("")}</div>`;
}

export function readFields(fd, specs) {
  const out = {};
  for (const s of specs) {
    const k = s.key || s.name;
    if (s.type === "checkbox") { out[k] = fd.get(s.name) === "on"; continue; }
    const raw = String(fd.get(s.name) ?? "").trim();
    if (s.parse === "json") {
      if (!raw) out[k] = undefined;
      else { try { out[k] = JSON.parse(raw); } catch (e) { throw new Error(`${s.jsonLabel || s.label || s.name} JSON 错误: ${e.message}`); } }
    } else if (s.parse === "csv") {
      const arr = raw ? raw.split(",").map((x) => x.trim()).filter(Boolean) : [];
      out[k] = arr.length ? arr : undefined;
    } else if (s.parse === "tribool") {
      out[k] = raw === "true" ? true : raw === "false" ? false : undefined;
    } else if (s.type === "number" || s.parse === "num") {
      const n = raw === "" ? NaN : Number(raw);
      out[k] = Number.isFinite(n) ? n : undefined;
    } else {
      out[k] = raw || undefined;
    }
  }
  return out;
}

export function applySchemaToParams(fd, params, specs) {
  const vals = readFields(fd, specs);
  for (const [k, v] of Object.entries(vals)) {
    if (v === undefined || v === null || v === "") delete params[k];
    else params[k] = v;
  }
  return vals;
}
