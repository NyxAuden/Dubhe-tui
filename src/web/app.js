/* Dubhe Control Plane WebUI — 单二进制内嵌零构建 SPA（Strict CSP / XSS Safe / Dual Theme） */
(() => {
  "use strict";

  const API_BASE = "./api/v1";
  const POLL_INTERVAL_MS = 10000;
  const LOG_POLL_INTERVAL_MS = 4000;

  const FALLBACK_PROTOCOLS = [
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
    { id: "http", label: "HTTP", default_tag: "http-8081", default_port: 8081, default_sni: "", extra_hint: "无需额外参数", tls_mode: "optional", supports_ech: true, supports_ktls: true, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: false },
    { id: "mixed", label: "Mixed", default_tag: "mixed-1080", default_port: 1080, default_sni: "", extra_hint: "SOCKS5+HTTP 混合入站（可选填证书开启 TLS）", tls_mode: "optional", supports_ech: true, supports_ktls: true, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: true, supports_xray: true, supports_anywhere: false },
    { id: "dokodemo_door", label: "Dokodemo-Door", default_tag: "doko-12345", default_port: 12345, default_sni: "", extra_hint: "转发目标 host:port（如 127.0.0.1:80）", tls_mode: "none", supports_ech: false, supports_ktls: false, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: false, supports_clash: false, supports_singbox: false, supports_xray: false, supports_anywhere: false },
    { id: "trusttunnel", label: "TrustTunnel", default_tag: "tt-in", default_port: 443, default_sni: "example.com", extra_hint: "h3=true/false idle=120", tls_mode: "required", supports_ech: true, supports_ktls: true, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: false, supports_uri: true, supports_clash: true, supports_singbox: false, supports_xray: false, supports_anywhere: false },
    { id: "sudoku", label: "Sudoku", default_tag: "sudoku-in", default_port: 8443, default_sni: "", extra_hint: "mode=legacy aead=chacha20-poly1305 table=prefer_entropy [custom= pad= pure= path= tls= mux= disable=]", tls_mode: "optional", supports_ech: false, supports_ktls: false, supports_transport: false, supports_proxy_protocol: true, supports_fallbacks: true, supports_uri: false, supports_clash: true, supports_singbox: false, supports_xray: false, supports_anywhere: false },
  ];

  let PROTOCOLS = FALLBACK_PROTOCOLS.slice();
  let PROTO_MAP = Object.fromEntries(PROTOCOLS.map((p) => [p.id, p]));
  let protocolsLoaded = false;

  function getProtoSpec(proto) {
    return PROTO_MAP[proto] || null;
  }

  function protoSupports(proto, cap) {
    const spec = getProtoSpec(proto);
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

  function applyProtocolSpecs(specs) {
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

  async function ensureProtocolMeta() {
    if (protocolsLoaded || !state.authenticated) return;
    try {
      const specs = await apiFetch("/meta/protocols");
      applyProtocolSpecs(specs);
    } catch {
      // 保留内置兜底元信息，下次刷新时重试
    }
  }

  const TAB_META = {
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

  const state = {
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
  // DOM Helpers & Escaping
  // ============================================================================

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeDecodeURIComponent(s) {
    try {
      return decodeURIComponent(s);
    } catch {
      return s;
    }
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n <= 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    const exp = Math.max(0, Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1));
    const val = n / Math.pow(1024, exp);
    return `${val >= 100 || exp === 0 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[exp]}`;
  }

  function formatTime(ms) {
    if (!ms) return "-";
    const d = new Date(Number(ms));
    if (Number.isNaN(d.getTime())) return "-";
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function formatShortTime(ms) {
    if (!ms) return "-";
    const d = new Date(Number(ms));
    if (Number.isNaN(d.getTime())) return "-";
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function formatDateInput(ms) {
    if (!ms || ms <= 0) return "";
    const d = new Date(Number(ms));
    if (Number.isNaN(d.getTime())) return "";
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  }

  function parseDateEndMs(str) {
    const t = String(str || "").trim();
    if (!t) return null;
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(t);
    if (!m) return null;
    return Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59);
  }

  function formatDurationMs(ms) {
    const s = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return `${h}h ${m}m`;
  }

  function userEffectiveStatus(user, nowMs) {
    if (!user.enabled) return "disabled";
    if (user.expires_at_ms && user.expires_at_ms > 0 && nowMs >= user.expires_at_ms) return "expired";
    const used = (user.used_uplink || 0) + (user.used_downlink || 0);
    if (user.quota_bytes > 0 && used >= user.quota_bytes) return "over_quota";
    return "active";
  }

  function statusBadgeHtml(status) {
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

  function levelBadgeHtml(level) {
    const lv = String(level || "info").toLowerCase();
    if (lv === "error" || lv === "err") return '<span class="badge badge-err">ERROR</span>';
    if (lv === "warn" || lv === "warning") return '<span class="badge badge-warn">WARN</span>';
    return '<span class="badge badge-accent">INFO</span>';
  }

  function toast(message, kind = "info") {
    const root = $("#toast-root");
    const el = document.createElement("div");
    el.className = `toast ${kind === "ok" ? "toast-ok" : kind === "err" ? "toast-err" : kind === "warn" ? "toast-warn" : ""}`;
    el.textContent = String(message || "");
    root.appendChild(el);
    window.setTimeout(() => {
      el.remove();
    }, 3600);
  }

  async function copyText(text, label = "内容") {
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
      toast(`复制失败，请手动复制`, "err");
    }
  }

  function downloadFile(filename, content, mime = "text/plain;charset=utf-8") {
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

  // ============================================================================
  // Theme & Mobile Navigation
  // ============================================================================

  function initTheme() {
    const saved = localStorage.getItem("dubhe-theme");
    const prefersLight = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches;
    const theme = saved === "light" || saved === "dark" ? saved : prefersLight ? "light" : "dark";
    applyTheme(theme);
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("dubhe-theme", theme);
    $$(".theme-toggle").forEach((btn) => {
      btn.textContent = theme === "dark" ? "浅色" : "深色";
    });
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(cur === "dark" ? "light" : "dark");
  }

  function setSidebarOpen(open) {
    $("#sidebar").classList.toggle("open", open);
    $("#sidebar-backdrop").classList.toggle("hidden", !open);
  }

  // ============================================================================
  // API Client
  // ============================================================================

  async function apiFetch(path, options = {}) {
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

  function openModal({ title, bodyHtml, footHtml = "", large = false, onMount = null }) {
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

  function closeModal() {
    stopLogPolling();
    state.modalSeq += 1;
    $("#modal-root").classList.add("hidden");
    $("#modal-body").innerHTML = "";
    $("#modal-foot").innerHTML = "";
    $("#modal-foot").classList.add("hidden");
  }

  function stopLogPolling() {
    if (state.logPollTimer) {
      window.clearInterval(state.logPollTimer);
      state.logPollTimer = null;
    }
  }

  function confirmModal({ title, message, confirmText = "确认执行", danger = true, onConfirm }) {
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

  function showLoginView(errMsg = "") {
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

  function showAppShell() {
    $("#login-view").classList.add("hidden");
    $("#app-shell").classList.remove("hidden");
  }

  function handleLoggedOut(msg = "") {
    state.authenticated = false;
    protocolsLoaded = false;
    stopPolling();
    closeModal();
    showLoginView(msg);
  }

  async function checkSession() {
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

  async function handleLoginSubmit(ev) {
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

  async function handleLogout() {
    try {
      await apiFetch("/auth/logout", { method: "POST", ignoreAuthRedirect: true });
    } catch {
      // ignore
    }
    handleLoggedOut();
    toast("已安全退出控制台", "info");
  }

  // ============================================================================
  // Polling & Data Refresh
  // ============================================================================

  function startPolling() {
    stopPolling();
    if (!state.autoRefresh) return;
    state.pollTimer = window.setInterval(() => {
      if (!document.hidden && state.authenticated && $("#modal-root").classList.contains("hidden")) {
        refreshActiveTab(false);
      }
    }, POLL_INTERVAL_MS);
  }

  function stopPolling() {
    if (state.pollTimer) {
      window.clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function updateLiveIndicator(ok, text) {
    const dot = $("#live-dot");
    dot.className = `dot ${ok ? "dot-ok" : "dot-err"}`;
    $("#live-label").textContent = text;
  }

  async function refreshActiveTab(showErrorToast = false) {
    if (!state.authenticated || state.isRefreshing) return;
    state.isRefreshing = true;
    try {
      const [ov] = await Promise.all([apiFetch("/overview"), ensureProtocolMeta()]);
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

  function updateChrome(ov) {
    $("#nav-badge-nodes").textContent = `${ov.online_nodes}/${ov.total_nodes}`;
    $("#nav-badge-inbounds").textContent = String(ov.total_inbounds || 0);
    $("#nav-badge-users").textContent = String(ov.total_users || 0);
    $("#nav-badge-conns").textContent = String(ov.active_connections || 0);
    if (ov.settings && ov.settings.profile_title) {
      $("#sidebar-subtitle").textContent = ov.settings.profile_title;
    }
  }

  function switchTab(tab) {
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

  function renderCurrentTab() {
    const main = $("#main-content");
    if (!state.overview) {
      main.innerHTML = '<div class="card"><div class="empty-state">正在加载控制平面数据…</div></div>';
      return;
    }
    switch (state.tab) {
      case "dashboard":
        main.innerHTML = renderDashboard();
        bindDashboardChartEvents();
        break;
      case "nodes":
        main.innerHTML = renderNodes();
        break;
      case "inbounds":
        main.innerHTML = renderInbounds();
        break;
      case "users":
        main.innerHTML = renderUsers();
        break;
      case "connections":
        main.innerHTML = renderConnections();
        break;
      case "settings":
        main.innerHTML = renderSettings();
        bindSettingsForms();
        break;
    }
  }

  // ============================================================================
  // Tab 1: Dashboard
  // ============================================================================

  function renderTrafficChartSvg(series) {
    if (!series || series.length === 0) {
      return '<div class="empty-state">暂无流量记录</div>';
    }
    const W = 720;
    const H = 220;
    const padL = 56;
    const padR = 14;
    const padT = 16;
    const padB = 34;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;

    const totals = series.map((p) => (p.uplink || 0) + (p.downlink || 0));
    const maxVal = Math.max(...totals, 1024);

    // Horizontal grid lines (4 steps)
    const gridLines = [];
    for (let i = 0; i <= 4; i++) {
      const y = padT + (plotH * i) / 4;
      const val = maxVal * (1 - i / 4);
      gridLines.push(`
        <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="currentColor" stroke-opacity="0.12" stroke-dasharray="3 3"/>
        <text x="${padL - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10.5" fill="var(--muted)">${esc(formatBytes(val))}</text>
      `);
    }

    const slotW = plotW / series.length;
    const barW = Math.max(6, Math.min(34, slotW * 0.58));
    const stepLabel = series.length > 14 ? Math.ceil(series.length / 7) : 1;

    const bars = series
      .map((p, idx) => {
        const up = Number(p.uplink) || 0;
        const down = Number(p.downlink) || 0;
        const total = up + down;
        const cx = padL + slotW * idx + slotW / 2;
        const x = cx - barW / 2;
        const hDown = (down / maxVal) * plotH;
        const hUp = (up / maxVal) * plotH;
        const yDown = padT + plotH - hDown;
        const yUp = yDown - hUp;
        const label = p.day ? p.day.slice(5) : "";
        const showLabel = idx % stepLabel === 0 || idx === series.length - 1;
        return `
          <g class="chart-bar-group" data-idx="${idx}" data-day="${esc(p.day)}" data-up="${up}" data-down="${down}" data-total="${total}">
            <rect x="${(cx - slotW / 2).toFixed(1)}" y="${padT}" width="${slotW.toFixed(1)}" height="${plotH}" fill="transparent"/>
            ${hDown > 0.5 ? `<rect x="${x.toFixed(1)}" y="${yDown.toFixed(1)}" width="${barW.toFixed(1)}" height="${hDown.toFixed(1)}" rx="3" fill="var(--accent)"/>` : ""}
            ${hUp > 0.5 ? `<rect x="${x.toFixed(1)}" y="${yUp.toFixed(1)}" width="${barW.toFixed(1)}" height="${hUp.toFixed(1)}" rx="3" fill="var(--cyan)"/>` : ""}
            <title>${esc(p.day)} | 总计 ${esc(formatBytes(total))} (↓ ${esc(formatBytes(down))} / ↑ ${esc(formatBytes(up))})</title>
            ${showLabel ? `<text x="${cx.toFixed(1)}" y="${H - 10}" text-anchor="middle" font-size="10.5" fill="var(--muted)">${esc(label)}</text>` : ""}
          </g>
        `;
      })
      .join("");

    return `
      <div class="chart-box">
        <div id="chart-hover-info" class="chart-hover-bar">
          <span class="muted">悬停柱状图查看每日上/下行明细</span>
          <div class="chart-legend">
            <span class="chart-legend-item"><i class="swatch swatch-down"></i>下行</span>
            <span class="chart-legend-item"><i class="swatch swatch-up"></i>上行</span>
          </div>
        </div>
        <svg class="chart-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="每日流量趋势">
          ${gridLines.join("")}
          ${bars}
        </svg>
      </div>
    `;
  }

  function bindDashboardChartEvents() {
    const info = $("#chart-hover-info");
    if (!info) return;
    $$(".chart-bar-group").forEach((g) => {
      g.addEventListener("mouseenter", () => {
        const day = g.dataset.day;
        const up = Number(g.dataset.up) || 0;
        const down = Number(g.dataset.down) || 0;
        const total = Number(g.dataset.total) || 0;
        info.innerHTML = `
          <span><strong>${esc(day)}</strong> · 总计 <strong>${esc(formatBytes(total))}</strong> <span class="muted">(↓ ${esc(formatBytes(down))} / ↑ ${esc(formatBytes(up))})</span></span>
          <div class="chart-legend">
            <span class="chart-legend-item"><i class="swatch swatch-down"></i>下行</span>
            <span class="chart-legend-item"><i class="swatch swatch-up"></i>上行</span>
          </div>
        `;
      });
    });
  }

  function renderDashboard() {
    const ov = state.overview;
    const totalTraffic = (ov.cluster_uplink || 0) + (ov.cluster_downlink || 0);
    const nodes = ov.nodes || [];
    const recentSubs = (ov.recent_sub_logs || []).slice(0, 8);
    const events = (ov.events || []).slice(0, 10);

    return `
      <section class="grid-4">
        <div class="kpi-card">
          <span class="kpi-label">在线节点</span>
          <span class="kpi-value">${ov.online_nodes} <span class="muted" style="font-size:15px;font-weight:500;">/ ${ov.total_nodes}</span></span>
          <span class="kpi-sub">已配置入站 ${ov.total_inbounds} 个</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">活跃用户</span>
          <span class="kpi-value">${ov.active_users} <span class="muted" style="font-size:15px;font-weight:500;">/ ${ov.total_users}</span></span>
          <span class="kpi-sub">到期 ${ov.expired_users} · 超额 ${ov.over_quota_users}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">活跃连接</span>
          <span class="kpi-value">${ov.active_connections}</span>
          <span class="kpi-sub">同步间隔 ${ov.settings?.sync_interval_secs || 10}s · 分流 ${esc((ov.settings?.sub_route_mode || "rule").toUpperCase())}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">累计计费流量</span>
          <span class="kpi-value">${esc(formatBytes(totalTraffic))}</span>
          <span class="kpi-sub">↑ ${esc(formatBytes(ov.cluster_uplink))} · ↓ ${esc(formatBytes(ov.cluster_downlink))}</span>
        </div>
      </section>

      <section class="grid-main-side">
        <div class="card">
          <div class="card-head">
            <h3 class="card-title">每日流量趋势</h3>
            <div class="pill-tabs">
              <button type="button" class="pill-tab ${state.dailyDays === 7 ? "active" : ""}" data-action="chart-days" data-days="7">近 7 天</button>
              <button type="button" class="pill-tab ${state.dailyDays === 30 ? "active" : ""}" data-action="chart-days" data-days="30">近 30 天</button>
            </div>
          </div>
          <div class="card-body">
            ${renderTrafficChartSvg(state.dailySeries)}
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <h3 class="card-title">节点健康状态</h3>
            <button type="button" class="btn btn-ghost btn-xs" data-action="goto-tab" data-tab="nodes">管理节点 →</button>
          </div>
          <div class="card-body stack-sm">
            ${
              nodes.length === 0
                ? '<div class="empty-state">尚未添加任何节点</div>'
                : nodes
                    .map(
                      (n) => `
                <div class="node-mini-card">
                  <div class="node-mini-top">
                    <div class="row-actions">
                      <span class="dot ${n.online ? "dot-ok" : "dot-err"}"></span>
                      <strong>${esc(n.name)}</strong>
                      <span class="badge badge-muted">${esc(n.group_name)}</span>
                      ${n.traffic_multiplier !== 1 ? `<span class="badge badge-cyan">${Number(n.traffic_multiplier).toFixed(2)}x</span>` : ""}
                    </div>
                    <div class="row-actions">
                      <button type="button" class="btn btn-ghost btn-xs" data-action="node-sync" data-id="${n.id}">同步</button>
                      <button type="button" class="btn btn-ghost btn-xs" data-action="node-logs" data-id="${n.id}">日志</button>
                    </div>
                  </div>
                  <div class="node-mini-meta mono">
                    <span>${esc(n.public_host)}</span>
                    <span>连接 ${n.active_connections} · Rev #${n.active_revision}</span>
                  </div>
                  ${n.last_error ? `<div class="muted" style="color:var(--err);font-size:12px;">${esc(n.last_error)}</div>` : ""}
                </div>
              `
                    )
                    .join("")
            }
          </div>
        </div>
      </section>

      <section class="grid-2">
        <div class="card">
          <div class="card-head">
            <h3 class="card-title">近期订阅拉取审计</h3>
            <button type="button" class="btn btn-ghost btn-xs" data-action="goto-tab" data-tab="settings">全部日志 →</button>
          </div>
          <div class="card-body card-body-flush table-wrap">
            ${
              recentSubs.length === 0
                ? '<div class="empty-state">暂无订阅拉取记录</div>'
                : `<table>
                    <thead><tr><th>时间</th><th>用户</th><th>来源 IP</th><th>格式</th><th>状态</th></tr></thead>
                    <tbody>
                      ${recentSubs
                        .map(
                          (l) => `
                        <tr>
                          <td class="mono">${esc(formatShortTime(l.ts_ms))}</td>
                          <td><strong>${esc(l.username)}</strong></td>
                          <td class="mono">${esc(l.client_ip)}</td>
                          <td><span class="badge badge-muted">${esc(l.format)}</span></td>
                          <td><span class="badge ${l.status_code === 200 ? "badge-ok" : "badge-err"}">${l.status_code}</span></td>
                        </tr>
                      `
                        )
                        .join("")}
                    </tbody>
                  </table>`
            }
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <h3 class="card-title">系统事件流</h3>
            <button type="button" class="btn btn-ghost btn-xs" data-action="goto-tab" data-tab="settings">全部事件 →</button>
          </div>
          <div class="card-body card-body-flush table-wrap">
            ${
              events.length === 0
                ? '<div class="empty-state">暂无事件记录</div>'
                : `<table>
                    <thead><tr><th>时间</th><th>级别</th><th>模块</th><th>消息</th></tr></thead>
                    <tbody>
                      ${events
                        .map(
                          (e) => `
                        <tr>
                          <td class="mono" style="white-space:nowrap;">${esc(formatShortTime(e.ts_ms))}</td>
                          <td>${levelBadgeHtml(e.level)}</td>
                          <td><span class="badge badge-muted">${esc(e.category)}</span></td>
                          <td>${esc(e.message)}</td>
                        </tr>
                      `
                        )
                        .join("")}
                    </tbody>
                  </table>`
            }
          </div>
        </div>
      </section>
    `;
  }

  // ============================================================================
  // Tab 2: Nodes
  // ============================================================================

  function renderNodes() {
    const nodes = state.overview.nodes || [];
    const inbounds = state.overview.inbounds || [];
    const inboundCountByNode = {};
    for (const ib of inbounds) {
      inboundCountByNode[ib.node_id] = (inboundCountByNode[ib.node_id] || 0) + 1;
    }

    return `
      <div class="toolbar">
        <div class="toolbar-group">
          <span class="badge badge-muted">共 ${nodes.length} 个节点 · ${nodes.filter((n) => n.online).length} 在线</span>
        </div>
        <div class="toolbar-group">
          <button type="button" class="btn btn-primary" data-action="node-create">+ 新建节点</button>
        </div>
      </div>

      <div class="card">
        <div class="card-body card-body-flush table-wrap">
          ${
            nodes.length === 0
              ? '<div class="empty-state">暂无节点，点击右上角「新建节点」开始部署。</div>'
              : `<table>
                  <thead>
                    <tr>
                      <th>节点</th>
                      <th>地址 / 模式</th>
                      <th>运行状态</th>
                      <th>活跃 / 流量</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${nodes
                      .map((n) => {
                        const ibCnt = inboundCountByNode[n.id] || 0;
                        const nodeUsed = (n.used_uplink || 0) + (n.used_downlink || 0);
                        const nodeQuota = n.quota_bytes || 0;
                        const nodeOver = nodeQuota > 0 && nodeUsed >= nodeQuota;
                        const nodePct = nodeQuota > 0 ? Math.min(100, (nodeUsed / nodeQuota) * 100) : 0;
                        const nodeFillCls = nodePct >= 95 ? "err" : nodePct >= 80 ? "warn" : "";
                        const resetLabel = n.reset_day ? `每月${n.reset_day}日重置` : "";
                        return `
                        <tr>
                          <td>
                            <div class="row-actions">
                              <span class="dot ${n.online ? "dot-ok" : "dot-err"}"></span>
                              <strong>${esc(n.name)}</strong>
                              <span class="badge badge-muted">${esc(n.group_name)}</span>
                              ${!n.enabled ? '<span class="badge badge-warn">已停用</span>' : ""}
                              ${nodeOver ? '<span class="badge badge-err">已超额熔断</span>' : ""}
                            </div>
                            <div class="muted" style="font-size:12px;margin-top:3px;">
                              ID #${n.id} · 入站 ${ibCnt} · 倍率 ${Number(n.traffic_multiplier || 1).toFixed(2)}x${resetLabel ? ` · ${esc(resetLabel)}` : ""}
                            </div>
                          </td>
                          <td>
                            <div class="mono">${esc(n.public_host)}</div>
                            <div class="muted" style="font-size:12px;margin-top:2px;">
                              ${n.mode === "local" ? `Local · ${esc(n.dubhe_api_addr)}` : `Agent · ${esc(n.agent_url || "-")}`}
                            </div>
                          </td>
                          <td>
                            <div class="row-actions">
                              <span class="badge ${n.online ? "badge-ok" : "badge-err"}">${n.online ? "在线" : "离线"}</span>
                              <span class="badge badge-muted">Rev #${n.active_revision}</span>
                              ${n.last_apply_result ? `<span class="badge badge-accent">${esc(n.last_apply_result)}</span>` : ""}
                            </div>
                            ${
                              n.last_error
                                ? `<div style="color:var(--err);font-size:12px;margin-top:3px;max-width:260px;" class="truncate" title="${esc(n.last_error)}">${esc(n.last_error)}</div>`
                                : `<div class="muted" style="font-size:12px;margin-top:3px;">心跳 ${esc(formatShortTime(n.last_seen_ms))}</div>`
                            }
                          </td>
                          <td>
                            <div>连接 <strong>${n.active_connections}</strong></div>
                            ${
                              nodeQuota > 0
                                ? `<div class="mono" style="font-size:11.5px;margin-top:2px;">
                                     月账 ${esc(formatBytes(nodeUsed))} / ${esc(formatBytes(nodeQuota))} (${nodePct.toFixed(1)}%)
                                   </div>
                                   <div class="progress-bar" style="margin-top:3px;max-width:160px;">
                                     <div class="progress-fill ${nodeFillCls}" style="width:${nodePct.toFixed(1)}%"></div>
                                   </div>`
                                : `<div class="muted mono" style="font-size:11.5px;">↑ ${esc(formatBytes(n.total_uplink))} / ↓ ${esc(formatBytes(n.total_downlink))}</div>`
                            }
                          </td>
                          <td>
                            <div class="row-actions">
                              <button type="button" class="btn btn-secondary btn-xs" data-action="node-sync" data-id="${n.id}">同步</button>
                              <button type="button" class="btn btn-ghost btn-xs" data-action="node-test" data-id="${n.id}">测活</button>
                              <button type="button" class="btn btn-ghost btn-xs" data-action="node-logs" data-id="${n.id}">日志</button>
                              <button type="button" class="btn btn-ghost btn-xs" data-action="node-config" data-id="${n.id}">配置</button>
                              <button type="button" class="btn btn-ghost btn-xs" data-action="node-deployments" data-id="${n.id}">回滚</button>
                              <button type="button" class="btn btn-ghost btn-xs" data-action="node-probe" data-id="${n.id}">探测</button>
                              ${nodeQuota > 0 || nodeUsed > 0 ? `<button type="button" class="btn btn-ghost btn-xs" data-action="node-reset-traffic" data-id="${n.id}">清零</button>` : ""}
                              <button type="button" class="btn btn-ghost btn-xs" data-action="node-edit" data-id="${n.id}">编辑</button>
                              <button type="button" class="btn btn-danger btn-xs" data-action="node-delete" data-id="${n.id}">删除</button>
                            </div>
                          </td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>`
          }
        </div>
      </div>
    `;
  }

  function openNodeModal(existing = null) {
    const isEdit = Boolean(existing);
    const n = existing || {
      name: "",
      public_host: "",
      group_name: "default",
      mode: "local",
      enabled: true,
      traffic_multiplier: 1.0,
      quota_bytes: 0,
      reset_day: null,
      dubhe_bin: "dubhe",
      dubhe_config_path: "/etc/dubhe/config.json",
      dubhe_api_addr: "127.0.0.1:9090",
      dubhe_api_token: "",
      dubhe_pid_file: "",
      agent_url: "",
      agent_token: "",
      agent_ca_cert: "",
      extra_config: {},
    };

    const extraText = JSON.stringify(n.extra_config || {}, null, 2);

    let nodeQuotaVal = 0;
    let nodeQuotaUnit = "TB";
    if ((n.quota_bytes || 0) > 0) {
      const tb = n.quota_bytes / 1099511627776;
      if (tb >= 1 && Math.abs(tb * 10 - Math.round(tb * 10)) < 0.01) {
        nodeQuotaVal = Number(tb.toFixed(2));
        nodeQuotaUnit = "TB";
      } else if (n.quota_bytes < 1073741824) {
        nodeQuotaVal = Number((n.quota_bytes / 1048576).toFixed(2));
        nodeQuotaUnit = "MB";
      } else {
        nodeQuotaVal = Number((n.quota_bytes / 1073741824).toFixed(2));
        nodeQuotaUnit = "GB";
      }
    }

    const initialQuotaBytes = n.quota_bytes || 0;
    const initialQuotaValStr = String(nodeQuotaVal);
    const initialQuotaUnit = nodeQuotaUnit;

    openModal({
      title: isEdit ? `编辑节点 · ${n.name}` : "新建节点",
      large: true,
      bodyHtml: `
        <form id="node-form" class="stack-md">
          <div class="field-row">
            <label class="field">
              <span>节点名称 *</span>
              <input type="text" name="name" value="${esc(n.name)}" placeholder="例如 🇺🇸US" required>
            </label>
            <label class="field">
              <span>公网连接地址（域名或 IP）*</span>
              <input type="text" name="public_host" value="${esc(n.public_host)}" placeholder="例如 us.example.com" required>
            </label>
          </div>
          <div class="field-row-3">
            <label class="field">
              <span>节点分组</span>
              <input type="text" name="group_name" value="${esc(n.group_name)}" placeholder="default / US / HK">
            </label>
            <label class="field">
              <span>接入模式</span>
              <select name="mode" id="node-mode-select">
                <option value="local" ${n.mode === "local" ? "selected" : ""}>Local（本机直连）</option>
                <option value="agent" ${n.mode === "agent" ? "selected" : ""}>Agent（远端桥接）</option>
              </select>
            </label>
            <label class="field">
              <span>流量计费倍率（0 = 免计费）</span>
              <input type="number" name="traffic_multiplier" step="any" min="0" max="100" value="${esc(n.traffic_multiplier ?? 1)}">
            </label>
          </div>
          <div class="field-row-3">
            <label class="field">
              <span>节点月度流量配额（0 = 不限）</span>
              <input type="number" name="node_quota_val" step="any" min="0" value="${esc(nodeQuotaVal)}">
            </label>
            <label class="field">
              <span>配额单位</span>
              <select name="node_quota_unit">
                <option value="MB" ${nodeQuotaUnit === "MB" ? "selected" : ""}>MiB</option>
                <option value="GB" ${nodeQuotaUnit === "GB" ? "selected" : ""}>GiB</option>
                <option value="TB" ${nodeQuotaUnit === "TB" ? "selected" : ""}>TiB</option>
              </select>
            </label>
            <label class="field">
              <span>节点每月重置日（1-28，留空关闭）</span>
              <input type="number" name="node_reset_day" min="1" max="28" value="${esc(n.reset_day ?? "")}" placeholder="如 20 / 22">
            </label>
          </div>

          <label class="check-line">
            <input type="checkbox" name="enabled" ${n.enabled ? "checked" : ""}>
            <span>启用该节点（参与订阅生成与后台同步）</span>
          </label>

          <hr class="divider">

          <div id="node-local-fields" class="stack-md ${n.mode === "local" ? "" : "hidden"}">
            <div class="section-label">Local 本机内核参数</div>
            <div class="field-row">
              <label class="field">
                <span>Dubhe 可执行路径</span>
                <input type="text" name="dubhe_bin" value="${esc(n.dubhe_bin || "dubhe")}">
              </label>
              <label class="field">
                <span>Dubhe 配置文件路径</span>
                <input type="text" name="dubhe_config_path" value="${esc(n.dubhe_config_path || "/etc/dubhe/config.json")}">
              </label>
            </div>
            <div class="field-row-3">
              <label class="field">
                <span>Admin API 地址</span>
                <input type="text" name="dubhe_api_addr" value="${esc(n.dubhe_api_addr || "127.0.0.1:9090")}">
              </label>
              <label class="field">
                <span>Admin API Token ${isEdit ? "(留空保持不变)" : "(留空自动生成)"}</span>
                <input type="password" name="dubhe_api_token" value="${isEdit ? "" : esc(n.dubhe_api_token || "")}" placeholder="${isEdit ? "留空保持原 Token 不变" : "至少 16 字节"}" autocomplete="off">
              </label>
              <label class="field">
                <span>PID 文件路径（可选）</span>
                <input type="text" name="dubhe_pid_file" value="${esc(n.dubhe_pid_file || "")}" placeholder="/run/dubhe/dubhe.pid">
              </label>
            </div>
          </div>

          <div id="node-agent-fields" class="stack-md ${n.mode === "agent" ? "" : "hidden"}">
            <div class="section-label">Agent 远端桥接参数</div>
            <div class="field-row">
              <label class="field">
                <span>Agent URL</span>
                <input type="text" name="agent_url" value="${esc(n.agent_url || "")}" placeholder="https://node.example.com:9191">
              </label>
              <label class="field">
                <span>Agent Bearer Token ${isEdit ? "(留空保持不变)" : ""}</span>
                <input type="password" name="agent_token" value="" placeholder="${isEdit ? "留空保持原 Token 不变" : "远端 agent token"}" autocomplete="off">
              </label>
            </div>
            <label class="field">
              <span>自定义 CA / 自签证书 PEM 或路径（可选）</span>
              <textarea name="agent_ca_cert" rows="3" placeholder="/etc/dubhe-tui/agent-ca.pem 或 -----BEGIN CERTIFICATE-----">${esc(n.agent_ca_cert || "")}</textarea>
            </label>
          </div>

          <details class="details-box">
            <summary>高级 Dubhe v2 覆盖配置（outbounds / route / dns / sniffing / limits / services / geo）</summary>
            <div class="stack-sm" style="margin-top:10px;">
              <textarea name="extra_config" rows="8">${esc(extraText)}</textarea>
            </div>
          </details>
        </form>
      `,
      footHtml: `
        <button type="button" class="btn btn-ghost" data-modal-cancel>取消</button>
        <button type="submit" form="node-form" class="btn btn-primary" id="node-save-btn">${isEdit ? "保存修改" : "创建节点"}</button>
      `,
      onMount: (body) => {
        const modeSel = $("#node-mode-select", body);
        const localBox = $("#node-local-fields", body);
        const agentBox = $("#node-agent-fields", body);
        modeSel.addEventListener("change", () => {
          localBox.classList.toggle("hidden", modeSel.value !== "local");
          agentBox.classList.toggle("hidden", modeSel.value !== "agent");
        });

        const form = $("#node-form", body);
        form.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const btn = $("#node-save-btn");
          btn.disabled = true;
          try {
            const fd = new FormData(form);
            let extraObj = {};
            const extraRaw = String(fd.get("extra_config") || "").trim();
            if (extraRaw) {
              try {
                extraObj = JSON.parse(extraRaw);
              } catch (e) {
                throw new Error(`高级配置 JSON 解析失败: ${e.message}`);
              }
            }

            const rawMult = String(fd.get("traffic_multiplier") ?? "").trim();
            const parsedMult = rawMult === "" ? 1.0 : Number(rawMult);
            if (!Number.isFinite(parsedMult) || parsedMult < 0 || parsedMult > 100) {
              throw new Error("流量计费倍率必须在 0..100 之间");
            }
            const quotaValStr = String(fd.get("node_quota_val") || "0").trim() || "0";
            const quotaUnit = String(fd.get("node_quota_unit") || "TB");
            let nodeQuotaBytes;
            if (isEdit && quotaValStr === initialQuotaValStr && quotaUnit === initialQuotaUnit) {
              nodeQuotaBytes = initialQuotaBytes;
            } else {
              const rawQuotaVal = Number(quotaValStr);
              const unitFactor =
                quotaUnit === "TB" ? 1099511627776 : quotaUnit === "GB" ? 1073741824 : 1048576;
              nodeQuotaBytes =
                Number.isFinite(rawQuotaVal) && rawQuotaVal > 0
                  ? Math.round(rawQuotaVal * unitFactor)
                  : 0;
            }
            const rawResetDay = String(fd.get("node_reset_day") || "").trim();
            const nodeResetDay = rawResetDay === "" ? null : Number(rawResetDay);
            if (nodeResetDay !== null && (!Number.isInteger(nodeResetDay) || nodeResetDay < 1 || nodeResetDay > 28)) {
              throw new Error("节点每月重置日必须在 1..28 之间");
            }
            const payload = {
              name: String(fd.get("name") || "").trim(),
              public_host: String(fd.get("public_host") || "").trim(),
              group_name: String(fd.get("group_name") || "default").trim() || "default",
              mode: String(fd.get("mode") || "local"),
              enabled: fd.get("enabled") === "on",
              traffic_multiplier: parsedMult,
              quota_bytes: nodeQuotaBytes,
              reset_day: nodeResetDay,
              dubhe_bin: String(fd.get("dubhe_bin") || "dubhe").trim(),
              dubhe_config_path: String(fd.get("dubhe_config_path") || "/etc/dubhe/config.json").trim(),
              dubhe_api_addr: String(fd.get("dubhe_api_addr") || "127.0.0.1:9090").trim(),
              dubhe_api_token: String(fd.get("dubhe_api_token") || "").trim(),
              dubhe_pid_file: String(fd.get("dubhe_pid_file") || "").trim() || null,
              agent_url: String(fd.get("agent_url") || "").trim() || null,
              agent_token: String(fd.get("agent_token") || "").trim() || null,
              agent_ca_cert: String(fd.get("agent_ca_cert") || "").trim() || null,
              extra_config: extraObj,
            };

            if (isEdit) {
              await apiFetch(`/nodes/${n.id}`, { method: "PUT", body: payload });
              toast(`节点 ${payload.name} 已更新`, "ok");
            } else {
              await apiFetch("/nodes", { method: "POST", body: payload });
              toast(`节点 ${payload.name} 已创建`, "ok");
            }
            closeModal();
            await refreshActiveTab(true);
          } catch (err) {
            toast(err.message || "保存节点失败", "err");
            btn.disabled = false;
          }
        });
      },
    });
  }

  async function openNodeLogsModal(node) {
    let rawLines = [];
    let tail = 200;
    let filterText = "";

    const renderFiltered = (pre) => {
      const q = filterText.trim().toLowerCase();
      const filtered = q ? rawLines.filter((l) => l.toLowerCase().includes(q)) : rawLines;
      pre.textContent = filtered.length ? filtered.join("\n") : "（无匹配日志输出）";
      pre.scrollTop = pre.scrollHeight;
    };

    openModal({
      title: `实时日志 · ${node.name}`,
      large: true,
      bodyHtml: `
        <div class="stack-sm">
          <div class="toolbar">
            <div class="toolbar-group">
              <select id="log-tail" style="width:auto;">
                <option value="100">最近 100 行</option>
                <option value="200" selected>最近 200 行</option>
                <option value="500">最近 500 行</option>
              </select>
              <input id="log-filter" type="search" placeholder="过滤关键字 (如 error / ech / anytls)" style="width:240px;">
              <label class="check-line">
                <input type="checkbox" id="log-autopoll" checked>
                <span>4s 自动追踪</span>
              </label>
            </div>
            <div class="toolbar-group">
              <button type="button" class="btn btn-secondary btn-xs" id="log-refresh-btn">立即拉取</button>
              <button type="button" class="btn btn-ghost btn-xs" id="log-download-btn">下载 .log</button>
            </div>
          </div>
          <pre id="log-terminal" class="terminal-box">正在加载日志…</pre>
        </div>
      `,
      footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
      onMount: (body) => {
        const activeSeq = state.modalSeq;
        let inFlight = false;
        const pre = $("#log-terminal", body);
        const tailSel = $("#log-tail", body);
        const filterInput = $("#log-filter", body);
        const autoChk = $("#log-autopoll", body);

        const load = async ({ auto = false } = {}) => {
          if (state.modalSeq !== activeSeq) return;
          if (auto && document.hidden) return;
          if (inFlight) return;
          inFlight = true;
          try {
            const res = await apiFetch(`/nodes/${node.id}/logs?tail=${tail}`);
            if (state.modalSeq !== activeSeq) return;
            rawLines = (res && res.lines) || [];
            renderFiltered(pre);
          } catch (err) {
            if (state.modalSeq !== activeSeq) return;
            pre.textContent = `日志读取失败: ${err.message}`;
          } finally {
            inFlight = false;
          }
        };

        tailSel.addEventListener("change", () => {
          tail = Number(tailSel.value) || 200;
          load();
        });
        filterInput.addEventListener("input", () => {
          filterText = filterInput.value;
          renderFiltered(pre);
        });
        $("#log-refresh-btn", body).addEventListener("click", () => load());
        $("#log-download-btn", body).addEventListener("click", () => {
          downloadFile(`${node.name}-dubhe.log`, rawLines.join("\n"));
        });

        const restartTimer = () => {
          stopLogPolling();
          if (autoChk.checked) {
            state.logPollTimer = window.setInterval(() => load({ auto: true }), LOG_POLL_INTERVAL_MS);
          }
        };
        autoChk.addEventListener("change", restartTimer);
        load();
        restartTimer();
      },
    });
  }

  async function openNodeConfigModal(node) {
    const seq = openModal({
      title: `编译配置预览 · ${node.name}`,
      large: true,
      bodyHtml: '<div class="empty-state">正在编译 Dubhe Schema v2 配置…</div>',
      footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
    });
    try {
      const data = await apiFetch(`/nodes/${node.id}/config`);
      if (state.modalSeq !== seq) return;
      const pretty = JSON.stringify(data.config, null, 2);
      openModal({
        title: `编译配置预览 · ${data.node_name}`,
        large: true,
        bodyHtml: `
          <div class="stack-sm">
            <div class="toolbar">
              <div class="toolbar-group">
                <span class="badge badge-accent">Hash: ${esc(String(data.business_hash || "").slice(0, 12))}</span>
                <span class="badge badge-ok">生效用户: ${(data.active_usernames || []).length}</span>
              </div>
              <div class="toolbar-group">
                <button type="button" class="btn btn-secondary btn-xs" id="cfg-copy-btn">复制 JSON</button>
                <button type="button" class="btn btn-ghost btn-xs" id="cfg-dl-btn">下载 config.json</button>
              </div>
            </div>
            <pre class="terminal-box">${esc(pretty)}</pre>
          </div>
        `,
        footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
        onMount: (body) => {
          $("#cfg-copy-btn", body).addEventListener("click", () => copyText(pretty, "配置 JSON"));
          $("#cfg-dl-btn", body).addEventListener("click", () =>
            downloadFile(`${node.name}-config.json`, pretty, "application/json")
          );
        },
      });
    } catch (err) {
      if (state.modalSeq !== seq) return;
      toast(err.message || "预览配置失败", "err");
      closeModal();
    }
  }

  async function openNodeDeploymentsModal(node) {
    const seq = openModal({
      title: `历史部署与回滚 · ${node.name}`,
      large: true,
      bodyHtml: '<div class="empty-state">正在加载部署历史…</div>',
      footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
    });
    try {
      const list = (await apiFetch(`/nodes/${node.id}/deployments?limit=20`)) || [];
      if (state.modalSeq !== seq) return;
      openModal({
        title: `历史部署与回滚 · ${node.name}`,
        large: true,
        bodyHtml:
          list.length === 0
            ? '<div class="empty-state">该节点暂无部署快照记录</div>'
            : `
            <div class="table-wrap">
              <table>
                <thead><tr><th>时间</th><th>Deployment ID</th><th>模式 / 结果</th><th>用户</th><th>说明</th><th>操作</th></tr></thead>
                <tbody>
                  ${list
                    .map(
                      (d, i) => `
                    <tr>
                      <td class="mono" style="white-space:nowrap;">${esc(formatShortTime(d.created_at_ms))}</td>
                      <td class="mono">${esc(d.deployment_id.slice(0, 14))}${d.deployment_id === node.active_deployment_id ? ' <span class="badge badge-ok">当前</span>' : ""}</td>
                      <td><span class="badge badge-muted">${esc(d.mode)}</span> <span class="badge ${d.result === "ok" || d.result === "applied" || d.result === "hot_reloaded" ? "badge-ok" : "badge-warn"}">${esc(d.result)}</span></td>
                      <td>${d.active_users}</td>
                      <td style="max-width:220px;" class="truncate" title="${esc(d.message)}">${esc(d.message || "-")}</td>
                      <td>
                        <div class="row-actions">
                          <button type="button" class="btn btn-ghost btn-xs" data-dep-view="${i}">JSON</button>
                          <button type="button" class="btn btn-danger btn-xs" data-dep-rollback="${esc(d.deployment_id)}">回滚</button>
                        </div>
                      </td>
                    </tr>
                  `
                    )
                    .join("")}
                </tbody>
              </table>
            </div>
            <pre id="dep-json-preview" class="terminal-box hidden" style="margin-top:12px;"></pre>
          `,
        footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
        onMount: (body) => {
          const preview = $("#dep-json-preview", body);
          $$("[data-dep-view]", body).forEach((btn) => {
            btn.addEventListener("click", () => {
              const item = list[Number(btn.dataset.depView)];
              if (!item) return;
              try {
                preview.textContent = JSON.stringify(JSON.parse(item.config_json), null, 2);
              } catch {
                preview.textContent = item.config_json;
              }
              preview.classList.remove("hidden");
            });
          });
          $$("[data-dep-rollback]", body).forEach((btn) => {
            btn.addEventListener("click", async () => {
              const depId = btn.dataset.depRollback;
              btn.disabled = true;
              try {
                await apiFetch(`/nodes/${node.id}/rollback/${encodeURIComponent(depId)}`, { method: "POST" });
                toast(`节点 ${node.name} 已回滚至 ${depId.slice(0, 12)}`, "ok");
                closeModal();
                await refreshActiveTab(true);
              } catch (err) {
                toast(err.message || "回滚失败", "err");
                btn.disabled = false;
              }
            });
          });
        },
      });
    } catch (err) {
      if (state.modalSeq !== seq) return;
      toast(err.message || "加载部署记录失败", "err");
      closeModal();
    }
  }

  function openRealityProbeModal(node) {
    openModal({
      title: `REALITY / ShadowTLS 伪装目标探测 · ${node.name}`,
      large: true,
      bodyHtml: `
        <div class="stack-md">
          <form id="probe-form" class="stack-sm">
            <div class="field-row-3">
              <label class="field">
                <span>额外候选域名（逗号分隔，可选）</span>
                <input type="text" name="extra_domains" placeholder="www.cam.ac.uk, www.openssl.org">
              </label>
              <label class="field">
                <span>返回数量上限</span>
                <input type="number" name="top_n" value="15" min="5" max="60">
              </label>
              <label class="field">
                <span>探测超时 (ms)</span>
                <input type="number" name="timeout_ms" value="2200" min="800" max="8000">
              </label>
            </div>
            <div class="toolbar">
              <div class="toolbar-group">
                <label class="check-line"><input type="checkbox" name="scan_neighbors"><span>扫描同 /24 网段 443 邻居站点</span></label>
                <label class="check-line"><input type="checkbox" name="allow_shared_cdn"><span>包含共享 CDN（默认排除 CF）</span></label>
              </div>
              <button type="submit" id="probe-run-btn" class="btn btn-primary btn-sm">开始实时探测</button>
            </div>
          </form>
          <div id="probe-result" class="empty-state">点击「开始实时探测」从节点本机实测 TLS 1.3 + H2 + 延迟 + 双栈健康度 + 防偷流量过滤</div>
        </div>
      `,
      footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
      onMount: (body) => {
        const form = $("#probe-form", body);
        const resultEl = $("#probe-result", body);
        form.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const btn = $("#probe-run-btn", body);
          btn.disabled = true;
          btn.textContent = "探测中…";
          resultEl.className = "empty-state";
          resultEl.textContent = "正在由目标节点并发探测候选域名 TLS 1.3 / H2 / 延迟 / 证书有效性…";
          try {
            const fd = new FormData(form);
            const extras = String(fd.get("extra_domains") || "")
              .split(/[\s,]+/)
              .map((s) => s.trim())
              .filter(Boolean);
            const report = await apiFetch(`/nodes/${node.id}/probe-reality`, {
              method: "POST",
              body: {
                reference_host: node.public_host,
                extra_domains: extras,
                scan_neighbors: fd.get("scan_neighbors") === "on",
                allow_shared_cdn: fd.get("allow_shared_cdn") === "on",
                top_n: Number(fd.get("top_n")) || 15,
                timeout_ms: Number(fd.get("timeout_ms")) || 2200,
              },
            });

            resultEl.className = "stack-sm";
            resultEl.innerHTML = `
              <div class="alert alert-info">
                <strong>推荐目标：</strong>
                <span class="mono">${esc(report.recommended || "无合适目标")}</span>
                ${report.recommended ? ` <button type="button" class="btn btn-secondary btn-xs" data-copy-domain="${esc(report.recommended)}">复制</button>` : ""}
                <span class="muted" style="margin-left:10px;">
                  基准 IP: ${esc(report.reference_ipv4 || "-")} · IPv6: ${report.host_has_ipv6 ? "有" : "无"} · 合格 ${report.eligible_count}/${report.total_probed} · 耗时 ${report.elapsed_ms}ms
                </span>
              </div>
              <div class="table-wrap">
                <table>
                  <thead><tr><th>域名</th><th>来源 / IP</th><th>TLS RTT</th><th>特性</th><th>评分</th><th>操作</th></tr></thead>
                  <tbody>
                    ${(report.candidates || [])
                      .map(
                        (c) => `
                      <tr>
                        <td>
                          <strong class="mono">${esc(c.domain)}</strong>
                          ${c.note ? `<div class="muted" style="font-size:11.5px;">${esc(c.note)}</div>` : ""}
                        </td>
                        <td>
                          <span class="badge badge-muted">${esc(c.source)}</span>
                          <div class="mono muted" style="font-size:11.5px;">${esc(c.resolved_ip)}</div>
                        </td>
                        <td class="mono">${Number(c.tls_rtt_ms).toFixed(1)} ms</td>
                        <td>
                          <div class="row-actions">
                            <span class="badge ${c.eligible ? "badge-ok" : "badge-err"}">${c.eligible ? "准入" : "淘汰"}</span>
                            ${c.tls13 ? '<span class="badge badge-accent">TLS1.3</span>' : ""}
                            ${c.h2 ? '<span class="badge badge-cyan">H2</span>' : ""}
                            ${c.same_subnet_24 ? '<span class="badge badge-ok">同/24</span>' : ""}
                            ${c.shared_cdn ? '<span class="badge badge-warn">CDN</span>' : ""}
                            ${c.gfw_blocked ? '<span class="badge badge-err">GFW</span>' : ""}
                            ${c.http_status ? `<span class="badge badge-muted">HTTP ${c.http_status}</span>` : ""}
                          </div>
                        </td>
                        <td class="mono">${Number(c.score).toFixed(1)}</td>
                        <td><button type="button" class="btn btn-ghost btn-xs" data-copy-domain="${esc(c.domain)}">复制</button></td>
                      </tr>
                    `
                      )
                      .join("")}
                  </tbody>
                </table>
              </div>
            `;
            $$("[data-copy-domain]", resultEl).forEach((b) => {
              b.addEventListener("click", () => copyText(b.dataset.copyDomain, "伪装域名"));
            });
          } catch (err) {
            resultEl.className = "alert alert-danger";
            resultEl.textContent = err.message || "探测失败";
          } finally {
            btn.disabled = false;
            btn.textContent = "开始实时探测";
          }
        });
      },
    });
  }

  // ============================================================================
  // Tab 3: Inbounds
  // ============================================================================

  function inboundFeatureChips(ib) {
    const p = ib.params || {};
    const chips = [];
    if (p.transport_type && p.transport_type !== "raw") {
      chips.push(`<span class="badge badge-cyan">${esc(p.transport_type.toUpperCase())}</span>`);
    }
    if (p.vless_flow) chips.push(`<span class="badge badge-muted">${esc(p.vless_flow)}</span>`);
    if (p.vless_decryption) chips.push('<span class="badge badge-accent">PQ 加密</span>');
    if (p.reality_mldsa65_seed) chips.push('<span class="badge badge-accent">ML-DSA-65</span>');
    if (p.reality_target) chips.push(`<span class="badge badge-muted">${esc(p.reality_target)}</span>`);
    if (p.ech_config) {
      chips.push(`<span class="badge badge-ok">ECH${p.ech_rotate_days ? ` ${p.ech_rotate_days}d` : ""}</span>`);
    }
    if (p.tls_kernel_tx || p.tls_kernel_rx) chips.push('<span class="badge badge-cyan">kTLS</span>');
    if (p.hy2_ports) chips.push(`<span class="badge badge-cyan">Hop ${esc(p.hy2_ports)}</span>`);
    if (p.obfs_password) chips.push(`<span class="badge badge-muted">${esc(p.obfs_type || "salamander")}</span>`);
    if (p.bbr_profile) chips.push(`<span class="badge badge-muted">BBR:${esc(p.bbr_profile)}</span>`);
    if (p.fallbacks && p.fallbacks.length > 0) chips.push('<span class="badge badge-ok">Fallback</span>');
    if (p.masquerade) chips.push('<span class="badge badge-ok">Masquerade</span>');
    if (p.wg_amnezia) chips.push('<span class="badge badge-accent">AWG</span>');
    if (ib.protocol === "nw3" && p.nw3_grade) {
      chips.push(`<span class="badge badge-muted">${esc(p.nw3_grade)}/${esc(p.nw3_cipher || "aes")}</span>`);
    }
    if (ib.protocol === "snell" && p.snell_version) {
      chips.push(`<span class="badge badge-muted">v${p.snell_version}</span>`);
    }
    if (ib.protocol === "trusttunnel") {
      chips.push(`<span class="badge badge-muted">${p.tt_h3 ? "H3" : "H2"}</span>`);
    }
    if (ib.protocol === "sudoku") {
      chips.push(`<span class="badge badge-muted">${esc(p.sudoku_table_type || "prefer_entropy")}/${esc(p.sudoku_httpmask_mode || "legacy")}</span>`);
    }
    return chips.join(" ");
  }

  function renderInbounds() {
    const nodes = state.overview.nodes || [];
    const nodeMap = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const allInbounds = state.overview.inbounds || [];
    const filtered =
      state.inboundNodeFilter === "all"
        ? allInbounds
        : allInbounds.filter((ib) => String(ib.node_id) === String(state.inboundNodeFilter));

    return `
      <div class="toolbar">
        <div class="toolbar-group">
          <select id="inbound-node-filter" style="width:auto;min-width:160px;">
            <option value="all" ${state.inboundNodeFilter === "all" ? "selected" : ""}>全部节点 (${allInbounds.length})</option>
            ${nodes
              .map(
                (n) =>
                  `<option value="${n.id}" ${String(state.inboundNodeFilter) === String(n.id) ? "selected" : ""}>${esc(n.name)} (${allInbounds.filter((i) => i.node_id === n.id).length})</option>`
              )
              .join("")}
          </select>
        </div>
        <div class="toolbar-group">
          <button type="button" class="btn btn-primary" data-action="inbound-create" ${nodes.length === 0 ? "disabled" : ""}>+ 新建入站</button>
        </div>
      </div>

      <div class="card">
        <div class="card-body card-body-flush table-wrap">
          ${
            filtered.length === 0
              ? '<div class="empty-state">暂无入站协议配置</div>'
              : `<table>
                  <thead>
                    <tr>
                      <th>入站 Tag</th>
                      <th>节点</th>
                      <th>协议</th>
                      <th>监听 / 公网端口</th>
                      <th>安全与扩展特性</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${filtered
                      .map((ib) => {
                        const node = nodeMap[ib.node_id];
                        const pmeta = getProtoSpec(ib.protocol);
                        const protoLabel = pmeta?.label || ib.protocol;
                        const canEch = Boolean(pmeta?.supports_ech);
                        return `
                        <tr>
                          <td>
                            <div class="row-actions">
                              <span class="dot ${ib.enabled ? "dot-ok" : "dot-warn"}"></span>
                              <strong class="mono">${esc(ib.tag)}</strong>
                              ${!ib.enabled ? '<span class="badge badge-muted">停用</span>' : ""}
                            </div>
                          </td>
                          <td>${esc(node ? node.name : `#${ib.node_id}`)}</td>
                          <td><span class="badge badge-accent">${esc(protoLabel)}</span></td>
                          <td class="mono">
                            ${esc(ib.listen_ip)}:${ib.listen_port}
                            ${ib.public_port && ib.public_port !== ib.listen_port ? `<div class="muted" style="font-size:11.5px;">公网 :${ib.public_port}</div>` : ""}
                          </td>
                          <td><div class="row-actions">${inboundFeatureChips(ib) || '<span class="muted">-</span>'}</div></td>
                          <td>
                            <div class="row-actions">
                              <button type="button" class="btn btn-ghost btn-xs" data-action="inbound-toggle" data-id="${ib.id}">${ib.enabled ? "停用" : "启用"}</button>
                              ${canEch ? `<button type="button" class="btn btn-ghost btn-xs" data-action="inbound-rotate-ech" data-id="${ib.id}">轮换ECH</button>` : ""}
                              <button type="button" class="btn btn-ghost btn-xs" data-action="inbound-edit" data-id="${ib.id}">编辑</button>
                              <button type="button" class="btn btn-danger btn-xs" data-action="inbound-delete" data-id="${ib.id}">删除</button>
                            </div>
                          </td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>`
          }
        </div>
      </div>
    `;
  }

  function openInboundModal(existing = null) {
    const nodes = state.overview.nodes || [];
    if (nodes.length === 0) {
      toast("请先创建一个节点", "warn");
      return;
    }
    const isEdit = Boolean(existing);
    const defaultProto = "vless_reality";
    const defaultSpec = getProtoSpec(defaultProto);
    const ib = existing || {
      node_id: nodes[0].id,
      tag: "",
      protocol: defaultProto,
      listen_ip: "0.0.0.0",
      listen_port: defaultSpec?.default_port || 443,
      public_port: null,
      enabled: true,
      params: {},
    };
    const p = ib.params || {};
    const curSpec = getProtoSpec(ib.protocol);
    const fallbackProtoLabels = PROTOCOLS.filter((pr) => pr.supports_fallbacks)
      .map((pr) => pr.label)
      .join(" / ");

    openModal({
      title: isEdit ? `编辑入站 · ${ib.tag}` : "新建协议入站",
      large: true,
      bodyHtml: `
        <form id="inbound-form" class="stack-md">
          <div class="toolbar">
            <span class="muted" id="ib-proto-hint" style="font-size:12.5px;">根据所选协议动态展示参数；点击右侧按钮一键生成加密密钥对</span>
            <button type="button" class="btn btn-secondary btn-xs" id="ib-keygen-btn">⚡ 一键生成密钥</button>
          </div>

          <div class="field-row-3">
            <label class="field">
              <span>所属节点 *</span>
              <select name="node_id">
                ${nodes.map((n) => `<option value="${n.id}" ${n.id === ib.node_id ? "selected" : ""}>${esc(n.name)}</option>`).join("")}
              </select>
            </label>
            <label class="field">
              <span>入站 Tag *</span>
              <input type="text" name="tag" value="${esc(ib.tag)}" placeholder="${esc(curSpec?.default_tag || "例如 reality-443")}" required>
            </label>
            <label class="field">
              <span>入站协议 *</span>
              <select name="protocol" id="ib-proto-select">
                ${PROTOCOLS.map((pr) => `<option value="${esc(pr.id)}" ${pr.id === ib.protocol ? "selected" : ""}>${esc(pr.label)}</option>`).join("")}
              </select>
            </label>
          </div>

          <div class="field-row-3">
            <label class="field">
              <span>监听 IP</span>
              <input type="text" name="listen_ip" value="${esc(ib.listen_ip || "0.0.0.0")}">
            </label>
            <label class="field">
              <span>监听端口 *</span>
              <input type="number" name="listen_port" min="1" max="65535" value="${ib.listen_port || 443}" required>
            </label>
            <label class="field">
              <span>公网映射端口（可选）</span>
              <input type="number" name="public_port" min="1" max="65535" value="${ib.public_port ?? ""}" placeholder="默认同监听端口">
            </label>
          </div>

          <label class="check-line">
            <input type="checkbox" name="enabled" ${ib.enabled ? "checked" : ""}>
            <span>启用此入站</span>
          </label>

          <!-- REALITY -->
          <div class="proto-sec stack-md" data-protos="vless_reality">
            <hr class="divider"><div class="section-label">REALITY 伪装与后量子签名</div>
            <div class="field-row-3">
              <label class="field"><span>伪装目标 Target（填 auto 自动择优）</span><input type="text" name="reality_target" value="${esc(p.reality_target || "auto")}"></label>
              <label class="field"><span>Target 端口</span><input type="number" name="reality_target_port" value="${p.reality_target_port ?? 443}"></label>
              <label class="field"><span>Server Name (SNI)</span><input type="text" name="reality_server_name" value="${esc(p.reality_server_name || "")}" placeholder="留空同 Target"></label>
            </div>
            <div class="field-row-3">
              <label class="field"><span>Short ID</span><input type="text" name="reality_short_id" value="${esc(p.reality_short_id || "")}"></label>
              <label class="field"><span>Private Key</span><input type="text" name="reality_private_key" value="${esc(p.reality_private_key || "")}"></label>
              <label class="field"><span>Public Key</span><input type="text" name="reality_public_key" value="${esc(p.reality_public_key || "")}"></label>
            </div>
            <div class="field-row">
              <label class="field"><span>ML-DSA-65 Seed（可选）</span><input type="text" name="reality_mldsa65_seed" value="${esc(p.reality_mldsa65_seed || "")}"></label>
              <label class="field"><span>ML-DSA-65 Verify（可选）</span><input type="text" name="reality_mldsa65_verify" value="${esc(p.reality_mldsa65_verify || "")}"></label>
            </div>
          </div>

          <!-- TLS / kTLS / ECH -->
          <div class="stack-md" data-cap="tls">
            <hr class="divider"><div class="section-label">TLS 证书、kTLS 卸载与 RFC 9849 ECH <span id="ib-tls-mode-hint" class="muted"></span></div>
            <div class="field-row-3">
              <label class="field"><span>证书路径 cert.pem</span><input type="text" name="tls_cert_path" value="${esc(p.tls_cert_path || "")}" placeholder="/etc/letsencrypt/live/.../fullchain.pem"></label>
              <label class="field"><span>私钥路径 key.pem</span><input type="text" name="tls_key_path" value="${esc(p.tls_key_path || "")}" placeholder="/etc/letsencrypt/live/.../privkey.pem"></label>
              <label class="field"><span>SNI（可选）</span><input type="text" name="sni" value="${esc(p.sni || "")}" placeholder="默认同节点域名"></label>
            </div>
            <div class="toolbar-group">
              <label class="check-line"><input type="checkbox" name="allow_insecure" ${p.allow_insecure ? "checked" : ""}><span>客户端允许自签证书 (skip-cert-verify)</span></label>
              <label class="check-line" data-cap="ktls"><input type="checkbox" name="tls_kernel_tx" ${p.tls_kernel_tx ? "checked" : ""}><span>kTLS TX</span></label>
              <label class="check-line" data-cap="ktls"><input type="checkbox" name="tls_kernel_rx" ${p.tls_kernel_rx ? "checked" : ""}><span>kTLS RX</span></label>
            </div>
            <div class="field-row" data-cap="ech">
              <label class="field"><span>ECH 外层公开域名（留空禁用 ECH）</span><input type="text" name="ech_public_name" value="${esc(p.ech_public_name || "")}" placeholder="例如 cloudflare-ech.com"></label>
              <label class="field"><span>ECH 自动轮换周期（天，0=手动）</span><input type="number" name="ech_rotate_days" min="0" max="365" value="${p.ech_rotate_days ?? ""}" placeholder="推荐 14"></label>
            </div>
            <div class="field-row" data-cap="ech">
              <label class="field"><span>ECH Config (Base64)</span><input type="text" name="ech_config" value="${esc(p.ech_config || "")}" placeholder="填公开域名后自动生成或点击一键生成"></label>
              <label class="field"><span>ECH Private Key (Base64)</span><input type="text" name="ech_private_key" value="${esc(p.ech_private_key || "")}"></label>
            </div>
          </div>

          <!-- Transport -->
          <div class="stack-md" data-cap="transport">
            <hr class="divider"><div class="section-label">传输层与 VLESS / VMess 扩展</div>
            <div class="field-row-3">
              <label class="field">
                <span>传输层 Transport</span>
                <select name="transport_type">
                  ${["", "raw", "ws", "grpc", "xhttp", "httpupgrade", "kcp", "http", "quic"]
                    .map((t) => `<option value="${t}" ${(p.transport_type || "") === t ? "selected" : ""}>${t || "默认 (raw)"}</option>`)
                    .join("")}
                </select>
              </label>
              <label class="field"><span>VLESS Flow</span><input type="text" name="vless_flow" value="${esc(p.vless_flow || "")}" placeholder="xtls-rprx-vision"></label>
              <label class="field"><span>XHTTP Mode</span><input type="text" name="xhttp_mode" value="${esc(p.xhttp_mode || "")}" placeholder="auto / stream-one / packet-up"></label>
            </div>
            <div class="field-row-3">
              <label class="field"><span>WS / XHTTP / HU / HTTP Path</span><input type="text" name="transport_path" value="${esc(p.xhttp_path || p.ws_path || p.httpupgrade_path || p.http_path || "")}" placeholder="/xhttp 或 /ws"></label>
              <label class="field"><span>Host Header</span><input type="text" name="transport_host" value="${esc(p.xhttp_host || p.ws_host || p.httpupgrade_host || "")}" placeholder="可选"></label>
              <label class="field"><span>gRPC Path</span><input type="text" name="grpc_path" value="${esc(p.grpc_path || "")}" placeholder="/grpc/Tun"></label>
            </div>
            <div class="toolbar-group">
              <label class="check-line"><input type="checkbox" name="xhttp_h3" ${p.xhttp_h3 ? "checked" : ""}><span>XHTTP/3 (仅 TLS 生效，REALITY 不支持)</span></label>
              <label class="check-line"><input type="checkbox" name="xhttp_no_sse_header" ${p.xhttp_no_sse_header ? "checked" : ""}><span>禁用 SSE 响应头 (noSSEHeader)</span></label>
            </div>
            <div class="field-row">
              <label class="field"><span>XHTTP xPaddingBytes</span><input type="text" name="xhttp_x_padding_bytes" value="${esc(p.xhttp_x_padding_bytes || "")}" placeholder="100-1000"></label>
              <label class="field"><span>XHTTP scMaxEachPostBytes</span><input type="number" name="xhttp_sc_max_each_post_bytes" min="1" value="${p.xhttp_sc_max_each_post_bytes ?? ""}" placeholder="1000000"></label>
            </div>
            <div class="field-row">
              <label class="field"><span>XHTTP scMaxBufferedPosts</span><input type="number" name="xhttp_sc_max_buffered_posts" min="1" value="${p.xhttp_sc_max_buffered_posts ?? ""}" placeholder="30"></label>
              <label class="field"><span>XHTTP scStreamUpServerSecs</span><input type="text" name="xhttp_sc_stream_up_server_secs" value="${esc(p.xhttp_sc_stream_up_server_secs || "")}" placeholder="20-80"></label>
            </div>
            <div class="field-row">
              <label class="field"><span>VLESS PQ Decryption（服务端）</span><input type="text" name="vless_decryption" value="${esc(p.vless_decryption || "")}" placeholder="mlkem768x25519plus..."></label>
              <label class="field"><span>VLESS PQ Encryption（客户端导出）</span><input type="text" name="vless_encryption" value="${esc(p.vless_encryption || "")}" placeholder="mlkem768x25519plus..."></label>
            </div>
          </div>

          <!-- Hysteria2 -->
          <div class="proto-sec stack-md" data-protos="hysteria2">
            <hr class="divider"><div class="section-label">Hysteria2 拥塞控制、跳跃端口与混淆</div>
            <div class="field-row-3">
              <label class="field">
                <span>混淆类型</span>
                <select name="obfs_type">
                  <option value="" ${!p.obfs_type ? "selected" : ""}>默认 (salamander)</option>
                  <option value="salamander" ${p.obfs_type === "salamander" ? "selected" : ""}>salamander</option>
                  <option value="gecko" ${p.obfs_type === "gecko" ? "selected" : ""}>gecko</option>
                </select>
              </label>
              <label class="field"><span>混淆密码</span><input type="text" name="obfs_password" value="${esc(p.obfs_password || "")}"></label>
              <label class="field">
                <span>BBR 档位</span>
                <select name="bbr_profile">
                  ${["", "conservative", "standard", "aggressive"]
                    .map((v) => `<option value="${v}" ${(p.bbr_profile || "") === v ? "selected" : ""}>${v || "默认"}</option>`)
                    .join("")}
                </select>
              </label>
            </div>
            <div class="field-row-3">
              <label class="field"><span>客户端上传 / 服务端RX (Mbps)</span><input type="number" name="up_mbps" value="${p.up_mbps ?? ""}" placeholder="例如 100"></label>
              <label class="field"><span>客户端下载 / 服务端TX (Mbps)</span><input type="number" name="down_mbps" value="${p.down_mbps ?? ""}" placeholder="例如 500"></label>
              <label class="field"><span>UDP 端口跳跃范围</span><input type="text" name="hy2_ports" value="${esc(p.hy2_ports || "")}" placeholder="20000-25000"></label>
            </div>
            <div class="field-row">
              <label class="field"><span>跳跃间隔 (秒)</span><input type="number" name="hy2_hop_interval" value="${p.hy2_hop_interval ?? ""}" placeholder="30"></label>
              <label class="field"><span>Masquerade 伪装 JSON（可选）</span><input type="text" name="masquerade" value="${esc(p.masquerade ? JSON.stringify(p.masquerade) : "")}" placeholder='{"type":"proxy","url":"https://www.openssl.org","rewrite_host":true}'></label>
            </div>
          </div>

          <!-- TUIC -->
          <div class="proto-sec stack-md" data-protos="tuic">
            <hr class="divider"><div class="section-label">TUIC v5 参数</div>
            <div class="field-row-3">
              <label class="field"><span>拥塞控制</span><input type="text" name="congestion_control" value="${esc(p.congestion_control || "bbr")}" placeholder="bbr / cubic / new_reno"></label>
              <label class="field"><span>BBR 档位</span><input type="text" name="tuic_bbr_profile" value="${esc(p.bbr_profile || "")}" placeholder="standard / aggressive"></label>
              <label class="field"><span>ALPN（逗号分隔）</span><input type="text" name="tuic_alpn" value="${esc((p.tuic_alpn || []).join(", "))}" placeholder="h3"></label>
            </div>
          </div>

          <!-- AnyTLS -->
          <div class="proto-sec stack-md" data-protos="anytls">
            <hr class="divider"><div class="section-label">AnyTLS 填充与会话参数</div>
            <div class="field-row">
              <label class="field"><span>Padding Scheme（可选）</span><input type="text" name="anytls_padding_scheme" value="${esc(p.anytls_padding_scheme || "")}"></label>
              <label class="field"><span>空闲会话超时 (ms)</span><input type="number" name="anytls_idle_session_timeout_ms" value="${p.anytls_idle_session_timeout_ms ?? ""}"></label>
            </div>
          </div>

          <!-- Shadowsocks -->
          <div class="proto-sec stack-md" data-protos="shadowsocks">
            <hr class="divider"><div class="section-label">Shadowsocks / SS2022 参数</div>
            <div class="field-row">
              <label class="field"><span>加密方法</span><input type="text" name="ss_method" value="${esc(p.ss_method || "2022-blake3-aes-128-gcm")}"></label>
              <label class="field"><span>服务端 PSK</span><input type="text" name="ss_server_password" value="${esc(p.ss_server_password || "")}"></label>
            </div>
          </div>

          <!-- WireGuard -->
          <div class="proto-sec stack-md" data-protos="wireguard">
            <hr class="divider"><div class="section-label">WireGuard / AmneziaWG 参数</div>
            <div class="field-row">
              <label class="field"><span>WG Private Key</span><input type="text" name="wg_private_key" value="${esc(p.wg_private_key || "")}"></label>
              <label class="field"><span>WG Public Key</span><input type="text" name="wg_public_key" value="${esc(p.wg_public_key || "")}"></label>
            </div>
            <div class="field-row">
              <label class="field"><span>内网子网</span><input type="text" name="wg_subnet" value="${esc(p.wg_subnet || "10.88.0.1/24")}"></label>
              <label class="field"><span>MTU</span><input type="number" name="wg_mtu" value="${p.wg_mtu ?? 1420}"></label>
            </div>
            <label class="field"><span>AmneziaWG 混淆参数 JSON（可选）</span><textarea name="wg_amnezia" rows="3">${esc(p.wg_amnezia ? JSON.stringify(p.wg_amnezia) : "")}</textarea></label>
          </div>

          <!-- NW3 -->
          <div class="proto-sec stack-md" data-protos="nw3">
            <hr class="divider"><div class="section-label">NW3 (Nowhere v3.6) 参数</div>
            <div class="field-row-3">
              <label class="field"><span>32位 Hex Key</span><input type="text" name="nw3_key" value="${esc(p.nw3_key || "")}"></label>
              <label class="field">
                <span>Morph Grade</span>
                <select name="nw3_grade">
                  <option value="full" ${(p.nw3_grade || "full") === "full" ? "selected" : ""}>full</option>
                  <option value="core" ${p.nw3_grade === "core" ? "selected" : ""}>core</option>
                </select>
              </label>
              <label class="field">
                <span>Cipher</span>
                <select name="nw3_cipher">
                  <option value="chacha" ${(p.nw3_cipher || "chacha") === "chacha" ? "selected" : ""}>chacha</option>
                  <option value="aes" ${p.nw3_cipher === "aes" ? "selected" : ""}>aes</option>
                </select>
              </label>
            </div>
            <div class="field-row">
              <label class="field"><span>出口模式 nw3_out</span><input type="text" name="nw3_out" value="${esc(p.nw3_out || "direct")}"></label>
              <label class="field"><span>Dial（可选）</span><input type="text" name="nw3_dial" value="${esc(p.nw3_dial || "")}"></label>
            </div>
          </div>

          <!-- Snell -->
          <div class="proto-sec stack-md" data-protos="snell">
            <hr class="divider"><div class="section-label">Snell v4/v5/v6 参数</div>
            <div class="field-row-3">
              <label class="field"><span>版本 (4/5/6)</span><input type="number" name="snell_version" min="4" max="6" value="${p.snell_version ?? 6}"></label>
              <label class="field"><span>共享 PSK</span><input type="text" name="snell_psk" value="${esc(p.snell_psk || "")}"></label>
              <label class="field"><span>v6 记录模式 (default/unshaped/unsafe-raw)</span><input type="text" name="snell_mode" value="${esc(p.snell_mode || "default")}"></label>
            </div>
            <label class="field">
              <span>v4/v5 混淆模式 (obfs)</span>
              <select name="snell_obfs_mode">
                <option value="" ${!p.snell_obfs_mode ? "selected" : ""}>无混淆</option>
                <option value="http" ${p.snell_obfs_mode === "http" ? "selected" : ""}>http</option>
                <option value="tls" ${p.snell_obfs_mode === "tls" ? "selected" : ""}>tls</option>
              </select>
            </label>
          </div>

          <!-- Naive -->
          <div class="proto-sec stack-md" data-protos="naive">
            <hr class="divider"><div class="section-label">NaiveProxy 参数</div>
            <div class="toolbar-group">
              <label class="check-line"><input type="checkbox" name="naive_h3" ${p.naive_h3 ? "checked" : ""}><span>同端口启用 HTTP/3 (QUIC)</span></label>
              <label class="check-line"><input type="checkbox" name="naive_h1_padding" ${p.naive_h1_padding ? "checked" : ""}><span>H1 首八块填充与 UoT</span></label>
            </div>
          </div>

          <!-- ShadowTLS -->
          <div class="proto-sec stack-md" data-protos="shadowtls">
            <hr class="divider"><div class="section-label">ShadowTLS v3 参数</div>
            <div class="field-row-3">
              <label class="field"><span>握手目标域名（可填 auto）</span><input type="text" name="shadowtls_handshake_server" value="${esc(p.shadowtls_handshake_server || "auto")}"></label>
              <label class="field"><span>握手端口</span><input type="number" name="shadowtls_handshake_port" value="${p.shadowtls_handshake_port ?? 443}"></label>
              <label class="field"><span>内层 Detour 入站 Tag</span><input type="text" name="shadowtls_detour" value="${esc(p.shadowtls_detour || "")}"></label>
            </div>
          </div>

          <!-- Dokodemo-Door -->
          <div class="proto-sec stack-md" data-protos="dokodemo_door">
            <hr class="divider"><div class="section-label">Dokodemo-Door 转发参数</div>
            <div class="field-row-3">
              <label class="field"><span>目标地址</span><input type="text" name="dokodemo_address" value="${esc(p.dokodemo_address || "")}"></label>
              <label class="field"><span>目标端口</span><input type="number" name="dokodemo_port" value="${p.dokodemo_port ?? ""}"></label>
              <label class="field"><span>网络 (tcp/udp/tcp,udp)</span><input type="text" name="dokodemo_network" value="${esc(p.dokodemo_network || "tcp,udp")}"></label>
            </div>
          </div>

          <!-- TrustTunnel -->
          <div class="proto-sec stack-md" data-protos="trusttunnel">
            <hr class="divider"><div class="section-label">TrustTunnel 参数</div>
            <div class="field-row">
              <label class="check-line"><input type="checkbox" name="tt_h3" ${p.tt_h3 ? "checked" : ""}><span>同端口启用 HTTP/3 (QUIC)</span></label>
              <label class="field"><span>_udp2 UDP 空闲超时 (秒，默认 120)</span><input type="number" name="tt_udp_idle_timeout_secs" min="1" value="${p.tt_udp_idle_timeout_secs ?? ""}" placeholder="120"></label>
            </div>
          </div>

          <!-- Sudoku -->
          <div class="proto-sec stack-md" data-protos="sudoku">
            <hr class="divider"><div class="section-label">Sudoku 参数</div>
            <div class="field-row">
              <label class="field"><span>服务端密钥 sudoku_key（空时自动生成 UUID）</span><input type="text" name="sudoku_key" value="${esc(p.sudoku_key || "")}" placeholder="点击上方「一键生成密钥」或留空自动生成"></label>
              <label class="field"><span>客户端密钥覆写（可选，订阅下发用）</span><input type="text" name="sudoku_client_key" value="${esc(p.sudoku_client_key || "")}"></label>
            </div>
            <div class="field-row-3">
              <label class="field">
                <span>AEAD 算法</span>
                <select name="sudoku_aead">
                  ${["chacha20-poly1305", "aes-128-gcm", "none"]
                    .map((v) => `<option value="${v}" ${(p.sudoku_aead || "chacha20-poly1305") === v ? "selected" : ""}>${v}</option>`)
                    .join("")}
                </select>
              </label>
              <label class="field">
                <span>Table 类型</span>
                <select name="sudoku_table_type">
                  ${["prefer_entropy", "prefer_ascii", "up_ascii_down_entropy", "up_entropy_down_ascii"]
                    .map((v) => `<option value="${v}" ${(p.sudoku_table_type || "prefer_entropy") === v ? "selected" : ""}>${v}</option>`)
                    .join("")}
                </select>
              </label>
              <label class="field"><span>自定义表 custom_table（8位 x/p/v）</span><input type="text" name="sudoku_custom_table" value="${esc(p.sudoku_custom_table || "")}" placeholder="xpxvvpvv"></label>
            </div>
            <div class="field-row-3">
              <label class="field"><span>Padding Min</span><input type="number" name="sudoku_padding_min" min="0" max="100" value="${p.sudoku_padding_min ?? ""}" placeholder="10"></label>
              <label class="field"><span>Padding Max</span><input type="number" name="sudoku_padding_max" min="0" max="100" value="${p.sudoku_padding_max ?? ""}" placeholder="30"></label>
              <label class="field">
                <span>Pure Downlink</span>
                <select name="sudoku_pure_downlink">
                  <option value="" ${p.sudoku_pure_downlink === undefined || p.sudoku_pure_downlink === null ? "selected" : ""}>默认 (true)</option>
                  <option value="true" ${p.sudoku_pure_downlink === true ? "selected" : ""}>true</option>
                  <option value="false" ${p.sudoku_pure_downlink === false ? "selected" : ""}>false</option>
                </select>
              </label>
            </div>
            <div class="field-row-3">
              <label class="field">
                <span>HTTPMask 模式</span>
                <select name="sudoku_httpmask_mode">
                  ${["legacy", "stream", "poll", "auto", "ws"]
                    .map((v) => `<option value="${v}" ${(p.sudoku_httpmask_mode || "legacy") === v ? "selected" : ""}>${v}</option>`)
                    .join("")}
                </select>
              </label>
              <label class="field"><span>HTTPMask Path Root（可选）</span><input type="text" name="sudoku_httpmask_path_root" value="${esc(p.sudoku_httpmask_path_root || "")}" placeholder="mask"></label>
              <label class="field"><span>HTTPMask Host（订阅可选）</span><input type="text" name="sudoku_httpmask_host" value="${esc(p.sudoku_httpmask_host || "")}" placeholder="cdn.example.com"></label>
            </div>
            <div class="field-row-3">
              <label class="check-line"><input type="checkbox" name="sudoku_httpmask_disable" ${p.sudoku_httpmask_disable ? "checked" : ""}><span>禁用 HTTPMask</span></label>
              <label class="check-line"><input type="checkbox" name="sudoku_httpmask_tls" ${p.sudoku_httpmask_tls ? "checked" : ""}><span>订阅拨号 HTTPMask TLS</span></label>
              <label class="field">
                <span>订阅多路复用 Multiplex</span>
                <select name="sudoku_multiplex">
                  ${["off", "auto", "on"]
                    .map((v) => `<option value="${v}" ${(p.sudoku_multiplex || "off") === v ? "selected" : ""}>${v}</option>`)
                    .join("")}
                </select>
              </label>
            </div>
          </div>

          <details class="details-box" data-cap="fallbacks">
            <summary>Fallbacks 回落配置 JSON（${esc(fallbackProtoLabels || "支持回落的协议")} 伪装站点回落）</summary>
            <div style="margin-top:10px;">
              <textarea name="fallbacks" rows="4" placeholder='[{"dest":"127.0.0.1:8088"}]'>${esc(p.fallbacks && p.fallbacks.length ? JSON.stringify(p.fallbacks, null, 2) : "")}</textarea>
            </div>
          </details>
        </form>
      `,
      footHtml: `
        <button type="button" class="btn btn-ghost" data-modal-cancel>取消</button>
        <button type="submit" form="inbound-form" class="btn btn-primary" id="ib-save-btn">${isEdit ? "保存入站" : "创建入站"}</button>
      `,
      onMount: (body) => {
        const form = $("#inbound-form", body);
        const protoSel = $("#ib-proto-select", body);

        let prevProto = protoSel.value;

        const applyCreateDefaults = (fromProto, toProto) => {
          if (isEdit) return;
          const prevSpec = getProtoSpec(fromProto);
          const nextSpec = getProtoSpec(toProto);
          if (!nextSpec) return;

          const tagEl = form.elements.tag;
          if (tagEl) {
            const curTag = tagEl.value.trim();
            if (!curTag || curTag === (prevSpec?.default_tag || "")) {
              tagEl.value = nextSpec.default_tag || "";
            }
            tagEl.placeholder = nextSpec.default_tag || "例如 reality-443";
          }

          const portEl = form.elements.listen_port;
          if (portEl && nextSpec.default_port) {
            const curPort = portEl.value.trim();
            if (!curPort || Number(curPort) === Number(prevSpec?.default_port)) {
              portEl.value = String(nextSpec.default_port);
            }
          }

          const sniEl = form.elements.sni;
          if (sniEl) {
            const curSni = sniEl.value.trim();
            const prevDefaultSni = prevSpec?.default_sni || "";
            if (!curSni || curSni === prevDefaultSni) {
              sniEl.value = nextSpec.tls_mode !== "none" ? nextSpec.default_sni || "" : "";
            }
          }
        };

        const syncSections = (proto = protoSel.value) => {
          const spec = getProtoSpec(proto);
          $$(".proto-sec", body).forEach((sec) => {
            const allowed = (sec.dataset.protos || "")
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean);
            sec.classList.toggle("hidden", !allowed.includes(proto));
          });
          $$("[data-cap]", body).forEach((el) => {
            el.classList.toggle("hidden", !protoSupports(proto, el.dataset.cap));
          });
          const hintEl = $("#ib-proto-hint", body);
          if (hintEl) {
            hintEl.textContent = spec?.extra_hint
              ? `${spec.extra_hint}；点击右侧按钮一键生成加密密钥对`
              : "根据所选协议动态展示参数；点击右侧按钮一键生成加密密钥对";
          }
          const tlsHintEl = $("#ib-tls-mode-hint", body);
          if (tlsHintEl) {
            if (spec?.tls_mode === "required") tlsHintEl.textContent = "（此协议证书必填）";
            else if (spec?.tls_mode === "optional") tlsHintEl.textContent = "（此协议证书可选）";
            else tlsHintEl.textContent = "";
          }
          const tagEl = form.elements.tag;
          if (tagEl && spec?.default_tag) {
            tagEl.placeholder = spec.default_tag;
          }
        };
        protoSel.addEventListener("change", () => {
          const nextProto = protoSel.value;
          applyCreateDefaults(prevProto, nextProto);
          prevProto = nextProto;
          syncSections(nextProto);
        });
        syncSections();

        const hmDisableEl = form.elements.sudoku_httpmask_disable;
        const syncSudokuHttpmask = () => {
          const disabled = Boolean(hmDisableEl?.checked);
          ["sudoku_httpmask_mode", "sudoku_httpmask_path_root", "sudoku_httpmask_host", "sudoku_httpmask_tls"].forEach((name) => {
            const el = form.elements[name];
            if (!el) return;
            el.disabled = disabled;
            const wrapper = el.closest(".field, .check-line");
            if (wrapper) wrapper.style.opacity = disabled ? "0.45" : "";
          });
        };
        if (hmDisableEl) hmDisableEl.addEventListener("change", syncSudokuHttpmask);
        syncSudokuHttpmask();

        $("#ib-keygen-btn", body).addEventListener("click", async () => {
          const btn = $("#ib-keygen-btn", body);
          btn.disabled = true;
          try {
            const keys = await apiFetch("/inbounds/keygen", { method: "POST" });
            const proto = protoSel.value;
            const setVal = (name, val) => {
              const el = form.elements[name];
              if (el && val !== undefined && val !== null) el.value = String(val);
            };
            if (proto === "vless_reality") {
              setVal("reality_private_key", keys.reality_private_key);
              setVal("reality_public_key", keys.reality_public_key);
              setVal("reality_short_id", keys.reality_short_id);
              setVal("vless_decryption", keys.vless_decryption);
              setVal("vless_encryption", keys.vless_encryption);
              if (keys.reality_mldsa65_seed) {
                setVal("reality_mldsa65_seed", keys.reality_mldsa65_seed);
                setVal("reality_mldsa65_verify", keys.reality_mldsa65_verify);
              }
            } else if (proto === "wireguard") {
              setVal("wg_private_key", keys.wg_private_key);
              setVal("wg_public_key", keys.wg_public_key);
              if (keys.amnezia_wg) setVal("wg_amnezia", JSON.stringify(keys.amnezia_wg));
            } else if (proto === "shadowsocks") {
              const m = (form.elements.ss_method.value || "").toLowerCase();
              setVal("ss_server_password", m.includes("256") || m.includes("chacha20") ? keys.ss2022_psk_32 : keys.ss2022_psk_16);
            } else if (proto === "nw3") {
              setVal("nw3_key", keys.nw3_key);
            } else if (proto === "snell") {
              setVal("snell_psk", keys.snell_psk);
            } else if (proto === "sudoku") {
              setVal("sudoku_key", keys.sudoku_key);
            } else if (proto === "hysteria2") {
              setVal("obfs_password", keys.password);
              setVal("ech_public_name", keys.ech_public_name);
              setVal("ech_config", keys.ech_config);
              setVal("ech_private_key", keys.ech_private_key);
            } else if (protoSupports(proto, "ech")) {
              if (proto === "vless_tls") {
                setVal("vless_decryption", keys.vless_decryption);
                setVal("vless_encryption", keys.vless_encryption);
              }
              setVal("ech_public_name", keys.ech_public_name);
              setVal("ech_config", keys.ech_config);
              setVal("ech_private_key", keys.ech_private_key);
            } else {
              toast("当前协议无需预生成服务端密钥", "info");
              return;
            }
            toast("已自动生成并填入协议密钥", "ok");
          } catch (err) {
            toast(err.message || "密钥生成失败", "err");
          } finally {
            btn.disabled = false;
          }
        });

        form.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const btn = $("#ib-save-btn");
          btn.disabled = true;
          try {
            const fd = new FormData(form);
            const proto = String(fd.get("protocol"));
            const protoChanged = isEdit && ib.protocol !== proto;
            const allowTls = protoSupports(proto, "tls");
            const allowEch = protoSupports(proto, "ech");
            const allowKtls = protoSupports(proto, "ktls");
            const allowTransport = protoSupports(proto, "transport");
            const allowFallbacks = protoSupports(proto, "fallbacks");
            const allowProxyProtocol = protoSupports(proto, "proxy_protocol");
            const ECH_KEYS = ["ech_public_name", "ech_rotate_days", "ech_config", "ech_private_key", "ech_previous_config", "ech_previous_private_key", "ech_rotated_at_ms"];
            const KTLS_KEYS = ["tls_kernel_tx", "tls_kernel_rx"];
            const TRANSPORT_KEYS = [
              "transport_type", "vless_flow", "vless_decryption", "vless_encryption",
              "xudp", "packetaddr", "allow_insecure_transport",
              "ws_path", "ws_host", "grpc_path", "grpc_multi_path",
              "xhttp_path", "xhttp_host", "xhttp_mode", "xhttp_h3",
              "xhttp_x_padding_bytes", "xhttp_no_sse_header",
              "xhttp_sc_max_each_post_bytes", "xhttp_sc_max_buffered_posts",
              "xhttp_sc_stream_up_server_secs",
              "httpupgrade_path", "httpupgrade_host",
              "kcp_mtu", "kcp_tti", "kcp_seed", "kcp_header",
              "http_path", "http_hosts",
            ];
            const TLS_COMMON_KEYS = ["tls_cert_path", "tls_key_path", "sni", "allow_insecure"];

            // 切换协议时以干净对象重建，仅保留对新协议仍有意义的通用字段，避免旧协议脏键残留
            let params;
            if (protoChanged) {
              params = {};
              const keepKeys = [];
              if (allowProxyProtocol) keepKeys.push("proxy_protocol_trusted");
              if (allowFallbacks) keepKeys.push("fallbacks");
              if (allowTls) keepKeys.push(...TLS_COMMON_KEYS);
              for (const k of keepKeys) {
                if (p && p[k] !== undefined) params[k] = JSON.parse(JSON.stringify(p[k]));
              }
            } else {
              params = JSON.parse(JSON.stringify(p || {}));
            }
            if (!allowEch) ECH_KEYS.forEach((k) => delete params[k]);
            if (!allowKtls) KTLS_KEYS.forEach((k) => delete params[k]);
            if (!allowTransport) TRANSPORT_KEYS.forEach((k) => delete params[k]);
            if (!allowTls) TLS_COMMON_KEYS.forEach((k) => delete params[k]);
            if (!allowFallbacks) delete params.fallbacks;
            if (!allowProxyProtocol) delete params.proxy_protocol_trusted;

            const strOpt = (key) => {
              const v = String(fd.get(key) || "").trim();
              return v ? v : undefined;
            };
            const numOpt = (key) => {
              const v = String(fd.get(key) || "").trim();
              if (v === "") return undefined;
              const n = Number(v);
              return Number.isFinite(n) ? n : undefined;
            };
            const setOrDel = (k, val) => {
              if (val === undefined || val === null || val === "") delete params[k];
              else params[k] = val;
            };

            // Fallbacks JSON
            if (allowFallbacks) {
              const fbRaw = String(fd.get("fallbacks") || "").trim();
              if (fbRaw) {
                try {
                  params.fallbacks = JSON.parse(fbRaw);
                } catch (e) {
                  throw new Error(`Fallbacks JSON 格式错误: ${e.message}`);
                }
              } else {
                delete params.fallbacks;
              }
            }

            if (proto === "vless_reality") {
              setOrDel("reality_target", strOpt("reality_target"));
              setOrDel("reality_target_port", numOpt("reality_target_port"));
              setOrDel("reality_server_name", strOpt("reality_server_name"));
              setOrDel("reality_short_id", strOpt("reality_short_id"));
              setOrDel("reality_private_key", strOpt("reality_private_key"));
              setOrDel("reality_public_key", strOpt("reality_public_key"));
              setOrDel("reality_mldsa65_seed", strOpt("reality_mldsa65_seed"));
              setOrDel("reality_mldsa65_verify", strOpt("reality_mldsa65_verify"));
            }

            if (allowTls) {
              setOrDel("tls_cert_path", strOpt("tls_cert_path"));
              setOrDel("tls_key_path", strOpt("tls_key_path"));
              setOrDel("sni", strOpt("sni"));
              params.allow_insecure = fd.get("allow_insecure") === "on";
              if (allowKtls) {
                params.tls_kernel_tx = fd.get("tls_kernel_tx") === "on";
                params.tls_kernel_rx = fd.get("tls_kernel_rx") === "on";
              } else {
                delete params.tls_kernel_tx;
                delete params.tls_kernel_rx;
              }
              if (allowEch) {
                const echPub = strOpt("ech_public_name");
                const echCfg = strOpt("ech_config");
                const echPriv = strOpt("ech_private_key");
                setOrDel("ech_public_name", echPub);
                setOrDel("ech_rotate_days", numOpt("ech_rotate_days"));
                setOrDel("ech_config", echCfg);
                setOrDel("ech_private_key", echPriv);
                if (!echPub && !echCfg && !echPriv) {
                  delete params.ech_previous_config;
                  delete params.ech_previous_private_key;
                  delete params.ech_rotated_at_ms;
                }
              }
            }

            if (allowTransport) {
              const tt = strOpt("transport_type");
              setOrDel("transport_type", tt);
              setOrDel("vless_flow", strOpt("vless_flow"));
              setOrDel("vless_decryption", strOpt("vless_decryption"));
              setOrDel("vless_encryption", strOpt("vless_encryption"));
              setOrDel("grpc_path", strOpt("grpc_path"));
              const tPath = strOpt("transport_path");
              const tHost = strOpt("transport_host");
              const clearXhttpExtra = () => {
                delete params.xhttp_mode;
                delete params.xhttp_path;
                delete params.xhttp_host;
                delete params.xhttp_h3;
                delete params.xhttp_x_padding_bytes;
                delete params.xhttp_no_sse_header;
                delete params.xhttp_sc_max_each_post_bytes;
                delete params.xhttp_sc_max_buffered_posts;
                delete params.xhttp_sc_stream_up_server_secs;
              };
              if (tt === "xhttp") {
                setOrDel("xhttp_mode", strOpt("xhttp_mode"));
                setOrDel("xhttp_path", tPath);
                setOrDel("xhttp_host", tHost);
                if (proto !== "vless_reality" && fd.get("xhttp_h3") === "on") params.xhttp_h3 = true;
                else delete params.xhttp_h3;
                setOrDel("xhttp_x_padding_bytes", strOpt("xhttp_x_padding_bytes"));
                if (fd.get("xhttp_no_sse_header") === "on") params.xhttp_no_sse_header = true;
                else delete params.xhttp_no_sse_header;
                setOrDel("xhttp_sc_max_each_post_bytes", numOpt("xhttp_sc_max_each_post_bytes"));
                setOrDel("xhttp_sc_max_buffered_posts", numOpt("xhttp_sc_max_buffered_posts"));
                setOrDel("xhttp_sc_stream_up_server_secs", strOpt("xhttp_sc_stream_up_server_secs"));
                delete params.ws_path;
                delete params.ws_host;
                delete params.httpupgrade_path;
                delete params.httpupgrade_host;
                delete params.http_path;
              } else if (tt === "httpupgrade") {
                setOrDel("httpupgrade_path", tPath);
                setOrDel("httpupgrade_host", tHost);
                delete params.ws_path;
                delete params.ws_host;
                clearXhttpExtra();
                delete params.http_path;
              } else if (tt === "http") {
                setOrDel("http_path", tPath);
                if (tHost) params.http_hosts = tHost.split(",").map((s) => s.trim()).filter(Boolean);
                else delete params.http_hosts;
                delete params.ws_path;
                delete params.ws_host;
                clearXhttpExtra();
                delete params.httpupgrade_path;
                delete params.httpupgrade_host;
              } else if (tt === "ws" || (!tt && proto === "vmess_ws")) {
                setOrDel("ws_path", tPath);
                setOrDel("ws_host", tHost);
                clearXhttpExtra();
                delete params.httpupgrade_path;
                delete params.httpupgrade_host;
                delete params.http_path;
              } else {
                clearXhttpExtra();
              }
            }

            if (proto === "hysteria2") {
              setOrDel("obfs_type", strOpt("obfs_type"));
              setOrDel("obfs_password", strOpt("obfs_password"));
              setOrDel("bbr_profile", strOpt("bbr_profile"));
              setOrDel("up_mbps", numOpt("up_mbps"));
              setOrDel("down_mbps", numOpt("down_mbps"));
              setOrDel("hy2_ports", strOpt("hy2_ports"));
              setOrDel("hy2_hop_interval", numOpt("hy2_hop_interval"));
              const masq = String(fd.get("masquerade") || "").trim();
              if (masq) {
                try {
                  params.masquerade = JSON.parse(masq);
                } catch (e) {
                  throw new Error(`Masquerade JSON 错误: ${e.message}`);
                }
              } else {
                delete params.masquerade;
              }
            } else if (proto === "tuic") {
              setOrDel("congestion_control", strOpt("congestion_control"));
              setOrDel("bbr_profile", strOpt("tuic_bbr_profile"));
              const alpn = String(fd.get("tuic_alpn") || "")
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean);
              if (alpn.length) params.tuic_alpn = alpn;
              else delete params.tuic_alpn;
            } else if (proto === "anytls") {
              setOrDel("anytls_padding_scheme", strOpt("anytls_padding_scheme"));
              setOrDel("anytls_idle_session_timeout_ms", numOpt("anytls_idle_session_timeout_ms"));
            } else if (proto === "shadowsocks") {
              setOrDel("ss_method", strOpt("ss_method"));
              setOrDel("ss_server_password", strOpt("ss_server_password"));
            } else if (proto === "wireguard") {
              setOrDel("wg_private_key", strOpt("wg_private_key"));
              setOrDel("wg_public_key", strOpt("wg_public_key"));
              setOrDel("wg_subnet", strOpt("wg_subnet"));
              setOrDel("wg_mtu", numOpt("wg_mtu"));
              const awg = String(fd.get("wg_amnezia") || "").trim();
              if (awg) {
                try {
                  params.wg_amnezia = JSON.parse(awg);
                } catch (e) {
                  throw new Error(`AmneziaWG JSON 错误: ${e.message}`);
                }
              } else {
                delete params.wg_amnezia;
              }
            } else if (proto === "nw3") {
              setOrDel("nw3_key", strOpt("nw3_key"));
              setOrDel("nw3_grade", strOpt("nw3_grade"));
              setOrDel("nw3_cipher", strOpt("nw3_cipher"));
              setOrDel("nw3_out", strOpt("nw3_out"));
              setOrDel("nw3_dial", strOpt("nw3_dial"));
            } else if (proto === "snell") {
              const ver = numOpt("snell_version") ?? 6;
              setOrDel("snell_version", ver);
              setOrDel("snell_psk", strOpt("snell_psk"));
              if (ver >= 6) {
                setOrDel("snell_mode", strOpt("snell_mode"));
                delete params.snell_obfs_mode;
              } else {
                delete params.snell_mode;
                setOrDel("snell_obfs_mode", strOpt("snell_obfs_mode"));
              }
            } else if (proto === "naive") {
              params.naive_h3 = fd.get("naive_h3") === "on";
              params.naive_h1_padding = fd.get("naive_h1_padding") === "on";
            } else if (proto === "shadowtls") {
              setOrDel("shadowtls_handshake_server", strOpt("shadowtls_handshake_server"));
              setOrDel("shadowtls_handshake_port", numOpt("shadowtls_handshake_port"));
              setOrDel("shadowtls_detour", strOpt("shadowtls_detour"));
            } else if (proto === "dokodemo_door") {
              setOrDel("dokodemo_address", strOpt("dokodemo_address"));
              setOrDel("dokodemo_port", numOpt("dokodemo_port"));
              setOrDel("dokodemo_network", strOpt("dokodemo_network"));
            } else if (proto === "trusttunnel") {
              const ttIdle = numOpt("tt_udp_idle_timeout_secs");
              if (ttIdle !== undefined && ttIdle <= 0) {
                throw new Error("TrustTunnel UDP 空闲超时必须大于 0 秒");
              }
              params.tt_h3 = fd.get("tt_h3") === "on";
              setOrDel("tt_udp_idle_timeout_secs", ttIdle);
            } else if (proto === "sudoku") {
              const padMin = numOpt("sudoku_padding_min");
              const padMax = numOpt("sudoku_padding_max");
              const effMin = padMin ?? 10;
              const effMax = padMax ?? 30;
              if (effMin < 0 || effMin > 100 || effMax < 0 || effMax > 100 || effMin > effMax) {
                throw new Error(`Sudoku Padding 必须满足 0 <= min <= max <= 100（当前生效 ${effMin}..=${effMax}）`);
              }
              const customTable = strOpt("sudoku_custom_table");
              if (customTable) {
                const cleaned = customTable.replace(/\s+/g, "").toLowerCase();
                if (cleaned.length !== 8 || /[^xpv]/.test(cleaned)) {
                  throw new Error("Sudoku custom_table 必须是恰好 8 个字符且仅含 x/p/v");
                }
                const cntX = (cleaned.match(/x/g) || []).length;
                const cntP = (cleaned.match(/p/g) || []).length;
                const cntV = (cleaned.match(/v/g) || []).length;
                if (cntX !== 2 || cntP !== 2 || cntV !== 4) {
                  throw new Error("Sudoku custom_table 必须恰好包含 2 个 x、2 个 p 和 4 个 v");
                }
              }
              const hmDisable = fd.get("sudoku_httpmask_disable") === "on";
              const pathRoot = strOpt("sudoku_httpmask_path_root");
              if (!hmDisable && pathRoot) {
                const trimmed = pathRoot.replace(/^\/+|\/+$/g, "");
                if (trimmed && !/^[A-Za-z0-9_-]+$/.test(trimmed)) {
                  throw new Error("Sudoku HTTPMask Path Root 必须是仅含 [A-Za-z0-9_-] 的单段路径（不能包含 /）");
                }
              }
              setOrDel("sudoku_key", strOpt("sudoku_key"));
              setOrDel("sudoku_client_key", strOpt("sudoku_client_key"));
              setOrDel("sudoku_aead", strOpt("sudoku_aead"));
              setOrDel("sudoku_table_type", strOpt("sudoku_table_type"));
              setOrDel("sudoku_custom_table", customTable);
              setOrDel("sudoku_padding_min", padMin);
              setOrDel("sudoku_padding_max", padMax);
              const pureRaw = strOpt("sudoku_pure_downlink");
              if (pureRaw === "true") params.sudoku_pure_downlink = true;
              else if (pureRaw === "false") params.sudoku_pure_downlink = false;
              else delete params.sudoku_pure_downlink;
              params.sudoku_httpmask_disable = hmDisable;
              if (!hmDisable) {
                setOrDel("sudoku_httpmask_mode", strOpt("sudoku_httpmask_mode"));
                setOrDel("sudoku_httpmask_path_root", pathRoot);
                params.sudoku_httpmask_tls = fd.get("sudoku_httpmask_tls") === "on";
                setOrDel("sudoku_httpmask_host", strOpt("sudoku_httpmask_host"));
              } else if (protoChanged) {
                delete params.sudoku_httpmask_mode;
                delete params.sudoku_httpmask_path_root;
                params.sudoku_httpmask_tls = false;
                delete params.sudoku_httpmask_host;
              }
              const mux = strOpt("sudoku_multiplex");
              if (mux && mux !== "off") params.sudoku_multiplex = mux;
              else delete params.sudoku_multiplex;
            }

            const payload = {
              node_id: Number(fd.get("node_id")),
              tag: String(fd.get("tag") || "").trim(),
              protocol: proto,
              listen_ip: String(fd.get("listen_ip") || "0.0.0.0").trim() || "0.0.0.0",
              listen_port: Number(fd.get("listen_port")),
              public_port: numOpt("public_port") ?? null,
              enabled: fd.get("enabled") === "on",
              params,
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

  function openRotateEchModal(ib) {
    openModal({
      title: `平滑轮换 ECH 密钥 · ${ib.tag}`,
      bodyHtml: `
        <form id="ech-rotate-form" class="stack-md">
          <p class="muted" style="margin:0;">系统将签发新的 ECHConfigList 并将上一代密钥自动保留为平滑过渡密钥，确保旧客户端在重新拉取订阅前不会断流。</p>
          <label class="field">
            <span>外层公开域名（留空沿用当前设置）</span>
            <input type="text" name="public_name" value="${esc(ib.params?.ech_public_name || "")}" placeholder="例如 cloudflare-ech.com">
          </label>
        </form>
      `,
      footHtml: `
        <button type="button" class="btn btn-ghost" data-modal-cancel>取消</button>
        <button type="submit" form="ech-rotate-form" class="btn btn-primary" id="ech-rot-btn">立即轮换</button>
      `,
      onMount: (body) => {
        $("#ech-rotate-form", body).addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const btn = $("#ech-rot-btn");
          btn.disabled = true;
          try {
            const pub = String(new FormData(ev.target).get("public_name") || "").trim();
            await apiFetch(`/inbounds/${ib.id}/rotate-ech`, {
              method: "POST",
              body: { public_name: pub || null },
            });
            toast(`入站 ${ib.tag} ECH 密钥已平滑轮换`, "ok");
            closeModal();
            await refreshActiveTab(true);
          } catch (err) {
            toast(err.message || "轮换 ECH 失败", "err");
            btn.disabled = false;
          }
        });
      },
    });
  }

  // ============================================================================
  // Tab 4: Users & Subscriptions
  // ============================================================================

  function renderUsers() {
    const ov = state.overview;
    const nowMs = ov.now_ms || Date.now();
    const allUsers = ov.users || [];
    const q = state.userSearch.trim().toLowerCase();

    const filtered = allUsers.filter((u) => {
      const st = userEffectiveStatus(u, nowMs);
      if (state.userStatusFilter !== "all" && st !== state.userStatusFilter) return false;
      if (q && !u.username.toLowerCase().includes(q) && !(u.note || "").toLowerCase().includes(q)) return false;
      return true;
    });

    const allChecked = filtered.length > 0 && filtered.every((u) => state.selectedUserIds.has(u.id));
    const selCount = state.selectedUserIds.size;

    return `
      <div class="toolbar">
        <div class="toolbar-group">
          <input id="user-search-input" type="search" value="${esc(state.userSearch)}" placeholder="搜索用户名 / 备注…" style="width:210px;">
          <div class="pill-tabs">
            ${[
              ["all", "全部"],
              ["active", "正常"],
              ["disabled", "已禁用"],
              ["expired", "已到期"],
              ["over_quota", "已超额"],
            ]
              .map(
                ([k, lbl]) =>
                  `<button type="button" class="pill-tab ${state.userStatusFilter === k ? "active" : ""}" data-action="user-filter" data-status="${k}">${lbl}</button>`
              )
              .join("")}
          </div>
        </div>
        <div class="toolbar-group">
          <button type="button" class="btn btn-primary" data-action="user-create">+ 新建用户</button>
        </div>
      </div>

      ${
        selCount > 0
          ? `
        <div class="batch-bar">
          <span>已选中 <strong>${selCount}</strong> 位用户</span>
          <div class="row-actions">
            <button type="button" class="btn btn-ok btn-xs" data-action="batch-users" data-batch="enable">启用</button>
            <button type="button" class="btn btn-secondary btn-xs" data-action="batch-users" data-batch="disable">禁用</button>
            <button type="button" class="btn btn-secondary btn-xs" data-action="batch-users" data-batch="renew">续期</button>
            <button type="button" class="btn btn-secondary btn-xs" data-action="batch-users" data-batch="reset_traffic">重置流量</button>
            <button type="button" class="btn btn-secondary btn-xs" data-action="batch-users" data-batch="kick">踢下线</button>
            <button type="button" class="btn btn-danger btn-xs" data-action="batch-users" data-batch="delete">删除</button>
            <button type="button" class="btn btn-ghost btn-xs" data-action="batch-clear">取消</button>
          </div>
        </div>
      `
          : ""
      }

      <div class="card">
        <div class="card-body card-body-flush table-wrap">
          ${
            filtered.length === 0
              ? '<div class="empty-state">未找到匹配的用户</div>'
              : `<table>
                  <thead>
                    <tr>
                      <th style="width:36px;"><input type="checkbox" id="user-select-all" ${allChecked ? "checked" : ""}></th>
                      <th>用户 / 分组</th>
                      <th>状态</th>
                      <th>流量配额</th>
                      <th>有效期 / 重置</th>
                      <th>订阅审计</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${filtered
                      .map((u) => {
                        const st = userEffectiveStatus(u, nowMs);
                        const used = (u.used_uplink || 0) + (u.used_downlink || 0);
                        const quota = u.quota_bytes || 0;
                        const pct = quota > 0 ? Math.min(100, (used / quota) * 100) : 0;
                        const fillCls = pct >= 95 ? "err" : pct >= 80 ? "warn" : "";
                        let expHtml = '<span class="muted">永不过期</span>';
                        if (u.expires_at_ms && u.expires_at_ms > 0) {
                          const days = Math.ceil((u.expires_at_ms - nowMs) / 86400000);
                          expHtml = `
                            <div class="mono">${esc(formatDateInput(u.expires_at_ms))}</div>
                            <div style="font-size:11.5px;color:${days <= 0 ? "var(--err)" : days <= 7 ? "var(--warn)" : "var(--muted)"};">
                              ${days <= 0 ? `已过期 ${Math.abs(days)} 天` : `剩余 ${days} 天`}
                            </div>
                          `;
                        }
                        return `
                        <tr>
                          <td><input type="checkbox" class="user-row-chk" data-id="${u.id}" ${state.selectedUserIds.has(u.id) ? "checked" : ""}></td>
                          <td>
                            <strong>${esc(u.username)}</strong>
                            ${u.note ? `<div class="muted" style="font-size:12px;">${esc(u.note)}</div>` : ""}
                            <div style="margin-top:3px;">
                              ${
                                u.allowed_groups && u.allowed_groups.length
                                  ? u.allowed_groups.map((g) => `<span class="badge badge-muted">${esc(g)}</span>`).join(" ")
                                  : '<span class="badge badge-muted">全部分组</span>'
                              }
                            </div>
                          </td>
                          <td>${statusBadgeHtml(st)}</td>
                          <td>
                            <div class="progress-wrap">
                              <div class="mono" style="font-size:12px;">
                                <strong>${esc(formatBytes(used))}</strong>
                                <span class="muted"> / ${quota > 0 ? esc(formatBytes(quota)) : "不限"}</span>
                              </div>
                              ${
                                quota > 0
                                  ? `<div class="progress-bar"><div class="progress-fill ${fillCls}" style="width:${pct.toFixed(1)}%"></div></div>`
                                  : ""
                              }
                              <div class="muted mono" style="font-size:11px;">↑ ${esc(formatBytes(u.used_uplink))} · ↓ ${esc(formatBytes(u.used_downlink))}</div>
                            </div>
                          </td>
                          <td>
                            ${expHtml}
                            ${u.reset_day ? `<div class="muted" style="font-size:11.5px;">每月 ${u.reset_day} 日重置</div>` : ""}
                          </td>
                          <td>
                            <div>拉取 <strong>${u.sub_pull_count || 0}</strong> 次</div>
                            <div class="muted mono" style="font-size:11.5px;">${u.last_sub_pull_ms ? esc(formatShortTime(u.last_sub_pull_ms)) : "尚未拉取"}</div>
                          </td>
                          <td>
                            <div class="row-actions">
                              <button type="button" class="btn btn-primary btn-xs" data-action="user-sub" data-id="${u.id}">订阅/QR</button>
                              <button type="button" class="btn btn-secondary btn-xs" data-action="user-renew" data-id="${u.id}">续期</button>
                              <button type="button" class="btn btn-ghost btn-xs" data-action="user-edit" data-id="${u.id}">编辑</button>
                              <button type="button" class="btn btn-ghost btn-xs" data-action="user-reset-traffic" data-id="${u.id}">清流量</button>
                              <button type="button" class="btn btn-ghost btn-xs" data-action="user-reset-token" data-id="${u.id}">换Token</button>
                              <button type="button" class="btn btn-ghost btn-xs" data-action="user-kick" data-id="${u.id}">踢下线</button>
                              <button type="button" class="btn btn-danger btn-xs" data-action="user-delete" data-id="${u.id}">删除</button>
                            </div>
                          </td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>`
          }
        </div>
      </div>
    `;
  }

  function openUserModal(existing = null) {
    const isEdit = Boolean(existing);
    const u = existing || {
      username: "",
      note: "",
      enabled: true,
      allowed_groups: [],
      quota_bytes: 0,
      expires_at_ms: null,
      reset_day: null,
    };

    // Represent quota cleanly in MiB / GiB / TiB
    let quotaVal = 0;
    let quotaUnit = "GB";
    if (u.quota_bytes > 0) {
      const tb = u.quota_bytes / 1099511627776;
      if (tb >= 1 && Math.abs(tb * 10 - Math.round(tb * 10)) < 0.01) {
        quotaVal = Number(tb.toFixed(2));
        quotaUnit = "TB";
      } else if (u.quota_bytes < 1073741824) {
        quotaVal = Number((u.quota_bytes / 1048576).toFixed(2));
        quotaUnit = "MB";
      } else {
        quotaVal = Number((u.quota_bytes / 1073741824).toFixed(2));
        quotaUnit = "GB";
      }
    }

    openModal({
      title: isEdit ? `编辑用户 · ${u.username}` : "新建用户",
      bodyHtml: `
        <form id="user-form" class="stack-md">
          <div class="field-row">
            <label class="field">
              <span>用户名 *</span>
              <input type="text" name="username" value="${esc(u.username)}" ${isEdit ? "readonly" : "required"} placeholder="字母/数字/_ - . @">
            </label>
            <label class="field">
              <span>备注</span>
              <input type="text" name="note" value="${esc(u.note || "")}" placeholder="设备 / 套餐说明">
            </label>
          </div>

          <div class="field-row">
            <label class="field">
              <span>月度流量配额（0 表示无限）</span>
              <div class="input-group">
                <input type="number" name="quota_val" step="any" min="0" value="${quotaVal}">
                <select name="quota_unit" style="width:92px;">
                  <option value="GB" ${quotaUnit === "GB" ? "selected" : ""}>GiB</option>
                  <option value="TB" ${quotaUnit === "TB" ? "selected" : ""}>TiB</option>
                  <option value="MB" ${quotaUnit === "MB" ? "selected" : ""}>MiB</option>
                </select>
              </div>
            </label>
            <label class="field">
              <span>每月自动重置日 (1-28，留空关闭)</span>
              <input type="number" name="reset_day" min="1" max="28" value="${u.reset_day ?? ""}" placeholder="例如 22">
            </label>
          </div>

          <div class="field-row">
            <label class="field">
              <span>到期日期（UTC，留空永不过期）</span>
              <input type="date" name="expires_date" id="user-exp-date" value="${esc(formatDateInput(u.expires_at_ms))}">
            </label>
            <label class="field">
              <span>允许访问节点分组（逗号分隔，留空全部）</span>
              <input type="text" name="allowed_groups" value="${esc((u.allowed_groups || []).join(", "))}" placeholder="例如 US, JP">
            </label>
          </div>

          <div class="row-actions">
            <span class="muted" style="font-size:12px;">快速设置到期：</span>
            <button type="button" class="btn btn-ghost btn-xs" data-exp-preset="30">+30天</button>
            <button type="button" class="btn btn-ghost btn-xs" data-exp-preset="90">+90天</button>
            <button type="button" class="btn btn-ghost btn-xs" data-exp-preset="365">+1年</button>
            <button type="button" class="btn btn-ghost btn-xs" data-exp-preset="0">永不过期</button>
          </div>

          <label class="check-line">
            <input type="checkbox" name="enabled" ${u.enabled ? "checked" : ""}>
            <span>启用此用户账号</span>
          </label>
        </form>
      `,
      footHtml: `
        <button type="button" class="btn btn-ghost" data-modal-cancel>取消</button>
        <button type="submit" form="user-form" class="btn btn-primary" id="user-save-btn">${isEdit ? "保存修改" : "创建用户"}</button>
      `,
      onMount: (body) => {
        const expInput = $("#user-exp-date", body);
        $$("[data-exp-preset]", body).forEach((b) => {
          b.addEventListener("click", () => {
            const days = Number(b.dataset.expPreset);
            expInput.value = days === 0 ? "" : formatDateInput(Date.now() + days * 86400000);
          });
        });

        $("#user-form", body).addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const btn = $("#user-save-btn");
          btn.disabled = true;
          try {
            const fd = new FormData(ev.target);
            const qv = Number(fd.get("quota_val")) || 0;
            const unit = String(fd.get("quota_unit") || "GB");
            const mult = unit === "TB" ? 1099511627776 : unit === "MB" ? 1048576 : 1073741824;
            const quotaBytes = Math.max(0, Math.round(qv * mult));
            const groups = String(fd.get("allowed_groups") || "")
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean);
            const expMs = parseDateEndMs(fd.get("expires_date"));
            const rdRaw = String(fd.get("reset_day") || "").trim();
            const resetDay = rdRaw ? Number(rdRaw) : null;

            if (isEdit) {
              await apiFetch(`/users/${u.id}`, {
                method: "PUT",
                body: {
                  note: String(fd.get("note") || "").trim(),
                  enabled: fd.get("enabled") === "on",
                  allowed_groups: groups,
                  quota_bytes: quotaBytes,
                  expires_at_ms: expMs,
                  reset_day: resetDay,
                },
              });
              toast(`用户 ${u.username} 已更新`, "ok");
            } else {
              await apiFetch("/users", {
                method: "POST",
                body: {
                  username: String(fd.get("username") || "").trim(),
                  note: String(fd.get("note") || "").trim(),
                  enabled: fd.get("enabled") === "on",
                  allowed_groups: groups,
                  quota_bytes: quotaBytes,
                  expires_at_ms: expMs,
                  reset_day: resetDay,
                },
              });
              toast("用户创建成功", "ok");
            }
            closeModal();
            await refreshActiveTab(true);
          } catch (err) {
            toast(err.message || "保存用户失败", "err");
            btn.disabled = false;
          }
        });
      },
    });
  }

  function openRenewModal(userOrIds) {
    const isBatch = Array.isArray(userOrIds);
    const title = isBatch ? `批量续期 (${userOrIds.length} 人)` : `用户续期 · ${userOrIds.username}`;

    openModal({
      title,
      bodyHtml: `
        <form id="renew-form" class="stack-md">
          <div class="row-actions">
            ${[
              [7, "+7 天"],
              [30, "+30 天"],
              [90, "+90 天"],
              [365, "+365 天"],
              [0, "设为永不过期"],
            ]
              .map(([d, lbl]) => `<button type="button" class="btn btn-secondary btn-xs" data-renew-preset="${d}">${lbl}</button>`)
              .join("")}
          </div>
          <label class="field">
            <span>续期天数（0 表示清除到期日设为永不过期）</span>
            <input type="number" name="days" id="renew-days" value="30" min="0" max="3650" required>
          </label>
          <label class="check-line">
            <input type="checkbox" name="reset_traffic">
            <span>同时重置已用流量并重新启用账号</span>
          </label>
        </form>
      `,
      footHtml: `
        <button type="button" class="btn btn-ghost" data-modal-cancel>取消</button>
        <button type="submit" form="renew-form" class="btn btn-primary" id="renew-ok-btn">确认续期</button>
      `,
      onMount: (body) => {
        const daysInput = $("#renew-days", body);
        $$("[data-renew-preset]", body).forEach((b) => {
          b.addEventListener("click", () => {
            daysInput.value = b.dataset.renewPreset;
          });
        });
        $("#renew-form", body).addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const btn = $("#renew-ok-btn");
          btn.disabled = true;
          try {
            const fd = new FormData(ev.target);
            const days = Number(fd.get("days")) || 0;
            const resetTraffic = fd.get("reset_traffic") === "on";
            if (isBatch) {
              const res = await apiFetch("/users/batch", {
                method: "POST",
                body: { user_ids: userOrIds, action: "renew", days, reset_traffic: resetTraffic },
              });
              toast(`已批量续期 ${res.affected} 位用户`, "ok");
              state.selectedUserIds.clear();
            } else {
              await apiFetch(`/users/${userOrIds.id}/renew`, {
                method: "POST",
                body: { days, reset_traffic: resetTraffic },
              });
              toast(`用户 ${userOrIds.username} 续期成功`, "ok");
            }
            closeModal();
            await refreshActiveTab(true);
          } catch (err) {
            toast(err.message || "续期失败", "err");
            btn.disabled = false;
          }
        });
      },
    });
  }

  async function openSubscriptionModal(user) {
    const seq = openModal({
      title: `订阅与二维码中心 · ${user.username}`,
      large: true,
      bodyHtml: '<div class="empty-state">正在生成多格式订阅与二维码…</div>',
      footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
    });
    try {
      const sub = await apiFetch(`/users/${user.id}/subscription`);
      if (state.modalSeq !== seq) return;
      const formats = [
        { key: "auto", label: "自适应 Auto", url: sub.url_auto, content: (sub.uris || []).join("\n"), ext: "txt" },
        { key: "clash", label: "Clash / Mihomo", url: sub.url_clash, content: sub.clash_yaml || "", ext: "yaml" },
        { key: "singbox", label: "sing-box", url: sub.url_singbox, content: sub.singbox_json || "", ext: "json" },
        { key: "xray", label: "Xray", url: sub.url_xray, content: sub.xray_json || "", ext: "json" },
        { key: "anywhere", label: "Anywhere (NW3)", url: sub.url_anywhere || "", content: sub.anywhere_json || "", ext: "json" },
        { key: "uri", label: "Base64 / URI", url: sub.url_uri, content: (sub.uris || []).join("\n"), ext: "txt" },
        { key: "wg", label: "WireGuard", url: sub.url_wg, content: sub.wg_conf || "", ext: "conf" },
      ].filter((f) => f.url);

      let activeFmt = formats[0];
      let qrText = activeFmt.url;
      let qrCaption = `${activeFmt.label} 订阅链接`;

      const qrUrl = (text) => `${API_BASE}/qr.svg?text=${encodeURIComponent(text)}`;

      openModal({
        title: `订阅与二维码中心 · ${sub.username}`,
        large: true,
        bodyHtml: `
          <div class="stack-md">
            <div class="toolbar">
              <div class="pill-tabs" id="sub-fmt-tabs">
                ${formats
                  .map(
                    (f, idx) =>
                      `<button type="button" class="pill-tab ${idx === 0 ? "active" : ""}" data-fmt-idx="${idx}">${esc(f.label)}</button>`
                  )
                  .join("")}
              </div>
              <span class="badge badge-ok">有效节点 ${sub.node_count} 个</span>
            </div>

            <div class="sub-grid">
              <div class="stack-sm">
                <label class="field">
                  <span id="sub-url-label">${esc(activeFmt.label)} 订阅地址</span>
                  <div class="input-group">
                    <input type="text" id="sub-url-input" class="mono" value="${esc(activeFmt.url)}" readonly>
                    <button type="button" class="btn btn-primary btn-sm" id="sub-copy-url">复制链接</button>
                    <button type="button" class="btn btn-secondary btn-sm" id="sub-dl-btn">下载</button>
                  </div>
                </label>

                <div class="muted mono" style="font-size:11.5px;">Userinfo: ${esc(sub.userinfo_header || "-")}</div>

                <pre id="sub-content-preview" class="terminal-box" style="max-height:240px;">${esc(activeFmt.content || "（该格式下暂无可用配置）")}</pre>
              </div>

              <div class="qr-card">
                <div class="qr-frame">
                  <img id="sub-qr-img" src="${esc(qrUrl(qrText))}" alt="订阅二维码">
                </div>
                <div id="sub-qr-caption" style="font-size:12.5px;font-weight:600;">${esc(qrCaption)}</div>
                <button type="button" class="btn btn-ghost btn-xs" id="sub-copy-qr-text">复制当前二维码内容</button>
              </div>
            </div>

            ${
              sub.uris && sub.uris.length > 0
                ? `
              <details class="details-box">
                <summary>单节点分享链接 (${sub.uris.length} 条 · 点击可切换右侧二维码)</summary>
                <div class="stack-sm" style="margin-top:10px;">
                  ${sub.uris
                    .map((u, idx) => {
                      const hashIdx = u.lastIndexOf("#");
                      const label = hashIdx >= 0 ? safeDecodeURIComponent(u.slice(hashIdx + 1)) : `节点 #${idx + 1}`;
                      return `
                      <div class="sub-uri-item">
                        <div class="truncate">
                          <strong>${esc(label)}</strong>
                          <div class="mono muted truncate" style="font-size:11.5px;">${esc(u)}</div>
                        </div>
                        <div class="row-actions" style="flex-shrink:0;">
                          <button type="button" class="btn btn-ghost btn-xs" data-uri-qr="${idx}">二维码</button>
                          <button type="button" class="btn btn-secondary btn-xs" data-uri-copy="${idx}">复制</button>
                        </div>
                      </div>`;
                    })
                    .join("")}
                </div>
              </details>
            `
                : ""
            }
          </div>
        `,
        footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
        onMount: (body) => {
          const urlInput = $("#sub-url-input", body);
          const urlLabel = $("#sub-url-label", body);
          const preview = $("#sub-content-preview", body);
          const qrImg = $("#sub-qr-img", body);
          const qrCap = $("#sub-qr-caption", body);

          const updateQr = (text, caption) => {
            qrText = text;
            qrCaption = caption;
            qrImg.src = qrUrl(text);
            qrCap.textContent = caption;
          };

          $$("[data-fmt-idx]", body).forEach((btn) => {
            btn.addEventListener("click", () => {
              $$("[data-fmt-idx]", body).forEach((b) => b.classList.remove("active"));
              btn.classList.add("active");
              activeFmt = formats[Number(btn.dataset.fmtIdx)];
              urlLabel.textContent = `${activeFmt.label} 订阅地址`;
              urlInput.value = activeFmt.url;
              preview.textContent = activeFmt.content || "（该格式下暂无可用配置）";
              updateQr(activeFmt.url, `${activeFmt.label} 订阅链接`);
            });
          });

          $("#sub-copy-url", body).addEventListener("click", () => copyText(activeFmt.url, `${activeFmt.label} 订阅链接`));
          $("#sub-copy-qr-text", body).addEventListener("click", () => copyText(qrText, qrCaption));
          $("#sub-dl-btn", body).addEventListener("click", () => {
            if (!activeFmt.content) {
              toast("当前格式无配置内容可下载", "warn");
              return;
            }
            downloadFile(`${sub.username}-${activeFmt.key}.${activeFmt.ext}`, activeFmt.content);
          });

          $$("[data-uri-copy]", body).forEach((b) => {
            b.addEventListener("click", () => copyText(sub.uris[Number(b.dataset.uriCopy)], "节点链接"));
          });
          $$("[data-uri-qr]", body).forEach((b) => {
            b.addEventListener("click", () => {
              const uri = sub.uris[Number(b.dataset.uriQr)];
              const hashIdx = uri.lastIndexOf("#");
              const lbl = hashIdx >= 0 ? safeDecodeURIComponent(uri.slice(hashIdx + 1)) : "单节点";
              updateQr(uri, `单节点 · ${lbl}`);
            });
          });
        },
      });
    } catch (err) {
      if (state.modalSeq !== seq) return;
      toast(err.message || "加载订阅信息失败", "err");
      closeModal();
    }
  }

  // ============================================================================
  // Tab 5: Live Connections
  // ============================================================================

  function renderConnections() {
    const nodes = state.overview.nodes || [];
    const list = state.connections || [];
    const now = Date.now();
    const q = state.connSearch.trim().toLowerCase();
    const filtered = list.filter((c) => {
      if (!q) return true;
      return (
        String(c.node_name || "").toLowerCase().includes(q) ||
        String(c.user || "").toLowerCase().includes(q) ||
        String(c.inbound || "").toLowerCase().includes(q) ||
        String(c.host || "").toLowerCase().includes(q) ||
        String(c.peer || "").toLowerCase().includes(q)
      );
    });

    return `
      <div class="toolbar">
        <div class="toolbar-group">
          <input id="conn-search-input" type="search" value="${esc(state.connSearch)}" placeholder="过滤节点 / 用户 / 入站 / 目标域名 / 来源 IP…" style="width:280px;">
          <span class="badge badge-muted">显示 ${filtered.length} / ${list.length} 条活跃连接</span>
        </div>
        <div class="toolbar-group">
          <select id="conn-close-node-sel" style="width:auto;">
            ${nodes.map((n) => `<option value="${n.id}">${esc(n.name)}</option>`).join("")}
          </select>
          <button type="button" class="btn btn-danger btn-sm" data-action="conn-close-all" ${nodes.length === 0 ? "disabled" : ""}>断开该节点全部连接</button>
        </div>
      </div>

      <div class="card">
        <div class="card-body card-body-flush table-wrap">
          ${
            filtered.length === 0
              ? '<div class="empty-state">当前无活跃连接</div>'
              : `<table>
                  <thead>
                    <tr>
                      <th>节点 / ID</th>
                      <th>用户</th>
                      <th>入站 → 出站</th>
                      <th>协议 / 目标</th>
                      <th>来源 Peer</th>
                      <th>流量 / 存活</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${filtered
                      .map(
                        (c) => `
                      <tr>
                        <td>
                          <strong>${esc(c.node_name)}</strong>
                          <div class="muted mono" style="font-size:11.5px;">#${c.id}</div>
                        </td>
                        <td><span class="badge badge-accent">${esc(c.user || "anonymous")}</span></td>
                        <td class="mono">${esc(c.inbound)} → ${esc(c.outbound)}</td>
                        <td>
                          <span class="badge badge-muted">${esc((c.network || "").toUpperCase())}</span>
                          <span class="mono">${esc(c.host)}:${c.port}</span>
                        </td>
                        <td class="mono muted">${esc(c.peer || "-")}</td>
                        <td class="mono" style="font-size:12px;">
                          ↑ ${esc(formatBytes(c.upload))} / ↓ ${esc(formatBytes(c.download))}
                          <div class="muted">${esc(formatDurationMs(now - (c.started_ms || now)))}</div>
                        </td>
                        <td>
                          <button type="button" class="btn btn-danger btn-xs" data-action="conn-close" data-node="${c.node_id}" data-cid="${c.id}">断开</button>
                        </td>
                      </tr>
                    `
                      )
                      .join("")}
                  </tbody>
                </table>`
          }
        </div>
      </div>
    `;
  }

  // ============================================================================
  // Tab 6: Settings, Certs, Backup & Audit
  // ============================================================================

  function renderSettings() {
    const s = state.overview.settings || {};
    const subLogs = state.subLogs || [];
    const events = state.events || [];
    const certRes = state.lastCertResult;

    return `
      <section class="grid-2">
        <div class="card">
          <div class="card-head">
            <h3 class="card-title">全局控制平面设置</h3>
            <button type="button" class="btn btn-ghost btn-xs" data-action="view-metrics">Prometheus Metrics</button>
          </div>
          <div class="card-body">
            <form id="settings-form" class="stack-md">
              <label class="field">
                <span>对外订阅基础 URL</span>
                <input type="text" name="sub_base_url" value="${esc(s.sub_base_url || "")}" placeholder="https://example.com:8443" required>
              </label>
              <div class="field-row">
                <label class="field">
                  <span>订阅配置标题 (Profile-Title)</span>
                  <input type="text" name="profile_title" value="${esc(s.profile_title || "Dubhe")}" required>
                </label>
                <label class="field">
                  <span>后台对账与同步间隔 (秒)</span>
                  <input type="number" name="sync_interval_secs" min="3" max="3600" value="${s.sync_interval_secs || 10}" required>
                </label>
              </div>
              <div class="field-row">
                <label class="field">
                  <span>订阅分流模板</span>
                  <select name="sub_route_mode">
                    <option value="rule" ${(s.sub_route_mode || "rule") === "rule" ? "selected" : ""}>rule（智能分流 + 国内直连）</option>
                    <option value="global" ${s.sub_route_mode === "global" ? "selected" : ""}>global（全局代理）</option>
                  </select>
                </label>
                <div class="field" style="justify-content:flex-end;">
                  <label class="check-line" style="padding:8px 0;">
                    <input type="checkbox" name="sub_exclude_offline" ${s.sub_exclude_offline ? "checked" : ""}>
                    <span>订阅自动剔除离线节点</span>
                  </label>
                </div>
              </div>
              <div>
                <button type="submit" class="btn btn-primary" id="settings-save-btn">保存全局设置</button>
              </div>
            </form>
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <h3 class="card-title">TLS 证书工具箱与 SQLite 热备份</h3>
            <button type="button" class="btn btn-secondary btn-xs" data-action="cert-selfsigned">签发自签证书</button>
          </div>
          <div class="card-body stack-md">
            <form id="cert-check-form" class="stack-sm">
              <label class="field">
                <span>巡检服务器 PEM 证书路径</span>
                <div class="input-group">
                  <input type="text" name="cert_path" placeholder="/etc/letsencrypt/live/your.domain/fullchain.pem" required>
                  <button type="submit" class="btn btn-secondary btn-sm">巡检</button>
                </div>
              </label>
            </form>
            ${
              certRes
                ? `
              <div class="alert alert-info stack-sm">
                <div class="row-actions">
                  <strong>${esc(certRes.subject)}</strong>
                  <span class="badge ${certRes.expired ? "badge-err" : certRes.expiring_soon ? "badge-warn" : "badge-ok"}">
                    ${certRes.expired ? "已过期" : `剩余 ${certRes.days_remaining} 天`}
                  </span>
                </div>
                <div class="mono" style="font-size:11.5px;">SAN: ${esc((certRes.sans || []).join(", ") || "-")}</div>
                <div class="muted mono" style="font-size:11.5px;">有效期: ${esc(certRes.not_before)} → ${esc(certRes.not_after)}</div>
              </div>
            `
                : ""
            }

            <hr class="divider">

            <form id="backup-form" class="stack-sm">
              <label class="field">
                <span>SQLite 在线热备份目标路径</span>
                <div class="input-group">
                  <input type="text" name="dest" value="/var/lib/dubhe-tui/backup-manual.db" required>
                  <button type="submit" class="btn btn-primary btn-sm">立即备份</button>
                </div>
              </label>
            </form>
          </div>
        </div>
      </section>

      <div class="card">
        <div class="card-head">
          <h3 class="card-title">订阅拉取审计日志（最近 100 条）</h3>
          <span class="badge badge-muted">${subLogs.length} 条</span>
        </div>
        <div class="card-body card-body-flush table-wrap">
          ${
            subLogs.length === 0
              ? '<div class="empty-state">暂无订阅访问记录</div>'
              : `<table>
                  <thead><tr><th>时间</th><th>用户</th><th>客户端 IP</th><th>格式</th><th>状态</th><th>User-Agent</th></tr></thead>
                  <tbody>
                    ${subLogs
                      .map(
                        (l) => `
                      <tr>
                        <td class="mono" style="white-space:nowrap;">${esc(formatTime(l.ts_ms))}</td>
                        <td><strong>${esc(l.username)}</strong></td>
                        <td class="mono">${esc(l.client_ip)}</td>
                        <td><span class="badge badge-muted">${esc(l.format)}</span></td>
                        <td><span class="badge ${l.status_code === 200 ? "badge-ok" : "badge-err"}">${l.status_code}</span></td>
                        <td class="mono muted truncate" style="max-width:340px;" title="${esc(l.user_agent)}">${esc(l.user_agent || "-")}</td>
                      </tr>
                    `
                      )
                      .join("")}
                  </tbody>
                </table>`
          }
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h3 class="card-title">系统事件与部署审计（最近 100 条）</h3>
          <span class="badge badge-muted">${events.length} 条</span>
        </div>
        <div class="card-body card-body-flush table-wrap">
          ${
            events.length === 0
              ? '<div class="empty-state">暂无系统事件</div>'
              : `<table>
                  <thead><tr><th>时间</th><th>级别</th><th>分类</th><th>详情</th></tr></thead>
                  <tbody>
                    ${events
                      .map(
                        (e) => `
                      <tr>
                        <td class="mono" style="white-space:nowrap;">${esc(formatTime(e.ts_ms))}</td>
                        <td>${levelBadgeHtml(e.level)}</td>
                        <td><span class="badge badge-muted">${esc(e.category)}</span></td>
                        <td>${esc(e.message)}</td>
                      </tr>
                    `
                      )
                      .join("")}
                  </tbody>
                </table>`
          }
        </div>
      </div>
    `;
  }

  function bindSettingsForms() {
    const sf = $("#settings-form");
    if (sf) {
      sf.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const btn = $("#settings-save-btn");
        btn.disabled = true;
        try {
          const fd = new FormData(sf);
          await apiFetch("/settings", {
            method: "PUT",
            body: {
              sub_base_url: String(fd.get("sub_base_url") || "").trim(),
              profile_title: String(fd.get("profile_title") || "Dubhe").trim(),
              sync_interval_secs: Number(fd.get("sync_interval_secs")) || 10,
              sub_route_mode: String(fd.get("sub_route_mode") || "rule"),
              sub_exclude_offline: fd.get("sub_exclude_offline") === "on",
            },
          });
          toast("全局设置已保存", "ok");
          await refreshActiveTab(true);
        } catch (err) {
          toast(err.message || "保存失败", "err");
        } finally {
          btn.disabled = false;
        }
      });
    }

    const cf = $("#cert-check-form");
    if (cf) {
      cf.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const p = String(new FormData(cf).get("cert_path") || "").trim();
        if (!p) return;
        try {
          state.lastCertResult = await apiFetch(`/certs/status?path=${encodeURIComponent(p)}`);
          renderCurrentTab();
          toast("证书巡检完成", "ok");
        } catch (err) {
          toast(err.message || "证书巡检失败", "err");
        }
      });
    }

    const bf = $("#backup-form");
    if (bf) {
      bf.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const dest = String(new FormData(bf).get("dest") || "").trim();
        if (!dest) return;
        try {
          const res = await apiFetch("/backup", { method: "POST", body: { dest } });
          toast(`在线备份完成: ${res.saved}`, "ok");
          await refreshActiveTab(false);
        } catch (err) {
          toast(err.message || "备份失败", "err");
        }
      });
    }
  }

  function openSelfSignedModal() {
    openModal({
      title: "签发自签名 ECDSA P-256 证书",
      bodyHtml: `
        <form id="selfsigned-form" class="stack-md">
          <label class="field">
            <span>域名 / IP（逗号分隔）*</span>
            <input type="text" name="domains" placeholder="example.com, 127.0.0.1" required>
          </label>
          <div class="field-row">
            <label class="field">
              <span>有效天数 (1-3650)</span>
              <input type="number" name="days" value="3650" min="1" max="3650">
            </label>
            <label class="field">
              <span>输出目录 *</span>
              <input type="text" name="out_dir" value="/etc/dubhe/certs" required>
            </label>
          </div>
        </form>
      `,
      footHtml: `
        <button type="button" class="btn btn-ghost" data-modal-cancel>取消</button>
        <button type="submit" form="selfsigned-form" class="btn btn-primary" id="ss-ok-btn">签发证书</button>
      `,
      onMount: (body) => {
        $("#selfsigned-form", body).addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const btn = $("#ss-ok-btn");
          btn.disabled = true;
          try {
            const fd = new FormData(ev.target);
            const domains = String(fd.get("domains") || "")
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean);
            const res = await apiFetch("/certs/self-signed", {
              method: "POST",
              body: {
                domains,
                days: Number(fd.get("days")) || 3650,
                out_dir: String(fd.get("out_dir") || "").trim(),
              },
            });
            toast(`已签发证书: ${res.cert_path}`, "ok");
            closeModal();
            await refreshActiveTab(false);
          } catch (err) {
            toast(err.message || "签发失败", "err");
            btn.disabled = false;
          }
        });
      },
    });
  }

  async function openMetricsModal() {
    const seq = openModal({
      title: "Prometheus Metrics (/metrics)",
      large: true,
      bodyHtml: '<div class="empty-state">正在拉取监控指标…</div>',
      footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
    });
    try {
      const resp = await fetch("./metrics", {
        credentials: "same-origin",
        headers: { "X-Requested-With": "dubhe-web" },
      });
      if (resp.status === 401) {
        handleLoggedOut("会话已失效，请重新登录");
        return;
      }
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const text = await resp.text();
      if (state.modalSeq !== seq) return;
      openModal({
        title: "Prometheus Metrics (/metrics)",
        large: true,
        bodyHtml: `<pre class="terminal-box">${esc(text)}</pre>`,
        footHtml: `
          <button type="button" class="btn btn-secondary" id="metrics-copy">复制指标</button>
          <button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>
        `,
        onMount: (_b, foot) => {
          $("#metrics-copy", foot).addEventListener("click", () => copyText(text, "Metrics"));
        },
      });
    } catch (err) {
      if (state.modalSeq !== seq) return;
      toast(err.message || "读取指标失败", "err");
      closeModal();
    }
  }

  // ============================================================================
  // Event Delegation (Main Content & Global Controls)
  // ============================================================================

  function findNode(id) {
    return (state.overview?.nodes || []).find((n) => String(n.id) === String(id));
  }
  function findInbound(id) {
    return (state.overview?.inbounds || []).find((i) => String(i.id) === String(id));
  }
  function findUser(id) {
    return (state.overview?.users || []).find((u) => String(u.id) === String(id));
  }

  async function handleMainClick(ev) {
    const target = ev.target.closest("[data-action]");
    if (!target) return;
    const action = target.dataset.action;
    const id = target.dataset.id;

    try {
      switch (action) {
        case "goto-tab":
          switchTab(target.dataset.tab);
          break;
        case "chart-days":
          state.dailyDays = Number(target.dataset.days) || 7;
          await refreshActiveTab(true);
          break;

        // Nodes
        case "node-create":
          openNodeModal(null);
          break;
        case "node-edit": {
          const node = findNode(id);
          if (node) openNodeModal(node);
          break;
        }
        case "node-sync":
          target.disabled = true;
          try {
            await apiFetch(`/nodes/${id}/sync`, { method: "POST" });
            toast("节点配置已同步", "ok");
            await refreshActiveTab(true);
          } finally {
            target.disabled = false;
          }
          break;
        case "node-reset-traffic": {
          const node = findNode(id);
          if (!node) break;
          if (!window.confirm(`确认清零节点「${node.name}」的本账期已用流量？`)) break;
          target.disabled = true;
          try {
            await apiFetch(`/nodes/${id}/reset-traffic`, { method: "POST" });
            toast(`已清零节点 ${node.name} 本账期流量`, "ok");
            await refreshActiveTab(true);
          } finally {
            target.disabled = false;
          }
          break;
        }
        case "node-test": {
          target.disabled = true;
          try {
            const res = await apiFetch(`/nodes/${id}/test`, { method: "POST" });
            toast(res.online ? "节点健康检查通过" : `节点离线: ${res.error || "不可达"}`, res.online ? "ok" : "err");
          } finally {
            target.disabled = false;
          }
          break;
        }
        case "node-logs": {
          const node = findNode(id);
          if (node) openNodeLogsModal(node);
          break;
        }
        case "node-config": {
          const node = findNode(id);
          if (node) openNodeConfigModal(node);
          break;
        }
        case "node-deployments": {
          const node = findNode(id);
          if (node) openNodeDeploymentsModal(node);
          break;
        }
        case "node-probe": {
          const node = findNode(id);
          if (node) openRealityProbeModal(node);
          break;
        }
        case "node-delete": {
          const node = findNode(id);
          if (!node) break;
          confirmModal({
            title: "删除节点",
            message: `确定删除节点「${node.name}」及其关联的所有入站配置吗？此操作不可撤销。`,
            confirmText: "确认删除",
            onConfirm: async () => {
              await apiFetch(`/nodes/${node.id}`, { method: "DELETE" });
              toast(`已删除节点 ${node.name}`, "ok");
              await refreshActiveTab(true);
            },
          });
          break;
        }

        // Inbounds
        case "inbound-create":
          openInboundModal(null);
          break;
        case "inbound-edit": {
          const ib = findInbound(id);
          if (ib) openInboundModal(ib);
          break;
        }
        case "inbound-toggle":
          target.disabled = true;
          try {
            await apiFetch(`/inbounds/${id}/toggle`, { method: "POST" });
            toast("入站状态已切换", "ok");
            await refreshActiveTab(true);
          } finally {
            target.disabled = false;
          }
          break;
        case "inbound-rotate-ech": {
          const ib = findInbound(id);
          if (ib) openRotateEchModal(ib);
          break;
        }
        case "inbound-delete": {
          const ib = findInbound(id);
          if (!ib) break;
          confirmModal({
            title: "删除入站",
            message: `确定删除入站「${ib.tag}」吗？删除后将自动重新编译并热更新节点配置。`,
            confirmText: "确认删除",
            onConfirm: async () => {
              await apiFetch(`/inbounds/${ib.id}`, { method: "DELETE" });
              toast(`已删除入站 ${ib.tag}`, "ok");
              await refreshActiveTab(true);
            },
          });
          break;
        }

        // Users
        case "user-filter":
          state.userStatusFilter = target.dataset.status || "all";
          renderCurrentTab();
          break;
        case "user-create":
          openUserModal(null);
          break;
        case "user-edit": {
          const u = findUser(id);
          if (u) openUserModal(u);
          break;
        }
        case "user-sub": {
          const u = findUser(id);
          if (u) openSubscriptionModal(u);
          break;
        }
        case "user-renew": {
          const u = findUser(id);
          if (u) openRenewModal(u);
          break;
        }
        case "user-reset-traffic": {
          const u = findUser(id);
          if (!u) break;
          confirmModal({
            title: "重置用户流量",
            message: `确认将用户「${u.username}」的已用上行/下行流量清零吗？`,
            confirmText: "清零流量",
            danger: false,
            onConfirm: async () => {
              await apiFetch(`/users/${u.id}/reset-traffic`, { method: "POST" });
              toast(`已清零 ${u.username} 的已用流量`, "ok");
              await refreshActiveTab(true);
            },
          });
          break;
        }
        case "user-reset-token": {
          const u = findUser(id);
          if (!u) break;
          confirmModal({
            title: "重置订阅 Token",
            message: `确认重置用户「${u.username}」的订阅链接 Token 吗？旧订阅链接将立即失效。`,
            confirmText: "确认重置",
            onConfirm: async () => {
              await apiFetch(`/users/${u.id}/reset-token`, { method: "POST" });
              toast(`已为 ${u.username} 轮换新订阅 Token`, "ok");
              await refreshActiveTab(true);
            },
          });
          break;
        }
        case "user-kick": {
          const u = findUser(id);
          if (!u) break;
          const res = await apiFetch(`/users/${u.id}/kick`, { method: "POST" });
          toast(`已断开 ${u.username} 的 ${res.kicked || 0} 条活跃连接`, "ok");
          await refreshActiveTab(false);
          break;
        }
        case "user-delete": {
          const u = findUser(id);
          if (!u) break;
          confirmModal({
            title: "删除用户",
            message: `确定永久删除用户「${u.username}」吗？其凭据与订阅链接将立即失效。`,
            confirmText: "确认删除",
            onConfirm: async () => {
              await apiFetch(`/users/${u.id}`, { method: "DELETE" });
              toast(`已删除用户 ${u.username}`, "ok");
              await refreshActiveTab(true);
            },
          });
          break;
        }
        case "batch-clear":
          state.selectedUserIds.clear();
          renderCurrentTab();
          break;
        case "batch-users": {
          const ids = Array.from(state.selectedUserIds);
          if (ids.length === 0) break;
          const bAct = target.dataset.batch;
          if (bAct === "renew") {
            openRenewModal(ids);
            break;
          }
          const runBatch = async () => {
            const res = await apiFetch("/users/batch", {
              method: "POST",
              body: { user_ids: ids, action: bAct },
            });
            const errSuffix = res.errors && res.errors.length ? `（${res.errors.length} 项失败）` : "";
            toast(`批量操作完成，影响 ${res.affected} 位用户${errSuffix}`, errSuffix ? "warn" : "ok");
            state.selectedUserIds.clear();
            await refreshActiveTab(true);
          };
          if (bAct === "delete" || bAct === "reset_traffic") {
            confirmModal({
              title: bAct === "delete" ? "批量删除用户" : "批量重置流量",
              message: `确定对已选中的 ${ids.length} 位用户执行此操作吗？`,
              confirmText: "确认执行",
              danger: bAct === "delete",
              onConfirm: runBatch,
            });
          } else {
            await runBatch();
          }
          break;
        }

        // Connections
        case "conn-close":
          target.disabled = true;
          try {
            await apiFetch(`/connections/${target.dataset.node}/${target.dataset.cid}`, { method: "DELETE" });
            toast(`连接 #${target.dataset.cid} 已断开`, "ok");
            await refreshActiveTab(true);
          } finally {
            target.disabled = false;
          }
          break;
        case "conn-close-all": {
          const sel = $("#conn-close-node-sel");
          if (!sel || !sel.value) break;
          const node = findNode(sel.value);
          confirmModal({
            title: "断开节点全部连接",
            message: `确定强制断开节点「${node ? node.name : sel.value}」上的所有活跃代理连接吗？`,
            confirmText: "全部断开",
            onConfirm: async () => {
              await apiFetch(`/connections/${sel.value}`, { method: "DELETE" });
              toast("已断开该节点全部活跃连接", "ok");
              await refreshActiveTab(true);
            },
          });
          break;
        }

        // Settings / Certs / Metrics
        case "cert-selfsigned":
          openSelfSignedModal();
          break;
        case "view-metrics":
          await openMetricsModal();
          break;
      }
    } catch (err) {
      toast(err.message || "请求失败", "err");
      if (target) target.disabled = false;
    }
  }

  function handleMainInput(ev) {
    if (state.isComposing || ev.isComposing) return;
    const t = ev.target;
    if (t.id === "user-search-input") {
      const pos = typeof t.selectionStart === "number" ? t.selectionStart : t.value.length;
      state.userSearch = t.value;
      renderCurrentTab();
      const el = $("#user-search-input");
      if (el) {
        el.focus();
        const clamped = Math.min(pos, el.value.length);
        el.setSelectionRange(clamped, clamped);
      }
    } else if (t.id === "conn-search-input") {
      const pos = typeof t.selectionStart === "number" ? t.selectionStart : t.value.length;
      state.connSearch = t.value;
      renderCurrentTab();
      const el = $("#conn-search-input");
      if (el) {
        el.focus();
        const clamped = Math.min(pos, el.value.length);
        el.setSelectionRange(clamped, clamped);
      }
    }
  }

  function handleMainChange(ev) {
    const t = ev.target;
    if (t.id === "inbound-node-filter") {
      state.inboundNodeFilter = t.value;
      renderCurrentTab();
    } else if (t.id === "user-select-all") {
      const chks = $$(".user-row-chk");
      chks.forEach((c) => {
        const uid = Number(c.dataset.id);
        if (t.checked) state.selectedUserIds.add(uid);
        else state.selectedUserIds.delete(uid);
      });
      renderCurrentTab();
    } else if (t.classList.contains("user-row-chk")) {
      const uid = Number(t.dataset.id);
      if (t.checked) state.selectedUserIds.add(uid);
      else state.selectedUserIds.delete(uid);
      renderCurrentTab();
    }
  }

  // ============================================================================
  // Bootstrap
  // ============================================================================

  function bindGlobalEvents() {
    $("#login-form").addEventListener("submit", handleLoginSubmit);
    $("#toggle-token-vis").addEventListener("click", () => {
      const inp = $("#login-token");
      const btn = $("#toggle-token-vis");
      const isPwd = inp.type === "password";
      inp.type = isPwd ? "text" : "password";
      btn.textContent = isPwd ? "隐藏" : "显示";
    });

    $$(".theme-toggle").forEach((btn) => btn.addEventListener("click", toggleTheme));
    $("#btn-logout").addEventListener("click", handleLogout);

    $$(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("#sidebar-open").addEventListener("click", () => setSidebarOpen(true));
    $("#sidebar-close").addEventListener("click", () => setSidebarOpen(false));
    $("#sidebar-backdrop").addEventListener("click", () => setSidebarOpen(false));

    $("#chk-auto-refresh").addEventListener("change", (ev) => {
      state.autoRefresh = ev.target.checked;
      if (state.autoRefresh) startPolling();
      else stopPolling();
      updateLiveIndicator(true, state.autoRefresh ? "自动刷新: 10s" : "自动刷新已暂停");
    });

    $("#btn-refresh").addEventListener("click", () => refreshActiveTab(true));
    $("#btn-sync-all").addEventListener("click", async () => {
      const btn = $("#btn-sync-all");
      btn.disabled = true;
      try {
        await apiFetch("/nodes/sync-all", { method: "POST" });
        toast("已向全部启用节点推送配置同步", "ok");
        await refreshActiveTab(true);
      } catch (err) {
        toast(err.message || "全量同步失败", "err");
      } finally {
        btn.disabled = false;
      }
    });

    // Modal close handlers
    $("#modal-close").addEventListener("click", closeModal);
    $("#modal-root").addEventListener("click", (ev) => {
      if (ev.target === $("#modal-root") || ev.target.closest("[data-modal-cancel]")) {
        closeModal();
      }
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && !$("#modal-root").classList.contains("hidden")) {
        closeModal();
      }
    });

    const main = $("#main-content");
    main.addEventListener("click", handleMainClick);
    main.addEventListener("compositionstart", () => {
      state.isComposing = true;
    });
    main.addEventListener("compositionend", (ev) => {
      state.isComposing = false;
      handleMainInput(ev);
    });
    main.addEventListener("input", handleMainInput);
    main.addEventListener("change", handleMainChange);
  }

  initTheme();
  bindGlobalEvents();
  checkSession();
})();
