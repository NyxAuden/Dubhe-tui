/* Dubhe Control Plane WebUI — ESM 入口：注册 Tab 渲染器、集中事件委托与启动引导 */

import {
  $,
  $$,
  apiFetch,
  checkSession,
  closeModal,
  handleLoginSubmit,
  handleLogout,
  initTheme,
  refreshActiveTab,
  registerTabRenderer,
  renderCurrentTab,
  setSidebarOpen,
  startPolling,
  state,
  stopPolling,
  switchTab,
  toast,
  toggleTheme,
  updateLiveIndicator,
} from "./core.js";
import { bindDashboardChartEvents, renderDashboard } from "./dashboard.js";
import { handleNodesAction, renderNodes } from "./nodes.js";
import { handleInboundsAction, renderInbounds } from "./inbounds.js";
import { handleUsersAction, renderUsers } from "./users.js";
import { handleConnectionsAction, renderConnections } from "./connections.js";
import { bindSettingsForms, handleSettingsAction, renderSettings } from "./settings.js";

function registerAllTabs() {
  registerTabRenderer("dashboard", (main) => {
    main.innerHTML = renderDashboard();
    bindDashboardChartEvents();
  });
  registerTabRenderer("nodes", (main) => {
    main.innerHTML = renderNodes();
  });
  registerTabRenderer("inbounds", (main) => {
    main.innerHTML = renderInbounds();
  });
  registerTabRenderer("users", (main) => {
    main.innerHTML = renderUsers();
  });
  registerTabRenderer("connections", (main) => {
    main.innerHTML = renderConnections();
  });
  registerTabRenderer("settings", (main) => {
    main.innerHTML = renderSettings();
    bindSettingsForms();
  });
}

async function handleMainClick(ev) {
  const target = ev.target.closest("[data-action]");
  if (!target) return;
  const action = target.dataset.action;
  const id = target.dataset.id;

  try {
    if (action === "goto-tab") {
      switchTab(target.dataset.tab);
      return;
    }
    if (action === "chart-days") {
      state.dailyDays = Number(target.dataset.days) || 7;
      await refreshActiveTab(true);
      return;
    }
    if (await handleNodesAction(action, id, target)) return;
    if (await handleInboundsAction(action, id, target)) return;
    if (await handleUsersAction(action, id, target)) return;
    if (await handleConnectionsAction(action, id, target)) return;
    if (await handleSettingsAction(action, id, target)) return;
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
    $$(".user-row-chk").forEach((c) => {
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

export function bootstrap() {
  registerAllTabs();
  initTheme();
  bindGlobalEvents();
  checkSession();
}

bootstrap();
