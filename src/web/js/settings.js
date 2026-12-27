/* Dubhe Control Plane WebUI — Tab 6: 系统设置、TLS 证书、热备份与审计日志 */

import {
  $,
  apiFetch,
  closeModal,
  copyText,
  esc,
  fmtTime,
  handleLoggedOut,
  levelBadgeHtml,
  openModal,
  refreshActiveTab,
  renderCurrentTab,
  state,
  toast,
} from "./core.js";

function renderSettingsCard(s) {
  return `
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
  `;
}

function renderCertBackupCard(certRes) {
  return `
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
  `;
}

function renderAuditCards(subLogs, events) {
  const subLogsHtml =
    subLogs.length === 0
      ? '<div class="empty-state">暂无订阅访问记录</div>'
      : `<table>
          <thead><tr><th>时间</th><th>用户</th><th>客户端 IP</th><th>格式</th><th>状态</th><th>User-Agent</th></tr></thead>
          <tbody>
            ${subLogs
              .map(
                (l) => `
              <tr>
                <td class="mono" style="white-space:nowrap;">${esc(fmtTime(l.ts_ms))}</td>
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
        </table>`;

  const eventsHtml =
    events.length === 0
      ? '<div class="empty-state">暂无系统事件</div>'
      : `<table>
          <thead><tr><th>时间</th><th>级别</th><th>分类</th><th>详情</th></tr></thead>
          <tbody>
            ${events
              .map(
                (e) => `
              <tr>
                <td class="mono" style="white-space:nowrap;">${esc(fmtTime(e.ts_ms))}</td>
                <td>${levelBadgeHtml(e.level)}</td>
                <td><span class="badge badge-muted">${esc(e.category)}</span></td>
                <td>${esc(e.message)}</td>
              </tr>
            `
              )
              .join("")}
          </tbody>
        </table>`;

  return `
    <div class="card">
      <div class="card-head">
        <h3 class="card-title">订阅拉取审计日志（最近 100 条）</h3>
        <span class="badge badge-muted">${subLogs.length} 条</span>
      </div>
      <div class="card-body card-body-flush table-wrap">${subLogsHtml}</div>
    </div>
    <div class="card">
      <div class="card-head">
        <h3 class="card-title">系统事件与部署审计（最近 100 条）</h3>
        <span class="badge badge-muted">${events.length} 条</span>
      </div>
      <div class="card-body card-body-flush table-wrap">${eventsHtml}</div>
    </div>
  `;
}

export function renderSettings() {
  const s = state.overview.settings || {};
  const subLogs = state.subLogs || [];
  const events = state.events || [];
  return `
    <section class="grid-2">
      ${renderSettingsCard(s)}
      ${renderCertBackupCard(state.lastCertResult)}
    </section>
    ${renderAuditCards(subLogs, events)}
  `;
}

export function bindSettingsForms() {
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

export function openSelfSignedModal() {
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

export async function openMetricsModal() {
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

export async function handleSettingsAction(action) {
  switch (action) {
    case "cert-selfsigned":
      openSelfSignedModal();
      return true;
    case "view-metrics":
      await openMetricsModal();
      return true;
    default:
      return false;
  }
}
