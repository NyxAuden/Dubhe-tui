/* Dubhe Control Plane WebUI — Tab 4: 用户配额、批量操作与订阅二维码中心 */

import {
  $,
  $$,
  API_BASE,
  apiFetch,
  closeModal,
  confirmModal,
  copyText,
  downloadFile,
  esc,
  findUser,
  fmtBytes,
  fmtShortTime,
  formatDateInput,
  openModal,
  parseDateEndMs,
  refreshActiveTab,
  renderCurrentTab,
  safeDecodeURIComponent,
  state,
  statusBadgeHtml,
  toast,
  userEffectiveStatus,
} from "./core.js";

function renderUserRow(u, nowMs) {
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
            <strong>${esc(fmtBytes(used))}</strong>
            <span class="muted"> / ${quota > 0 ? esc(fmtBytes(quota)) : "不限"}</span>
          </div>
          ${quota > 0 ? `<div class="progress-bar"><div class="progress-fill ${fillCls}" style="width:${pct.toFixed(1)}%"></div></div>` : ""}
          <div class="muted mono" style="font-size:11px;">↑ ${esc(fmtBytes(u.used_uplink))} · ↓ ${esc(fmtBytes(u.used_downlink))}</div>
        </div>
      </td>
      <td>
        ${expHtml}
        ${u.reset_day ? `<div class="muted" style="font-size:11.5px;">每月 ${u.reset_day} 日重置</div>` : ""}
      </td>
      <td>
        <div>拉取 <strong>${u.sub_pull_count || 0}</strong> 次</div>
        <div class="muted mono" style="font-size:11.5px;">${u.last_sub_pull_ms ? esc(fmtShortTime(u.last_sub_pull_ms)) : "尚未拉取"}</div>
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
}

export function renderUsers() {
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

  const batchBar =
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
    </div>`
      : "";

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
    ${batchBar}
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
                  ${filtered.map((u) => renderUserRow(u, nowMs)).join("")}
                </tbody>
              </table>`
        }
      </div>
    </div>
  `;
}

function userQuotaToDisplay(quotaBytes) {
  let quotaVal = 0;
  let quotaUnit = "GB";
  if (quotaBytes > 0) {
    const tb = quotaBytes / 1099511627776;
    if (tb >= 1 && Math.abs(tb * 10 - Math.round(tb * 10)) < 0.01) {
      quotaVal = Number(tb.toFixed(2));
      quotaUnit = "TB";
    } else if (quotaBytes < 1073741824) {
      quotaVal = Number((quotaBytes / 1048576).toFixed(2));
      quotaUnit = "MB";
    } else {
      quotaVal = Number((quotaBytes / 1073741824).toFixed(2));
      quotaUnit = "GB";
    }
  }
  return { quotaVal, quotaUnit };
}

export function openUserModal(existing = null) {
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
  const { quotaVal, quotaUnit } = userQuotaToDisplay(u.quota_bytes);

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
          const common = {
            note: String(fd.get("note") || "").trim(),
            enabled: fd.get("enabled") === "on",
            allowed_groups: groups,
            quota_bytes: quotaBytes,
            expires_at_ms: expMs,
            reset_day: resetDay,
          };

          if (isEdit) {
            await apiFetch(`/users/${u.id}`, { method: "PUT", body: common });
            toast(`用户 ${u.username} 已更新`, "ok");
          } else {
            await apiFetch("/users", {
              method: "POST",
              body: { username: String(fd.get("username") || "").trim(), ...common },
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

export function openRenewModal(userOrIds) {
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

export async function openBatchUsersModal(bAct, ids) {
  if (!ids || ids.length === 0) return;
  if (bAct === "renew") {
    openRenewModal(ids);
    return;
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
}

function buildSubscriptionFormats(sub) {
  return [
    { key: "auto", label: "自适应 Auto", url: sub.url_auto, content: (sub.uris || []).join("\n"), ext: "txt" },
    { key: "clash", label: "Clash / Mihomo", url: sub.url_clash, content: sub.clash_yaml || "", ext: "yaml" },
    { key: "singbox", label: "sing-box", url: sub.url_singbox, content: sub.singbox_json || "", ext: "json" },
    { key: "xray", label: "Xray", url: sub.url_xray, content: sub.xray_json || "", ext: "json" },
    { key: "anywhere", label: "Anywhere (NW3)", url: sub.url_anywhere || "", content: sub.anywhere_json || "", ext: "json" },
    { key: "uri", label: "Base64 / URI", url: sub.url_uri, content: (sub.uris || []).join("\n"), ext: "txt" },
    { key: "wg", label: "WireGuard", url: sub.url_wg, content: sub.wg_conf || "", ext: "conf" },
  ].filter((f) => f.url);
}

function renderSubscriptionBodyHtml(sub, formats, activeFmt, qrImgSrc, qrCaption) {
  const uriDetails =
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
    </details>`
      : "";

  return `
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
            <img id="sub-qr-img" src="${esc(qrImgSrc)}" alt="订阅二维码">
          </div>
          <div id="sub-qr-caption" style="font-size:12.5px;font-weight:600;">${esc(qrCaption)}</div>
          <button type="button" class="btn btn-ghost btn-xs" id="sub-copy-qr-text">复制当前二维码内容</button>
        </div>
      </div>
      ${uriDetails}
    </div>
  `;
}

export async function openSubscriptionModal(user) {
  const seq = openModal({
    title: `订阅与二维码中心 · ${user.username}`,
    large: true,
    bodyHtml: '<div class="empty-state">正在生成多格式订阅与二维码…</div>',
    footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
  });
  try {
    const sub = await apiFetch(`/users/${user.id}/subscription`);
    if (state.modalSeq !== seq) return;
    const formats = buildSubscriptionFormats(sub);
    let activeFmt = formats[0];
    let qrText = activeFmt.url;
    let qrCaption = `${activeFmt.label} 订阅链接`;
    const qrUrl = (text) => `${API_BASE}/qr.svg?text=${encodeURIComponent(text)}`;

    openModal({
      title: `订阅与二维码中心 · ${sub.username}`,
      large: true,
      bodyHtml: renderSubscriptionBodyHtml(sub, formats, activeFmt, qrUrl(qrText), qrCaption),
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

export async function handleUsersAction(action, id, target) {
  switch (action) {
    case "user-filter":
      state.userStatusFilter = target.dataset.status || "all";
      renderCurrentTab();
      return true;
    case "user-create":
      openUserModal(null);
      return true;
    case "user-edit": {
      const u = findUser(id);
      if (u) openUserModal(u);
      return true;
    }
    case "user-sub": {
      const u = findUser(id);
      if (u) openSubscriptionModal(u);
      return true;
    }
    case "user-renew": {
      const u = findUser(id);
      if (u) openRenewModal(u);
      return true;
    }
    case "user-reset-traffic": {
      const u = findUser(id);
      if (!u) return true;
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
      return true;
    }
    case "user-reset-token": {
      const u = findUser(id);
      if (!u) return true;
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
      return true;
    }
    case "user-kick": {
      const u = findUser(id);
      if (!u) return true;
      const res = await apiFetch(`/users/${u.id}/kick`, { method: "POST" });
      toast(`已断开 ${u.username} 的 ${res.kicked || 0} 条活跃连接`, "ok");
      await refreshActiveTab(false);
      return true;
    }
    case "user-delete": {
      const u = findUser(id);
      if (!u) return true;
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
      return true;
    }
    case "batch-clear":
      state.selectedUserIds.clear();
      renderCurrentTab();
      return true;
    case "batch-users":
      await openBatchUsersModal(target.dataset.batch, Array.from(state.selectedUserIds));
      return true;
    default:
      return false;
  }
}
