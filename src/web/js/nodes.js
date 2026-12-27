/* Dubhe Control Plane WebUI — Tab 2: 节点管理、日志、配置预览、部署回滚与 REALITY 探测 */

import {
  $,
  $$,
  LOG_POLL_INTERVAL_MS,
  apiFetch,
  closeModal,
  confirmModal,
  copyText,
  downloadFile,
  esc,
  findNode,
  fmtBytes,
  fmtShortTime,
  openModal,
  refreshActiveTab,
  state,
  stopLogPolling,
  toast,
} from "./core.js";

function renderNodeRow(n, inboundCountByNode) {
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
            : `<div class="muted" style="font-size:12px;margin-top:3px;">心跳 ${esc(fmtShortTime(n.last_seen_ms))}</div>`
        }
      </td>
      <td>
        <div>连接 <strong>${n.active_connections}</strong></div>
        ${
          nodeQuota > 0
            ? `<div class="mono" style="font-size:11.5px;margin-top:2px;">
                 月账 ${esc(fmtBytes(nodeUsed))} / ${esc(fmtBytes(nodeQuota))} (${nodePct.toFixed(1)}%)
               </div>
               <div class="progress-bar" style="margin-top:3px;max-width:160px;">
                 <div class="progress-fill ${nodeFillCls}" style="width:${nodePct.toFixed(1)}%"></div>
               </div>`
            : `<div class="muted mono" style="font-size:11.5px;">↑ ${esc(fmtBytes(n.total_uplink))} / ↓ ${esc(fmtBytes(n.total_downlink))}</div>`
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
}

export function renderNodes() {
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
                  ${nodes.map((n) => renderNodeRow(n, inboundCountByNode)).join("")}
                </tbody>
              </table>`
        }
      </div>
    </div>
  `;
}

function nodeQuotaToDisplay(quotaBytes) {
  let nodeQuotaVal = 0;
  let nodeQuotaUnit = "TB";
  if ((quotaBytes || 0) > 0) {
    const tb = quotaBytes / 1099511627776;
    if (tb >= 1 && Math.abs(tb * 10 - Math.round(tb * 10)) < 0.01) {
      nodeQuotaVal = Number(tb.toFixed(2));
      nodeQuotaUnit = "TB";
    } else if (quotaBytes < 1073741824) {
      nodeQuotaVal = Number((quotaBytes / 1048576).toFixed(2));
      nodeQuotaUnit = "MB";
    } else {
      nodeQuotaVal = Number((quotaBytes / 1073741824).toFixed(2));
      nodeQuotaUnit = "GB";
    }
  }
  return { nodeQuotaVal, nodeQuotaUnit };
}

function buildNodeFormHtml(n, isEdit, nodeQuotaVal, nodeQuotaUnit, extraText) {
  return `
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
          <label class="field"><span>Dubhe 可执行路径</span><input type="text" name="dubhe_bin" value="${esc(n.dubhe_bin || "dubhe")}"></label>
          <label class="field"><span>Dubhe 配置文件路径</span><input type="text" name="dubhe_config_path" value="${esc(n.dubhe_config_path || "/etc/dubhe/config.json")}"></label>
        </div>
        <div class="field-row-3">
          <label class="field"><span>Admin API 地址</span><input type="text" name="dubhe_api_addr" value="${esc(n.dubhe_api_addr || "127.0.0.1:9090")}"></label>
          <label class="field">
            <span>Admin API Token ${isEdit ? "(留空保持不变)" : "(留空自动生成)"}</span>
            <input type="password" name="dubhe_api_token" value="${isEdit ? "" : esc(n.dubhe_api_token || "")}" placeholder="${isEdit ? "留空保持原 Token 不变" : "至少 16 字节"}" autocomplete="off">
          </label>
          <label class="field"><span>PID 文件路径（可选）</span><input type="text" name="dubhe_pid_file" value="${esc(n.dubhe_pid_file || "")}" placeholder="/run/dubhe/dubhe.pid"></label>
        </div>
      </div>
      <div id="node-agent-fields" class="stack-md ${n.mode === "agent" ? "" : "hidden"}">
        <div class="section-label">Agent 远端桥接参数</div>
        <div class="field-row">
          <label class="field"><span>Agent URL</span><input type="text" name="agent_url" value="${esc(n.agent_url || "")}" placeholder="https://node.example.com:9191"></label>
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
  `;
}

function parseNodeFormPayload(form, isEdit, initialQuota) {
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
  if (isEdit && quotaValStr === initialQuota.valStr && quotaUnit === initialQuota.unit) {
    nodeQuotaBytes = initialQuota.bytes;
  } else {
    const rawQuotaVal = Number(quotaValStr);
    const unitFactor = quotaUnit === "TB" ? 1099511627776 : quotaUnit === "GB" ? 1073741824 : 1048576;
    nodeQuotaBytes = Number.isFinite(rawQuotaVal) && rawQuotaVal > 0 ? Math.round(rawQuotaVal * unitFactor) : 0;
  }

  const rawResetDay = String(fd.get("node_reset_day") || "").trim();
  const nodeResetDay = rawResetDay === "" ? null : Number(rawResetDay);
  if (nodeResetDay !== null && (!Number.isInteger(nodeResetDay) || nodeResetDay < 1 || nodeResetDay > 28)) {
    throw new Error("节点每月重置日必须在 1..28 之间");
  }

  return {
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
}

export function openNodeModal(existing = null) {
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
  const { nodeQuotaVal, nodeQuotaUnit } = nodeQuotaToDisplay(n.quota_bytes);
  const initialQuota = {
    bytes: n.quota_bytes || 0,
    valStr: String(nodeQuotaVal),
    unit: nodeQuotaUnit,
  };

  openModal({
    title: isEdit ? `编辑节点 · ${n.name}` : "新建节点",
    large: true,
    bodyHtml: buildNodeFormHtml(n, isEdit, nodeQuotaVal, nodeQuotaUnit, extraText),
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
          const payload = parseNodeFormPayload(form, isEdit, initialQuota);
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

export async function openNodeLogsModal(node) {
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

export async function openNodeConfigModal(node) {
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

export async function openDeployHistoryModal(node) {
  const seq = openModal({
    title: `历史部署与回滚 · ${node.name}`,
    large: true,
    bodyHtml: '<div class="empty-state">正在加载部署历史…</div>',
    footHtml: `<button type="button" class="btn btn-ghost" data-modal-cancel>关闭</button>`,
  });
  try {
    const list = (await apiFetch(`/nodes/${node.id}/deployments?limit=20`)) || [];
    if (state.modalSeq !== seq) return;
    const rowsHtml = list
      .map(
        (d, i) => `
      <tr>
        <td class="mono" style="white-space:nowrap;">${esc(fmtShortTime(d.created_at_ms))}</td>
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
      .join("");

    openModal({
      title: `历史部署与回滚 · ${node.name}`,
      large: true,
      bodyHtml:
        list.length === 0
          ? '<div class="empty-state">该节点暂无部署快照记录</div>'
          : `<div class="table-wrap">
              <table>
                <thead><tr><th>时间</th><th>Deployment ID</th><th>模式 / 结果</th><th>用户</th><th>说明</th><th>操作</th></tr></thead>
                <tbody>${rowsHtml}</tbody>
              </table>
            </div>
            <pre id="dep-json-preview" class="terminal-box hidden" style="margin-top:12px;"></pre>`,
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

function renderProbeReportHtml(report) {
  const rows = (report.candidates || [])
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
    .join("");

  return `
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
        <tbody>${rows}</tbody>
      </table>
    </div>
  `;
}

export function openRealityProbeModal(node) {
  openModal({
    title: `REALITY / ShadowTLS 伪装目标探测 · ${node.name}`,
    large: true,
    bodyHtml: `
      <div class="stack-md">
        <form id="probe-form" class="stack-sm">
          <div class="field-row-3">
            <label class="field"><span>额外候选域名（逗号分隔，可选）</span><input type="text" name="extra_domains" placeholder="www.cam.ac.uk, www.openssl.org"></label>
            <label class="field"><span>返回数量上限</span><input type="number" name="top_n" value="15" min="5" max="60"></label>
            <label class="field"><span>探测超时 (ms)</span><input type="number" name="timeout_ms" value="2200" min="800" max="8000"></label>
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
          resultEl.innerHTML = renderProbeReportHtml(report);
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

export async function handleNodesAction(action, id, target) {
  switch (action) {
    case "node-create":
      openNodeModal(null);
      return true;
    case "node-edit": {
      const node = findNode(id);
      if (node) openNodeModal(node);
      return true;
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
      return true;
    case "node-reset-traffic": {
      const node = findNode(id);
      if (!node) return true;
      if (!window.confirm(`确认清零节点「${node.name}」的本账期已用流量？`)) return true;
      target.disabled = true;
      try {
        await apiFetch(`/nodes/${id}/reset-traffic`, { method: "POST" });
        toast(`已清零节点 ${node.name} 本账期流量`, "ok");
        await refreshActiveTab(true);
      } finally {
        target.disabled = false;
      }
      return true;
    }
    case "node-test":
      target.disabled = true;
      try {
        const res = await apiFetch(`/nodes/${id}/test`, { method: "POST" });
        toast(res.online ? "节点健康检查通过" : `节点离线: ${res.error || "不可达"}`, res.online ? "ok" : "err");
      } finally {
        target.disabled = false;
      }
      return true;
    case "node-logs": {
      const node = findNode(id);
      if (node) openNodeLogsModal(node);
      return true;
    }
    case "node-config": {
      const node = findNode(id);
      if (node) openNodeConfigModal(node);
      return true;
    }
    case "node-deployments": {
      const node = findNode(id);
      if (node) openDeployHistoryModal(node);
      return true;
    }
    case "node-probe": {
      const node = findNode(id);
      if (node) openRealityProbeModal(node);
      return true;
    }
    case "node-delete": {
      const node = findNode(id);
      if (!node) return true;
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
      return true;
    }
    default:
      return false;
  }
}
