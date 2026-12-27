/* Dubhe Control Plane WebUI — Tab 5: 实时连接 */

import {
  $,
  apiFetch,
  confirmModal,
  esc,
  findNode,
  fmtBytes,
  formatDurationMs,
  refreshActiveTab,
  state,
  toast,
} from "./core.js";

function renderConnectionRow(c, now) {
  return `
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
        ↑ ${esc(fmtBytes(c.upload))} / ↓ ${esc(fmtBytes(c.download))}
        <div class="muted">${esc(formatDurationMs(now - (c.started_ms || now)))}</div>
      </td>
      <td>
        <button type="button" class="btn btn-danger btn-xs" data-action="conn-close" data-node="${c.node_id}" data-cid="${c.id}">断开</button>
      </td>
    </tr>
  `;
}

export function renderConnections() {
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
                  ${filtered.map((c) => renderConnectionRow(c, now)).join("")}
                </tbody>
              </table>`
        }
      </div>
    </div>
  `;
}

export async function handleConnectionsAction(action, _id, target) {
  switch (action) {
    case "conn-close":
      target.disabled = true;
      try {
        await apiFetch(`/connections/${target.dataset.node}/${target.dataset.cid}`, { method: "DELETE" });
        toast(`连接 #${target.dataset.cid} 已断开`, "ok");
        await refreshActiveTab(true);
      } finally {
        target.disabled = false;
      }
      return true;
    case "conn-close-all": {
      const sel = $("#conn-close-node-sel");
      if (!sel || !sel.value) return true;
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
      return true;
    }
    default:
      return false;
  }
}
