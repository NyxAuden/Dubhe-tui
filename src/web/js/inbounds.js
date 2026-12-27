/* Dubhe Control Plane WebUI — Tab 3: 入站列表与 ECH 轮换 */

import {
  $,
  apiFetch,
  closeModal,
  confirmModal,
  esc,
  findInbound,
  protoSpec,
  openModal,
  refreshActiveTab,
  state,
  toast,
} from "./core.js";
import { openInboundModal } from "./inbound_form.js";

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

function renderInboundRow(ib, nodeMap) {
  const node = nodeMap[ib.node_id];
  const pmeta = protoSpec(ib.protocol);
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
    </tr>
  `;
}

export function renderInbounds() {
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
                  ${filtered.map((ib) => renderInboundRow(ib, nodeMap)).join("")}
                </tbody>
              </table>`
        }
      </div>
    </div>
  `;
}

export function openRotateEchModal(ib) {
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

export async function handleInboundsAction(action, id, target) {
  switch (action) {
    case "inbound-create":
      openInboundModal(null, state.inboundNodeFilter !== "all" ? state.inboundNodeFilter : null);
      return true;
    case "inbound-edit": {
      const ib = findInbound(id);
      if (ib) openInboundModal(ib);
      return true;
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
      return true;
    case "inbound-rotate-ech": {
      const ib = findInbound(id);
      if (ib) openRotateEchModal(ib);
      return true;
    }
    case "inbound-delete": {
      const ib = findInbound(id);
      if (!ib) return true;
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
      return true;
    }
    default:
      return false;
  }
}
