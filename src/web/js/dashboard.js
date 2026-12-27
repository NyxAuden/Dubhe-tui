/* Dubhe Control Plane WebUI — Tab 1: 总览仪表盘 */

import {
  $,
  $$,
  esc,
  fmtBytes,
  fmtShortTime,
  levelBadgeHtml,
  state,
} from "./core.js";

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

  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH * i) / 4;
    const val = maxVal * (1 - i / 4);
    gridLines.push(`
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="currentColor" stroke-opacity="0.12" stroke-dasharray="3 3"/>
      <text x="${padL - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10.5" fill="var(--muted)">${esc(fmtBytes(val))}</text>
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
          <title>${esc(p.day)} | 总计 ${esc(fmtBytes(total))} (↓ ${esc(fmtBytes(down))} / ↑ ${esc(fmtBytes(up))})</title>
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

export function bindDashboardChartEvents() {
  const info = $("#chart-hover-info");
  if (!info) return;
  $$(".chart-bar-group").forEach((g) => {
    g.addEventListener("mouseenter", () => {
      const day = g.dataset.day;
      const up = Number(g.dataset.up) || 0;
      const down = Number(g.dataset.down) || 0;
      const total = Number(g.dataset.total) || 0;
      info.innerHTML = `
        <span><strong>${esc(day)}</strong> · 总计 <strong>${esc(fmtBytes(total))}</strong> <span class="muted">(↓ ${esc(fmtBytes(down))} / ↑ ${esc(fmtBytes(up))})</span></span>
        <div class="chart-legend">
          <span class="chart-legend-item"><i class="swatch swatch-down"></i>下行</span>
          <span class="chart-legend-item"><i class="swatch swatch-up"></i>上行</span>
        </div>
      `;
    });
  });
}

function renderKpiSection(ov) {
  const totalTraffic = (ov.cluster_uplink || 0) + (ov.cluster_downlink || 0);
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
        <span class="kpi-value">${esc(fmtBytes(totalTraffic))}</span>
        <span class="kpi-sub">↑ ${esc(fmtBytes(ov.cluster_uplink))} · ↓ ${esc(fmtBytes(ov.cluster_downlink))}</span>
      </div>
    </section>
  `;
}

function renderNodeHealthList(nodes) {
  if (nodes.length === 0) {
    return '<div class="empty-state">尚未添加任何节点</div>';
  }
  return nodes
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
    .join("");
}

function renderRecentAuditCards(recentSubs, events) {
  const subsHtml =
    recentSubs.length === 0
      ? '<div class="empty-state">暂无订阅拉取记录</div>'
      : `<table>
          <thead><tr><th>时间</th><th>用户</th><th>来源 IP</th><th>格式</th><th>状态</th></tr></thead>
          <tbody>
            ${recentSubs
              .map(
                (l) => `
              <tr>
                <td class="mono">${esc(fmtShortTime(l.ts_ms))}</td>
                <td><strong>${esc(l.username)}</strong></td>
                <td class="mono">${esc(l.client_ip)}</td>
                <td><span class="badge badge-muted">${esc(l.format)}</span></td>
                <td><span class="badge ${l.status_code === 200 ? "badge-ok" : "badge-err"}">${l.status_code}</span></td>
              </tr>
            `
              )
              .join("")}
          </tbody>
        </table>`;

  const eventsHtml =
    events.length === 0
      ? '<div class="empty-state">暂无事件记录</div>'
      : `<table>
          <thead><tr><th>时间</th><th>级别</th><th>模块</th><th>消息</th></tr></thead>
          <tbody>
            ${events
              .map(
                (e) => `
              <tr>
                <td class="mono" style="white-space:nowrap;">${esc(fmtShortTime(e.ts_ms))}</td>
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
    <section class="grid-2">
      <div class="card">
        <div class="card-head">
          <h3 class="card-title">近期订阅拉取审计</h3>
          <button type="button" class="btn btn-ghost btn-xs" data-action="goto-tab" data-tab="settings">全部日志 →</button>
        </div>
        <div class="card-body card-body-flush table-wrap">${subsHtml}</div>
      </div>
      <div class="card">
        <div class="card-head">
          <h3 class="card-title">系统事件流</h3>
          <button type="button" class="btn btn-ghost btn-xs" data-action="goto-tab" data-tab="settings">全部事件 →</button>
        </div>
        <div class="card-body card-body-flush table-wrap">${eventsHtml}</div>
      </div>
    </section>
  `;
}

export function renderDashboard() {
  const ov = state.overview;
  const nodes = ov.nodes || [];
  const recentSubs = (ov.recent_sub_logs || []).slice(0, 8);
  const events = (ov.events || []).slice(0, 10);

  return `
    ${renderKpiSection(ov)}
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
          ${renderNodeHealthList(nodes)}
        </div>
      </div>
    </section>
    ${renderRecentAuditCards(recentSubs, events)}
  `;
}
