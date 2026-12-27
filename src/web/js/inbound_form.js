/* Dubhe Control Plane WebUI — 入站配置表单模态框（拆分自原 887 行 openInboundModal） */

import {
  $,
  $$,
  apiFetch,
  closeModal,
  esc,
  protoSpec,
  getProtocols,
  openModal,
  protoSupports,
  refreshActiveTab,
  state,
  toast,
} from "./core.js";

const ECH_KEYS = [
  "ech_public_name", "ech_rotate_days", "ech_config", "ech_private_key",
  "ech_previous_config", "ech_previous_private_key", "ech_rotated_at_ms",
];
const KTLS_KEYS = ["tls_kernel_tx", "tls_kernel_rx"];
const TLS_COMMON_KEYS = ["tls_cert_path", "tls_key_path", "sni", "allow_insecure"];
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

// ============================================================================
// Pure Template Builders
// ============================================================================

function renderBaseFields(nodes, ib, curSpec) {
  return `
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
          ${getProtocols().map((pr) => `<option value="${esc(pr.id)}" ${pr.id === ib.protocol ? "selected" : ""}>${esc(pr.label)}</option>`).join("")}
        </select>
      </label>
    </div>
    <div class="field-row-3">
      <label class="field"><span>监听 IP</span><input type="text" name="listen_ip" value="${esc(ib.listen_ip || "0.0.0.0")}"></label>
      <label class="field"><span>监听端口 *</span><input type="number" name="listen_port" min="1" max="65535" value="${ib.listen_port || 443}" required></label>
      <label class="field"><span>公网映射端口（可选）</span><input type="number" name="public_port" min="1" max="65535" value="${ib.public_port ?? ""}" placeholder="默认同监听端口"></label>
    </div>
    <label class="check-line">
      <input type="checkbox" name="enabled" ${ib.enabled ? "checked" : ""}>
      <span>启用此入站</span>
    </label>
  `;
}

export function renderSecurityFields(p) {
  return `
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
  `;
}

export function renderTransportFields(p) {
  return `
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
  `;
}

function renderRealityFields(p) {
  return `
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
  `;
}

function renderHysteria2Fields(p) {
  return `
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
  `;
}

function renderBasicProtoSections(p) {
  return `
    <div class="proto-sec stack-md" data-protos="tuic">
      <hr class="divider"><div class="section-label">TUIC v5 参数</div>
      <div class="field-row-3">
        <label class="field"><span>拥塞控制</span><input type="text" name="congestion_control" value="${esc(p.congestion_control || "bbr")}" placeholder="bbr / cubic / new_reno"></label>
        <label class="field"><span>BBR 档位</span><input type="text" name="tuic_bbr_profile" value="${esc(p.bbr_profile || "")}" placeholder="standard / aggressive"></label>
        <label class="field"><span>ALPN（逗号分隔）</span><input type="text" name="tuic_alpn" value="${esc((p.tuic_alpn || []).join(", "))}" placeholder="h3"></label>
      </div>
    </div>
    <div class="proto-sec stack-md" data-protos="anytls">
      <hr class="divider"><div class="section-label">AnyTLS 填充与会话参数</div>
      <div class="field-row">
        <label class="field"><span>Padding Scheme（可选）</span><input type="text" name="anytls_padding_scheme" value="${esc(p.anytls_padding_scheme || "")}"></label>
        <label class="field"><span>空闲会话超时 (ms)</span><input type="number" name="anytls_idle_session_timeout_ms" value="${p.anytls_idle_session_timeout_ms ?? ""}"></label>
      </div>
    </div>
    <div class="proto-sec stack-md" data-protos="shadowsocks">
      <hr class="divider"><div class="section-label">Shadowsocks / SS2022 参数</div>
      <div class="field-row">
        <label class="field"><span>加密方法</span><input type="text" name="ss_method" value="${esc(p.ss_method || "2022-blake3-aes-128-gcm")}"></label>
        <label class="field"><span>服务端 PSK</span><input type="text" name="ss_server_password" value="${esc(p.ss_server_password || "")}"></label>
      </div>
    </div>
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
    <div class="proto-sec stack-md" data-protos="nw3">
      <hr class="divider"><div class="section-label">NW3 (Nowhere v3.6) 参数</div>
      <div class="field-row-3">
        <label class="field"><span>32位 Hex Key</span><input type="text" name="nw3_key" value="${esc(p.nw3_key || "")}"></label>
        <label class="field"><span>Morph Grade</span><select name="nw3_grade"><option value="full" ${(p.nw3_grade || "full") === "full" ? "selected" : ""}>full</option><option value="core" ${p.nw3_grade === "core" ? "selected" : ""}>core</option></select></label>
        <label class="field"><span>Cipher</span><select name="nw3_cipher"><option value="chacha" ${(p.nw3_cipher || "chacha") === "chacha" ? "selected" : ""}>chacha</option><option value="aes" ${p.nw3_cipher === "aes" ? "selected" : ""}>aes</option></select></label>
      </div>
      <div class="field-row">
        <label class="field"><span>出口模式 nw3_out</span><input type="text" name="nw3_out" value="${esc(p.nw3_out || "direct")}"></label>
        <label class="field"><span>Dial（可选）</span><input type="text" name="nw3_dial" value="${esc(p.nw3_dial || "")}"></label>
      </div>
    </div>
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
    <div class="proto-sec stack-md" data-protos="naive">
      <hr class="divider"><div class="section-label">NaiveProxy 参数</div>
      <div class="toolbar-group">
        <label class="check-line"><input type="checkbox" name="naive_h3" ${p.naive_h3 ? "checked" : ""}><span>同端口启用 HTTP/3 (QUIC)</span></label>
        <label class="check-line"><input type="checkbox" name="naive_h1_padding" ${p.naive_h1_padding ? "checked" : ""}><span>H1 首八块填充与 UoT</span></label>
      </div>
    </div>
    <div class="proto-sec stack-md" data-protos="shadowtls">
      <hr class="divider"><div class="section-label">ShadowTLS v3 参数</div>
      <div class="field-row-3">
        <label class="field"><span>握手目标域名（可填 auto）</span><input type="text" name="shadowtls_handshake_server" value="${esc(p.shadowtls_handshake_server || "auto")}"></label>
        <label class="field"><span>握手端口</span><input type="number" name="shadowtls_handshake_port" value="${p.shadowtls_handshake_port ?? 443}"></label>
        <label class="field"><span>内层 Detour 入站 Tag</span><input type="text" name="shadowtls_detour" value="${esc(p.shadowtls_detour || "")}"></label>
      </div>
    </div>
    <div class="proto-sec stack-md" data-protos="dokodemo_door">
      <hr class="divider"><div class="section-label">Dokodemo-Door 转发参数</div>
      <div class="field-row-3">
        <label class="field"><span>目标地址</span><input type="text" name="dokodemo_address" value="${esc(p.dokodemo_address || "")}"></label>
        <label class="field"><span>目标端口</span><input type="number" name="dokodemo_port" value="${p.dokodemo_port ?? ""}"></label>
        <label class="field"><span>网络 (tcp/udp/tcp,udp)</span><input type="text" name="dokodemo_network" value="${esc(p.dokodemo_network || "tcp,udp")}"></label>
      </div>
    </div>
    <div class="proto-sec stack-md" data-protos="trusttunnel">
      <hr class="divider"><div class="section-label">TrustTunnel 参数</div>
      <div class="field-row">
        <label class="check-line"><input type="checkbox" name="tt_h3" ${p.tt_h3 ? "checked" : ""}><span>同端口启用 HTTP/3 (QUIC)</span></label>
        <label class="field"><span>_udp2 UDP 空闲超时 (秒，默认 120)</span><input type="number" name="tt_udp_idle_timeout_secs" min="1" value="${p.tt_udp_idle_timeout_secs ?? ""}" placeholder="120"></label>
      </div>
    </div>
  `;
}

function renderSudokuFields(p) {
  return `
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
  `;
}

export function renderProtocolSpecificFields(p, fallbackProtoLabels) {
  return `
    ${renderRealityFields(p)}
    ${renderSecurityFields(p)}
    ${renderTransportFields(p)}
    ${renderHysteria2Fields(p)}
    ${renderBasicProtoSections(p)}
    ${renderSudokuFields(p)}
    <details class="details-box" data-cap="fallbacks">
      <summary>Fallbacks 回落配置 JSON（${esc(fallbackProtoLabels || "支持回落的协议")} 伪装站点回落）</summary>
      <div style="margin-top:10px;">
        <textarea name="fallbacks" rows="4" placeholder='[{"dest":"127.0.0.1:8088"}]'>${esc(p.fallbacks && p.fallbacks.length ? JSON.stringify(p.fallbacks, null, 2) : "")}</textarea>
      </div>
    </details>
  `;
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
}

export function syncInboundFieldVisibility(form, body, proto) {
  const spec = protoSpec(proto);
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
}

function syncSudokuHttpmaskState(form) {
  const disabled = Boolean(form.elements.sudoku_httpmask_disable?.checked);
  ["sudoku_httpmask_mode", "sudoku_httpmask_path_root", "sudoku_httpmask_host", "sudoku_httpmask_tls"].forEach((name) => {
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
}

// ============================================================================
// Form Data Collection & Pruning
// ============================================================================

export function pruneInactiveParams(rawParams, proto, protoChanged) {
  const allowTls = protoSupports(proto, "tls");
  const allowEch = protoSupports(proto, "ech");
  const allowKtls = protoSupports(proto, "ktls");
  const allowTransport = protoSupports(proto, "transport");
  const allowFallbacks = protoSupports(proto, "fallbacks");
  const allowProxyProtocol = protoSupports(proto, "proxy_protocol");

  // 切换协议时以干净对象重建，仅保留对新协议仍有意义的通用字段，避免旧协议脏键残留
  let params;
  if (protoChanged) {
    params = {};
    const keepKeys = [];
    if (allowProxyProtocol) keepKeys.push("proxy_protocol_trusted");
    if (allowFallbacks) keepKeys.push("fallbacks");
    if (allowTls) keepKeys.push(...TLS_COMMON_KEYS);
    for (const k of keepKeys) {
      if (rawParams && rawParams[k] !== undefined) {
        params[k] = JSON.parse(JSON.stringify(rawParams[k]));
      }
    }
  } else {
    params = JSON.parse(JSON.stringify(rawParams || {}));
  }

  if (!allowEch) ECH_KEYS.forEach((k) => delete params[k]);
  if (!allowKtls) KTLS_KEYS.forEach((k) => delete params[k]);
  if (!allowTransport) TRANSPORT_KEYS.forEach((k) => delete params[k]);
  if (!allowTls) TLS_COMMON_KEYS.forEach((k) => delete params[k]);
  if (!allowFallbacks) delete params.fallbacks;
  if (!allowProxyProtocol) delete params.proxy_protocol_trusted;

  return { params, allowTls, allowEch, allowKtls, allowTransport, allowFallbacks };
}

function makeFieldHelpers(fd, params) {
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
  return { strOpt, numOpt, setOrDel };
}

function collectSecurityParams(fd, params, allowTls, allowKtls, allowEch, { strOpt, numOpt, setOrDel }) {
  if (!allowTls) return;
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

function collectTransportParams(fd, params, proto, { strOpt, numOpt, setOrDel }) {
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

function collectSudokuParams(fd, params, protoChanged, { strOpt, numOpt, setOrDel }) {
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

function collectProtocolSpecificParams(fd, params, proto, protoChanged, helpers) {
  const { strOpt, numOpt, setOrDel } = helpers;
  if (proto === "vless_reality") {
    setOrDel("reality_target", strOpt("reality_target"));
    setOrDel("reality_target_port", numOpt("reality_target_port"));
    setOrDel("reality_server_name", strOpt("reality_server_name"));
    setOrDel("reality_short_id", strOpt("reality_short_id"));
    setOrDel("reality_private_key", strOpt("reality_private_key"));
    setOrDel("reality_public_key", strOpt("reality_public_key"));
    setOrDel("reality_mldsa65_seed", strOpt("reality_mldsa65_seed"));
    setOrDel("reality_mldsa65_verify", strOpt("reality_mldsa65_verify"));
  } else if (proto === "hysteria2") {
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
    const alpn = String(fd.get("tuic_alpn") || "").split(",").map((s) => s.trim()).filter(Boolean);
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
    collectSudokuParams(fd, params, protoChanged, helpers);
  }
}

export function collectInboundParams(fd, rawParams, proto, protoChanged) {
  const { params, allowTls, allowEch, allowKtls, allowTransport, allowFallbacks } =
    pruneInactiveParams(rawParams, proto, protoChanged);
  const helpers = makeFieldHelpers(fd, params);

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

  collectSecurityParams(fd, params, allowTls, allowKtls, allowEch, helpers);
  if (allowTransport) {
    collectTransportParams(fd, params, proto, helpers);
  }
  collectProtocolSpecificParams(fd, params, proto, protoChanged, helpers);

  return { params, numOpt: helpers.numOpt };
}

// ============================================================================
// Modal Entrypoint
// ============================================================================

export function openInboundModal(existing = null, preselectedNodeId = null) {
  const nodes = state.overview.nodes || [];
  if (nodes.length === 0) {
    toast("请先创建一个节点", "warn");
    return;
  }
  const isEdit = Boolean(existing);
  const defaultProto = "vless_reality";
  const defaultSpec = protoSpec(defaultProto);
  const matchedNode = preselectedNodeId != null
    ? nodes.find((n) => String(n.id) === String(preselectedNodeId))
    : null;
  const ib = existing || {
    node_id: matchedNode ? matchedNode.id : nodes[0].id,
    tag: "",
    protocol: defaultProto,
    listen_ip: "0.0.0.0",
    listen_port: defaultSpec?.default_port || 443,
    public_port: null,
    enabled: true,
    params: {},
  };
  const p = ib.params || {};
  const curSpec = protoSpec(ib.protocol);
  const fallbackProtoLabels = getProtocols()
    .filter((pr) => pr.supports_fallbacks)
    .map((pr) => pr.label)
    .join(" / ");

  openModal({
    title: isEdit ? `编辑入站 · ${ib.tag}` : "新建协议入站",
    large: true,
    bodyHtml: `
      <form id="inbound-form" class="stack-md">
        ${renderBaseFields(nodes, ib, curSpec)}
        ${renderProtocolSpecificFields(p, fallbackProtoLabels)}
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

      protoSel.addEventListener("change", () => {
        const nextProto = protoSel.value;
        applyCreateDefaults(form, prevProto, nextProto, isEdit);
        prevProto = nextProto;
        syncInboundFieldVisibility(form, body, nextProto);
      });
      syncInboundFieldVisibility(form, body, protoSel.value);

      const hmDisableEl = form.elements.sudoku_httpmask_disable;
      if (hmDisableEl) hmDisableEl.addEventListener("change", () => syncSudokuHttpmaskState(form));
      syncSudokuHttpmaskState(form);

      bindInboundKeygenButtons(form, body, protoSel);

      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const btn = $("#ib-save-btn");
        btn.disabled = true;
        try {
          const fd = new FormData(form);
          const proto = String(fd.get("protocol"));
          const protoChanged = isEdit && ib.protocol !== proto;
          const { params, numOpt } = collectInboundParams(fd, p, proto, protoChanged);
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
