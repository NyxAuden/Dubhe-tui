//! 入站表单双向映射：显式索引常量、Add/Edit 共享构建与提交、`extra` 编解码同源共处。

use anyhow::Result;

use crate::api_client::PanelClient;
use crate::models::{CreateInboundRequest, Inbound, InboundParams, InboundProtocol, Node};

use super::super::state::{AppState, FormField, FormKind, FormModal, FormSelector, Modal};
use super::{form_sel_idx, form_val, opt_non_empty, parse_tui_bool, tokenize_kv};

pub const TRANSPORT_CHOICES: &[&str] = &[
    "default/raw",
    "ws",
    "grpc",
    "xhttp",
    "httpupgrade",
    "kcp",
    "http",
    "quic",
];

pub const SEL_NODE: usize = 0;
pub const SEL_PROTOCOL: usize = 1;
pub const SEL_TRANSPORT: usize = 2;

pub const IDX_TAG: usize = 0;
pub const IDX_PORT: usize = 1;
pub const IDX_PUBLIC_PORT: usize = 2;
pub const IDX_SNI: usize = 3;
pub const IDX_CERT: usize = 4;
pub const IDX_KEY: usize = 5;
pub const IDX_EXTRA: usize = 6;
pub const IDX_ECH_ROTATE: usize = 7;
pub const IDX_HY2_HOP: usize = 8;
pub const IDX_MASQUERADE: usize = 9;
pub const IDX_PQ: usize = 10;

pub fn protocol_defaults(
    proto: InboundProtocol,
) -> (&'static str, u16, &'static str, &'static str) {
    let spec = proto.spec();
    (
        spec.default_tag,
        spec.default_port,
        spec.default_sni,
        spec.extra_hint,
    )
}

impl FormModal {
    pub fn sync_inbound_protocol_defaults(&mut self) {
        if !matches!(self.kind, FormKind::AddInbound { .. }) {
            return;
        }
        let Some(proto_sel) = self.selectors.get(SEL_PROTOCOL) else {
            return;
        };
        let proto = InboundProtocol::ALL
            .get(proto_sel.selected)
            .copied()
            .unwrap_or(InboundProtocol::VlessReality);
        let (tag, port, sni, extra_hint) = protocol_defaults(proto);
        if let Some(f) = self.fields.get_mut(IDX_TAG) {
            f.set_default(tag, "节点内唯一标识");
        }
        if let Some(f) = self.fields.get_mut(IDX_PORT) {
            f.set_default(port.to_string(), "1-65535");
        }
        if let Some(f) = self.fields.get_mut(IDX_SNI) {
            f.set_default(sni, "REALITY 伪装目标或 TLS SNI");
        }
        if let Some(f) = self.fields.get_mut(IDX_EXTRA) {
            f.hint = extra_hint.to_owned();
        }
    }
}

fn inbound_selectors(
    nodes: &[Node],
    node_idx: usize,
    proto_idx: usize,
    tr_idx: usize,
) -> (Vec<i64>, Vec<FormSelector>) {
    let node_ids: Vec<i64> = nodes.iter().map(|n| n.id).collect();
    let node_names: Vec<String> = nodes
        .iter()
        .map(|n| format!("#{} {}", n.id, n.name))
        .collect();
    let selectors = vec![
        FormSelector {
            label: "所属节点",
            choices: node_names,
            selected: node_idx,
        },
        FormSelector {
            label: "协议类型",
            choices: InboundProtocol::ALL
                .iter()
                .map(|p| p.label().to_owned())
                .collect(),
            selected: proto_idx,
        },
        FormSelector {
            label: "传输层",
            choices: TRANSPORT_CHOICES.iter().map(|s| (*s).to_owned()).collect(),
            selected: tr_idx,
        },
    ];
    (node_ids, selectors)
}

fn inbound_form_fields(existing: Option<&Inbound>) -> Vec<FormField> {
    let pick = |e: &'static str, a: &'static str| if existing.is_some() { e } else { a };
    let p = existing.map(|i| &i.params);
    let sni_val = existing
        .map(|inb| match inb.protocol {
            InboundProtocol::VlessReality => inb
                .params
                .reality_server_name
                .clone()
                .or_else(|| inb.params.reality_target.clone())
                .unwrap_or_default(),
            InboundProtocol::ShadowTls => inb
                .params
                .shadowtls_handshake_server
                .clone()
                .unwrap_or_default(),
            _ => inb.params.sni.clone().unwrap_or_default(),
        })
        .unwrap_or_else(|| "auto".to_owned());
    let extra_hint = existing.map_or("REALITY 密钥与 ShortID 留空自动生成", |inb| {
        protocol_defaults(inb.protocol).3
    });
    let hy2_hop = p
        .map(|p| match (&p.hy2_ports, p.hy2_hop_interval) {
            (Some(ports), Some(sec)) if !ports.trim().is_empty() && sec > 0 => {
                format!("{ports}@{sec}")
            }
            (Some(ports), _) if !ports.trim().is_empty() => ports.clone(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let masq = p
        .and_then(|p| {
            p.masquerade
                .as_ref()
                .and_then(|m| m.get("url"))
                .or_else(|| p.fallbacks.first().and_then(|fb| fb.get("dest")))
                .and_then(|v| v.as_str())
        })
        .unwrap_or_default();
    let pq = if p.is_some_and(|p| {
        p.vless_decryption
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty() && s.trim() != "none")
    }) {
        "enabled"
    } else {
        ""
    };
    vec![
        FormField::new(
            "入站 Tag",
            existing.map_or("reality-443", |i| i.tag.as_str()),
            "节点内唯一标识",
        ),
        FormField::new(
            "监听端口",
            existing.map_or_else(|| "443".to_owned(), |i| i.listen_port.to_string()),
            "1-65535",
        ),
        FormField::new(
            "公网端口",
            existing
                .and_then(|i| i.public_port.map(|v| v.to_string()))
                .unwrap_or_default(),
            "留空则同监听端口",
        ),
        FormField::new(
            "SNI / 目标",
            sni_val,
            pick(
                "REALITY 伪装目标或 TLS SNI",
                "填 auto 自动实测最近目标，或手填 REALITY/TLS 域名",
            ),
        ),
        FormField::new(
            "TLS 证书路径",
            p.and_then(|p| p.tls_cert_path.as_deref())
                .unwrap_or_default(),
            pick(
                "TLS/HY2/TUIC/Trojan 必填",
                "TLS/HY2/TUIC/Trojan 必填（可在入站页按 g 生成）",
            ),
        ),
        FormField::new(
            "TLS 私钥路径",
            p.and_then(|p| p.tls_key_path.as_deref())
                .unwrap_or_default(),
            "TLS/HY2/TUIC/Trojan 必填",
        ),
        FormField::new(
            "扩展参数",
            existing.map(format_inbound_extra).unwrap_or_default(),
            extra_hint,
        ),
        FormField::new(
            "ECH 轮换天数",
            p.and_then(|p| p.ech_rotate_days.filter(|d| *d > 0))
                .map(|d| d.to_string())
                .unwrap_or_default(),
            pick(
                "如 14（填>0 自动启用并定期轮换 ECH，留空/0 仅手动）",
                "如 14（填>0 自动启用并定期轮换 ECH）",
            ),
        ),
        FormField::new(
            "Hy2 端口跳跃",
            hy2_hop,
            pick(
                "如 20000-25000 或 20000-25000@30（留空关闭）",
                "如 20000-25000 或 20000-25000@30",
            ),
        ),
        FormField::new(
            "回落 / 反代伪装",
            masq,
            "Hy2 填 https://... 反代；AnyTLS/VLESS 填 host:port 回落",
        ),
        FormField::new(
            "后量子加密(PQ)",
            pq,
            pick(
                "VLESS 填 auto 自动生成，填 off 清除，保持 enabled 不变",
                "VLESS 填 auto 自动生成，填 off 清除",
            ),
        ),
    ]
}

impl AppState {
    pub fn open_add_inbound_modal(&mut self) {
        let Some(ov) = &self.overview else {
            self.set_toast(true, "尚未加载数据");
            return;
        };
        if ov.nodes.is_empty() {
            self.set_toast(true, "请先在 [2 节点] 中添加至少一个节点");
            return;
        }
        let initial_node_idx = self
            .current_node()
            .and_then(|n| ov.nodes.iter().position(|x| x.id == n.id))
            .unwrap_or(0);
        let (node_ids, selectors) = inbound_selectors(&ov.nodes, initial_node_idx, 0, 0);
        let mut modal = FormModal {
            kind: FormKind::AddInbound { node_ids },
            title: "新增协议入站（切协议自动填默认端口，密钥留空自动生成）".to_owned(),
            selectors,
            focused: SEL_PROTOCOL,
            fields: inbound_form_fields(None),
        };
        modal.sync_inbound_protocol_defaults();
        self.modal = Some(Modal::Form(modal));
        self.dirty = true;
    }

    pub fn open_edit_inbound_modal(&mut self) {
        let Some(ov) = &self.overview else { return };
        let Some(inb) = self.current_inbound() else {
            return;
        };
        let node_idx = ov
            .nodes
            .iter()
            .position(|n| n.id == inb.node_id)
            .unwrap_or(0);
        let proto_idx = InboundProtocol::ALL
            .iter()
            .position(|p| *p == inb.protocol)
            .unwrap_or(0);
        let tr_idx = inb
            .params
            .transport_type
            .as_deref()
            .and_then(|t| {
                TRANSPORT_CHOICES
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(t))
            })
            .unwrap_or(0);
        let (node_ids, selectors) = inbound_selectors(&ov.nodes, node_idx, proto_idx, tr_idx);
        let title = format!("编辑入站 [{}]（保留已有私钥，修改即时触发热更新）", inb.tag);
        let fields = inbound_form_fields(Some(&inb));
        self.modal = Some(Modal::Form(FormModal {
            kind: FormKind::EditInbound {
                inbound_id: inb.id,
                node_ids,
                listen_ip: inb.listen_ip,
                enabled: inb.enabled,
                original_params: Box::new(inb.params),
            },
            title,
            selectors,
            focused: 3,
            fields,
        }));
        self.dirty = true;
    }
}

struct SudokuStrField {
    key: &'static str,
    aliases: &'static [&'static str],
    emit: bool,
    get: fn(&InboundParams) -> &Option<String>,
    get_mut: fn(&mut InboundParams) -> &mut Option<String>,
}

macro_rules! sudoku_str_field {
    ($key:expr, $aliases:expr, $emit:expr, $field:ident) => {
        SudokuStrField {
            key: $key,
            aliases: $aliases,
            emit: $emit,
            get: |p| &p.$field,
            get_mut: |p| &mut p.$field,
        }
    };
}

const SUDOKU_STR_FIELDS: &[SudokuStrField] = &[
    sudoku_str_field!("mode", &["mode", "httpmask"], true, sudoku_httpmask_mode),
    sudoku_str_field!("aead", &["aead"], true, sudoku_aead),
    sudoku_str_field!("table", &["table"], true, sudoku_table_type),
    sudoku_str_field!("custom", &["custom"], true, sudoku_custom_table),
    sudoku_str_field!(
        "path",
        &["path", "path_root"],
        true,
        sudoku_httpmask_path_root
    ),
    sudoku_str_field!("key", &["key"], false, sudoku_key),
];

fn format_inbound_extra(inb: &Inbound) -> String {
    let p = &inb.params;
    match inb.protocol {
        InboundProtocol::Hysteria2 => p.obfs_password.clone().unwrap_or_default(),
        InboundProtocol::Shadowsocks => p.ss_method.clone().unwrap_or_default(),
        InboundProtocol::Wireguard => p.wg_subnet.clone().unwrap_or_default(),
        InboundProtocol::VmessWs
        | InboundProtocol::VlessTls
        | InboundProtocol::VlessReality
        | InboundProtocol::TrojanTls => p
            .ws_path
            .clone()
            .or_else(|| p.grpc_path.clone())
            .or_else(|| p.xhttp_path.clone())
            .or_else(|| p.httpupgrade_path.clone())
            .or_else(|| p.http_path.clone())
            .unwrap_or_default(),
        InboundProtocol::Tuic => p.congestion_control.clone().unwrap_or_default(),
        InboundProtocol::Nw3 => match (&p.nw3_grade, &p.nw3_cipher) {
            (Some(g), Some(c)) => format!("{g}:{c}"),
            (Some(g), None) => g.clone(),
            _ => String::new(),
        },
        InboundProtocol::Snell => {
            let v = p.snell_version.unwrap_or(6);
            match p.snell_mode.as_deref().or(p.snell_obfs_mode.as_deref()) {
                Some(m) => format!("{v}:{m}"),
                None => v.to_string(),
            }
        }
        InboundProtocol::Naive => if p.naive_h3 { "h3" } else { "" }.to_owned(),
        InboundProtocol::ShadowTls => p.shadowtls_detour.clone().unwrap_or_default(),
        InboundProtocol::DokodemoDoor => match (&p.dokodemo_address, p.dokodemo_port) {
            (Some(a), Some(port)) if a.contains(':') && !a.starts_with('[') => {
                format!("[{a}]:{port}")
            }
            (Some(a), Some(port)) => format!("{a}:{port}"),
            (Some(a), None) => a.clone(),
            _ => String::new(),
        },
        InboundProtocol::TrustTunnel => {
            let mut parts = vec![format!("h3={}", p.tt_h3)];
            if let Some(idle) = p.tt_udp_idle_timeout_secs.filter(|s| *s > 0) {
                parts.push(format!("idle={idle}"));
            }
            parts.join(" ")
        }
        InboundProtocol::Sudoku => format_sudoku_extra(p),
        _ => String::new(),
    }
}

fn format_sudoku_extra(p: &InboundParams) -> String {
    let mut parts = Vec::new();
    for spec in SUDOKU_STR_FIELDS {
        if spec.emit
            && let Some(v) = (spec.get)(p).as_deref().filter(|s| !s.is_empty())
        {
            parts.push(format!("{}={v}", spec.key));
        }
    }
    if p.sudoku_padding_min.is_some() || p.sudoku_padding_max.is_some() {
        let (min, max) = p.effective_sudoku_padding();
        parts.push(format!("pad={min}-{max}"));
    }
    if p.sudoku_pure_downlink == Some(false) {
        parts.push("pure=false".to_owned());
    }
    if p.sudoku_httpmask_tls {
        parts.push("tls=true".to_owned());
    }
    if p.sudoku_httpmask_disable {
        parts.push("disable=true".to_owned());
    }
    if let Some(mux) = p
        .sudoku_multiplex
        .as_deref()
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("off"))
    {
        parts.push(format!("mux={mux}"));
    }
    parts.join(" ")
}

fn parse_sudoku_extra(params: &mut InboundParams, raw: &str) -> Result<()> {
    for tok in tokenize_kv(raw) {
        if let Some((k, v)) = tok.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if let Some(spec) = SUDOKU_STR_FIELDS
                .iter()
                .find(|s| s.aliases.contains(&key.as_str()))
            {
                *(spec.get_mut)(params) = opt_non_empty(val);
                continue;
            }
            match key.as_str() {
                "pad" | "padding" => {
                    if val.is_empty() {
                        params.sudoku_padding_min = None;
                        params.sudoku_padding_max = None;
                    } else {
                        let (min_s, max_s) = val.split_once('-').ok_or_else(|| {
                            anyhow::anyhow!("Sudoku pad 格式必须为 min-max（如 pad=10-30）: {val}")
                        })?;
                        let min: u8 = min_s
                            .trim()
                            .parse()
                            .map_err(|_| anyhow::anyhow!("Sudoku padding_min 无效: {min_s}"))?;
                        let max: u8 = max_s
                            .trim()
                            .parse()
                            .map_err(|_| anyhow::anyhow!("Sudoku padding_max 无效: {max_s}"))?;
                        if min > 100 || max > 100 || min > max {
                            anyhow::bail!("Sudoku pad 必须满足 0 <= min <= max <= 100: {val}");
                        }
                        params.sudoku_padding_min = Some(min);
                        params.sudoku_padding_max = Some(max);
                    }
                }
                "pure" => params.sudoku_pure_downlink = Some(parse_tui_bool(val, "pure")?),
                "tls" => params.sudoku_httpmask_tls = parse_tui_bool(val, "tls")?,
                "mux" | "multiplex" => {
                    params.sudoku_multiplex = (!val.is_empty() && !val.eq_ignore_ascii_case("off"))
                        .then(|| val.to_owned());
                }
                "disable" => params.sudoku_httpmask_disable = parse_tui_bool(val, "disable")?,
                other => anyhow::bail!(
                    "Sudoku 不支持的参数键: {other}（支持 mode/aead/table/custom/pad/pure/path/tls/mux/disable/key）"
                ),
            }
        } else {
            let low = tok.trim().to_ascii_lowercase();
            if matches!(low.as_str(), "legacy" | "stream" | "poll" | "auto" | "ws") {
                params.sudoku_httpmask_mode = Some(low);
            } else {
                anyhow::bail!("Sudoku 无效参数片段: {tok}（应为 key=value 或合法模式）");
            }
        }
    }
    Ok(())
}

fn parse_inbound_extra(
    protocol: InboundProtocol,
    transport_choice: Option<&str>,
    sni: Option<String>,
    extra: Option<String>,
    params: &mut InboundParams,
) -> Result<()> {
    match protocol {
        InboundProtocol::VlessReality => {
            params.reality_target = sni.clone();
            params.reality_server_name = sni;
            if let Some(path) = extra.filter(|s| s.starts_with('/')) {
                assign_transport_path(params, transport_choice, path);
            }
        }
        InboundProtocol::Hysteria2 => params.obfs_password = extra,
        InboundProtocol::Shadowsocks => params.ss_method = extra,
        InboundProtocol::Wireguard => params.wg_subnet = extra,
        InboundProtocol::VmessWs | InboundProtocol::VlessTls | InboundProtocol::TrojanTls => {
            if let Some(path) = extra {
                assign_transport_path(params, transport_choice, path);
            }
        }
        InboundProtocol::Tuic => params.congestion_control = extra,
        InboundProtocol::Nw3 => {
            if let Some(raw) = extra {
                let mut parts = raw.split(':');
                if let Some(g) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
                    params.nw3_grade = Some(g.to_owned());
                }
                if let Some(c) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
                    params.nw3_cipher = Some(c.to_owned());
                }
            }
        }
        InboundProtocol::Snell => {
            if let Some(raw) = extra {
                let mut parts = raw.split(':');
                if let Some(v) = parts.next().and_then(|s| s.trim().parse::<u8>().ok()) {
                    params.snell_version = Some(v);
                }
                if let Some(m) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
                    if params.snell_version == Some(6) {
                        params.snell_mode = Some(m.to_owned());
                    } else {
                        params.snell_obfs_mode = Some(m.to_owned());
                    }
                }
            }
        }
        InboundProtocol::Naive => {
            if let Some(raw) = extra {
                let tokens = tokenize_kv(&raw);
                if tokens.len() > 1 {
                    anyhow::bail!("Naive 参数格式无效: {raw}");
                }
                let tok = tokens[0].trim().to_ascii_lowercase();
                if let Some((k, v)) = tok.split_once('=') {
                    if k.trim() != "h3" {
                        anyhow::bail!("Naive 不支持的参数键: {}", k.trim());
                    }
                    params.naive_h3 = parse_tui_bool(v.trim(), "h3")?;
                } else {
                    params.naive_h3 =
                        matches!(tok.as_str(), "h3" | "quic") || parse_tui_bool(&tok, "h3")?;
                }
            } else {
                params.naive_h3 = false;
            }
        }
        InboundProtocol::ShadowTls => {
            params.shadowtls_handshake_server = sni;
            params.shadowtls_detour = extra;
        }
        InboundProtocol::DokodemoDoor => {
            if let Some(raw) = extra {
                parse_dokodemo_extra(params, raw.trim())?;
            }
        }
        InboundProtocol::TrustTunnel => {
            if let Some(raw) = extra {
                parse_trusttunnel_extra(params, &raw)?;
            }
        }
        InboundProtocol::Sudoku => {
            if let Some(raw) = extra {
                parse_sudoku_extra(params, &raw)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_dokodemo_extra(params: &mut InboundParams, trimmed: &str) -> Result<()> {
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        params.dokodemo_address = Some(sock.ip().to_string());
        params.dokodemo_port = Some(sock.port());
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("Dokodemo-Door IPv6 地址缺少 ']': {trimmed}"))?;
        params.dokodemo_address = Some(host.trim().to_owned());
        if let Some(port_str) = after.strip_prefix(':') {
            params.dokodemo_port = Some(
                port_str
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("Dokodemo-Door 目标端口无效: {port_str}"))?,
            );
        } else if !after.trim().is_empty() {
            anyhow::bail!("Dokodemo-Door 地址格式无效: {trimmed}");
        }
    } else if trimmed.parse::<std::net::IpAddr>().is_ok() {
        // 无端口的纯 IPv6/IPv4 地址，避免裸 rsplit_once(':') 误切分 IPv6
        params.dokodemo_address = Some(trimmed.to_owned());
    } else if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        params.dokodemo_port = Some(
            port_str
                .trim()
                .parse::<u16>()
                .map_err(|_| anyhow::anyhow!("Dokodemo-Door 目标端口无效: {port_str}"))?,
        );
        params.dokodemo_address = Some(host.trim().to_owned());
    } else {
        params.dokodemo_address = Some(trimmed.to_owned());
    }
    Ok(())
}

fn parse_trusttunnel_extra(params: &mut InboundParams, raw: &str) -> Result<()> {
    for tok in tokenize_kv(raw) {
        if let Some((k, v)) = tok.split_once('=') {
            let val = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "h3" => params.tt_h3 = parse_tui_bool(val, "h3")?,
                "idle" | "udp_idle" | "udp_idle_timeout_secs" => {
                    params.tt_udp_idle_timeout_secs = if val.is_empty() {
                        None
                    } else {
                        let secs: u64 = val.parse().map_err(|_| {
                            anyhow::anyhow!("TrustTunnel idle 超时必须为正整数秒: {val}")
                        })?;
                        if secs == 0 {
                            anyhow::bail!("TrustTunnel idle 超时不得为 0");
                        }
                        Some(secs)
                    };
                }
                other => anyhow::bail!("TrustTunnel 不支持的参数键: {other}"),
            }
        } else {
            let low = tok.trim().to_ascii_lowercase();
            params.tt_h3 = matches!(low.as_str(), "h3" | "quic") || parse_tui_bool(&low, "h3")?;
        }
    }
    Ok(())
}

fn assign_transport_path(params: &mut InboundParams, transport: Option<&str>, path: String) {
    match transport {
        Some("grpc") => params.grpc_path = Some(path),
        Some("xhttp") => params.xhttp_path = Some(path),
        Some("httpupgrade") => params.httpupgrade_path = Some(path),
        Some("http") => params.http_path = Some(path),
        _ => params.ws_path = Some(path),
    }
}

pub(crate) fn build_inbound_request<'a>(
    node_id: i64,
    protocol: InboundProtocol,
    transport_choice: Option<&str>,
    listen_ip: &str,
    enabled: bool,
    mut params: InboundParams,
    val: impl Fn(usize) -> &'a str,
) -> Result<CreateInboundRequest> {
    let listen_port: u16 = val(IDX_PORT)
        .parse()
        .map_err(|_| anyhow::anyhow!("监听端口必须为 1-65535"))?;
    let public_port = if val(IDX_PUBLIC_PORT).is_empty() {
        None
    } else {
        Some(
            val(IDX_PUBLIC_PORT)
                .parse()
                .map_err(|_| anyhow::anyhow!("公网端口必须为 1-65535"))?,
        )
    };
    let sni = opt_non_empty(val(IDX_SNI));
    params.tls_cert_path = opt_non_empty(val(IDX_CERT));
    params.tls_key_path = opt_non_empty(val(IDX_KEY));
    params.sni = sni.clone();
    if protocol.supports_transport() {
        params.transport_type = transport_choice.map(str::to_owned);
    }

    parse_inbound_extra(
        protocol,
        transport_choice,
        sni,
        opt_non_empty(val(IDX_EXTRA)),
        &mut params,
    )?;

    // 字段 7: ECH 自动平滑轮换天数
    let ech_rot_raw = val(IDX_ECH_ROTATE);
    if !ech_rot_raw.is_empty() {
        let days: u32 = ech_rot_raw
            .parse()
            .map_err(|_| anyhow::anyhow!("ECH 轮换天数必须为非负整数"))?;
        params.ech_rotate_days = (days > 0).then_some(days);
        if days > 0
            && protocol.supports_ech()
            && params
                .ech_public_name
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
        {
            anyhow::bail!(
                "启用 ECH 自动轮换前请先填写自己控制的 ECH 公开域名（例如 ech.example.net）"
            );
        }
    } else {
        params.ech_rotate_days = None;
    }

    // 字段 8: Hysteria2 端口跳跃（支持 "20000-25000" 或 "20000-25000@30"）
    let hy2_hop_raw = val(IDX_HY2_HOP);
    if protocol == InboundProtocol::Hysteria2 {
        if hy2_hop_raw.is_empty() {
            params.hy2_ports = None;
            params.hy2_hop_interval = None;
        } else if let Some((ports, sec)) = hy2_hop_raw.rsplit_once('@') {
            let interval: u32 = sec
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("Hy2 跳跃间隔必须为正整数秒"))?;
            params.hy2_ports = Some(ports.trim().to_owned());
            params.hy2_hop_interval = Some(interval.max(5));
        } else {
            params.hy2_ports = Some(hy2_hop_raw.to_owned());
            if params.hy2_hop_interval.is_none() {
                params.hy2_hop_interval = Some(30);
            }
        }
    }

    // 字段 9: 回落 / 反代伪装
    let masq_raw = val(IDX_MASQUERADE);
    if protocol == InboundProtocol::Hysteria2 {
        params.masquerade = if masq_raw.is_empty() {
            None
        } else if masq_raw.starts_with("http://") || masq_raw.starts_with("https://") {
            let mut m = serde_json::json!({
                "type": "proxy",
                "url": masq_raw,
                "rewrite_host": true,
            });
            if masq_raw.starts_with("https://") {
                m["ca_file"] = serde_json::json!("/etc/ssl/certs/ca-certificates.crt");
            }
            Some(m)
        } else {
            params.masquerade
        };
    } else if matches!(
        protocol,
        InboundProtocol::AnyTls | InboundProtocol::VlessTls | InboundProtocol::TrojanTls
    ) {
        params.fallbacks = if masq_raw.is_empty() {
            Vec::new()
        } else {
            vec![serde_json::json!({ "dest": masq_raw })]
        };
    }

    // 字段 10: VLESS 后量子加密 (PQ)
    if matches!(
        protocol,
        InboundProtocol::VlessReality | InboundProtocol::VlessTls
    ) {
        match val(IDX_PQ).to_ascii_lowercase().as_str() {
            "" | "off" | "none" => {
                params.vless_decryption = None;
                params.vless_encryption = None;
            }
            "auto" => {
                let (dec, enc) = crate::crypto::generate_vless_encryption_pair();
                params.vless_decryption = Some(dec);
                params.vless_encryption = Some(enc);
            }
            _ => {}
        }
    }

    Ok(CreateInboundRequest {
        node_id,
        tag: val(IDX_TAG).to_owned(),
        protocol,
        listen_ip: if listen_ip.trim().is_empty() {
            "::".to_owned()
        } else {
            listen_ip.trim().to_owned()
        },
        listen_port,
        public_port,
        enabled,
        params,
    })
}

pub(super) async fn submit_inbound(client: &PanelClient, form: &FormModal) -> Result<String> {
    let (node_ids, edit_ctx) = match &form.kind {
        FormKind::AddInbound { node_ids } => (node_ids, None),
        FormKind::EditInbound {
            inbound_id,
            node_ids,
            listen_ip,
            enabled,
            original_params,
        } => (
            node_ids,
            Some((
                *inbound_id,
                listen_ip.as_str(),
                *enabled,
                original_params.as_ref(),
            )),
        ),
        _ => unreachable!(),
    };
    let node_id = *node_ids
        .get(form_sel_idx(form, SEL_NODE))
        .ok_or_else(|| anyhow::anyhow!("未选择有效节点"))?;
    let protocol = InboundProtocol::ALL
        .get(form_sel_idx(form, SEL_PROTOCOL))
        .copied()
        .unwrap_or(InboundProtocol::VlessReality);
    let transport_choice = TRANSPORT_CHOICES
        .get(form_sel_idx(form, SEL_TRANSPORT))
        .copied()
        .filter(|t| *t != "default/raw");
    let (listen_ip, enabled, params) = match edit_ctx {
        Some((_, ip, en, orig)) => (ip, en, orig.clone()),
        None => ("::", true, InboundParams::default()),
    };
    let req = build_inbound_request(
        node_id,
        protocol,
        transport_choice,
        listen_ip,
        enabled,
        params,
        |idx| form_val(form, idx),
    )?;
    if let Some((inbound_id, _, _, _)) = edit_ctx {
        let item = client.update_inbound(inbound_id, &req).await?;
        Ok(format!("入站 {} 已更新并触发热同步", item.tag))
    } else {
        let item = client.create_inbound(&req).await?;
        Ok(format!(
            "新增入站 {} ({}) 成功",
            item.tag,
            item.protocol.label()
        ))
    }
}
