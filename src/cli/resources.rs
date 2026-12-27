use std::path::Path;

use anyhow::{Context, Result, bail};
use jiff::Timestamp;

use dubhe_tui::format::{format_bytes, format_expiry, parse_quota_bytes, render_terminal_qr};
use dubhe_tui::models::{
    CreateInboundRequest, CreateNodeRequest, CreateUserRequest, InboundParams, InboundProtocol,
    NodeExtraConfig, NodeMode, RealityProbeRequest, parse_date_end_ms,
};
use dubhe_tui::reality_probe::{format_probe_report_text, probe_reality_targets};

use super::args::{InboundAddArgs, InboundCmd, NodeAddArgs, NodeCmd, ProbeRealityArgs, UserCmd};
use super::config::build_client;

pub async fn handle_probe_reality(cfg_path: &Path, args: ProbeRealityArgs) -> Result<()> {
    let extra_domains: Vec<String> = args
        .domains
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let req = RealityProbeRequest {
        reference_host: args.host,
        extra_domains,
        exclude_domains: Vec::new(),
        scan_neighbors: args.scan_neighbors,
        neighbor_limit: Some(args.neighbor_limit),
        timeout_ms: Some(args.timeout_ms),
        allow_shared_cdn: args.allow_shared_cdn,
        top_n: Some(args.top),
    };

    let (report, client_opt, target_inb_opt) = if let Some(inb_id) = args.apply_inbound {
        let client = build_client(cfg_path, None, None)?;
        let ov = client.overview().await?;
        let inb = ov
            .inbounds
            .into_iter()
            .find(|i| i.id == inb_id)
            .ok_or_else(|| anyhow::anyhow!("未找到入站 #{inb_id}"))?;
        let target_node_id = args.node.unwrap_or(inb.node_id);
        let report = client.probe_node_reality(target_node_id, &req).await?;
        (report, Some(client), Some(inb))
    } else if let Some(node_id) = args.node {
        let client = build_client(cfg_path, None, None)?;
        let report = client.probe_node_reality(node_id, &req).await?;
        (report, Some(client), None)
    } else {
        (probe_reality_targets(&req).await, None, None)
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", format_probe_report_text(&report));
    }

    if let (Some(client), Some(mut inb)) = (client_opt, target_inb_opt) {
        let Some(chosen) = report.recommended.clone() else {
            bail!("探测未找到合格的伪装目标，未修改入站 #{}", inb.id);
        };
        match inb.protocol {
            InboundProtocol::VlessReality => {
                inb.params.reality_target = Some(chosen.clone());
                inb.params.reality_server_name = Some(chosen.clone());
            }
            InboundProtocol::ShadowTls => {
                inb.params.shadowtls_handshake_server = Some(chosen.clone());
            }
            other => {
                bail!(
                    "入站 #{} ({}) 协议为 {}，仅 VLESS REALITY / ShadowTLS 支持伪装目标",
                    inb.id,
                    inb.tag,
                    other.label()
                );
            }
        }
        let updated = client
            .update_inbound(
                inb.id,
                &CreateInboundRequest {
                    node_id: inb.node_id,
                    tag: inb.tag.clone(),
                    protocol: inb.protocol,
                    listen_ip: inb.listen_ip.clone(),
                    listen_port: inb.listen_port,
                    public_port: inb.public_port,
                    enabled: inb.enabled,
                    params: inb.params,
                },
            )
            .await?;
        let _ = client.sync_node(updated.node_id).await;
        if !args.json {
            println!(
                "\n已将入站 #{} [{}] 伪装目标更新为 {} 并触发热更新",
                updated.id, updated.tag, chosen
            );
        }
    }
    Ok(())
}

pub async fn handle_node(cfg_path: &Path, action: NodeCmd) -> Result<()> {
    let client = build_client(cfg_path, None, None)?;
    match action {
        NodeCmd::List => {
            let ov = client.overview().await?;
            for n in ov.nodes {
                let quota_str = if n.quota_bytes > 0 {
                    let rday = n.reset_day.map(|d| format!("@{d}日")).unwrap_or_default();
                    let over = if n.is_over_quota() { " [超额]" } else { "" };
                    format!(
                        "{}/{}{}{}",
                        format_bytes(n.used_total()),
                        format_bytes(n.quota_bytes),
                        rday,
                        over
                    )
                } else {
                    format!("{}/∞", format_bytes(n.used_total()))
                };
                println!(
                    "#{:<3} {:<16} {:<20} group={:<8} mode={:<5} online={} mult={:.1}x quota={} conns={}",
                    n.id,
                    n.name,
                    n.public_host,
                    n.group_name,
                    n.mode.as_str(),
                    n.online,
                    n.traffic_multiplier,
                    quota_str,
                    n.active_connections
                );
            }
        }
        NodeCmd::Add(args) => {
            let NodeAddArgs {
                name,
                host,
                group,
                mode,
                dubhe_bin,
                dubhe_config,
                dubhe_api,
                dubhe_api_token,
                agent_url,
                agent_token,
                multiplier,
                quota,
                reset_day,
                agent_ca_cert,
            } = *args;
            let quota_bytes = parse_quota_bytes(&quota)?;
            let node = client
                .create_node(&CreateNodeRequest {
                    name,
                    public_host: host,
                    group_name: group,
                    mode: NodeMode::parse(&mode)?,
                    enabled: true,
                    traffic_multiplier: multiplier,
                    quota_bytes: Some(quota_bytes),
                    reset_day: Some(reset_day),
                    dubhe_bin,
                    dubhe_config_path: dubhe_config,
                    dubhe_api_addr: dubhe_api,
                    dubhe_api_token,
                    dubhe_pid_file: None,
                    agent_url,
                    agent_token,
                    agent_ca_cert,
                    extra_config: None,
                })
                .await?;
            println!(
                "已新增节点 #{} {} (倍率 {:.2}x, dubhe_api_token={})",
                node.id, node.name, node.traffic_multiplier, node.dubhe_api_token
            );
        }
        NodeCmd::Sync { id } => {
            let res = client.sync_node(id).await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        NodeCmd::ResetTraffic { id } => {
            let n = client.reset_node_traffic(id).await?;
            println!("已清零节点 #{} {} 本账期流量", n.id, n.name);
        }
        NodeCmd::Logs { id, tail } => {
            let lines = client.node_logs(id, tail).await?;
            for line in lines {
                println!("{line}");
            }
        }
        NodeCmd::Rollback { id, deployment_id } => {
            let res = client.rollback_node(id, &deployment_id).await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        NodeCmd::SetExtras {
            id,
            file,
            json,
            clear,
        } => {
            let extras: NodeExtraConfig = if clear {
                NodeExtraConfig::default()
            } else if let Some(path) = file {
                let raw = std::fs::read_to_string(&path)
                    .with_context(|| format!("读取高级配置失败: {}", path.display()))?;
                serde_json::from_str(&raw).context("解析节点高级配置 JSON 失败")?
            } else if let Some(raw) = json {
                serde_json::from_str(&raw).context("解析 --json 失败")?
            } else {
                bail!("请提供 --file <path>、--json <str> 或 --clear");
            };
            let node = client.update_node_extra_config(id, &extras).await?;
            println!(
                "已更新节点 #{} {} 的 Dubhe v2 高级配置 (active={})",
                node.id,
                node.name,
                !node.extra_config.is_empty()
            );
        }
    }
    Ok(())
}

pub async fn handle_inbound(cfg_path: &Path, action: InboundCmd) -> Result<()> {
    let client = build_client(cfg_path, None, None)?;
    match action {
        InboundCmd::List => {
            let ov = client.overview().await?;
            for i in ov.inbounds {
                let tr = i.params.transport_type.as_deref().unwrap_or("-");
                println!(
                    "#{:<3} node=#{:<3} {:<16} {:<14} tr={:<10} {}:{} enabled={}",
                    i.id,
                    i.node_id,
                    i.tag,
                    i.protocol.label(),
                    tr,
                    i.listen_ip,
                    i.listen_port,
                    i.enabled
                );
            }
        }
        InboundCmd::Add(args) => {
            let InboundAddArgs {
                node_id,
                tag,
                protocol,
                listen_ip,
                port,
                public_port,
                sni,
                cert,
                key,
                transport,
                params_json,
            } = *args;
            let proto = InboundProtocol::parse(&protocol)?;
            let mut params: InboundParams = if let Some(raw) = params_json {
                serde_json::from_str(&raw).context("解析 --params-json 失败")?
            } else {
                InboundParams::default()
            };
            if cert.is_some() {
                params.tls_cert_path = cert;
            }
            if key.is_some() {
                params.tls_key_path = key;
            }
            if transport.is_some() {
                params.transport_type = transport;
            }
            if let Some(s) = sni {
                params.sni = Some(s.clone());
                if proto == InboundProtocol::VlessReality {
                    params.reality_target = Some(s.clone());
                    params.reality_server_name = Some(s);
                } else if proto == InboundProtocol::ShadowTls {
                    params.shadowtls_handshake_server = Some(s);
                }
            }
            let item = client
                .create_inbound(&CreateInboundRequest {
                    node_id,
                    tag,
                    protocol: proto,
                    listen_ip,
                    listen_port: port,
                    public_port,
                    enabled: true,
                    params,
                })
                .await?;
            println!(
                "已新增入站 #{} {} ({})",
                item.id,
                item.tag,
                item.protocol.label()
            );
        }
    }
    Ok(())
}

pub async fn handle_user(cfg_path: &Path, action: UserCmd) -> Result<()> {
    let client = build_client(cfg_path, None, None)?;
    match action {
        UserCmd::List => {
            let ov = client.overview().await?;
            for u in ov.users {
                println!(
                    "#{:<3} {:<14} {:<6} {}/{:<10} {}",
                    u.id,
                    u.username,
                    u.effective_status(ov.now_ms).label(),
                    format_bytes(u.used_total()),
                    if u.quota_bytes <= 0 {
                        "无限".to_owned()
                    } else {
                        format_bytes(u.quota_bytes)
                    },
                    format_expiry(u.expires_at_ms, ov.now_ms)
                );
            }
        }
        UserCmd::Add {
            username,
            note,
            quota,
            days,
            expires,
            reset_day,
            groups,
        } => {
            let quota_bytes = parse_quota_bytes(&quota)?;
            let expires_at_ms = if let Some(d) = expires {
                Some(parse_date_end_ms(&d)?)
            } else if days > 0 {
                Some(Timestamp::now().as_millisecond() + days * 86_400_000)
            } else {
                None
            };
            let allowed_groups: Vec<String> = if groups.trim() == "*" || groups.trim().is_empty() {
                vec![]
            } else {
                groups
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect()
            };
            let user = client
                .create_user(&CreateUserRequest {
                    username,
                    note,
                    enabled: true,
                    allowed_groups,
                    quota_bytes,
                    expires_at_ms,
                    reset_day,
                })
                .await?;
            let sub = client.user_subscription(user.id).await?;
            println!("已创建用户 #{} {}", user.id, user.username);
            println!("  订阅链接 (Auto):  {}", sub.url_auto);
            println!("  Clash/Mihomo:     {}", sub.url_clash);
            println!("  sing-box:         {}", sub.url_singbox);
            println!("  Anywhere AJSON:   {}", sub.url_anywhere);
        }
        UserCmd::Renew {
            id,
            days,
            reset_traffic,
        } => {
            let u = client.renew_user(id, days, reset_traffic).await?;
            println!(
                "用户 {} 已续期 -> {}",
                u.username,
                format_expiry(u.expires_at_ms, Timestamp::now().as_millisecond())
            );
        }
        UserCmd::ResetTraffic { id } => {
            let u = client.reset_user_traffic(id).await?;
            println!("用户 {} 流量已清零", u.username);
        }
        UserCmd::Sub { id, qr } => {
            let sub = client.user_subscription(id).await?;
            println!("用户:       {}", sub.username);
            println!("Auto URL:   {}", sub.url_auto);
            println!("Clash URL:  {}", sub.url_clash);
            println!("sing-box:   {}", sub.url_singbox);
            println!("Xray JSON:  {}", sub.url_xray);
            println!("Anywhere:   {}", sub.url_anywhere);
            println!("Base64 URI: {}", sub.url_uri);
            println!("WireGuard:  {}", sub.url_wg);
            println!("Userinfo:   {}", sub.userinfo_header);
            if qr {
                println!();
                for line in render_terminal_qr(&sub.url_auto)? {
                    println!("{line}");
                }
            }
        }
    }
    Ok(())
}
