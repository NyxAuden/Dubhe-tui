//! WireGuard / AmneziaWG `.conf` 订阅渲染。

use crate::compiler::wireguard_client_ip;
use crate::models::{Inbound, InboundProtocol, Node, User};

use super::{host_port_bracket, non_empty};

pub fn render_wireguard_conf(
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
) -> String {
    render_wireguard_conf_with_info(user, endpoints, all_users, &[])
}

pub fn render_wireguard_conf_with_info(
    user: &User,
    endpoints: &[(&Node, &Inbound)],
    all_users: &[User],
    info_labels: &[String],
) -> String {
    let wg_endpoints: Vec<(&Node, &Inbound)> = endpoints
        .iter()
        .copied()
        .filter(|(_, inbound)| inbound.protocol == InboundProtocol::Wireguard)
        .collect();
    let Some((node, inbound)) = wg_endpoints.first().copied() else {
        return "# 当前用户未分配 WireGuard 入站节点\n".to_owned();
    };
    let mut out = String::new();
    for label in info_labels {
        out.push_str(&format!("# {label}\n"));
    }
    let p = &inbound.params;
    let subnet = non_empty(p.wg_subnet.as_deref()).unwrap_or("10.88.0.1/24");
    let ip = wireguard_client_ip(subnet, user.id, all_users)
        .unwrap_or_else(|_| "10.88.0.2/32".to_owned());
    out.push_str(&format!("# Node: {} ({})\n", node.name, inbound.tag));
    if wg_endpoints.len() > 1 {
        let others: Vec<String> = wg_endpoints[1..]
            .iter()
            .map(|(n, ib)| format!("{} ({})", n.name, ib.tag))
            .collect();
        out.push_str(&format!(
            "# Note: WireGuard .conf supports a single [Interface]; skipped {} additional WG inbound(s): {}\n",
            others.len(),
            others.join(", ")
        ));
    }
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {}\n", user.wg_private_key));
    out.push_str(&format!("Address = {ip}\n"));
    out.push_str("DNS = 1.1.1.1, 8.8.8.8\n");
    out.push_str(&format!("MTU = {}\n", p.wg_mtu.unwrap_or(1420)));
    if let Some(awg) = &p.wg_amnezia {
        out.push_str(&format!("Jc = {}\n", awg.jc));
        out.push_str(&format!("Jmin = {}\n", awg.jmin));
        out.push_str(&format!("Jmax = {}\n", awg.jmax));
        out.push_str(&format!("S1 = {}\n", awg.s1));
        out.push_str(&format!("S2 = {}\n", awg.s2));
        if awg.s3 > 0 {
            out.push_str(&format!("S3 = {}\n", awg.s3));
        }
        if awg.s4 > 0 {
            out.push_str(&format!("S4 = {}\n", awg.s4));
        }
        out.push_str(&format!("H1 = {}\n", awg.h1.as_conf_value()));
        out.push_str(&format!("H2 = {}\n", awg.h2.as_conf_value()));
        out.push_str(&format!("H3 = {}\n", awg.h3.as_conf_value()));
        out.push_str(&format!("H4 = {}\n", awg.h4.as_conf_value()));
        for (k, v) in [
            ("I1", &awg.i1),
            ("I2", &awg.i2),
            ("I3", &awg.i3),
            ("I4", &awg.i4),
            ("I5", &awg.i5),
        ] {
            if let Some(s) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                out.push_str(&format!("{k} = {s}\n"));
            }
        }
    }
    out.push('\n');
    out.push_str("[Peer]\n");
    out.push_str(&format!(
        "PublicKey = {}\n",
        p.wg_public_key.as_deref().unwrap_or("")
    ));
    out.push_str(&format!(
        "Endpoint = {}:{}\n",
        host_port_bracket(&node.public_host),
        inbound.client_port()
    ));
    out.push_str("AllowedIPs = 0.0.0.0/0, ::/0\n");
    out.push_str("PersistentKeepalive = 25\n");
    out
}
