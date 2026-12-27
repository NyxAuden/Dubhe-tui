use anyhow::{Result, bail};

use dubhe_tui::cert::{
    AcmeIssueRequest, generate_self_signed, inspect_certificate, issue_acme_certificate,
};
use dubhe_tui::crypto::{
    generate_nw3_key, generate_reality_keypair, generate_secret_token, generate_short_id,
    generate_snell_psk, generate_ss2022_psk, generate_uuid, generate_wireguard_keypair,
};
use dubhe_tui::deploy::{
    render_agent_service, render_caddyfile, render_dubhe_service, render_nginx_conf,
    render_panel_service, write_deploy_file,
};

use super::args::{CertCmd, DeployCmd};

pub fn handle_keygen(kind: &str) -> Result<()> {
    match kind.to_ascii_lowercase().as_str() {
        "reality" => {
            let (priv_k, pub_k) = generate_reality_keypair();
            println!("private_key = {priv_k}");
            println!("public_key  = {pub_k}");
            println!("short_id    = {}", generate_short_id(8));
        }
        "wireguard" | "wg" => {
            let (priv_k, pub_k) = generate_wireguard_keypair();
            println!("private_key = {priv_k}");
            println!("public_key  = {pub_k}");
        }
        "ss2022" => {
            println!("aes-128-gcm (16B) = {}", generate_ss2022_psk(16));
            println!("aes-256-gcm (32B) = {}", generate_ss2022_psk(32));
        }
        "nw3" | "nowhere" => println!("key = {}", generate_nw3_key()),
        "snell" => println!("psk = {}", generate_snell_psk()),
        "uuid" => println!("{}", generate_uuid()),
        "token" => println!("{}", generate_secret_token(24)),
        other => {
            bail!(
                "未知密钥类型: {other}（可选 reality / wireguard / ss2022 / nw3 / snell / uuid / token）"
            )
        }
    }
    Ok(())
}

pub fn handle_cert(action: CertCmd) -> Result<()> {
    match action {
        CertCmd::SelfSigned {
            domains,
            days,
            out_dir,
        } => {
            let list: Vec<String> = domains
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            let generated = generate_self_signed(&list, days, &out_dir)?;
            println!(
                "已生成私有 CA + 服务端 ECDSA 证书对 (有效期 {} 天):",
                generated.valid_days
            );
            println!("  证书: {} (CA:FALSE)", generated.cert_path.display());
            println!("  私钥: {} (0600)", generated.key_path.display());
            println!(
                "  CA根: {} (供 --agent-ca-cert 钉扎)",
                generated.ca_cert_path.display()
            );
            println!("  SAN:  {}", generated.domains.join(", "));
        }
        CertCmd::Status { path } => {
            let st = inspect_certificate(&path)?;
            println!("证书路径: {}", st.path.display());
            println!("Subject:  {}", st.subject);
            println!("SAN:      {}", st.sans.join(", "));
            println!("生效时间: {}", st.not_before);
            println!("到期时间: {}", st.not_after);
            println!(
                "剩余天数: {} 天{}",
                st.days_remaining,
                if st.expired {
                    " [已过期!]"
                } else if st.expiring_soon {
                    " [即将过期，请及时续签]"
                } else {
                    " [正常]"
                }
            );
        }
        CertCmd::AcmeIssue {
            domain,
            email,
            out_dir,
            webroot,
            staging,
            dubhe_config,
            dubhe_pid_file,
        } => {
            let outcome = issue_acme_certificate(&AcmeIssueRequest {
                domain,
                email,
                out_dir,
                webroot,
                staging,
                dubhe_pid_file,
                dubhe_config_path: dubhe_config,
            })?;
            println!("ACME 签发完成 (工具: {}):", outcome.provider);
            println!("  证书: {}", outcome.cert_path.display());
            println!("  私钥: {} (0600)", outcome.key_path.display());
            if let Some(pid) = outcome.reloaded_pid {
                println!("  已向 dubhe (PID {pid}) 发送 SIGHUP 触发零停机证书轮换");
            }
            println!("建议加入 crontab 定时续签:\n  {}", outcome.renew_hint);
        }
    }
    Ok(())
}

pub fn handle_deploy(action: DeployCmd) -> Result<()> {
    match action {
        DeployCmd::Systemd {
            role,
            dubhe_bin,
            tui_bin,
            dubhe_config,
            panel_config,
            data_dir,
            user,
            out_dir,
        } => {
            let agent_unit = || {
                render_agent_service(
                    &tui_bin,
                    "0.0.0.0:9290",
                    "/etc/dubhe-tui/agent.token",
                    &dubhe_bin,
                    &dubhe_config,
                    "127.0.0.1:9090",
                    "/etc/dubhe/api.token",
                    Some("/etc/dubhe/certs/cert.pem"),
                    Some("/etc/dubhe/certs/key.pem"),
                    true,
                    &user,
                )
            };
            let files: Vec<(&str, String)> = match role.to_ascii_lowercase().as_str() {
                "dubhe" => vec![(
                    "dubhe.service",
                    render_dubhe_service(&dubhe_bin, &dubhe_config, &user)?,
                )],
                "panel" => vec![(
                    "dubhe-tui-panel.service",
                    render_panel_service(&tui_bin, &panel_config, &data_dir, &user)?,
                )],
                "agent" => vec![("dubhe-tui-agent.service", agent_unit()?)],
                "all" => vec![
                    (
                        "dubhe.service",
                        render_dubhe_service(&dubhe_bin, &dubhe_config, &user)?,
                    ),
                    (
                        "dubhe-tui-panel.service",
                        render_panel_service(&tui_bin, &panel_config, &data_dir, &user)?,
                    ),
                    ("dubhe-tui-agent.service", agent_unit()?),
                ],
                other => bail!("未知 role: {other}（可选 dubhe / panel / agent / all）"),
            };
            if let Some(dir) = out_dir {
                for (name, content) in files {
                    let written = write_deploy_file(&dir, name, &content)?;
                    println!("已生成: {}", written.display());
                }
            } else {
                for (name, content) in files {
                    println!("# === {name} ===\n{content}");
                }
            }
        }
        DeployCmd::Caddy {
            sub_domain,
            sub_upstream,
            out_dir,
        } => {
            let content = render_caddyfile(&sub_domain, &sub_upstream)?;
            if let Some(dir) = out_dir {
                let p = write_deploy_file(&dir, "Caddyfile", &content)?;
                println!("已生成: {}", p.display());
            } else {
                print!("{content}");
            }
        }
        DeployCmd::Nginx {
            sub_domain,
            sub_upstream,
            cert,
            key,
            out_dir,
        } => {
            let content = render_nginx_conf(&sub_domain, &sub_upstream, &cert, &key)?;
            if let Some(dir) = out_dir {
                let p = write_deploy_file(&dir, "dubhe-sub.conf", &content)?;
                println!("已生成: {}", p.display());
            } else {
                print!("{content}");
            }
        }
    }
    Ok(())
}
