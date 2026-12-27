use super::*;
use tempfile::TempDir;

#[test]
fn nginx_preserves_upstream_scheme_and_validates_inputs() {
    let https = render_nginx_conf(
        "sub.example.com",
        "https://127.0.0.1:8443",
        "/etc/c.pem",
        "/etc/k.pem",
    )
    .unwrap();
    assert!(https.contains("proxy_pass https://127.0.0.1:8443;"));
    assert!(!https.contains("proxy_pass http://127.0.0.1:8443;"));
    assert!(https.contains("proxy_ssl_verify on;"));
    assert!(!https.contains("proxy_ssl_verify off"));

    let https_domain = render_nginx_conf(
        "sub.example.com",
        "https://origin.example.com:8443",
        "/etc/c.pem",
        "/etc/k.pem",
    )
    .unwrap();
    assert!(https_domain.contains("proxy_ssl_server_name on;"));
    assert!(https_domain.contains("proxy_ssl_name origin.example.com;"));
    assert!(https_domain.contains("proxy_ssl_verify on;"));
    assert!(
        https_domain.contains("proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;")
    );
    assert!(!https_domain.contains("proxy_ssl_verify off"));

    let custom_ca = render_nginx_conf_with_ca(
        "sub.example.com",
        "https://origin.example.com:8443",
        "/etc/c.pem",
        "/etc/k.pem",
        "/etc/dubhe/ca.pem",
    )
    .unwrap();
    assert!(custom_ca.contains("proxy_ssl_trusted_certificate /etc/dubhe/ca.pem;"));

    let bare = render_nginx_conf(
        "sub.example.com",
        "127.0.0.1:8080",
        "/etc/c.pem",
        "/etc/k.pem",
    )
    .unwrap();
    assert!(bare.contains("proxy_pass http://127.0.0.1:8080;"));
    assert!(!bare.contains("proxy_ssl_"));

    assert!(
        render_nginx_conf(
            "sub.example.com\n}",
            "127.0.0.1:8080",
            "/etc/c.pem",
            "/etc/k.pem"
        )
        .is_err()
    );
    assert!(
        render_nginx_conf(
            "sub.example.com",
            "127.0.0.1:8080\n}",
            "/etc/c.pem",
            "/etc/k.pem"
        )
        .is_err()
    );
    assert!(
        render_nginx_conf(
            "sub.example.com",
            "ftp://127.0.0.1:8080",
            "/etc/c.pem",
            "/etc/k.pem"
        )
        .is_err()
    );
    assert!(
        render_nginx_conf_with_ca(
            "sub.example.com",
            "https://origin.example.com:8443",
            "/etc/c.pem",
            "/etc/k.pem",
            "/etc/ca.pem\n} "
        )
        .is_err()
    );
}

#[test]
fn systemd_and_caddy_templates_reject_injection() {
    assert!(
        render_dubhe_service("/usr/local/bin/dubhe", "/etc/dubhe/config.json", "dubhe").is_ok()
    );
    assert!(
        render_dubhe_service(
            "/usr/local/bin/dubhe",
            "/etc/dubhe/config.json",
            "dubhe\nExecStart=/bin/sh"
        )
        .is_err()
    );
    assert!(
        render_dubhe_service(
            "/usr/local/bin/dubhe\nExecStart=/bin/sh",
            "/etc/dubhe/config.json",
            "dubhe"
        )
        .is_err()
    );
    assert!(render_dubhe_service("relative/dubhe", "/etc/dubhe/config.json", "dubhe").is_err());

    assert!(render_caddyfile("sub.example.com", "127.0.0.1:8080").is_ok());
    assert!(render_caddyfile("sub.example.com\n}", "127.0.0.1:8080").is_err());
    assert!(render_caddyfile("sub.example.com", "127.0.0.1:8080\n}").is_err());
    assert!(
        render_agent_service(
            "/usr/local/bin/dubhe-tui",
            "0.0.0.0:9290\nExecStart=/bin/sh",
            "/etc/dubhe-tui/agent.token",
            "/usr/local/bin/dubhe",
            "/etc/dubhe/config.json",
            "127.0.0.1:9090",
            "/etc/dubhe/api.token",
            Some("/etc/dubhe/certs/cert.pem"),
            Some("/etc/dubhe/certs/key.pem"),
            true,
            "dubhe",
        )
        .is_err()
    );
}

#[test]
fn agent_service_rejects_non_loopback_without_tls() {
    let render = |listen: &str, tls: Option<(&str, &str)>| {
        render_agent_service(
            "/usr/local/bin/dubhe-tui",
            listen,
            "/etc/dubhe-tui/agent.token",
            "/usr/local/bin/dubhe",
            "/etc/dubhe/config.json",
            "127.0.0.1:9090",
            "/etc/dubhe/api.token",
            tls.map(|(c, _)| c),
            tls.map(|(_, k)| k),
            false,
            "dubhe",
        )
    };
    let cert = ("/etc/dubhe/certs/cert.pem", "/etc/dubhe/certs/key.pem");

    assert!(render("127.0.0.1:9290", None).is_ok());
    assert!(render("[::1]:9290", None).is_ok());
    assert!(render("0.0.0.0:9290", None).is_err());
    assert!(render("[::]:9290", None).is_err());
    assert!(render("10.0.0.5:9290", None).is_err());
    assert!(render("0.0.0.0:9290", Some(cert)).is_ok());
}

#[test]
fn write_deploy_file_atomic_replace_leaves_no_temp_file() {
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out");
    let p1 = write_deploy_file(&out, "Caddyfile", "old").unwrap();
    let p2 = write_deploy_file(&out, "Caddyfile", "new").unwrap();
    assert_eq!(p1, p2);
    assert_eq!(std::fs::read_to_string(&p2).unwrap(), "new");
    let leftovers: Vec<_> = std::fs::read_dir(&out)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "unexpected temp files: {leftovers:?}");
}

#[test]
fn write_deploy_file_rejects_path_traversal_and_directory_names() {
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out");
    for bad in [
        "../escape",
        "nested/Caddyfile",
        "nested\\Caddyfile",
        "/etc/passwd",
        ".",
        "..",
        "",
        "trailing/",
    ] {
        assert!(
            write_deploy_file(&out, bad, "x").is_err(),
            "expected invalid filename to be rejected: {bad:?}"
        );
    }
    assert!(!dir.path().join("escape").exists());
    assert!(!out.join("nested").exists());
    assert!(!out.join("escape").exists());
}
