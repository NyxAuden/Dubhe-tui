use super::*;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn apply_local_config_restores_previous_file_on_kernel_reject() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("config.json");
    let original = r#"{"old":true}"#;
    std::fs::write(&config_path, original).unwrap();

    let mock_dubhe = dir.path().join("mock-dubhe");
    std::fs::write(
        &mock_dubhe,
        "#!/bin/sh\nif [ \"$1\" = check ]; then exit 0; fi\ntrap '' HUP\nsleep 10\n",
    )
    .unwrap();
    std::fs::set_permissions(&mock_dubhe, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 以 `run -c <config_path>` 启动忽略 SIGHUP 的占位进程，满足 PID 校验。
    let dummy = ChildGuard(
        Command::new(&mock_dubhe)
            .args(["run", "-c"])
            .arg(&config_path)
            .spawn()
            .unwrap(),
    );
    let dummy_pid = dummy.0.id();

    let dep_id = "dep-reject-test";
    let app = Router::new().route(
        "/status",
        get(move || async move {
            Json(json!({
                "api_version": 1,
                "instance_id": "mock-dubhe",
                "active_revision": 3,
                "active_deployment_id": "dep-old",
                "last_apply": {
                    "attempt": 4,
                    "requested_deployment_id": dep_id,
                    "mode": "hot",
                    "result": "rejected",
                    "error_code": "invalid_config"
                }
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let new_cfg = json!({ "new": true });
    let resp = apply_local_config_with_client(
        mock_dubhe.to_str().unwrap(),
        &config_path,
        &addr.to_string(),
        "test-token-0123456789",
        None,
        Some(dummy_pid),
        dep_id,
        &new_cfg,
        None,
    )
    .await
    .unwrap();

    srv.abort();
    drop(dummy);

    assert!(!resp.applied);
    assert_eq!(resp.result, "rejected");
    assert!(
        resp.message.contains("已自动回滚磁盘配置"),
        "消息应包含回滚确认，实际: {}",
        resp.message
    );
    let disk_after = std::fs::read_to_string(&config_path).unwrap();
    assert_eq!(disk_after, original);
}

#[tokio::test]
async fn apply_local_config_reports_not_running_when_pid_invalid_or_missing() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, r#"{"old":true}"#).unwrap();
    let mock_dubhe = dir.path().join("mock-dubhe");
    std::fs::write(&mock_dubhe, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&mock_dubhe, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 当前进程不是目标 dubhe 进程，显式 PID 必须被拒绝且不得发送 SIGHUP。
    let resp = apply_local_config_with_client(
        mock_dubhe.to_str().unwrap(),
        &config_path,
        "127.0.0.1:1",
        "test-token-0123456789",
        None,
        Some(std::process::id()),
        "dep-not-running-test",
        &json!({ "new": true }),
        None,
    )
    .await
    .unwrap();

    assert!(!resp.applied);
    assert_eq!(resp.mode, "write_only");
    assert_eq!(resp.result, "unconfirmed");
    assert!(
        std::fs::read_to_string(&config_path)
            .unwrap()
            .contains("\"new\"")
    );
}
