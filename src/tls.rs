//! 原生 Rustls HTTPS 监听封装：为 `dubhe-tui serve`（订阅服务）与 `dubhe-tui agent`（远端节点代理）
//! 提供开箱即用的原生 TLS 1.2/1.3 加密传输，无需强依赖外部反代即可跑 HTTPS。

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::ConnectInfo;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperBuilder;
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// TLS 服务端证书与私钥文件路径对。
#[derive(Clone, Debug)]
pub struct TlsIdentity {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

impl TlsIdentity {
    /// 成对校验参数：要么同时提供 cert 与 key，要么都不提供。
    pub fn from_optional(
        cert: Option<PathBuf>,
        key: Option<PathBuf>,
        label: &str,
    ) -> Result<Option<Self>> {
        match (cert, key) {
            (None, None) => Ok(None),
            (Some(cert_path), Some(key_path)) => Ok(Some(Self {
                cert_path,
                key_path,
            })),
            _ => bail!("{label} 必须同时提供证书 (--*-tls-cert) 与私钥 (--*-tls-key)"),
        }
    }
}

/// 加载 PEM 证书链与私钥，构造 `rustls::ServerConfig`（支持 HTTP/2 与 HTTP/1.1 ALPN）。
pub fn load_server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("读取 TLS 证书文件失败: {}", cert_path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("解析 TLS 证书 PEM 失败: {}", cert_path.display()))?;
    if certs.is_empty() {
        bail!("TLS 证书文件中未找到有效证书: {}", cert_path.display());
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("读取或解析 TLS 私钥 PEM 失败: {}", key_path.display()))?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("初始化 TLS 协议版本失败")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("TLS 证书与私钥不匹配或无效")?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// 根据是否配置 TLS，自动以原生 HTTPS 或明文 HTTP 启动 Axum 服务（无退出信号版本）。
pub async fn serve_router_maybe_tls(
    listener: TcpListener,
    router: Router,
    tls: Option<&TlsIdentity>,
) -> Result<()> {
    serve_router_maybe_tls_with_shutdown(listener, router, tls, std::future::pending::<()>()).await
}

/// 根据是否配置 TLS，以原生 HTTPS 或明文 HTTP 启动 Axum 服务，并支持优雅停机信号与 `ConnectInfo<SocketAddr>` 注入。
pub async fn serve_router_maybe_tls_with_shutdown<F>(
    listener: TcpListener,
    router: Router,
    tls: Option<&TlsIdentity>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    match tls {
        None => {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown)
            .await?;
            Ok(())
        }
        Some(identity) => {
            serve_router_tls_with_shutdown(listener, router, identity, shutdown).await
        }
    }
}

/// 使用 `tokio-rustls` + `hyper-util` 提供原生 HTTPS（支持 HTTP/1.1 与 HTTP/2、优雅停机与对端 IP 注入）。
pub async fn serve_router_tls_with_shutdown<F>(
    listener: TcpListener,
    router: Router,
    identity: &TlsIdentity,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let server_cfg = load_server_config(&identity.cert_path, &identity.key_path)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    tokio::pin!(shutdown);

    loop {
        let (tcp, peer) = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("HTTPS 监听收到优雅停机信号，停止接收新连接");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(%err, "HTTPS accept 瞬时失败");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                }
            }
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let tls_stream =
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        tracing::debug!(%peer, %err, "TLS 握手失败");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%peer, "TLS 握手超时");
                        return;
                    }
                };
            let io = TokioIo::new(tls_stream);
            let conn_router = router.layer(axum::middleware::from_fn(
                move |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
                    req.extensions_mut().insert(ConnectInfo(peer));
                    next.run(req).await
                },
            ));
            let service = TowerToHyperService::new(conn_router);
            if let Err(err) = HyperBuilder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
            {
                tracing::debug!(%peer, %err, "HTTPS 连接结束");
            }
        });
    }
    Ok(())
}

/// 等待系统 `SIGINT` 或 Unix `SIGTERM` 优雅退出信号。
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
