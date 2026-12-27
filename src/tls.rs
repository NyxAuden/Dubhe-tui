//! 原生 Rustls HTTPS 监听封装：为 `dubhe-tui serve`（订阅服务）与 `dubhe-tui agent`（远端节点代理）
//! 提供开箱即用的原生 TLS 1.2/1.3 加密传输，无需强依赖外部反代即可跑 HTTPS。

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::ConnectInfo;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as HyperBuilder;
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

/// 单个 HTTP/HTTPS 监听允许的最大并发连接数（防扫描器慢连接耗尽 FD/内存）。
const MAX_HTTP_CONNECTIONS: usize = 512;
const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// 返回 Rustls `ring` 默认密码提供者（集中收敛唯一 `#[allow(deprecated)]`）。
#[allow(deprecated)]
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// 确保当前进程已安装 Rustls `ring` 密码提供者（供 `reqwest` 与原生 Rustls 监听共用）。
pub fn ensure_crypto_provider() {
    let _ = ring_provider().install_default();
}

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

/// 支持零重启热轮换的证书解析器（监听 SIGHUP 与文件 mtime 变化，校验通过后原子切换）。
#[derive(Debug)]
struct ReloadableCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
    last_mtime: RwLock<(Option<SystemTime>, Option<SystemTime>)>,
}

impl ReloadableCertResolver {
    fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
            .with_context(|| format!("读取 TLS 证书文件失败: {}", cert_path.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("解析 TLS 证书 PEM 失败: {}", cert_path.display()))?;
        if certs.is_empty() {
            bail!("TLS 证书文件中未找到有效证书: {}", cert_path.display());
        }
        let key = PrivateKeyDer::from_pem_file(key_path)
            .with_context(|| format!("读取或解析 TLS 私钥 PEM 失败: {}", key_path.display()))?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|e| anyhow::anyhow!("解析 TLS 私钥签名算法失败: {e}"))?;
        let certified = CertifiedKey::new(certs, signing_key);
        certified
            .keys_match()
            .map_err(|e| anyhow::anyhow!("TLS 证书与私钥不匹配: {e}"))?;
        Ok(Arc::new(certified))
    }

    fn read_mtimes(cert_path: &Path, key_path: &Path) -> (Option<SystemTime>, Option<SystemTime>) {
        let cm = std::fs::metadata(cert_path).and_then(|m| m.modified()).ok();
        let km = std::fs::metadata(key_path).and_then(|m| m.modified()).ok();
        (cm, km)
    }

    fn new(cert_path: &Path, key_path: &Path) -> Result<Self> {
        let key = Self::load_certified_key(cert_path, key_path)?;
        let mtimes = Self::read_mtimes(cert_path, key_path);
        Ok(Self {
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
            current: RwLock::new(key),
            last_mtime: RwLock::new(mtimes),
        })
    }

    /// 尝试重新从磁盘加载证书（`force = false` 时仅在文件 mtime 变化后重载）；失败保持旧证书不中断服务。
    fn reload(&self, force: bool) -> Result<bool> {
        let mtimes = Self::read_mtimes(&self.cert_path, &self.key_path);
        if !force {
            let prev = *self.last_mtime.read().unwrap_or_else(|e| e.into_inner());
            if prev == mtimes {
                return Ok(false);
            }
        }
        let next = Self::load_certified_key(&self.cert_path, &self.key_path)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = next;
        *self.last_mtime.write().unwrap_or_else(|e| e.into_inner()) = mtimes;
        Ok(true)
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(
            &self.current.read().unwrap_or_else(|e| e.into_inner()),
        ))
    }
}

/// 加载 PEM 证书链与私钥，构造支持热轮换的 `rustls::ServerConfig`（支持 HTTP/2 与 HTTP/1.1 ALPN）。
pub fn load_server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
    let (cfg, _) = load_reloadable_server_config(cert_path, key_path)?;
    Ok(cfg)
}

fn load_reloadable_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>)> {
    let resolver = Arc::new(ReloadableCertResolver::new(cert_path, key_path)?);
    let provider = Arc::new(ring_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("初始化 TLS 协议版本失败")?
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok((Arc::new(cfg), resolver))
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
        None => serve_router_plain_with_shutdown(listener, router, shutdown).await,
        Some(identity) => {
            serve_router_tls_with_shutdown(listener, router, identity, shutdown).await
        }
    }
}

async fn serve_http_connection<I>(
    io: I,
    peer: SocketAddr,
    router: Router,
    header_read_timeout: Duration,
    label: &str,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(io);
    let conn_router = router.layer(axum::middleware::from_fn(
        move |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
            req.extensions_mut().insert(ConnectInfo(peer));
            next.run(req).await
        },
    ));
    let service = TowerToHyperService::new(conn_router);
    let mut builder = HyperBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout)
        .keep_alive(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(15));
    if let Err(err) = builder.serve_connection(io, service).await {
        tracing::debug!(%peer, %err, "{label} 连接结束");
    }
}

/// 使用 `hyper-util` 提供受保护的明文 HTTP（支持并发连接上限、读头超时、HTTP/1.1 & HTTP/2 保活与 `ConnectInfo<SocketAddr>` 注入）。
pub async fn serve_router_plain_with_shutdown<F>(
    listener: TcpListener,
    router: Router,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_router_plain_with_options(
        listener,
        router,
        shutdown,
        MAX_HTTP_CONNECTIONS,
        DEFAULT_HEADER_READ_TIMEOUT,
    )
    .await
}

async fn serve_router_plain_with_options<F>(
    listener: TcpListener,
    router: Router,
    shutdown: F,
    max_connections: usize,
    header_read_timeout: Duration,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let conn_limit = Arc::new(Semaphore::new(max_connections));
    tokio::pin!(shutdown);
    loop {
        let (tcp, peer) = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("HTTP 监听收到优雅停机信号，停止接收新连接");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(%err, "HTTP accept 瞬时失败");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                }
            }
        };
        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "HTTP 并发连接数达到上限，拒绝新连接");
            drop(tcp);
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let router = router.clone();
        tokio::spawn(async move {
            let _permit = permit;
            serve_http_connection(tcp, peer, router, header_read_timeout, "HTTP").await;
        });
    }
    Ok(())
}

/// 使用 `tokio-rustls` + `hyper-util` 提供原生 HTTPS（支持 HTTP/1.1 与 HTTP/2、证书零重启热轮换、并发连接限流与防慢连接超时）。
pub async fn serve_router_tls_with_shutdown<F>(
    listener: TcpListener,
    router: Router,
    identity: &TlsIdentity,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (server_cfg, resolver) =
        load_reloadable_server_config(&identity.cert_path, &identity.key_path)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let conn_limit = Arc::new(Semaphore::new(MAX_HTTP_CONNECTIONS));
    tokio::pin!(shutdown);

    // 后台监听 SIGHUP 与每 60 秒证书文件 mtime 变化，实现零重启自动轮换。
    let watch_resolver = resolver.clone();
    let reload_watcher = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        #[cfg(unix)]
        let mut sighup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
        loop {
            #[cfg(unix)]
            let forced = tokio::select! {
                _ = tick.tick() => false,
                _ = async {
                    if let Some(sig) = sighup.as_mut() {
                        sig.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => true,
            };
            #[cfg(not(unix))]
            let forced = {
                tick.tick().await;
                false
            };
            match watch_resolver.reload(forced) {
                Ok(true) => tracing::info!(forced, "HTTPS TLS 证书已零重启热轮换"),
                Ok(false) => {}
                Err(err) => {
                    tracing::warn!(%err, forced, "HTTPS TLS 证书热轮换失败，继续使用旧证书")
                }
            }
        }
    });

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
        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "HTTPS 并发连接数达到上限，拒绝新连接");
            drop(tcp);
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let _permit = permit;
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
            serve_http_connection(
                tls_stream,
                peer,
                router,
                DEFAULT_HEADER_READ_TIMEOUT,
                "HTTPS",
            )
            .await;
        });
    }
    reload_watcher.abort();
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn plain_http_injects_connect_info_and_closes_slow_header_client() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/whoami",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
        );

        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(async move {
            let wait = async move {
                let mut rx = stop_rx;
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            serve_router_plain_with_options(
                listener,
                router,
                wait,
                MAX_HTTP_CONNECTIONS,
                Duration::from_millis(200),
            )
            .await
            .unwrap();
        });

        // 1. 正常请求应返回 200 并注入真实客户端 SocketAddr。
        let mut client = TcpStream::connect(addr).await.unwrap();
        let expected_peer = client.local_addr().unwrap().to_string();
        client
            .write_all(b"GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected: {resp}");
        assert!(
            resp.ends_with(&expected_peer),
            "expected body ending with {expected_peer}, got: {resp}"
        );

        // 2. 慢请求头连接应在超时（200ms）后被服务端主动断开。
        let mut slow = TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET /whoami HTTP/1.1\r\nHost: local")
            .await
            .unwrap();
        let mut buf = [0u8; 1024];
        let read_res = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf)).await;
        match read_res {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(n)) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    text.starts_with("HTTP/1.1 408") || text.is_empty(),
                    "unexpected response for slow header client: {text}"
                );
            }
            Err(_) => panic!("slow header client was not disconnected before timeout"),
        }

        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }
}
