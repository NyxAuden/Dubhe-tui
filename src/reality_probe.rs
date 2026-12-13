//! REALITY / ShadowTLS 伪装目标动态探测与邻近优选引擎（严格对齐 XTLS/REALITY + RealiTLScanner 社区标准）：
//! - **协议层硬校验**：强制仅 X25519 密钥交换（拒绝 P-256 / HRR 降级）+ TLSv1.3 + ALPN `h2` + `webpki-roots` 公共 CA 证书链与有效期检查；
//! - **HTTP 行为硬校验**：发送真实 HTTPS `HEAD /`（禁用自动跳转），硬淘汰 301/302 跨域跳转站与 403/429/503 反爬拦截站，优先直接返回 200 的干净站点；
//! - **安全与地域硬过滤**：
//!   * 彻底排除 **GFW 被墙/高干扰域名**（Google/GitHub/Wiki/Yahoo/Meta/X/OpenAI 等，防出国口 SNI RST）；
//!   * 彻底排除 **中国国内站及大陆有本土节点的域名**（`.cn`、云上贵州 iCloud、国内版 Apple/Microsoft/Bing 等，防 SNI 与海外 IP 归属矛盾）；
//!   * 彻底排除 **Cloudflare CDN**（全量官方 IPv4/IPv6 CIDR + 证书/域名特征，防 CF 隧道偷流量与 Xray #5807 回源实锤）；
//!   * 其他多租户 CDN（Fastly/Imperva/Sucuri 等）**仅降权（+35 分）**保留作为偏远地区兜底；
//! - **零机房扫段风控**：云 VPS 默认仅对精选纯国外独立站/海外高校/开源基金会池做正常 HTTPS/TLS 测速；`--scan-neighbors` 仅建议在本地电脑手动执行。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use rand::Rng;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, ProtocolVersion, RootCertStore, SignatureScheme,
};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::models::{RealityProbeCandidate, RealityProbeReport, RealityProbeRequest};

/// 内置纯国外、无大陆本土节点、无 GFW 封锁、非 CF 精选 REALITY 伪装候选池
///（覆盖北美/欧洲/亚太知名高校、开源基金会与跨国独立站；运行时仍会逐一验证 TLS1.3+X25519+H2+无跳转+非WAF+双栈）。
pub const DEFAULT_REALITY_CANDIDATES: &[&str] = &[
    // 海外高校（社区广泛推荐：独立 ASN/机房、非大厂撞车、无大陆边缘节点）
    "www.mit.edu",
    "www.stanford.edu",
    "www.harvard.edu",
    "www.berkeley.edu",
    "www.cmu.edu",
    "www.caltech.edu",
    "www.ox.ac.uk",
    "www.cam.ac.uk",
    "www.ethz.ch",
    "www.tum.de",
    "www.u-tokyo.ac.jp",
    "www.nus.edu.sg",
    // 海外开源基金会 / 标准组织 / RIR / Linux 发行版（大量自建独立源站，非 CF，国内直连无墙）
    "www.debian.org",
    "www.freebsd.org",
    "archlinux.org",
    "www.gentoo.org",
    "fedoraproject.org",
    "alpinelinux.org",
    "www.postgresql.org",
    "www.sqlite.org",
    "www.gnu.org",
    "www.apache.org",
    "www.w3.org",
    "www.ietf.org",
    "www.iana.org",
    "www.arin.net",
    "www.ripe.net",
    "www.apnic.net",
    "www.isc.org",
    "www.videolan.org",
    "www.libreoffice.org",
    "www.kde.org",
    "www.gnome.org",
    "www.blender.org",
    "www.openssl.org",
    // 欧洲 / 北美 / 亚太独立云商与技术企业（不含大陆本土节点大厂）
    "www.hetzner.com",
    "www.ovhcloud.com",
    "www.cisco.com",
    "www.oracle.com",
    "www.nvidia.com",
    "www.amd.com",
    "www.intel.com",
    "www.ibm.com",
    "www.dell.com",
    "www.sony.com",
    "www.samsung.com",
    "www.adobe.com",
    "www.jetbrains.com",
    "www.sap.com",
    "www.siemens.com",
    "www.qualcomm.com",
    "aws.amazon.com",
    // 非 CF 公共基础设施备选（若命中 Fastly 等共享 CDN 将自动降权，仅作兜底）
    "www.kernel.org",
    "www.python.org",
    "pypi.org",
    "www.mozilla.org",
];

/// 高可用离线兜底列表（均要求：纯国外 + 无大陆本土节点 + 无 GFW 封锁 + 非 Cloudflare）。
const FALLBACK_TARGETS: &[&str] = &[
    "www.debian.org",
    "www.freebsd.org",
    "www.ietf.org",
    "www.iana.org",
    "www.hetzner.com",
    "www.cisco.com",
    "www.oracle.com",
    "aws.amazon.com",
];

/// 判断目标字段是否要求自动优选（空字符串或 `auto`）。
pub fn is_auto_target(val: Option<&str>) -> bool {
    match val.map(str::trim) {
        None | Some("") => true,
        Some(s) => s.eq_ignore_ascii_case("auto"),
    }
}

/// 离线/失败时的多样化兜底选择（避开当前节点已有入站占用的目标）。
pub fn fallback_diverse_target(exclude_domains: &[String]) -> String {
    let excluded: HashSet<String> = exclude_domains
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let pool: Vec<&str> = FALLBACK_TARGETS
        .iter()
        .copied()
        .filter(|d| !excluded.contains(*d))
        .collect();
    let candidates = if pool.is_empty() {
        FALLBACK_TARGETS
    } else {
        &pool
    };
    let mut rng = rand::thread_rng();
    candidates[rng.gen_range(0..candidates.len())].to_owned()
}

/// 在本机执行 REALITY / ShadowTLS 伪装目标并发探测与动态优选。
pub async fn probe_reality_targets(req: &RealityProbeRequest) -> RealityProbeReport {
    let started = Instant::now();
    let timeout = Duration::from_millis(req.timeout_ms.unwrap_or(2200).clamp(400, 10_000));
    let neighbor_limit = req.neighbor_limit.unwrap_or(48).clamp(1, 254);

    let local_ips = collect_local_ips();
    let host_has_ipv6 = detect_host_ipv6(&local_ips).await;
    let reference_ipv4 = resolve_reference_ipv4(req.reference_host.as_deref(), &local_ips).await;

    // 1. 组装候选域名表（保留来源标记：neighbor > custom > curated）
    let mut domain_sources: HashMap<String, String> = HashMap::new();
    for &d in DEFAULT_REALITY_CANDIDATES {
        domain_sources.insert(d.to_ascii_lowercase(), "curated".to_owned());
    }
    for d in req.extra_domains.iter().take(32) {
        let clean = normalize_domain(d);
        if is_valid_candidate_domain(&clean) {
            domain_sources.insert(clean, "custom".to_owned());
        }
    }

    // 2. 可选：扫描部署 IP 同 `/24` 邻居 443，提取合法证书 SAN 作为超近距离候选
    let mut scanned_neighbors = 0usize;
    let mut discovered_neighbor_domains = 0usize;
    if req.scan_neighbors
        && let Some(ref_v4) = reference_ipv4
        && !is_non_public_ipv4(ref_v4)
    {
        let (scanned, found) = scan_subnet_neighbors(
            ref_v4,
            neighbor_limit,
            &local_ips,
            timeout.min(Duration::from_millis(850)),
        )
        .await;
        scanned_neighbors = scanned;
        discovered_neighbor_domains = found.len();
        for d in found {
            domain_sources.insert(d, "neighbor".to_owned());
        }
    }

    // 3. 构造严格 webpki-roots TLS 客户端配置（仅 X25519 + TLS 1.3 + H2/HTTP1.1）与禁止跳转的 HTTPS 客户端
    let strict_tls = Arc::new(build_strict_tls_config());
    let http_client = build_no_redirect_http_client(timeout);
    let sem = Arc::new(Semaphore::new(16));
    let local_ips = Arc::new(local_ips);
    let allow_shared_cdn = req.allow_shared_cdn;

    let mut handles = Vec::with_capacity(domain_sources.len());
    for (domain, source) in domain_sources {
        let sem = Arc::clone(&sem);
        let tls = Arc::clone(&strict_tls);
        let http = http_client.clone();
        let local_ips = Arc::clone(&local_ips);
        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return None;
            };
            probe_single_domain(
                &domain,
                443,
                &source,
                reference_ipv4,
                host_has_ipv6,
                allow_shared_cdn,
                &local_ips,
                tls,
                http,
                timeout,
            )
            .await
        }));
    }

    let total_probed = handles.len();
    let mut results = Vec::new();
    for h in handles {
        if let Ok(Some(cand)) = h.await {
            results.push(cand);
        }
    }

    results.sort_by(|a, b| {
        b.eligible
            .cmp(&a.eligible)
            .then_with(|| a.score.total_cmp(&b.score))
            .then_with(|| a.domain.cmp(&b.domain))
    });

    let eligible_count = results.iter().filter(|c| c.eligible).count();
    let recommended = pick_recommended_target(&results, &req.exclude_domains);

    let top_n = req.top_n.unwrap_or(15);
    if top_n > 0 && results.len() > top_n {
        // 确保推荐目标一定出现在截断后的结果里
        if let Some(rec) = &recommended
            && !results[..top_n].iter().any(|c| &c.domain == rec)
            && let Some(pos) = results.iter().position(|c| &c.domain == rec)
        {
            let item = results.remove(pos);
            results.truncate(top_n - 1);
            results.push(item);
        } else {
            results.truncate(top_n);
        }
    }

    RealityProbeReport {
        reference_ipv4: reference_ipv4.map(|ip| ip.to_string()),
        host_has_ipv6,
        scanned_neighbors,
        discovered_neighbor_domains,
        total_probed,
        eligible_count,
        recommended,
        candidates: results,
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

/// 从测速结果中按最优梯队 + 避重策略加权随机抽取一个推荐伪装目标。
pub fn pick_recommended_target(
    sorted_candidates: &[RealityProbeCandidate],
    exclude_domains: &[String],
) -> Option<String> {
    let excluded_exact: HashSet<String> = exclude_domains
        .iter()
        .map(|s| normalize_domain(s))
        .filter(|s| !s.is_empty())
        .collect();
    let excluded_apex: HashSet<String> = excluded_exact.iter().map(|d| apex_domain(d)).collect();

    let eligible: Vec<&RealityProbeCandidate> =
        sorted_candidates.iter().filter(|c| c.eligible).collect();
    if eligible.is_empty() {
        return None;
    }

    // 优先避开同主域（防同节点 2 个入站都落在 *.amazon.com），其次避开完全同名，最后退回全体合格项。
    let mut pool: Vec<&RealityProbeCandidate> = eligible
        .iter()
        .copied()
        .filter(|c| {
            !excluded_exact.contains(&c.domain) && !excluded_apex.contains(&apex_domain(&c.domain))
        })
        .collect();
    if pool.is_empty() {
        pool = eligible
            .iter()
            .copied()
            .filter(|c| !excluded_exact.contains(&c.domain))
            .collect();
    }
    if pool.is_empty() {
        pool = eligible;
    }

    let best_score = pool[0].score;
    // 取与最优目标分差 <= 15 分（大约相当于 8~10ms RTT 差距）且最多前 5 个组成最优梯队，
    // 兼顾超低延迟与防指纹集中。
    let tier: Vec<&RealityProbeCandidate> = pool
        .into_iter()
        .filter(|c| (c.score - best_score) <= 15.0)
        .take(5)
        .collect();

    if tier.len() == 1 {
        return Some(tier[0].domain.clone());
    }

    let weights: Vec<f64> = tier
        .iter()
        .map(|c| 1.0 / (1.0 + (c.score - best_score).max(0.0) * 0.25))
        .collect();
    let total_w: f64 = weights.iter().sum();
    let mut pick = rand::thread_rng().gen_range(0.0..total_w);
    for (cand, w) in tier.iter().zip(weights.iter()) {
        pick -= *w;
        if pick <= 0.0 {
            return Some(cand.domain.clone());
        }
    }
    Some(tier[0].domain.clone())
}

#[allow(clippy::too_many_arguments)]
async fn probe_single_domain(
    domain: &str,
    port: u16,
    source: &str,
    reference_ipv4: Option<Ipv4Addr>,
    host_has_ipv6: bool,
    allow_shared_cdn: bool,
    local_ips: &HashSet<IpAddr>,
    tls_cfg: Arc<ClientConfig>,
    http_client: reqwest::Client,
    timeout: Duration,
) -> Option<RealityProbeCandidate> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(timeout, lookup_host((domain, port)))
        .await
        .ok()?
        .ok()?
        .collect();
    if addrs.is_empty() {
        return None;
    }

    let mut v4_addr: Option<SocketAddr> = None;
    let mut v6_addr: Option<SocketAddr> = None;
    let gfw_blocked = is_gfw_blocked_domain(domain);
    let cn_domestic = is_cn_domestic_or_edge_domain(domain);
    let mut detected_cdn: Option<CdnClass> = detect_shared_cdn_domain_hint(domain);
    for addr in addrs {
        let ip = addr.ip();
        if local_ips.contains(&ip) || is_non_public_ip(ip) {
            return None;
        }
        detected_cdn = merge_cdn_class(detected_cdn, detect_shared_cdn_ip(ip));
        match ip {
            IpAddr::V4(_) if v4_addr.is_none() => v4_addr = Some(addr),
            IpAddr::V6(_) if v6_addr.is_none() => v6_addr = Some(addr),
            _ => {}
        }
    }

    if v4_addr.is_none() && v6_addr.is_none() {
        return None;
    }

    let v4_res = match v4_addr {
        Some(addr) => probe_addr_tls(addr, domain, Arc::clone(&tls_cfg), timeout).await,
        None => None,
    };
    let v6_res = match v6_addr {
        Some(addr) if host_has_ipv6 || v4_addr.is_none() => {
            probe_addr_tls(addr, domain, tls_cfg, timeout).await
        }
        _ => None,
    };

    let ipv4_ok = v4_res.is_some();
    let ipv6_ok = v6_res.is_some();
    let dual_stack_broken = host_has_ipv6 && v6_addr.is_some() && !ipv6_ok;

    // 选择较快且成功的协议族作为主指标
    let primary = match (&v4_res, &v6_res) {
        (Some(a), Some(b)) => {
            if a.tcp_rtt_ms <= b.tcp_rtt_ms {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };

    detected_cdn = merge_cdn_class(detected_cdn, primary.cert_cdn);
    let is_cloudflare_pre = matches!(detected_cdn, Some(CdnClass::Cloudflare));

    // 对通过 TLS 1.3 + X25519 + H2 且未被前序规则硬淘汰的站点，补发一次 HTTPS HEAD / 检查跳转、WAF 与响应头 CDN 指纹（可识破 BYOIP Cloudflare/Fastly/CloudFront/Netlify）
    let (
        http_status,
        redirect_location,
        cross_domain_redirect,
        same_host_redirect,
        waf_blocked,
        header_cdn,
    ) = if primary.tls13
        && primary.h2
        && !gfw_blocked
        && !cn_domestic
        && (!is_cloudflare_pre || allow_shared_cdn)
    {
        probe_http_head(&http_client, domain, timeout).await
    } else {
        (None, None, false, false, false, None)
    };

    detected_cdn = merge_cdn_class(detected_cdn, header_cdn);
    let shared_cdn = detected_cdn.is_some();
    let is_cloudflare = matches!(detected_cdn, Some(CdnClass::Cloudflare));

    let (same_24, same_16) = match (reference_ipv4, v4_addr.map(|a| a.ip())) {
        (Some(ref_v4), Some(IpAddr::V4(target_v4))) => (
            same_ipv4_subnet_24(ref_v4, target_v4),
            same_ipv4_subnet_16(ref_v4, target_v4),
        ),
        _ => (false, false),
    };

    let mut score = primary.tcp_rtt_ms * 1.5 + primary.tls_rtt_ms * 0.5;
    if same_24 {
        score -= 15.0;
    } else if same_16 {
        score -= 8.0;
    }
    if ipv4_ok && ipv6_ok {
        score -= 5.0;
    }
    if gfw_blocked {
        score += 2000.0;
    }
    if cn_domestic {
        score += 1500.0;
    }
    match detected_cdn {
        // Cloudflare 严禁选用（防 CF 隧道/Workers 偷流量与 #5807 回源暴露），硬惩罚并淘汰
        Some(CdnClass::Cloudflare) if !allow_shared_cdn => {
            score += 1000.0;
        }
        // 其他多租户 CDN（Fastly/Imperva 等）仅调低优先级，保留作为备选兜底
        Some(CdnClass::OtherCdn(_)) if !allow_shared_cdn => {
            score += 35.0;
        }
        _ => {}
    }
    if cross_domain_redirect {
        score += 500.0;
    } else if same_host_redirect {
        score += 40.0;
    }
    if waf_blocked {
        score += 300.0;
    }
    if dual_stack_broken {
        score += 500.0;
    }
    if !primary.h2 {
        score += 200.0;
    }
    if !primary.tls13 {
        score += 1000.0;
    }
    if primary.cert_valid_days < 30 {
        score += 50.0;
    }
    // 防负分混乱，保留精确排序
    score = (score * 100.0).round() / 100.0;

    let eligible = primary.tls13
        && primary.h2
        && primary.cert_valid_days >= 7
        && !dual_stack_broken
        && !gfw_blocked
        && !cn_domestic
        && !cross_domain_redirect
        && !waf_blocked
        && (!is_cloudflare || allow_shared_cdn);

    let mut notes = Vec::new();
    if gfw_blocked {
        notes.push("排除被墙(GFW)".to_owned());
    }
    if cn_domestic {
        notes.push("排除国内/本土节点".to_owned());
    }
    match detected_cdn {
        Some(CdnClass::Cloudflare) => notes.push("排除CF(防隧道偷流量)".to_owned()),
        Some(CdnClass::OtherCdn(name)) => notes.push(format!("CDN降权:{name}")),
        None => {}
    }
    if cross_domain_redirect {
        notes.push("30x跨域跳转".to_owned());
    } else if same_host_redirect {
        notes.push("30x路径跳转".to_owned());
    }
    if waf_blocked {
        notes.push(format!(
            "WAF拦截({})",
            http_status.map(|s| s.to_string()).unwrap_or_default()
        ));
    }
    if same_24 {
        notes.push("同/24邻居".to_owned());
    } else if same_16 {
        notes.push("同/16邻近".to_owned());
    }
    if dual_stack_broken {
        notes.push("IPv6黑洞".to_owned());
    }
    if !primary.tls13 {
        notes.push("非TLS1.3".to_owned());
    }
    if !primary.h2 {
        notes.push("无H2".to_owned());
    }
    if primary.cert_valid_days < 14 {
        notes.push("证书临期".to_owned());
    }

    Some(RealityProbeCandidate {
        domain: domain.to_owned(),
        port,
        source: source.to_owned(),
        resolved_ip: primary.ip.to_string(),
        tcp_rtt_ms: (primary.tcp_rtt_ms * 10.0).round() / 10.0,
        tls_rtt_ms: (primary.tls_rtt_ms * 10.0).round() / 10.0,
        tls13: primary.tls13,
        h2: primary.h2,
        ipv4_ok,
        ipv6_ok,
        dual_stack_broken,
        same_subnet_24: same_24,
        same_subnet_16: same_16,
        shared_cdn,
        gfw_blocked,
        http_status,
        redirect_location,
        cert_valid_days: primary.cert_valid_days,
        score,
        eligible,
        note: if notes.is_empty() {
            None
        } else {
            Some(notes.join(", "))
        },
    })
}

struct TlsProbeOutcome {
    ip: IpAddr,
    tcp_rtt_ms: f64,
    tls_rtt_ms: f64,
    tls13: bool,
    h2: bool,
    cert_valid_days: i64,
    cert_cdn: Option<CdnClass>,
}

async fn probe_addr_tls(
    addr: SocketAddr,
    domain: &str,
    tls_cfg: Arc<ClientConfig>,
    timeout: Duration,
) -> Option<TlsProbeOutcome> {
    let server_name = ServerName::try_from(domain.to_owned()).ok()?;
    let t0 = Instant::now();
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = tcp.set_nodelay(true);
    let tcp_rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let remaining = timeout
        .saturating_sub(t0.elapsed())
        .max(Duration::from_millis(250));
    let connector = TlsConnector::from(tls_cfg);
    let tls_stream = tokio::time::timeout(remaining, connector.connect(server_name, tcp))
        .await
        .ok()?
        .ok()?;
    let tls_rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let (_, conn) = tls_stream.get_ref();
    let tls13 = conn.protocol_version() == Some(ProtocolVersion::TLSv1_3);
    let h2 = conn.alpn_protocol() == Some(b"h2".as_slice());
    let leaf = conn.peer_certificates().and_then(|certs| certs.first());
    let cert_valid_days = leaf
        .and_then(|c| cert_remaining_days(c.as_ref()))
        .unwrap_or(0);
    let cert_cdn = leaf.and_then(|c| detect_shared_cdn_cert(c.as_ref()));

    Some(TlsProbeOutcome {
        ip: addr.ip(),
        tcp_rtt_ms,
        tls_rtt_ms,
        tls13,
        h2,
        cert_valid_days,
        cert_cdn,
    })
}

/// 扫描部署 IP 同 `/24` 周边邻居的 443 端口，提取支持 TLS 1.3 + H2 的合法非泛域名 SAN。
async fn scan_subnet_neighbors(
    ref_v4: Ipv4Addr,
    limit: usize,
    local_ips: &HashSet<IpAddr>,
    timeout: Duration,
) -> (usize, Vec<String>) {
    let octets = ref_v4.octets();
    let self_last = octets[3] as i32;

    // 按距离本机末段由近到远排序生成待扫 IP
    let mut offsets: Vec<u8> = (1..=254)
        .filter(|&last| {
            let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], last);
            ip != ref_v4 && !local_ips.contains(&IpAddr::V4(ip))
        })
        .collect();
    offsets.sort_by_key(|&last| (last as i32 - self_last).abs());
    offsets.truncate(limit);

    let scanned = offsets.len();
    let discovery_tls = Arc::new(build_cert_discovery_tls_config());
    let sem = Arc::new(Semaphore::new(16));

    let mut handles = Vec::with_capacity(offsets.len());
    for last in offsets {
        let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], last);
        let tls = Arc::clone(&discovery_tls);
        let sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return Vec::new();
            };
            discover_neighbor_sans(ip, tls, timeout).await
        }));
    }

    let mut found = HashSet::new();
    for h in handles {
        if let Ok(domains) = h.await {
            for d in domains {
                found.insert(d);
            }
        }
    }
    let mut out: Vec<String> = found.into_iter().collect();
    out.sort();
    (scanned, out)
}

async fn discover_neighbor_sans(
    ip: Ipv4Addr,
    tls_cfg: Arc<ClientConfig>,
    timeout: Duration,
) -> Vec<String> {
    let addr = SocketAddr::new(IpAddr::V4(ip), 443);
    let Ok(Ok(tcp)) = tokio::time::timeout(timeout, TcpStream::connect(addr)).await else {
        return Vec::new();
    };
    let _ = tcp.set_nodelay(true);
    let server_name = ServerName::from(IpAddr::V4(ip));
    let connector = TlsConnector::from(tls_cfg);
    let Ok(Ok(tls_stream)) =
        tokio::time::timeout(timeout, connector.connect(server_name, tcp)).await
    else {
        return Vec::new();
    };
    let (_, conn) = tls_stream.get_ref();
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || conn.alpn_protocol() != Some(b"h2".as_slice())
    {
        return Vec::new();
    }
    let Some(leaf) = conn.peer_certificates().and_then(|c| c.first()) else {
        return Vec::new();
    };
    extract_valid_dns_sans(leaf.as_ref())
        .into_iter()
        .take(3)
        .collect()
}

fn extract_valid_dns_sans(cert_der: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = X509Certificate::from_der(cert_der) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                let norm = normalize_domain(dns);
                if is_valid_candidate_domain(&norm) && !out.contains(&norm) {
                    out.push(norm);
                }
            }
        }
    }
    out
}

fn cert_remaining_days(cert_der: &[u8]) -> Option<i64> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    let not_after = cert.validity().not_after.timestamp();
    let now = Utc::now().timestamp();
    Some((not_after - now) / 86_400)
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn ipv6_in_cidr(ip: Ipv6Addr, net: [u16; 8], prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    let net_ip = Ipv6Addr::new(
        net[0], net[1], net[2], net[3], net[4], net[5], net[6], net[7],
    );
    (u128::from(ip) & mask) == (u128::from(net_ip) & mask)
}

/// 检查域名是否属于中国国内站点或在中国大陆部署本土边缘节点的大厂域名
///（国内正常解析指向大陆 IP，用作海外 REALITY SNI 会产生明显的归属地矛盾，应硬淘汰）。
pub fn is_cn_domestic_or_edge_domain(domain: &str) -> bool {
    const CN_OR_MAINLAND_EDGE_ROOTS: &[&str] = &[
        // 中国大陆本土运营或有大量大陆边缘节点的国际大厂（云上贵州 iCloud / 大陆 Apple CDN / Bing CN 等）
        "icloud.com",
        "apple.com",
        "cdn-apple.com",
        "bing.com",
        "microsoft.com",
        "microsoftonline.com",
        "office.com",
        "xbox.com",
        // 中国国内大厂
        "baidu.com",
        "qq.com",
        "weixin.qq.com",
        "wechat.com",
        "taobao.com",
        "tmall.com",
        "alibaba.com",
        "aliyun.com",
        "aliyuncs.com",
        "jd.com",
        "bilibili.com",
        "zhihu.com",
        "weibo.com",
        "163.com",
        "126.com",
        "bytedance.com",
        "douyin.com",
        "mi.com",
        "xiaomi.com",
        "huawei.com",
        "tencent.com",
    ];
    let d = normalize_domain(domain);
    if d.ends_with(".cn") {
        return true;
    }
    CN_OR_MAINLAND_EDGE_ROOTS
        .iter()
        .any(|&root| d == root || d.ends_with(&format!(".{root}")))
}

fn build_no_redirect_http_client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
        .build()
        .expect("构建无跳转 HTTP 探针客户端失败")
}

/// 发送一次禁用自动跳转的 HTTPS `HEAD /`，检查 30x 跨域跳转、403/429/503 WAF 拦截以及响应头 CDN 指纹（含 BYOIP Cloudflare）。
async fn probe_http_head(
    client: &reqwest::Client,
    domain: &str,
    timeout: Duration,
) -> (
    Option<u16>,
    Option<String>,
    bool,
    bool,
    bool,
    Option<CdnClass>,
) {
    let url = format!("https://{domain}/");
    let resp = match tokio::time::timeout(timeout, client.head(&url).send()).await {
        Ok(Ok(r)) => r,
        _ => return (None, None, false, false, false, None),
    };
    let status = resp.status().as_u16();
    let headers = resp.headers();
    let header_cdn = detect_shared_cdn_http_headers(headers);
    let location = headers
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let (cross_redirect, same_redirect) = if (300..400).contains(&status) {
        if let Some(loc) = &location {
            match extract_location_host(loc) {
                Some(target_host) if !target_host.eq_ignore_ascii_case(domain) => (true, false),
                _ => (false, true),
            }
        } else {
            (false, true)
        }
    } else {
        (false, false)
    };

    let waf_blocked = matches!(status, 403 | 429 | 503);
    (
        Some(status),
        location,
        cross_redirect,
        same_redirect,
        waf_blocked,
        header_cdn,
    )
}

/// 通过 HTTP 响应头识破 BYOIP Cloudflare（如 WP Engine 托管在 CF 上的独立 IP 段）及其他共享 CDN。
fn detect_shared_cdn_http_headers(headers: &reqwest::header::HeaderMap) -> Option<CdnClass> {
    let h = |name: &str| -> String {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    let server = h("server");
    let via = h("via");
    let served_by = h("x-served-by");

    if headers.contains_key("cf-ray")
        || headers.contains_key("cf-cache-status")
        || server.contains("cloudflare")
    {
        return Some(CdnClass::Cloudflare);
    }
    if headers.contains_key("x-fastly-request-id")
        || headers.contains_key("fastly-restarts")
        || served_by.contains("cache-")
    {
        return Some(CdnClass::OtherCdn("Fastly"));
    }
    if headers.contains_key("x-amz-cf-id")
        || headers.contains_key("x-amz-cf-pop")
        || via.contains("cloudfront")
    {
        return Some(CdnClass::OtherCdn("CloudFront"));
    }
    if server.contains("akamaighost")
        || headers.contains_key("x-akamai-transformed")
        || headers.contains_key("akamai-grn")
    {
        return Some(CdnClass::OtherCdn("Akamai"));
    }
    if server.contains("netlify") || headers.contains_key("x-nf-request-id") {
        return Some(CdnClass::OtherCdn("Netlify"));
    }
    if server.contains("vercel") || headers.contains_key("x-vercel-id") {
        return Some(CdnClass::OtherCdn("Vercel"));
    }
    if server.contains("sucuri") || headers.contains_key("x-sucuri-id") {
        return Some(CdnClass::OtherCdn("Sucuri"));
    }
    if headers.contains_key("x-iinfo") || h("x-cdn").contains("imperva") {
        return Some(CdnClass::OtherCdn("Imperva"));
    }
    None
}

fn extract_location_host(location: &str) -> Option<String> {
    let s = location.trim();
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .or_else(|| s.strip_prefix("//"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.split('@').next_back()?;
    let host_no_port = if host.starts_with('[') {
        host.trim_start_matches('[').split(']').next()?
    } else {
        host.split(':').next()?
    };
    let clean = normalize_domain(host_no_port);
    if clean.is_empty() { None } else { Some(clean) }
}

/// 检查域名是否命中中国大陆 GFW 封锁或长期高干扰（SNI 阻断/RST）主域黑名单。
/// REALITY 客户端握手包明文携带 SNI，若选到被墙域名会在出国链路直接被 RST 断连，必须硬淘汰。
pub fn is_gfw_blocked_domain(domain: &str) -> bool {
    const BLOCKED_ROOTS: &[&str] = &[
        // Google 全家桶
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googlevideo.com",
        "googleusercontent.com",
        "googletagmanager.com",
        "google-analytics.com",
        "ggpht.com",
        "android.com",
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "gmail.com",
        "appspot.com",
        "firebaseapp.com",
        "web.dev",
        "chromium.org",
        // Meta / 社媒 / 即时通讯 / 社区
        "facebook.com",
        "fbcdn.net",
        "instagram.com",
        "whatsapp.com",
        "threads.net",
        "twitter.com",
        "x.com",
        "twimg.com",
        "t.co",
        "telegram.org",
        "t.me",
        "discord.com",
        "discordapp.com",
        "reddit.com",
        "redd.it",
        "line.me",
        "signal.org",
        "tumblr.com",
        "pinterest.com",
        "quora.com",
        "medium.com",
        "flickr.com",
        "pixiv.net",
        "nicovideo.jp",
        // 百科 / 门户 / 新闻媒体
        "wikipedia.org",
        "wikimedia.org",
        "wiktionary.org",
        "yahoo.com",
        "yimg.com",
        "nytimes.com",
        "bbc.com",
        "bbc.co.uk",
        "reuters.com",
        "wsj.com",
        "bloomberg.com",
        "ft.com",
        "economist.com",
        "dw.com",
        "voanews.com",
        "rfa.org",
        "theguardian.com",
        "washingtonpost.com",
        // 流媒体 / AI / 网盘 / 隐私服务
        "netflix.com",
        "nflxvideo.net",
        "spotify.com",
        "twitch.tv",
        "vimeo.com",
        "tiktok.com",
        "openai.com",
        "chatgpt.com",
        "anthropic.com",
        "claude.ai",
        "perplexity.ai",
        "huggingface.co",
        "dropbox.com",
        "mega.nz",
        "duckduckgo.com",
        "proton.me",
        "protonmail.com",
        "torproject.org",
        "archive.org",
        // 高 SNI 干扰开发托管/游戏社区
        "github.com",
        "githubusercontent.com",
        "githubassets.com",
        "gitlab.com",
        "docker.io",
        "docker.com",
        "steamcommunity.com",
        "steampowered.com",
    ];
    let d = normalize_domain(domain);
    BLOCKED_ROOTS
        .iter()
        .any(|&root| d == root || d.ends_with(&format!(".{root}")))
}

/// 共享多租户 CDN 分级：
/// - `Cloudflare`：严禁选用（易被攻击者通过 CF 隧道 / Workers 借用 REALITY 端口偷跑流量），默认直接淘汰；
/// - `OtherCdn`：其他多租户 CDN（Fastly/Imperva/Sucuri 等），仅降低优先级（+35 分），保留作偏远地区兜底。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdnClass {
    Cloudflare,
    OtherCdn(&'static str),
}

fn merge_cdn_class(cur: Option<CdnClass>, next: Option<CdnClass>) -> Option<CdnClass> {
    match (cur, next) {
        (Some(CdnClass::Cloudflare), _) | (_, Some(CdnClass::Cloudflare)) => {
            Some(CdnClass::Cloudflare)
        }
        (Some(a), _) => Some(a),
        (None, b) => b,
    }
}

/// 识别 Cloudflare（硬拦截）与 Fastly / Imperva / Sucuri / DDoS-Guard（降权）IP 段。
pub fn detect_shared_cdn_ip(ip: IpAddr) -> Option<CdnClass> {
    match ip {
        IpAddr::V4(v4) => {
            // Cloudflare 官方全部 IPv4 段 (https://www.cloudflare.com/ips-v4)
            const CF_V4: &[([u8; 4], u8)] = &[
                ([173, 245, 48, 0], 20),
                ([103, 21, 244, 0], 22),
                ([103, 22, 200, 0], 22),
                ([103, 31, 4, 0], 22),
                ([141, 101, 64, 0], 18),
                ([108, 162, 192, 0], 18),
                ([190, 93, 240, 0], 20),
                ([188, 114, 96, 0], 20),
                ([197, 234, 240, 0], 22),
                ([198, 41, 128, 0], 17),
                ([162, 158, 0, 0], 15),
                ([104, 16, 0, 0], 13),
                ([104, 24, 0, 0], 14),
                ([172, 64, 0, 0], 13),
                ([131, 0, 72, 0], 22),
            ];
            if CF_V4.iter().any(|&(net, p)| ipv4_in_cidr(v4, net, p)) {
                return Some(CdnClass::Cloudflare);
            }
            // Fastly 共享 Anycast IPv4 段 (https://api.fastly.com/public-ip-list)
            const FASTLY_V4: &[([u8; 4], u8)] = &[
                ([23, 235, 32, 0], 20),
                ([43, 249, 72, 0], 22),
                ([103, 244, 50, 0], 24),
                ([103, 245, 222, 0], 23),
                ([103, 245, 224, 0], 24),
                ([104, 156, 80, 0], 20),
                ([140, 248, 64, 0], 18),
                ([140, 248, 128, 0], 17),
                ([146, 75, 0, 0], 17),
                ([151, 101, 0, 0], 16),
                ([157, 52, 64, 0], 18),
                ([167, 82, 0, 0], 17),
                ([167, 82, 128, 0], 20),
                ([167, 82, 160, 0], 20),
                ([167, 82, 224, 0], 20),
                ([172, 111, 64, 0], 18),
                ([185, 31, 16, 0], 22),
                ([199, 27, 72, 0], 21),
                ([199, 232, 0, 0], 16),
            ];
            if FASTLY_V4.iter().any(|&(net, p)| ipv4_in_cidr(v4, net, p)) {
                return Some(CdnClass::OtherCdn("Fastly"));
            }
            // Imperva / Incapsula
            const IMPERVA_V4: &[([u8; 4], u8)] = &[
                ([199, 83, 128, 0], 21),
                ([198, 143, 32, 0], 19),
                ([149, 126, 72, 0], 21),
                ([103, 28, 248, 0], 22),
                ([45, 64, 64, 0], 22),
                ([185, 11, 124, 0], 22),
                ([192, 230, 64, 0], 18),
                ([107, 154, 0, 0], 16),
                ([45, 60, 0, 0], 16),
                ([45, 223, 0, 0], 16),
            ];
            if IMPERVA_V4.iter().any(|&(net, p)| ipv4_in_cidr(v4, net, p)) {
                return Some(CdnClass::OtherCdn("Imperva"));
            }
            // Sucuri & DDoS-Guard
            const SUCURI_V4: &[([u8; 4], u8)] = &[
                ([192, 88, 134, 0], 23),
                ([185, 93, 228, 0], 22),
                ([66, 248, 200, 0], 22),
                ([208, 109, 0, 0], 22),
            ];
            if SUCURI_V4.iter().any(|&(net, p)| ipv4_in_cidr(v4, net, p)) {
                return Some(CdnClass::OtherCdn("Sucuri"));
            }
            const DDOS_GUARD_V4: &[([u8; 4], u8)] = &[
                ([190, 115, 16, 0], 20),
                ([186, 2, 160, 0], 20),
                ([185, 178, 208, 0], 22),
            ];
            if DDOS_GUARD_V4
                .iter()
                .any(|&(net, p)| ipv4_in_cidr(v4, net, p))
            {
                return Some(CdnClass::OtherCdn("DDoS-Guard"));
            }
            None
        }
        IpAddr::V6(v6) => {
            // Cloudflare 官方全部 IPv6 段 (https://www.cloudflare.com/ips-v6)
            const CF_V6: &[([u16; 8], u8)] = &[
                ([0x2400, 0xcb00, 0, 0, 0, 0, 0, 0], 32),
                ([0x2606, 0x4700, 0, 0, 0, 0, 0, 0], 32),
                ([0x2803, 0xf800, 0, 0, 0, 0, 0, 0], 32),
                ([0x2405, 0xb500, 0, 0, 0, 0, 0, 0], 32),
                ([0x2405, 0x8100, 0, 0, 0, 0, 0, 0], 32),
                ([0x2a06, 0x98c0, 0, 0, 0, 0, 0, 0], 29),
                ([0x2c0f, 0xf248, 0, 0, 0, 0, 0, 0], 32),
            ];
            if CF_V6.iter().any(|&(net, p)| ipv6_in_cidr(v6, net, p)) {
                return Some(CdnClass::Cloudflare);
            }
            // Fastly 共享 Anycast IPv6 段
            const FASTLY_V6: &[([u16; 8], u8)] = &[
                ([0x2a04, 0x4e40, 0, 0, 0, 0, 0, 0], 32),
                ([0x2a04, 0x4e42, 0, 0, 0, 0, 0, 0], 32),
            ];
            if FASTLY_V6.iter().any(|&(net, p)| ipv6_in_cidr(v6, net, p)) {
                return Some(CdnClass::OtherCdn("Fastly"));
            }
            None
        }
    }
}

fn detect_shared_cdn_domain_hint(domain: &str) -> Option<CdnClass> {
    let d = domain.to_ascii_lowercase();
    if d == "cloudflare.com"
        || d.ends_with(".cloudflare.com")
        || d.ends_with(".cloudflaressl.com")
        || d.ends_with(".pages.dev")
        || d.ends_with(".workers.dev")
    {
        return Some(CdnClass::Cloudflare);
    }
    if d == "fastly.com" || d.ends_with(".fastly.com") || d.ends_with(".fastly.net") {
        return Some(CdnClass::OtherCdn("Fastly"));
    }
    if d.ends_with(".b-cdn.net") || d.ends_with(".bunnycdn.com") {
        return Some(CdnClass::OtherCdn("BunnyCDN"));
    }
    if d.ends_with(".vercel.app") || d.ends_with(".netlify.app") {
        return Some(CdnClass::OtherCdn("PaaS-CDN"));
    }
    None
}

fn detect_shared_cdn_cert(cert_der: &[u8]) -> Option<CdnClass> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    let subject = cert.subject().to_string().to_ascii_lowercase();
    let issuer = cert.issuer().to_string().to_ascii_lowercase();
    for text in [&subject, &issuer] {
        if text.contains("cloudflare") {
            return Some(CdnClass::Cloudflare);
        }
        if text.contains("fastly") {
            return Some(CdnClass::OtherCdn("Fastly"));
        }
        if text.contains("incapsula") || text.contains("imperva") {
            return Some(CdnClass::OtherCdn("Imperva"));
        }
        if text.contains("sucuri") {
            return Some(CdnClass::OtherCdn("Sucuri"));
        }
        if text.contains("ddos-guard") {
            return Some(CdnClass::OtherCdn("DDoS-Guard"));
        }
    }
    let mut found = None;
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                found = merge_cdn_class(found, detect_shared_cdn_domain_hint(dns));
            }
        }
    }
    found
}

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn build_strict_tls_config() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // REALITY 强要求目标支持 X25519 密钥交换（拒绝仅支持 P-256 或触发 HRR 降级的目标）
    let mut provider = ring_provider();
    provider
        .kx_groups
        .retain(|g| g.name() == rustls::NamedGroup::X25519);
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("rustls TLS 1.3 协议版本配置有效")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg
}

/// 仅用于同 `/24` 邻居原始 IP 探测证书 SAN（不信任任何数据；提取出的域名必须重新通过严格 webpki 校验）。
#[derive(Debug)]
struct SanDiscoveryVerifier;

impl ServerCertVerifier for SanDiscoveryVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_cert_discovery_tls_config() -> ClientConfig {
    let provider = Arc::new(ring_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls 默认协议版本配置有效")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SanDiscoveryVerifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_valid_candidate_domain(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || domain.contains('*')
        || !domain.contains('.')
        || domain.ends_with(".local")
        || domain.ends_with(".internal")
        || domain.ends_with(".localhost")
        || domain.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn apex_domain(domain: &str) -> String {
    let parts: Vec<&str> = domain.split('.').collect();
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        domain.to_owned()
    }
}

fn same_ipv4_subnet_24(a: Ipv4Addr, b: Ipv4Addr) -> bool {
    let ao = a.octets();
    let bo = b.octets();
    ao[0] == bo[0] && ao[1] == bo[1] && ao[2] == bo[2]
}

fn same_ipv4_subnet_16(a: Ipv4Addr, b: Ipv4Addr) -> bool {
    let ao = a.octets();
    let bo = b.octets();
    ao[0] == bo[0] && ao[1] == bo[1]
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (18..=19).contains(&o[1]))
        || o[0] >= 240
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ipv4(v4);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

async fn resolve_reference_ipv4(
    reference_host: Option<&str>,
    local_ips: &HashSet<IpAddr>,
) -> Option<Ipv4Addr> {
    if let Some(host) = reference_host.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Some(ip);
        }
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(Duration::from_secs(2), lookup_host((host, 443))).await
        {
            for addr in addrs {
                if let IpAddr::V4(v4) = addr.ip()
                    && !is_non_public_ipv4(v4)
                {
                    return Some(v4);
                }
            }
        }
    }
    // 尝试本机公网 IPv4（通过 UDP 路由表查询，不发送网络包）
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await
        && sock.connect("1.1.1.1:80").await.is_ok()
        && let Ok(SocketAddr::V4(local)) = sock.local_addr()
        && !is_non_public_ipv4(*local.ip())
    {
        return Some(*local.ip());
    }
    local_ips.iter().find_map(|ip| match ip {
        IpAddr::V4(v4) if !is_non_public_ipv4(*v4) => Some(*v4),
        _ => None,
    })
}

async fn detect_host_ipv6(local_ips: &HashSet<IpAddr>) -> bool {
    if let Ok(sock) = UdpSocket::bind("[::]:0").await
        && sock.connect("[2606:4700:4700::1111]:80").await.is_ok()
        && let Ok(SocketAddr::V6(local)) = sock.local_addr()
        && !is_non_public_ip(IpAddr::V6(*local.ip()))
    {
        return true;
    }
    local_ips
        .iter()
        .any(|ip| matches!(ip, IpAddr::V6(v6) if !is_non_public_ip(IpAddr::V6(*v6))))
}

#[cfg(unix)]
fn collect_local_ips() -> HashSet<IpAddr> {
    let mut ips = HashSet::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: 标准 POSIX getifaddrs 调用，结束前由 freeifaddrs 释放。
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return ips;
    }
    let mut cursor = head;
    while !cursor.is_null() {
        let ifa = unsafe { &*cursor };
        if !ifa.ifa_addr.is_null() {
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if family == libc::AF_INET {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                ips.insert(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))));
            } else if family == libc::AF_INET6 {
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                ips.insert(IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
            }
        }
        cursor = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };
    ips
}

#[cfg(not(unix))]
fn collect_local_ips() -> HashSet<IpAddr> {
    HashSet::new()
}

/// 将探测报告渲染为适合 CLI 与 TUI 弹窗阅读的对齐排行榜文本。
pub fn format_probe_report_text(report: &RealityProbeReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "基准 IPv4: {} | 本机 IPv6: {} | 邻居扫描: {} 个 IP (发现 {} 域名) | 合格: {}/{} | 耗时: {}ms\n",
        report.reference_ipv4.as_deref().unwrap_or("-"),
        if report.host_has_ipv6 { "有" } else { "无" },
        report.scanned_neighbors,
        report.discovered_neighbor_domains,
        report.eligible_count,
        report.total_probed,
        report.elapsed_ms
    ));
    out.push_str(&format!(
        "推荐目标: {}\n\n",
        report.recommended.as_deref().unwrap_or("(无合格目标)")
    ));
    out.push_str(&format!(
        "{:<3} {:<26} {:<8} {:<16} {:>6} {:>6} {:<4} {:<4} {:>5} {:>6} {}\n",
        "#", "域名", "来源", "IP", "TCPms", "TLSms", "栈", "HTTP", "证书天", "评分", "状态/备注"
    ));
    out.push_str(&"-".repeat(110));
    out.push('\n');
    for (idx, c) in report.candidates.iter().enumerate() {
        let stack = match (c.ipv4_ok, c.ipv6_ok) {
            (true, true) => "4+6",
            (true, false) => "v4",
            (false, true) => "v6",
            (false, false) => "-",
        };
        let http = c
            .http_status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let mark = if report.recommended.as_deref() == Some(c.domain.as_str()) {
            "★推荐"
        } else if c.eligible {
            "OK"
        } else {
            "淘汰"
        };
        let note = match &c.note {
            Some(n) => format!("{mark} ({n})"),
            None => mark.to_owned(),
        };
        out.push_str(&format!(
            "{:<3} {:<26} {:<8} {:<16} {:>6.1} {:>6.1} {:<4} {:<4} {:>5} {:>6.1} {}\n",
            idx + 1,
            c.domain,
            c.source,
            c.resolved_ip,
            c.tcp_rtt_ms,
            c.tls_rtt_ms,
            stack,
            http,
            c.cert_valid_days,
            c.score,
            note
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_candidate(domain: &str, score: f64, eligible: bool) -> RealityProbeCandidate {
        RealityProbeCandidate {
            domain: domain.to_owned(),
            port: 443,
            source: "curated".to_owned(),
            resolved_ip: "1.2.3.4".to_owned(),
            tcp_rtt_ms: score.max(1.0),
            tls_rtt_ms: score.max(2.0),
            tls13: eligible,
            h2: eligible,
            ipv4_ok: true,
            ipv6_ok: true,
            dual_stack_broken: false,
            same_subnet_24: false,
            same_subnet_16: false,
            shared_cdn: false,
            gfw_blocked: false,
            http_status: Some(200),
            redirect_location: None,
            cert_valid_days: 90,
            score,
            eligible,
            note: None,
        }
    }

    #[test]
    fn pick_recommended_avoids_excluded_and_same_apex_domains() {
        let cands = vec![
            sample_candidate("aws.amazon.com", 10.0, true),
            sample_candidate("d1.awsstatic.com", 12.0, true),
            sample_candidate("console.aws.amazon.com", 11.0, true),
            sample_candidate("www.apple.com", 14.0, true),
            sample_candidate("broken.example.com", 5.0, false),
        ];

        // 排除 aws.amazon.com 后应优先避开同主域 amazon.com，落到 d1.awsstatic.com 或 www.apple.com
        for _ in 0..20 {
            let picked = pick_recommended_target(&cands, &["aws.amazon.com".into()]).unwrap();
            assert_ne!(picked, "aws.amazon.com");
            assert_ne!(picked, "console.aws.amazon.com");
            assert_ne!(picked, "broken.example.com");
        }
    }

    #[test]
    fn domain_validation_and_subnet_helpers_work() {
        assert!(is_auto_target(None));
        assert!(is_auto_target(Some("")));
        assert!(is_auto_target(Some("AUTO")));
        assert!(!is_auto_target(Some("aws.amazon.com")));

        assert!(is_valid_candidate_domain("aws.amazon.com"));
        assert!(!is_valid_candidate_domain("*.amazon.com"));
        assert!(!is_valid_candidate_domain("1.1.1.1"));
        assert!(!is_valid_candidate_domain("myhost.local"));

        assert!(same_ipv4_subnet_24(
            Ipv4Addr::new(38, 102, 235, 98),
            Ipv4Addr::new(38, 102, 235, 12)
        ));
        assert!(!same_ipv4_subnet_24(
            Ipv4Addr::new(38, 102, 235, 98),
            Ipv4Addr::new(38, 102, 234, 12)
        ));
        assert!(same_ipv4_subnet_16(
            Ipv4Addr::new(38, 102, 235, 98),
            Ipv4Addr::new(38, 102, 1, 1)
        ));

        let fb = fallback_diverse_target(&["www.debian.org".into()]);
        assert_ne!(fb, "www.debian.org");

        // 分级识别：Cloudflare 硬淘汰（防 CF 隧道偷流量），Fastly/Imperva 等仅降权
        assert_eq!(
            detect_shared_cdn_ip("104.16.123.96".parse().unwrap()),
            Some(CdnClass::Cloudflare)
        );
        assert_eq!(
            detect_shared_cdn_ip("172.67.150.10".parse().unwrap()),
            Some(CdnClass::Cloudflare)
        );
        assert_eq!(
            detect_shared_cdn_ip("2606:4700:3031::ac43:960a".parse().unwrap()),
            Some(CdnClass::Cloudflare)
        );
        assert_eq!(
            detect_shared_cdn_ip("151.101.128.223".parse().unwrap()),
            Some(CdnClass::OtherCdn("Fastly"))
        );
        assert_eq!(
            detect_shared_cdn_ip("2a04:4e42:400::223".parse().unwrap()),
            Some(CdnClass::OtherCdn("Fastly"))
        );
        // Apple 17.0.0.0/8 与 Google 自有段不被误杀
        assert_eq!(detect_shared_cdn_ip("17.253.144.10".parse().unwrap()), None);
        assert_eq!(
            detect_shared_cdn_ip("142.251.154.120".parse().unwrap()),
            None
        );
        assert_eq!(detect_shared_cdn_ip("140.82.112.4".parse().unwrap()), None);

        // 中国大陆被墙/高干扰域名必须硬淘汰，默认精选池与兜底池不得包含任何被墙域名
        for blocked in [
            "www.gstatic.com",
            "dl.google.com",
            "github.com",
            "www.wikipedia.org",
            "www.yahoo.com",
            "x.com",
            "openai.com",
            "api.telegram.org",
        ] {
            assert!(is_gfw_blocked_domain(blocked), "应拦截被墙域名: {blocked}");
        }
        for &d in DEFAULT_REALITY_CANDIDATES {
            assert!(!is_gfw_blocked_domain(d), "默认精选池不应包含被墙域名: {d}");
            assert!(
                !is_cn_domestic_or_edge_domain(d),
                "默认精选池不应包含国内/大陆边缘节点域名: {d}"
            );
        }
        for &d in FALLBACK_TARGETS {
            assert!(!is_gfw_blocked_domain(d), "离线兜底池不应包含被墙域名: {d}");
            assert!(
                !is_cn_domestic_or_edge_domain(d),
                "离线兜底池不应包含国内/大陆边缘节点域名: {d}"
            );
        }
        assert!(is_cn_domestic_or_edge_domain("icloud.com"));
        assert!(is_cn_domestic_or_edge_domain("www.apple.com"));
        assert!(is_cn_domestic_or_edge_domain("www.microsoft.com"));
        assert!(is_cn_domestic_or_edge_domain("foo.cn"));
        assert_eq!(
            extract_location_host("https://www.icloud.com/"),
            Some("www.icloud.com".to_owned())
        );
        assert_eq!(extract_location_host("/en-us/"), None);
    }
}
