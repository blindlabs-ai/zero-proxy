use std::collections::HashMap;
use std::fmt::Write as FmtWrite;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::acme::{
    base64_encode, base64url_encode, cert_needs_renewal, extract_http01_token, hex_encode,
    json_escape_str, run_renewal_pass, sha256, AcmeChallengeStore, Sha256,
};
use crate::blindbind::{
    normalize_blindbind_context, parse_blindbind_headers, verify_binding, zeroize_bytes,
    HybridKeyPair, HybridPublicKey, Role, EXPORTER_LABEL, HYBRID_PROOF_LEN, HYBRID_PUBLIC_KEY_LEN,
};
use crate::bypass_hooks::{
    default_bypass_hook, BypassAction, BypassDispatchSnapshot, BypassDispatchTable,
    DefaultBypassHook, KernelSafetyBypassHook, PacketMeta, StackBypassHook, StaticBypassChain,
};
use crate::umem_handoff::AlignedUmemSpscRing;
use crate::config::{strip_host_port, ProxyConfig, STREAM_BUFFER_BYTES};
use crate::static_dir::resolve_static_dir_file;
use crate::error::ProxyError;
use crate::http::{
    content_type_for_path, parse_request, parse_response_head, scan_header_terminator,
    write_acme_challenge_response, write_forwarded_request_head_ext,
    write_forwarded_response_head_ext, write_integrity_response_head,
    write_not_modified_response, write_path_redirect_response, write_redirect_response,
    write_redirect_response_tls, write_static_response_head_cached, ForwardRequestOptions,
    ForwardResponseOptions, HeaderView, ParsedRequest, StaticResponseOptions,
};
use crate::lb::{
    is_retry_safe, spawn_health_probes, BackendLease, BackendStats, HealthCheckConfig,
    RouteBulkhead, UpstreamPool, UpstreamPoolConfig, UpstreamTarget,
};
use crate::oblivious_shaper::{
    append_oblivious_shaper_prometheus, resolve_cover_target, ObliviousShaper,
    ObliviousShaperSnapshot, ShaperUpstreamTimeouts, ShapedUpstreamRequest,
};
use crate::ratelimit::{
    extract_client_ip, parse_cidr, parse_proxy_v2_header, ConnGuard, IpConnLimiter, RateLimiter,
    TrustedProxyNet,
};
use crate::tls::{
    install_signal_handlers, shutdown_requested, take_sighup, write_atomic_0600, ClientTransport,
    TlsCertStore, TlsServerStream,
};
use crate::udp_lb::{
    render_udp_metrics_routes, PassThroughUdpClassifier, UdpDatagramClassifier, UdpLbConfig,
    UdpLbCounters, UdpLbSnapshot, UdpRelay, UdpRelayHandle,
};

const STATIC_CACHE_CAP: usize = 256;
const ACME_RETRY_BACKOFF_SECS: [u64; 4] = [60, 300, 900, 3600];
const WS_POLL_SLICE_MS: u64 = 5;

static NEXT_REQ_ID: AtomicU64 = AtomicU64::new(1);

/// Lock-free atomic telemetry counters for a running proxy instance.
#[derive(Default)]
pub struct ProxyStats {
    pub requests_total: AtomicU64,
    pub requests_ok: AtomicU64,
    pub rate_limited: AtomicU64,
    pub bad_requests: AtomicU64,
    pub payload_too_large: AtomicU64,
    pub headers_too_large: AtomicU64,
    pub header_timeouts: AtomicU64,
    pub not_found: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub service_unavailable: AtomicU64,
    pub retries: AtomicU64,
    pub static_cache_hits: AtomicU64,
    pub static_not_modified: AtomicU64,
    pub websocket_upgrades: AtomicU64,
}

/// Point-in-time snapshot of proxy counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatsSnapshot {
    pub requests_total: u64,
    pub requests_ok: u64,
    pub rate_limited: u64,
    pub bad_requests: u64,
    pub payload_too_large: u64,
    pub headers_too_large: u64,
    pub header_timeouts: u64,
    pub not_found: u64,
    pub upstream_errors: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub service_unavailable: u64,
    pub retries: u64,
    pub static_cache_hits: u64,
    pub static_not_modified: u64,
    pub websocket_upgrades: u64,
}

impl ProxyStats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            requests_ok: self.requests_ok.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            bad_requests: self.bad_requests.load(Ordering::Relaxed),
            payload_too_large: self.payload_too_large.load(Ordering::Relaxed),
            headers_too_large: self.headers_too_large.load(Ordering::Relaxed),
            header_timeouts: self.header_timeouts.load(Ordering::Relaxed),
            not_found: self.not_found.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            service_unavailable: self.service_unavailable.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
            static_cache_hits: self.static_cache_hits.load(Ordering::Relaxed),
            static_not_modified: self.static_not_modified.load(Ordering::Relaxed),
            websocket_upgrades: self.websocket_upgrades.load(Ordering::Relaxed),
        }
    }

    fn record_error(&self, err: ProxyError) {
        match err {
            ProxyError::RateLimited => {
                self.rate_limited.fetch_add(1, Ordering::Relaxed);
            }
            ProxyError::ServiceUnavailable => {
                self.service_unavailable.fetch_add(1, Ordering::Relaxed);
            }
            ProxyError::BadRequest(_)
            | ProxyError::Unauthorized(_)
            | ProxyError::Forbidden
            | ProxyError::MethodNotAllowed => {
                self.bad_requests.fetch_add(1, Ordering::Relaxed);
            }
            ProxyError::PayloadTooLarge => {
                self.payload_too_large.fetch_add(1, Ordering::Relaxed);
            }
            ProxyError::HeadersTooLarge => {
                self.headers_too_large.fetch_add(1, Ordering::Relaxed);
            }
            ProxyError::HeaderTimeout | ProxyError::IdleTimeout => {
                self.header_timeouts.fetch_add(1, Ordering::Relaxed);
            }
            ProxyError::NotFound => {
                self.not_found.fetch_add(1, Ordering::Relaxed);
            }
            ProxyError::UpstreamUnavailable
            | ProxyError::UpstreamTimeout
            | ProxyError::TooManyConnections
            | ProxyError::Config(_)
            | ProxyError::Tls(_)
            | ProxyError::Acme(_)
            | ProxyError::Io(_) => {
                self.upstream_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Clone)]
struct CachedFileDigest {
    size_bytes: u64,
    mtime_ns: Option<u128>,
    sha256_hex: String,
    sha256_b64: String,
    etag: String,
    last_used: u64,
}

#[derive(Default)]
struct StaticDigestCache {
    seq: u64,
    entries: HashMap<PathBuf, CachedFileDigest>,
}

impl StaticDigestCache {
    fn lookup_if_fresh(&mut self, path: &Path, size_bytes: u64, mtime_ns: Option<u128>) -> Option<CachedFileDigest> {
        let target_mtime = mtime_ns?;
        let entry = self.entries.get_mut(path)?;
        if entry.size_bytes == size_bytes && entry.mtime_ns == Some(target_mtime) {
            self.seq = self.seq.saturating_add(1);
            entry.last_used = self.seq;
            return Some(entry.clone());
        }
        None
    }

    fn insert(&mut self, path: &Path, mut entry: CachedFileDigest) {
        if entry.mtime_ns.is_none() {
            return;
        }
        self.seq = self.seq.saturating_add(1);
        entry.last_used = self.seq;
        if !self.entries.contains_key(path) && self.entries.len() >= STATIC_CACHE_CAP {
            if let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&evict_key);
            }
        }
        self.entries.insert(path.to_path_buf(), entry);
    }
}

struct ProbeThreadSlot {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ProbeThreadSlot {
    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct ProxyState<H: StackBypassHook = DefaultBypassHook> {
    config: RwLock<Arc<ProxyConfig>>,
    limiter: RwLock<Arc<RateLimiter>>,
    host_limiters: RwLock<Arc<HashMap<String, Arc<RateLimiter>>>>,
    ip_conn_limiter: RwLock<Arc<IpConnLimiter>>,
    route_pools: RwLock<Arc<Vec<Arc<UpstreamPool>>>>,
    route_bulkheads: RwLock<Arc<Vec<RouteBulkhead>>>,
    trusted_nets: RwLock<Arc<Vec<TrustedProxyNet>>>,
    static_cache: Mutex<StaticDigestCache>,
    probe_slot: Mutex<Option<ProbeThreadSlot>>,
    tls_store: Option<Arc<TlsCertStore>>,
    acme_challenges: Arc<AcmeChallengeStore>,
    blindbind_keypair: Arc<HybridKeyPair>,
    stats: ProxyStats,
    active_conns: AtomicUsize,
    shutdown: AtomicBool,
    watch_signals: AtomicBool,
    reload_count: AtomicU64,
    local_addr: SocketAddr,
    http_local_addr: Option<SocketAddr>,
    admin_local_addr: Option<SocketAddr>,
    udp_routes: Vec<(SocketAddr, Arc<UdpLbCounters>)>,
    udp_handles: Vec<UdpRelayHandle>,
    oblivious_shaper: Arc<ObliviousShaper>,
    bypass_dispatch: BypassDispatchTable<H>,
    bypass_umem_ring: Arc<AlignedUmemSpscRing>,
}

fn read_arc_lock<T>(lock: &RwLock<Arc<T>>) -> Arc<T> {
    match lock.read() {
        Ok(g) => Arc::clone(&g),
        Err(poisoned) => Arc::clone(&poisoned.into_inner()),
    }
}

fn write_arc_lock<T>(lock: &RwLock<Arc<T>>, next: Arc<T>) {
    match lock.write() {
        Ok(mut g) => *g = next,
        Err(poisoned) => *poisoned.into_inner() = next,
    }
}

fn build_shaper_timeouts(cfg: &ProxyConfig) -> ShaperUpstreamTimeouts {
    ShaperUpstreamTimeouts {
        connect_timeout: Duration::from_millis(cfg.upstream_connect_timeout_ms),
        ttfb_timeout: Duration::from_millis(cfg.upstream_timeout_ms),
        stream_idle_timeout: Duration::from_millis(cfg.stream_idle_timeout_ms),
        max_request_duration: Duration::from_millis(cfg.max_request_duration_ms),
        max_header_bytes: cfg.max_header_bytes,
        max_response_bytes: (cfg.max_body_bytes as usize).max(32 * 1024 * 1024),
    }
}

fn build_route_pools(cfg: &ProxyConfig) -> Vec<Arc<UpstreamPool>> {
    cfg.routes
        .iter()
        .map(|route| {
            let targets: Vec<UpstreamTarget> = if route.upstreams.is_empty() {
                vec![UpstreamTarget::new(route.upstream, 1)]
            } else {
                route
                    .upstreams
                    .iter()
                    .map(|&(addr, weight)| UpstreamTarget::new(addr, weight))
                    .collect()
            };
            let name = match &route.host {
                Some(h) => format!("{}{}", h, route.prefix),
                None => route.prefix.clone(),
            };
            let health_check = HealthCheckConfig {
                interval_ms: if cfg.health_check_path.is_some() {
                    cfg.health_check_interval_ms
                } else {
                    0
                },
                timeout_ms: cfg.upstream_connect_timeout_ms,
                path: cfg.health_check_path.clone(),
                health_header: cfg.health_check_header.clone(),
                ..HealthCheckConfig::default()
            };
            Arc::new(UpstreamPool::new(UpstreamPoolConfig {
                name,
                targets,
                strategy: cfg.lb_strategy,
                health_check,
            }))
        })
        .collect()
}

fn build_route_bulkheads(cfg: &ProxyConfig) -> Vec<RouteBulkhead> {
    cfg.route_max_inflight
        .iter()
        .map(|rule| RouteBulkhead::new(rule.value))
        .collect()
}

fn parse_trusted_nets(cfg: &ProxyConfig) -> Result<Vec<TrustedProxyNet>, ProxyError> {
    let mut nets = Vec::with_capacity(cfg.trusted_proxies.len());
    for cidr in &cfg.trusted_proxies {
        nets.push(parse_cidr(cidr)?);
    }
    Ok(nets)
}

fn build_host_limiters(
    cfg: &ProxyConfig,
) -> Result<HashMap<String, Arc<RateLimiter>>, ProxyError> {
    let mut map = HashMap::with_capacity(cfg.host_rate_limits.len());
    for entry in &cfg.host_rate_limits {
        let lim = Arc::new(RateLimiter::new(
            cfg.rate_limit_shards,
            entry.rps,
            entry.burst,
        )?);
        map.insert(entry.host.clone(), lim);
    }
    Ok(map)
}

impl<H: StackBypassHook> ProxyState<H> {
    fn current_config(&self) -> Arc<ProxyConfig> {
        read_arc_lock(&self.config)
    }

    fn current_limiter(&self) -> Arc<RateLimiter> {
        read_arc_lock(&self.limiter)
    }

    fn current_host_limiters(&self) -> Arc<HashMap<String, Arc<RateLimiter>>> {
        read_arc_lock(&self.host_limiters)
    }

    fn current_ip_conn_limiter(&self) -> Arc<IpConnLimiter> {
        read_arc_lock(&self.ip_conn_limiter)
    }

    fn current_route_pools(&self) -> Arc<Vec<Arc<UpstreamPool>>> {
        read_arc_lock(&self.route_pools)
    }

    fn current_route_bulkheads(&self) -> Arc<Vec<RouteBulkhead>> {
        read_arc_lock(&self.route_bulkheads)
    }

    fn current_trusted_nets(&self) -> Arc<Vec<TrustedProxyNet>> {
        read_arc_lock(&self.trusted_nets)
    }

    fn restart_health_probes(&self, pools: Vec<Arc<UpstreamPool>>) {
        let Ok(mut guard) = self.probe_slot.lock() else {
            return;
        };
        if let Some(mut prev) = guard.take() {
            prev.stop_and_join();
        }
        if self.shutdown.load(Ordering::Acquire) || pools.is_empty() {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let join = spawn_health_probes(pools, Arc::clone(&stop));
        if join.is_some() {
            *guard = Some(ProbeThreadSlot { stop, join });
        }
    }

    fn stop_health_probes(&self) {
        if let Ok(mut guard) = self.probe_slot.lock() {
            if let Some(mut prev) = guard.take() {
                prev.stop_and_join();
            }
        }
    }

    fn reload_all(&self) -> Result<(), ProxyError> {
        let cur = self.current_config();
        let mut next = cur.reload_from_file()?;
        next.canonicalize_static_dirs()?;
        let next_nets = Arc::new(parse_trusted_nets(&next)?);
        let next_pools_vec = build_route_pools(&next);
        let next_pools = Arc::new(next_pools_vec.clone());
        let next_bulkheads = Arc::new(build_route_bulkheads(&next));

        let limiter_changed = next.rate_limit_rps != cur.rate_limit_rps
            || next.rate_limit_burst != cur.rate_limit_burst
            || next.rate_limit_shards != cur.rate_limit_shards;

        let next_limiter = if limiter_changed {
            Some(Arc::new(RateLimiter::new(
                next.rate_limit_shards,
                next.rate_limit_rps,
                next.rate_limit_burst,
            )?))
        } else {
            None
        };

        let ip_conn_changed = next.max_conns_per_ip != cur.max_conns_per_ip
            || next.rate_limit_shards != cur.rate_limit_shards;
        let next_ip_lim = if ip_conn_changed {
            Some(Arc::new(IpConnLimiter::new(
                next.rate_limit_shards,
                next.max_conns_per_ip,
            )?))
        } else {
            None
        };

        let cur_host_limiters = self.current_host_limiters();
        let next_host_limiters = if next.host_rate_limits == cur.host_rate_limits
            && next.rate_limit_shards == cur.rate_limit_shards
        {
            cur_host_limiters
        } else {
            let mut map = HashMap::with_capacity(next.host_rate_limits.len());
            for spec in &next.host_rate_limits {
                let reused = if next.rate_limit_shards == cur.rate_limit_shards {
                    cur.host_rate_limits
                        .iter()
                        .find(|prev| {
                            prev.host == spec.host
                                && prev.rps == spec.rps
                                && prev.burst == spec.burst
                        })
                        .and_then(|_| cur_host_limiters.get(&spec.host))
                        .map(Arc::clone)
                } else {
                    None
                };
                let lim = match reused {
                    Some(existing) => existing,
                    None => Arc::new(RateLimiter::new(
                        next.rate_limit_shards,
                        spec.rps,
                        spec.burst,
                    )?),
                };
                map.insert(spec.host.clone(), lim);
            }
            Arc::new(map)
        };

        if let Some(store) = &self.tls_store {
            let _ = store.reload_from_config(&next)?;
        }

        if let Some(new_lim) = next_limiter {
            write_arc_lock(&self.limiter, new_lim);
        }
        if let Some(new_ip_lim) = next_ip_lim {
            write_arc_lock(&self.ip_conn_limiter, new_ip_lim);
        }
        write_arc_lock(&self.host_limiters, next_host_limiters);
        write_arc_lock(&self.trusted_nets, next_nets);
        write_arc_lock(&self.route_pools, next_pools);
        write_arc_lock(&self.route_bulkheads, next_bulkheads);
        let next_cover = resolve_cover_target(
            &next.routes,
            next.match_route_index_for_host(None, &next.oblivious_shaper_path),
            &next.oblivious_shaper_path,
        );
        self.oblivious_shaper.reconfigure(
            next.shaper_settings(),
            build_shaper_timeouts(&next),
            self.current_route_pools(),
            next_cover,
        )?;
        write_arc_lock(&self.config, Arc::new(next));
        self.restart_health_probes(next_pools_vec);
        self.reload_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn request_shutdown(&self) {
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            self.oblivious_shaper.signal_stop();
            let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(100));
            if let Some(http_addr) = self.http_local_addr {
                let _ = TcpStream::connect_timeout(&http_addr, Duration::from_millis(100));
            }
            if let Some(admin_addr) = self.admin_local_addr {
                let _ = TcpStream::connect_timeout(&admin_addr, Duration::from_millis(100));
            }
            for udp_handle in &self.udp_handles {
                udp_handle.stop();
            }
        }
    }
}

/// Cloneable control and telemetry handle for a bound `ProxyServer`.
pub struct ProxyHandle<H: StackBypassHook = DefaultBypassHook> {
    state: Arc<ProxyState<H>>,
}

impl<H: StackBypassHook> Clone for ProxyHandle<H> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl<H: StackBypassHook> ProxyHandle<H> {
    pub fn local_addr(&self) -> SocketAddr {
        self.state.local_addr
    }

    pub fn http_local_addr(&self) -> Option<SocketAddr> {
        self.state.http_local_addr
    }

    pub fn admin_local_addr(&self) -> Option<SocketAddr> {
        self.state.admin_local_addr
    }

    pub fn stats(&self) -> StatsSnapshot {
        self.state.stats.snapshot()
    }

    pub fn active_connections(&self) -> usize {
        self.state.active_conns.load(Ordering::Acquire)
    }

    pub fn active_conns_for_ip(&self, ip: IpAddr) -> u32 {
        self.state.current_ip_conn_limiter().active_for_ip(ip)
    }

    pub fn reload_count(&self) -> u64 {
        self.state.reload_count.load(Ordering::Acquire)
    }

    pub fn pool_snapshots(&self) -> Vec<(String, Vec<BackendStats>)> {
        self.state
            .current_route_pools()
            .iter()
            .map(|p| (p.name().to_owned(), p.snapshot()))
            .collect()
    }

    /// Returns the bound listen addresses for all configured UDP front-door routes.
    pub fn udp_local_addrs(&self) -> Vec<SocketAddr> {
        self.state.udp_routes.iter().map(|(a, _)| *a).collect()
    }

    /// Returns a lock-free telemetry snapshot from the compile-time bypass hook table.
    pub fn bypass_snapshot(&self) -> BypassDispatchSnapshot {
        self.state.bypass_dispatch.snapshot()
    }

    /// Returns true if PQC TLS key exchange groups are active on the loaded TLS store.
    pub fn pqc_groups_active(&self) -> bool {
        self.state
            .tls_store
            .as_ref()
            .map(|s| s.pqc_groups_active())
            .unwrap_or(false)
    }

    /// Returns point-in-time telemetry snapshots for all configured UDP front-door routes.
    pub fn udp_snapshots(&self) -> Vec<(SocketAddr, UdpLbSnapshot)> {
        self.state
            .udp_routes
            .iter()
            .map(|(a, c)| (*a, c.snapshot()))
            .collect()
    }

    pub fn tls_store(&self) -> Option<Arc<TlsCertStore>> {
        self.state.tls_store.clone()
    }

    pub fn acme_challenges(&self) -> Arc<AcmeChallengeStore> {
        Arc::clone(&self.state.acme_challenges)
    }

    /// Returns the server's active hybrid BlindBind (Ed25519 + ML-DSA-87) public key.
    pub fn blindbind_public_key(&self) -> HybridPublicKey {
        self.state.blindbind_keypair.public_key()
    }

    /// Atomically reloads the config file (if configured) and TLS certificates with zero downtime.
    pub fn reload(&self) -> Result<(), ProxyError> {
        self.state.reload_all()
    }

    /// Signals the accept loop(s) to stop accepting new connections and begin graceful drain.
    pub fn stop(&self) {
        self.state.request_shutdown();
    }

    /// Returns a point-in-time telemetry snapshot for the L4 oblivious edge shaper.
    pub fn oblivious_shaper_snapshot(&self) -> ObliviousShaperSnapshot {
        self.state.oblivious_shaper.snapshot()
    }
}

/// Multi-threaded, lock-free, fixed-buffer HTTP/1.1 + TLS 1.3 + ACME v2 reverse proxy server
/// parameterized at compile time by composable [`StackBypassHook`] (`H`) and
/// [`UdpDatagramClassifier`] (`C`) layers (Ben L. Titzer static monomorphization).
pub struct ProxyServer<
    H: StackBypassHook = DefaultBypassHook,
    C: UdpDatagramClassifier = PassThroughUdpClassifier,
> {
    listener: TcpListener,
    http_listener: Option<TcpListener>,
    admin_listener: Option<TcpListener>,
    udp_relays: Mutex<Vec<UdpRelay<C>>>,
    state: Arc<ProxyState<H>>,
}

impl ProxyServer<DefaultBypassHook, PassThroughUdpClassifier> {
    /// Validates `config`, loads TLS certificates if configured, initializes the lock-free
    /// rate limiter, and binds primary (and optional HTTP `:80` and loopback admin) TCP listeners
    /// with neutral default layers ([`DefaultBypassHook`] and [`PassThroughUdpClassifier`]).
    pub fn bind(config: ProxyConfig) -> Result<Self, ProxyError> {
        Self::bind_with_layers(config, default_bypass_hook(), PassThroughUdpClassifier)
    }
}

impl<A: StackBypassHook, C: UdpDatagramClassifier>
    ProxyServer<StaticBypassChain<KernelSafetyBypassHook, A>, C>
{
    /// Binds a `ProxyServer` composing an external `app_hook` strictly behind
    /// [`KernelSafetyBypassHook`] via [`StaticBypassChain`], guaranteeing by type
    /// construction that SSH (`tcp/22`), raw `tcp/80`, `ICMP`, `ICMPv6`, and `ARP`
    /// remain in `PassToKernel` (matching `thm-kernel-safety-dominates` in
    /// `agda/ZeroProxyComposableLayers.agda`).
    pub fn bind_with_safe_layers(
        config: ProxyConfig,
        app_hook: A,
        udp_classifier: C,
    ) -> Result<Self, ProxyError> {
        Self::bind_with_layers(
            config,
            StaticBypassChain::new(KernelSafetyBypassHook, app_hook),
            udp_classifier,
        )
    }
}

impl<H: StackBypassHook, C: UdpDatagramClassifier> ProxyServer<H, C> {
    /// Validates `config` and binds a `ProxyServer` with custom compile-time composable
    /// bypass hook (`H`) and UDP datagram classifier (`C`) layers.
    pub fn bind_with_layers(
        mut config: ProxyConfig,
        bypass_hook: H,
        udp_classifier: C,
    ) -> Result<Self, ProxyError> {
        config.finalize()?;
        config.canonicalize_static_dirs()?;
        let limiter = Arc::new(RateLimiter::new(
            config.rate_limit_shards,
            config.rate_limit_rps,
            config.rate_limit_burst,
        )?);
        let host_limiters = Arc::new(build_host_limiters(&config)?);
        let ip_conn_limiter = Arc::new(IpConnLimiter::new(
            config.rate_limit_shards,
            config.max_conns_per_ip,
        )?);
        let trusted_nets = Arc::new(parse_trusted_nets(&config)?);
        let route_pools = Arc::new(build_route_pools(&config));
        let route_bulkheads = Arc::new(build_route_bulkheads(&config));

        let tls_store = if config.tls_enabled() {
            let store = TlsCertStore::new();
            let loaded = store.reload_from_config(&config)?;
            if loaded == 0 && config.acme_domains.is_empty() {
                return Err(ProxyError::Tls(
                    "TLS enabled but no certificate found and no acme_domain configured",
                ));
            }
            Some(store)
        } else {
            None
        };

        let blindbind_keypair = Arc::new(load_or_generate_blindbind_keypair(
            config.blindbind_seed_file.as_deref(),
        )?);

        let listener = TcpListener::bind(config.listen)?;
        let local_addr = listener.local_addr()?;

        let (http_listener, http_local_addr) = match config.http_listen {
            Some(addr) => {
                let l = TcpListener::bind(addr)?;
                let bound = l.local_addr()?;
                (Some(l), Some(bound))
            }
            None => (None, None),
        };

        let (admin_listener, admin_local_addr) = match config.admin_listen {
            Some(addr) => {
                let l = TcpListener::bind(addr)?;
                let bound = l.local_addr()?;
                (Some(l), Some(bound))
            }
            None => (None, None),
        };

        let mut udp_relays = Vec::with_capacity(config.udp_routes.len());
        let mut udp_routes = Vec::with_capacity(config.udp_routes.len());
        let mut udp_handles = Vec::with_capacity(config.udp_routes.len());
        for route in &config.udp_routes {
            let targets: Vec<UpstreamTarget> = route
                .upstreams
                .iter()
                .map(|&(addr, weight)| UpstreamTarget::new(addr, weight))
                .collect();
            let mut udp_cfg = UdpLbConfig::new(route.listen, targets);
            udp_cfg.strategy = config.lb_strategy;
            udp_cfg.socket_tuner = Some(crate::udp_sockbuf::tune_udp_socket_buffers);
            let relay = UdpRelay::bind_classifier(udp_cfg, udp_classifier.clone())?;
            let handle = relay.handle();
            udp_routes.push((handle.local_addr(), handle.counters()));
            udp_handles.push(handle);
            udp_relays.push(relay);
        }

        let cover_target = resolve_cover_target(
            &config.routes,
            config.match_route_index_for_host(None, &config.oblivious_shaper_path),
            &config.oblivious_shaper_path,
        );
        let oblivious_shaper = Arc::new(ObliviousShaper::new(
            config.shaper_settings(),
            build_shaper_timeouts(&config),
            Arc::clone(&route_pools),
            cover_target,
        ));

        let bypass_umem_ring = Arc::new(
            AlignedUmemSpscRing::with_capacity(256)
                .ok_or(ProxyError::Config("failed to allocate UMEM bypass SPSC ring"))?,
        );
        let state = Arc::new(ProxyState {
            config: RwLock::new(Arc::new(config)),
            limiter: RwLock::new(limiter),
            host_limiters: RwLock::new(host_limiters),
            ip_conn_limiter: RwLock::new(ip_conn_limiter),
            route_pools: RwLock::new(route_pools),
            route_bulkheads: RwLock::new(route_bulkheads),
            trusted_nets: RwLock::new(trusted_nets),
            static_cache: Mutex::new(StaticDigestCache::default()),
            probe_slot: Mutex::new(None),
            tls_store,
            acme_challenges: AcmeChallengeStore::new(),
            blindbind_keypair,
            stats: ProxyStats::default(),
            active_conns: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
            watch_signals: AtomicBool::new(false),
            reload_count: AtomicU64::new(0),
            local_addr,
            http_local_addr,
            admin_local_addr,
            udp_routes,
            udp_handles,
            oblivious_shaper,
            bypass_dispatch: BypassDispatchTable::new(bypass_hook),
            bypass_umem_ring,
        });

        Ok(Self {
            listener,
            http_listener,
            admin_listener,
            udp_relays: Mutex::new(udp_relays),
            state,
        })
    }

    /// Enables OS `SIGHUP` (zero-downtime reload) and `SIGTERM`/`SIGINT` (graceful drain) handling.
    pub fn enable_signal_handling(&self) {
        install_signal_handlers();
        self.state.watch_signals.store(true, Ordering::Release);
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.state.local_addr
    }

    pub fn http_local_addr(&self) -> Option<SocketAddr> {
        self.state.http_local_addr
    }

    pub fn admin_local_addr(&self) -> Option<SocketAddr> {
        self.state.admin_local_addr
    }

    /// Returns the bound listen addresses for all configured UDP front-door routes.
    pub fn udp_local_addrs(&self) -> Vec<SocketAddr> {
        self.state.udp_routes.iter().map(|(a, _)| *a).collect()
    }

    /// Returns a lock-free telemetry snapshot from the compile-time bypass hook table.
    pub fn bypass_snapshot(&self) -> BypassDispatchSnapshot {
        self.state.bypass_dispatch.snapshot()
    }

    /// Returns true if PQC TLS key exchange groups are active on the loaded TLS store.
    pub fn pqc_groups_active(&self) -> bool {
        self.state
            .tls_store
            .as_ref()
            .map(|s| s.pqc_groups_active())
            .unwrap_or(false)
    }

    pub fn handle(&self) -> ProxyHandle<H> {
        ProxyHandle {
            state: Arc::clone(&self.state),
        }
    }

    /// Runs accept loop(s), optional signal watcher, optional ACME renewal thread, active
    /// upstream health probes, optional loopback admin endpoint, and performs graceful drain.
    pub fn run(&self) -> Result<(), ProxyError> {
        let initial_pools = (*self.state.current_route_pools()).clone();
        self.state.restart_health_probes(initial_pools);
        self.state.oblivious_shaper.start_if_enabled()?;

        let http_thread = self.spawn_http_redirect_listener()?;
        let admin_thread = self.spawn_admin_listener()?;
        let signal_thread = self.spawn_signal_watcher();
        let acme_thread = self.spawn_acme_renewal_thread();
        let udp_threads = self.spawn_udp_relays()?;

        for incoming in self.listener.incoming() {
            if self.state.shutdown.load(Ordering::Acquire) {
                break;
            }
            let stream = match incoming {
                Ok(s) => s,
                Err(err) => {
                    if self.state.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    continue;
                }
            };
            if self.state.shutdown.load(Ordering::Acquire) {
                let _ = stream.shutdown(Shutdown::Both);
                break;
            }

            let peer = match stream.peer_addr() {
                Ok(addr) => addr,
                Err(_) => continue,
            };

            let guard = match try_acquire_conn(&self.state, peer.ip()) {
                Ok(g) => g,
                Err(err_kind) => {
                    let proxy_err = match err_kind {
                        AcquireError::PerIpLimit => ProxyError::RateLimited,
                        AcquireError::GlobalLimit => ProxyError::TooManyConnections,
                    };
                    self.state.stats.record_error(proxy_err);
                    if self.state.tls_store.is_none() {
                        let mut s = stream;
                        let _ = s.set_write_timeout(Some(Duration::from_millis(250)));
                        let _ = proxy_err.write_http_response(&mut s);
                        let _ = s.shutdown(Shutdown::Both);
                    } else {
                        let _ = stream.shutdown(Shutdown::Both);
                    }
                    continue;
                }
            };

            let state = Arc::clone(&self.state);
            let spawn_res = thread::Builder::new()
                .name("zp-worker".to_owned())
                .spawn(move || {
                    let conn_guard = guard;
                    let _ = catch_unwind(AssertUnwindSafe(|| {
                        handle_primary_connection(stream, peer, &state);
                    }));
                    drop(conn_guard);
                });
            if spawn_res.is_err() {
                self.state
                    .stats
                    .record_error(ProxyError::TooManyConnections);
            }
        }

        // Ensure helper listeners/threads observe shutdown and exit cleanly.
        self.state.request_shutdown();
        self.state.oblivious_shaper.stop_and_join();
        self.state.stop_health_probes();
        if let Some(h) = http_thread {
            let _ = h.join();
        }
        if let Some(h) = admin_thread {
            let _ = h.join();
        }
        if let Some(h) = signal_thread {
            let _ = h.join();
        }
        if let Some(h) = acme_thread {
            let _ = h.join();
        }
        for h in udp_threads {
            let _ = h.join();
        }

        // Graceful SIGTERM/SIGINT drain: wait up to drain_timeout_ms for in-flight requests.
        let drain_ms = self.state.current_config().drain_timeout_ms;
        let drain_deadline = Instant::now() + Duration::from_millis(drain_ms);
        while self.state.active_conns.load(Ordering::Acquire) > 0
            && Instant::now() < drain_deadline
        {
            thread::sleep(Duration::from_millis(10));
        }

        Ok(())
    }

    fn spawn_http_redirect_listener(
        &self,
    ) -> Result<Option<JoinHandle<()>>, ProxyError> {
        let Some(ref listener) = self.http_listener else {
            return Ok(None);
        };
        let cloned = listener.try_clone()?;
        let state = Arc::clone(&self.state);
        let handle = thread::Builder::new()
            .name("zp-http80".to_owned())
            .spawn(move || {
                for incoming in cloned.incoming() {
                    if state.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let stream = match incoming {
                        Ok(s) => s,
                        Err(_) => {
                            if state.shutdown.load(Ordering::Acquire) {
                                break;
                            }
                            continue;
                        }
                    };
                    if state.shutdown.load(Ordering::Acquire) {
                        let _ = stream.shutdown(Shutdown::Both);
                        break;
                    }
                    let peer = match stream.peer_addr() {
                        Ok(a) => a,
                        Err(_) => continue,
                    };
                    let guard = match try_acquire_conn(&state, peer.ip()) {
                        Ok(g) => g,
                        Err(err_kind) => {
                            let proxy_err = match err_kind {
                                AcquireError::PerIpLimit => ProxyError::RateLimited,
                                AcquireError::GlobalLimit => ProxyError::TooManyConnections,
                            };
                            state.stats.record_error(proxy_err);
                            let mut s = stream;
                            let _ = s.set_write_timeout(Some(Duration::from_millis(250)));
                            let _ = proxy_err.write_http_response(&mut s);
                            let _ = s.shutdown(Shutdown::Both);
                            continue;
                        }
                    };
                    let st = Arc::clone(&state);
                    let _ = thread::Builder::new()
                        .name("zp-http80-w".to_owned())
                        .spawn(move || {
                            let conn_guard = guard;
                            let _ = catch_unwind(AssertUnwindSafe(|| {
                                handle_http80_connection(stream, peer, &st);
                            }));
                            drop(conn_guard);
                        });
                }
            })
            .map_err(|_| ProxyError::Io(io::ErrorKind::Other))?;
        Ok(Some(handle))
    }

    fn spawn_admin_listener(&self) -> Result<Option<JoinHandle<()>>, ProxyError> {
        let Some(ref listener) = self.admin_listener else {
            return Ok(None);
        };
        let cloned = listener.try_clone()?;
        let state = Arc::clone(&self.state);
        let handle = thread::Builder::new()
            .name("zp-admin".to_owned())
            .spawn(move || {
                for incoming in cloned.incoming() {
                    if state.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let stream = match incoming {
                        Ok(s) => s,
                        Err(_) => {
                            if state.shutdown.load(Ordering::Acquire) {
                                break;
                            }
                            continue;
                        }
                    };
                    if state.shutdown.load(Ordering::Acquire) {
                        let _ = stream.shutdown(Shutdown::Both);
                        break;
                    }
                    let st = Arc::clone(&state);
                    let _ = thread::Builder::new()
                        .name("zp-admin-w".to_owned())
                        .spawn(move || {
                            let _ = catch_unwind(AssertUnwindSafe(|| {
                                handle_admin_connection(stream, &st);
                            }));
                        });
                }
            })
            .map_err(|_| ProxyError::Io(io::ErrorKind::Other))?;
        Ok(Some(handle))
    }

    fn spawn_udp_relays(&self) -> Result<Vec<JoinHandle<()>>, ProxyError> {
        let relays = {
            let mut guard = match self.udp_relays.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            std::mem::take(&mut *guard)
        };
        let mut joins = Vec::with_capacity(relays.len());
        for relay in relays {
            let (_, join) = relay.spawn()?;
            let wrapper = thread::Builder::new()
                .name("zp-udp-wait".to_owned())
                .spawn(move || {
                    let _ = join.join();
                })
                .map_err(|_| ProxyError::Io(io::ErrorKind::Other))?;
            joins.push(wrapper);
        }
        Ok(joins)
    }

    fn spawn_signal_watcher(&self) -> Option<JoinHandle<()>> {
        if !self.state.watch_signals.load(Ordering::Acquire) {
            return None;
        }
        let state = Arc::clone(&self.state);
        thread::Builder::new()
            .name("zp-signals".to_owned())
            .spawn(move || {
                while !state.shutdown.load(Ordering::Acquire) {
                    if take_sighup() {
                        if let Err(err) = state.reload_all() {
                            eprintln!("zero-proxy SIGHUP reload failed (kept previous): {}", err);
                        } else {
                            eprintln!(
                                "zero-proxy reloaded config & certs (gen={})",
                                state.reload_count.load(Ordering::Acquire)
                            );
                        }
                    }
                    if shutdown_requested() {
                        state.request_shutdown();
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            })
            .ok()
    }

    fn spawn_acme_renewal_thread(&self) -> Option<JoinHandle<()>> {
        let cfg = self.state.current_config();
        let store = self.state.tls_store.as_ref()?;
        if cfg.acme_domains.is_empty() || cfg.cert_dir.is_none() {
            return None;
        }
        let state = Arc::clone(&self.state);
        let cert_store = Arc::clone(store);
        thread::Builder::new()
            .name("zp-acme".to_owned())
            .spawn(move || {
                let mut fail_streak = 0usize;
                loop {
                    if state.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let cur_cfg = state.current_config();
                    let mut any_pending_failure = false;
                    if !cur_cfg.acme_domains.is_empty() {
                        let _ = run_renewal_pass(&cur_cfg, &cert_store, &state.acme_challenges);
                        if let Some(ref cert_dir) = cur_cfg.cert_dir {
                            any_pending_failure = cur_cfg.acme_domains.iter().any(|domain| {
                                cert_needs_renewal(cert_dir, domain, cur_cfg.acme_renew_days)
                            });
                        }
                    }
                    let wait_secs = if any_pending_failure {
                        let delay = acme_retry_delay_secs(
                            fail_streak,
                            cur_cfg.acme_check_interval_secs,
                        );
                        fail_streak = (fail_streak + 1).min(ACME_RETRY_BACKOFF_SECS.len() - 1);
                        delay
                    } else {
                        fail_streak = 0;
                        cur_cfg.acme_check_interval_secs
                    };
                    let wake_at = Instant::now() + Duration::from_secs(wait_secs);
                    while Instant::now() < wake_at && !state.shutdown.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(200));
                    }
                }
            })
            .ok()
    }
}

fn acme_backoff_secs(fail_streak: usize) -> u64 {
    let idx = fail_streak.min(ACME_RETRY_BACKOFF_SECS.len() - 1);
    ACME_RETRY_BACKOFF_SECS[idx]
}

fn acme_retry_delay_secs(fail_streak: usize, check_interval_secs: u64) -> u64 {
    let backoff = acme_backoff_secs(fail_streak);
    if check_interval_secs < ACME_RETRY_BACKOFF_SECS[0] {
        check_interval_secs.max(1)
    } else {
        backoff
    }
}

fn next_request_id() -> String {
    let seq = NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed);
    format!("zp-{:016x}", seq)
}

fn resolve_request_id(req: &ParsedRequest<'_>) -> String {
    if let Some(raw) = req.header("x-request-id") {
        if !raw.is_empty() && raw.len() <= 128 && raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return raw.to_owned();
        }
    }
    next_request_id()
}

enum AcquireError {
    GlobalLimit,
    PerIpLimit,
}

struct ConnectionGuard<H: StackBypassHook> {
    counter: Arc<ProxyState<H>>,
    _ip_guard: ConnGuard,
}

impl<H: StackBypassHook> Drop for ConnectionGuard<H> {
    fn drop(&mut self) {
        self.counter.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn<H: StackBypassHook>(
    state: &Arc<ProxyState<H>>,
    peer_ip: IpAddr,
) -> Result<ConnectionGuard<H>, AcquireError> {
    let Some(ip_guard) = state.current_ip_conn_limiter().try_acquire(peer_ip) else {
        return Err(AcquireError::PerIpLimit);
    };
    let max_conns = state.current_config().max_connections;
    if try_increment_bounded(&state.active_conns, max_conns) {
        Ok(ConnectionGuard {
            counter: Arc::clone(state),
            _ip_guard: ip_guard,
        })
    } else {
        Err(AcquireError::GlobalLimit)
    }
}

fn try_increment_bounded(counter: &AtomicUsize, limit: usize) -> bool {
    let mut current = counter.load(Ordering::Acquire);
    loop {
        if current >= limit {
            return false;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

fn maybe_consume_proxy_v2(
    transport: &mut ClientTransport,
    peer_ip: IpAddr,
    trusted_nets: &[TrustedProxyNet],
    header_timeout_ms: u64,
) -> Result<IpAddr, ProxyError> {
    let peer_trusted = trusted_nets.iter().any(|net| net.contains(peer_ip));
    if !peer_trusted {
        return Ok(peer_ip);
    }
    let ClientTransport::Plain(ref mut tcp) = transport else {
        return Ok(peer_ip);
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_millis(header_timeout_ms)));
    let mut peek_buf = [0u8; 256];
    let peek_n = match tcp.peek(&mut peek_buf) {
        Ok(0) => return Ok(peer_ip),
        Ok(n) => n,
        Err(e) if is_timeout(&e) => return Ok(peer_ip),
        Err(e) => return Err(ProxyError::Io(e.kind())),
    };
    let Some((proxied_ip, consumed)) = parse_proxy_v2_header(&peek_buf[..peek_n])? else {
        return Ok(peer_ip);
    };
    let mut discard = [0u8; 256];
    let mut rem = consumed;
    while rem > 0 {
        let take = rem.min(discard.len());
        tcp.read_exact(&mut discard[..take])?;
        rem -= take;
    }
    Ok(proxied_ip)
}

fn handle_primary_connection<H: StackBypassHook>(
    stream: TcpStream,
    peer: SocketAddr,
    state: &ProxyState<H>,
) {
    let _ = stream.set_nodelay(true);
    let initial_cfg = state.current_config();

    let mut transport = match &state.tls_store {
        Some(store) => {
            let hs_timeout = Duration::from_millis(initial_cfg.header_timeout_ms);
            match TlsServerStream::accept(stream, Arc::clone(store), hs_timeout) {
                Ok(tls_stream) => ClientTransport::Tls(tls_stream),
                Err(err) => {
                    state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
                    state.stats.record_error(err);
                    return;
                }
            }
        }
        None => ClientTransport::Plain(stream),
    };

    let write_timeout = Duration::from_millis(initial_cfg.idle_timeout_ms);
    let _ = transport.set_write_timeout(Some(write_timeout));

    let initial_trusted = state.current_trusted_nets();
    let transport_peer_ip = match maybe_consume_proxy_v2(
        &mut transport,
        peer.ip(),
        &initial_trusted,
        initial_cfg.header_timeout_ms,
    ) {
        Ok(ip) => ip,
        Err(err) => {
            state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
            state.stats.record_error(err);
            let req_id = next_request_id();
            let is_tls = transport.is_tls();
            let _ = err.write_http_response_with_retry_after(
                &mut transport,
                is_tls,
                None,
                Some(&req_id),
            );
            let _ = transport.shutdown(Shutdown::Both);
            return;
        }
    };
    let peer_trusted = initial_trusted
        .iter()
        .any(|net| net.contains(transport_peer_ip));

    // Post-TLS (and post-accept plaintext) early per-IP rate limit when peer is untrusted.
    if !peer_trusted && !state.current_limiter().allow_ip(transport_peer_ip) {
        let req_id = next_request_id();
        state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
        state.stats.record_error(ProxyError::RateLimited);
        let retry_after = state.current_limiter().retry_after_secs(transport_peer_ip);
        let is_tls = transport.is_tls();
        let _ = ProxyError::RateLimited.write_http_response_with_retry_after(
            &mut transport,
            is_tls,
            Some(retry_after),
            Some(&req_id),
        );
        let _ = transport.shutdown(Shutdown::Both);
        return;
    }

    // Two fixed 64 KiB heap-allocated slices per worker; reused across the entire Keep-Alive loop.
    let mut in_buf = vec![0u8; STREAM_BUFFER_BYTES].into_boxed_slice();
    let mut out_buf = vec![0u8; STREAM_BUFFER_BYTES].into_boxed_slice();
    let mut in_filled = 0usize;

    let max_reqs = initial_cfg.keepalive_max_requests.max(1);
    for req_idx in 0..max_reqs {
        if req_idx > 0 && state.shutdown.load(Ordering::Acquire) {
            break;
        }
        let cfg = state.current_config();
        let hdr_cap = cfg.max_header_bytes.min(STREAM_BUFFER_BYTES);
        let wait_ms = if req_idx == 0 {
            cfg.header_timeout_ms
        } else {
            cfg.keepalive_idle_ms
        };
        let header_read = match read_keepalive_headers(
            &mut transport,
            &mut in_buf[..hdr_cap],
            in_filled,
            wait_ms,
            cfg.header_timeout_ms,
            req_idx > 0,
        ) {
            Ok(Some(filled)) => filled,
            Ok(None) => break,
            Err(err) => {
                state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
                state.stats.record_error(err);
                let req_id = next_request_id();
                let is_tls = transport.is_tls();
                let _ = err.write_http_response_with_retry_after(
                    &mut transport,
                    is_tls,
                    None,
                    Some(&req_id),
                );
                break;
            }
        };

        state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
        let mut response_started = false;
        let mut req_id_for_err = next_request_id();
        let charge_rate_limit_in_req = peer_trusted || req_idx > 0;
        let mut req_ctx = RequestCtx {
            client: &mut transport,
            peer_ip: transport_peer_ip,
            cfg: &cfg,
            state,
            in_buf: &mut in_buf,
            filled: header_read,
            out_buf: &mut out_buf,
            response_started: &mut response_started,
            req_id: &mut req_id_for_err,
            req_idx,
            charge_rate_limit: charge_rate_limit_in_req,
        };
        let outcome = handle_single_request(&mut req_ctx);

        match outcome {
            Ok(req_outcome) => {
                state.stats.requests_ok.fetch_add(1, Ordering::Relaxed);
                if !req_outcome.keep_alive || req_idx + 1 >= cfg.keepalive_max_requests {
                    break;
                }
                in_filled = req_outcome.leftover_len;
            }
            Err((err, retry_after)) => {
                state.stats.record_error(err);
                if !response_started {
                    let is_tls = transport.is_tls();
                    let _ = err.write_http_response_with_retry_after(
                        &mut transport,
                        is_tls,
                        retry_after,
                        Some(&req_id_for_err),
                    );
                }
                break;
            }
        }
    }
    let _ = transport.shutdown(Shutdown::Both);
}

fn handle_http80_connection<H: StackBypassHook>(
    stream: TcpStream,
    peer: SocketAddr,
    state: &ProxyState<H>,
) {
    let _ = stream.set_nodelay(true);
    let cfg = state.current_config();
    let mut transport = ClientTransport::Plain(stream);
    let _ = transport.set_write_timeout(Some(Duration::from_millis(cfg.idle_timeout_ms)));

    if !state.current_limiter().allow_ip(peer.ip()) {
        state.stats.record_error(ProxyError::RateLimited);
        let retry_after = state.current_limiter().retry_after_secs(peer.ip());
        let req_id = next_request_id();
        let _ = ProxyError::RateLimited.write_http_response_with_retry_after(
            &mut transport,
            false,
            Some(retry_after),
            Some(&req_id),
        );
        let _ = transport.shutdown(Shutdown::Both);
        return;
    }

    let mut in_buf = vec![0u8; cfg.max_header_bytes.min(STREAM_BUFFER_BYTES)].into_boxed_slice();
    let header_deadline = Instant::now() + Duration::from_millis(cfg.header_timeout_ms);
    let res = (|| -> Result<(), ProxyError> {
        let Some((filled, _)) =
            read_headers_with_deadline(&mut transport, &mut in_buf, 0, header_deadline, false)?
        else {
            return Ok(());
        };
        let req = parse_request(&in_buf[..filled], cfg.max_body_bytes, cfg.max_headers)?;
        let is_head = req.method.eq_ignore_ascii_case("HEAD");

        if let Some(token) = extract_http01_token(req.target) {
            if !req.method.eq_ignore_ascii_case("GET") && !is_head {
                return Err(ProxyError::MethodNotAllowed);
            }
            let Some(key_auth) = state.acme_challenges.get(token) else {
                return Err(ProxyError::NotFound);
            };
            let n = write_acme_challenge_response(&mut transport, &key_auth, is_head)?;
            state.stats.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
            state.stats.requests_ok.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        let host_raw = req
            .host()
            .ok_or(ProxyError::BadRequest("missing Host header\n"))?;
        let host = strip_host_port(host_raw);
        if host.is_empty() {
            return Err(ProxyError::BadRequest("empty Host header\n"));
        }
        let mut base = String::with_capacity(8 + host.len());
        base.push_str("https://");
        base.push_str(host);
        let n = write_redirect_response(&mut transport, &base, req.target)?;
        state.stats.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
        state.stats.requests_ok.fetch_add(1, Ordering::Relaxed);
        Ok(())
    })();

    if let Err(err) = res {
        state.stats.record_error(err);
        let _ = err.write_http_response(&mut transport);
    }
    let _ = transport.shutdown(Shutdown::Both);
}

fn handle_admin_connection<H: StackBypassHook>(stream: TcpStream, state: &ProxyState<H>) {
    let _ = stream.set_nodelay(true);
    let mut transport = ClientTransport::Plain(stream);
    let _ = transport.set_write_timeout(Some(Duration::from_millis(2_000)));
    let mut in_buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_millis(2_000);
    let filled = match read_headers_with_deadline(&mut transport, &mut in_buf, 0, deadline, false) {
        Ok(Some((n, _))) => n,
        Ok(None) => {
            let _ = transport.shutdown(Shutdown::Both);
            return;
        }
        Err(err) => {
            let _ = err.write_http_response(&mut transport);
            let _ = transport.shutdown(Shutdown::Both);
            return;
        }
    };

    let req = match parse_request(&in_buf[..filled], 0, 32) {
        Ok(r) => r,
        Err(err) => {
            let _ = err.write_http_response(&mut transport);
            let _ = transport.shutdown(Shutdown::Both);
            return;
        }
    };
    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    if !req.method.eq_ignore_ascii_case("GET") && !is_head {
        let _ = ProxyError::MethodNotAllowed.write_http_response(&mut transport);
        let _ = transport.shutdown(Shutdown::Both);
        return;
    }

    let path_end = req.target.find('?').unwrap_or(req.target.len());
    let path = &req.target[..path_end];
    let query = &req.target[path_end..];
    let shutting_down = state.shutdown.load(Ordering::Acquire);

    let want_prometheus = path == "/metrics/prometheus"
        || (path == "/metrics" && query.contains("format=prometheus"));
    let (status_line, content_type, body) = if want_prometheus {
        let mut prom = render_udp_metrics_routes(&state.udp_routes);
        append_oblivious_shaper_prometheus(&mut prom, state.oblivious_shaper.snapshot());
        (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            prom,
        )
    } else {
        match path {
            "/healthz" => {
                if shutting_down {
                    (
                        "503 Service Unavailable",
                        "application/json; charset=utf-8",
                        "{\"status\":\"shutting_down\"}\n".to_owned(),
                    )
                } else {
                    (
                        "200 OK",
                        "application/json; charset=utf-8",
                        "{\"status\":\"ok\"}\n".to_owned(),
                    )
                }
            }
            "/readyz" => {
                let pools = state.current_route_pools();
                let all_ready = !shutting_down && pools.iter().all(|p| p.is_ready());
                let body = format!(
                    "{{\"ready\":{},\"pools\":{}}}\n",
                    if all_ready { "true" } else { "false" },
                    pools.len()
                );
                if all_ready {
                    ("200 OK", "application/json; charset=utf-8", body)
                } else {
                    (
                        "503 Service Unavailable",
                        "application/json; charset=utf-8",
                        body,
                    )
                }
            }
            "/metrics" => (
                "200 OK",
                "application/json; charset=utf-8",
                build_admin_metrics_json(state),
            ),
            _ => {
                let _ = ProxyError::NotFound.write_http_response(&mut transport);
                let _ = transport.shutdown(Shutdown::Both);
                return;
            }
        }
    };

    let head = format!(
        "HTTP/1.1 {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        status_line,
        content_type,
        body.len()
    );
    let _ = transport.write_all(head.as_bytes());
    if !is_head {
        let _ = transport.write_all(body.as_bytes());
    }
    let _ = transport.shutdown(Shutdown::Both);
}

fn build_admin_metrics_json<H: StackBypassHook>(state: &ProxyState<H>) -> String {
    let snap = state.stats.snapshot();
    let active_conns = state.active_conns.load(Ordering::Acquire);
    let reload_count = state.reload_count.load(Ordering::Acquire);
    let pools = state.current_route_pools();
    let bulkheads = state.current_route_bulkheads();
    let cfg = state.current_config();

    let mut out = String::with_capacity(1024);
    let _ = write!(
        out,
        "{{\"stats\":{{\"requests_total\":{},\"requests_ok\":{},\"rate_limited\":{},\"service_unavailable\":{},\"bad_requests\":{},\"payload_too_large\":{},\"headers_too_large\":{},\"header_timeouts\":{},\"not_found\":{},\"upstream_errors\":{},\"retries\":{},\"bytes_in\":{},\"bytes_out\":{},\"static_cache_hits\":{},\"static_not_modified\":{},\"websocket_upgrades\":{},\"active_connections\":{},\"reload_count\":{}}},\"pools\":[",
        snap.requests_total,
        snap.requests_ok,
        snap.rate_limited,
        snap.service_unavailable,
        snap.bad_requests,
        snap.payload_too_large,
        snap.headers_too_large,
        snap.header_timeouts,
        snap.not_found,
        snap.upstream_errors,
        snap.retries,
        snap.bytes_in,
        snap.bytes_out,
        snap.static_cache_hits,
        snap.static_not_modified,
        snap.websocket_upgrades,
        active_conns,
        reload_count
    );

    for (pi, pool) in pools.iter().enumerate() {
        if pi > 0 {
            out.push(',');
        }
        let backends = pool.snapshot();
        let _ = write!(
            out,
            "{{\"name\":{},\"strategy\":{},\"ready\":{},\"backends\":[",
            json_escape_str(pool.name()),
            json_escape_str(pool.strategy().as_str()),
            if pool.is_ready() { "true" } else { "false" }
        );
        for (bi, b) in backends.iter().enumerate() {
            if bi > 0 {
                out.push(',');
            }
            let addr_str = b.addr.to_string();
            let _ = write!(
                out,
                "{{\"idx\":{},\"addr\":{},\"weight\":{},\"healthy\":{},\"ejected\":{},\"half_open\":{},\"inflight\":{},\"ewma_us\":{},\"consec_failures\":{},\"consec_successes\":{},\"eject_until_ms\":{},\"eject_exponent\":{},\"total_requests\":{},\"total_errors\":{}}}",
                b.idx,
                json_escape_str(&addr_str),
                b.weight,
                if b.healthy { "true" } else { "false" },
                if b.ejected { "true" } else { "false" },
                if b.half_open { "true" } else { "false" },
                b.inflight,
                b.ewma_us,
                b.consec_failures,
                b.consec_successes,
                b.eject_until_ms,
                b.eject_exponent,
                b.total_requests,
                b.total_errors
            );
        }
        out.push_str("]}");
    }
    out.push_str("],\"bulkheads\":[");
    for (ri, bh) in bulkheads.iter().enumerate() {
        if ri > 0 {
            out.push(',');
        }
        let prefix = cfg
            .route_max_inflight
            .get(ri)
            .map(|r| r.prefix.as_str())
            .unwrap_or("");
        let _ = write!(
            out,
            "{{\"prefix\":{},\"max_inflight\":{},\"inflight\":{},\"rejected_total\":{}}}",
            json_escape_str(prefix),
            bh.max_inflight(),
            bh.inflight(),
            bh.rejected_total()
        );
    }
    let mut udp_total = UdpLbSnapshot::default();
    let mut udp_routes_json = String::new();
    for (ui, (listen_addr, counters)) in state.udp_routes.iter().enumerate() {
        if ui > 0 {
            udp_routes_json.push(',');
        }
        let s = counters.snapshot();
        udp_total.packets_in = udp_total.packets_in.saturating_add(s.packets_in);
        udp_total.packets_out = udp_total.packets_out.saturating_add(s.packets_out);
        udp_total.bytes_in = udp_total.bytes_in.saturating_add(s.bytes_in);
        udp_total.bytes_out = udp_total.bytes_out.saturating_add(s.bytes_out);
        udp_total.sessions_active = udp_total.sessions_active.saturating_add(s.sessions_active);
        udp_total.rate_limited_drops = udp_total
            .rate_limited_drops
            .saturating_add(s.rate_limited_drops);
        udp_total.dropped_invalid_magic = udp_total
            .dropped_invalid_magic
            .saturating_add(s.dropped_invalid_magic);
        udp_total.dropped_table_full = udp_total
            .dropped_table_full
            .saturating_add(s.dropped_table_full);
        udp_total.transient_send_drops = udp_total
            .transient_send_drops
            .saturating_add(s.transient_send_drops);
        udp_total.backend_errors = udp_total.backend_errors.saturating_add(s.backend_errors);
        let addr_str = listen_addr.to_string();
        let _ = write!(
            udp_routes_json,
            "{{\"listen\":{},\"zero_proxy_udp_packets_in\":{},\"zero_proxy_udp_packets_out\":{},\"zero_proxy_udp_bytes_in\":{},\"zero_proxy_udp_bytes_out\":{},\"zero_proxy_udp_sessions_active\":{},\"zero_proxy_udp_drops\":{},\"zero_proxy_udp_rate_limited_drops\":{},\"zero_proxy_udp_invalid_magic_drops\":{},\"zero_proxy_udp_table_full_drops\":{},\"zero_proxy_udp_transient_send_drops\":{},\"zero_proxy_udp_backend_errors\":{}}}",
            json_escape_str(&addr_str),
            s.packets_in,
            s.packets_out,
            s.bytes_in,
            s.bytes_out,
            s.sessions_active,
            s.total_drops(),
            s.rate_limited_drops,
            s.dropped_invalid_magic,
            s.dropped_table_full,
            s.transient_send_drops,
            s.backend_errors
        );
    }
    let tls_enabled = cfg.tls_enabled();
    let tls_require_pqc = cfg.tls_require_pqc;
    let pqc_groups_active = state
        .tls_store
        .as_ref()
        .map(|s| s.pqc_groups_active())
        .unwrap_or(false);
    let shaper = state.oblivious_shaper.snapshot();
    let acme_profile_json = match cfg.acme_profile.as_deref() {
        Some(p) => json_escape_str(p),
        None => "null".to_owned(),
    };
    let _ = writeln!(
        out,
        "],\"udp\":{{\"zero_proxy_udp_packets_in\":{},\"zero_proxy_udp_packets_out\":{},\"zero_proxy_udp_bytes_in\":{},\"zero_proxy_udp_bytes_out\":{},\"zero_proxy_udp_sessions_active\":{},\"zero_proxy_udp_drops\":{},\"zero_proxy_udp_rate_limited_drops\":{},\"zero_proxy_udp_invalid_magic_drops\":{},\"zero_proxy_udp_table_full_drops\":{},\"zero_proxy_udp_transient_send_drops\":{},\"zero_proxy_udp_backend_errors\":{}}},\"udp_routes\":[{}],\"tls\":{{\"enabled\":{},\"tls_require_pqc\":{},\"pqc_groups_active\":{}}},\"acme\":{{\"leaf_curve\":\"P-384\",\"profile\":{}}},\"oblivious_shaper\":{{\"zero_proxy_oblivious_shaper_enabled\":{},\"zero_proxy_oblivious_shaper_hz\":{},\"zero_proxy_oblivious_real_frames_total\":{},\"zero_proxy_oblivious_cover_frames_total\":{},\"zero_proxy_oblivious_backpressure_total\":{}}}}}",
        udp_total.packets_in,
        udp_total.packets_out,
        udp_total.bytes_in,
        udp_total.bytes_out,
        udp_total.sessions_active,
        udp_total.total_drops(),
        udp_total.rate_limited_drops,
        udp_total.dropped_invalid_magic,
        udp_total.dropped_table_full,
        udp_total.transient_send_drops,
        udp_total.backend_errors,
        udp_routes_json,
        if tls_enabled { "true" } else { "false" },
        if tls_require_pqc { "true" } else { "false" },
        if pqc_groups_active { "true" } else { "false" },
        acme_profile_json,
        if shaper.enabled { 1 } else { 0 },
        shaper.hz,
        shaper.real_frames_total,
        shaper.cover_frames_total,
        shaper.backpressure_total
    );
    out
}

struct RequestCtx<'a, H: StackBypassHook> {
    client: &'a mut ClientTransport,
    peer_ip: IpAddr,
    cfg: &'a ProxyConfig,
    state: &'a ProxyState<H>,
    in_buf: &'a mut [u8],
    filled: usize,
    out_buf: &'a mut [u8],
    response_started: &'a mut bool,
    req_id: &'a mut String,
    req_idx: usize,
    charge_rate_limit: bool,
}

struct RequestOutcome {
    keep_alive: bool,
    leftover_len: usize,
}

struct ProxiedRouteArgs<'a> {
    route_idx: usize,
    req_head_len: usize,
    req_header_end: usize,
    req_is_chunked: bool,
    req_content_length: Option<u64>,
    effective_max_body: u64,
    method: String,
    client_ip: IpAddr,
    permissions_policy: Option<&'a str>,
    defer_first_byte: bool,
    keep_alive_allowed: bool,
    is_head: bool,
    is_websocket: bool,
}

struct ManifestCtx<'a, H: StackBypassHook> {
    client: &'a mut ClientTransport,
    cfg: &'a ProxyConfig,
    state: &'a ProxyState<H>,
    out_buf: &'a mut [u8],
    response_started: &'a mut bool,
}

trait TimeoutSource: Read {
    fn set_io_read_timeout(&self, dur: Option<Duration>) -> io::Result<()>;
}

impl TimeoutSource for ClientTransport {
    fn set_io_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(dur)
    }
}

impl TimeoutSource for TcpStream {
    fn set_io_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(dur)
    }
}

impl TimeoutSource for File {
    fn set_io_read_timeout(&self, _dur: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
}

impl TimeoutSource for io::Cursor<Vec<u8>> {
    fn set_io_read_timeout(&self, _dur: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct StreamTimeoutOpts {
    idle_timeout: Duration,
    deadline: Option<Instant>,
    flush_each_write: bool,
    is_response: bool,
}

#[derive(Clone, Copy)]
struct CopyErrors {
    timeout: ProxyError,
    eof: ProxyError,
    write: ProxyError,
}

fn handle_single_request<H: StackBypassHook>(
    ctx: &mut RequestCtx<'_, H>,
) -> Result<RequestOutcome, (ProxyError, Option<u64>)> {
    let req = parse_request(&ctx.in_buf[..ctx.filled], u64::MAX, ctx.cfg.max_headers)
        .map_err(|e| (e, None))?;
    *ctx.req_id = resolve_request_id(&req);

    let client_ip = extract_client_ip(
        ctx.peer_ip,
        &ctx.state.current_trusted_nets(),
        req.header("x-forwarded-for"),
        req.header("x-real-ip"),
    );

    if ctx.charge_rate_limit {
        let limiter = ctx.state.current_limiter();
        if !limiter.allow_ip(client_ip) {
            let retry_after = limiter.retry_after_secs(client_ip);
            return Err((ProxyError::RateLimited, Some(retry_after)));
        }
    }

    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    let req_host = req.host();
    let host_limiters = ctx.state.current_host_limiters();
    if !host_limiters.is_empty() {
        if let Some(host_hdr) = req_host {
            let raw_host = strip_host_port(host_hdr);
            let found = if raw_host.bytes().any(|b| b.is_ascii_uppercase()) {
                host_limiters.get(&raw_host.to_ascii_lowercase())
            } else {
                host_limiters.get(raw_host)
            };
            if let Some(hlim) = found {
                if !hlim.allow_ip(client_ip) {
                    let retry_after = hlim.retry_after_secs(client_ip);
                    return Err((ProxyError::RateLimited, Some(retry_after)));
                }
            }
        }
    }
    let effective_max_body = ctx.cfg.effective_max_body_bytes(req_host, req.target);
    if let Some(cl) = req.content_length {
        if cl > effective_max_body {
            return Err((ProxyError::PayloadTooLarge, None));
        }
    }

    let is_tls = ctx.client.is_tls();
    let path_end = req.target.find('?').unwrap_or(req.target.len());
    let req_path = &req.target[..path_end];
    let is_websocket = req.is_websocket_upgrade();
    let bypass_meta = PacketMeta::http(ctx.state.local_addr.port(), req_path, is_websocket);
    if matches!(
        ctx.state
            .bypass_dispatch
            .dispatch_to_ring(&bypass_meta, &ctx.state.bypass_umem_ring),
        BypassAction::TakeOverUmem(_)
    ) {
        let _ = ctx.state.bypass_umem_ring.try_pop();
    }
    let keep_alive_allowed = req.client_wants_keep_alive()
        && !is_websocket
        && ctx.req_idx + 1 < ctx.cfg.keepalive_max_requests;

    // 1. Serve active ACME HTTP-01 challenge tokens if requested on primary listener too.
    if let Some(token) = extract_http01_token(req.target) {
        if let Some(key_auth) = ctx.state.acme_challenges.get(token) {
            if !req.method.eq_ignore_ascii_case("GET") && !is_head {
                return Err((ProxyError::MethodNotAllowed, None));
            }
            *ctx.response_started = true;
            let n = write_acme_challenge_response(ctx.client, &key_auth, is_head)
                .map_err(|e| (e, None))?;
            ctx.state.stats.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
            return Ok(RequestOutcome {
                keep_alive: false,
                leftover_len: 0,
            });
        }
    }

    // 2. Per-host 301 redirect rules (e.g. www.example.com -> https://example.com).
    if let Some(host) = req_host {
        if let Some(redir) = ctx.cfg.match_redirect(host) {
            *ctx.response_started = true;
            let n = write_redirect_response_tls(ctx.client, &redir.target_base, req.target, is_tls)
                .map_err(|e| (e, None))?;
            ctx.state.stats.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
            return Ok(RequestOutcome {
                keep_alive: false,
                leftover_len: 0,
            });
        }
    }

    // 3. Cryptographic integrity manifest (/.well-known/edge-integrity.json).
    if req_path == "/.well-known/edge-integrity.json" {
        if !req.method.eq_ignore_ascii_case("GET") && !is_head {
            return Err((ProxyError::MethodNotAllowed, None));
        }
        let mut mctx = ManifestCtx {
            client: ctx.client,
            cfg: ctx.cfg,
            state: ctx.state,
            out_buf: ctx.out_buf,
            response_started: ctx.response_started,
        };
        serve_integrity_manifest(&mut mctx, req_host, is_head).map_err(|e| (e, None))?;
        return Ok(RequestOutcome {
            keep_alive: false,
            leftover_len: 0,
        });
    }

    // 3b. Hybrid post-quantum TLS 1.3 channel binding manifest (/.well-known/blindbind).
    if req_path == "/.well-known/blindbind" {
        if !req.method.eq_ignore_ascii_case("GET") && !is_head {
            return Err((ProxyError::MethodNotAllowed, None));
        }
        let mut mctx = ManifestCtx {
            client: ctx.client,
            cfg: ctx.cfg,
            state: ctx.state,
            out_buf: ctx.out_buf,
            response_started: ctx.response_started,
        };
        serve_blindbind_manifest(&mut mctx, req_host, is_head).map_err(|e| (e, None))?;
        return Ok(RequestOutcome {
            keep_alive: false,
            leftover_len: 0,
        });
    }

    // 3c. Optional client BlindBind proof verification (RFC 8446 Section 7.5).
    let blindbind_key_sha256 =
        verify_optional_client_blindbind(ctx.client, req_host, req.headers())
            .map_err(|e| (e, None))?;

    // 4. Per-path 308 Permanent Redirect rules (preserving ?query).
    if let Some(redir) = ctx.cfg.match_path_redirect(req_host, req.target) {
        let query = &req.target[path_end..];
        *ctx.response_started = true;
        let n = write_path_redirect_response(ctx.client, &redir.to, query, is_tls)
            .map_err(|e| (e, None))?;
        ctx.state.stats.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
        return Ok(RequestOutcome {
            keep_alive: false,
            leftover_len: 0,
        });
    }

    // 5. Static file serving (exact `static` override first, then longest-prefix `static_dir`)
    //    with StaticDigestCache + 304 Not Modified.
    let resolved_static: Option<(&str, PathBuf)> =
        if let Some(static_route) = ctx.cfg.match_static_for_host(req_host, req.target) {
            Some((static_route.path.as_str(), static_route.file_path.clone()))
        } else if let Some(mount) = ctx.cfg.match_static_dir_for_host(req_host, req.target) {
            let route_wins = ctx
                .cfg
                .match_route_index_for_host(req_host, req.target)
                .map(|(idx, _)| {
                    let r = &ctx.cfg.routes[idx];
                    r.prefix.len() > mount.url_prefix.len()
                        || (r.prefix.len() == mount.url_prefix.len()
                            && r.host.is_some()
                            && mount.host.is_none())
                })
                .unwrap_or(false);
            if route_wins {
                None
            } else {
                if !req.method.eq_ignore_ascii_case("GET") && !is_head {
                    return Err((ProxyError::MethodNotAllowed, None));
                }
                let file_path =
                    resolve_static_dir_file(mount, req.target).map_err(|e| (e, None))?;
                Some((req_path, file_path))
            }
        } else {
            None
        };

    if let Some((cors_path, file_path)) = resolved_static {
        if !req.method.eq_ignore_ascii_case("GET") && !is_head {
            return Err((ProxyError::MethodNotAllowed, None));
        }
        let allow_cors = ctx.cfg.static_allows_cors(cors_path);
        let if_none_match = req.header("if-none-match").map(str::to_owned);
        let req_header_end = req.header_end;
        let req_content_length = req.content_length;
        let req_is_chunked = req.is_chunked;
        let keep_alive =
            keep_alive_allowed && !req_is_chunked && req_content_length.unwrap_or(0) == 0;
        serve_static_path(
            ctx,
            &file_path,
            allow_cors,
            is_head,
            if_none_match.as_deref(),
            keep_alive,
        )
        .map_err(|e| (e, None))?;
        let leftover_len = compact_leftover_if_keepalive(ctx, req_header_end, keep_alive);
        return Ok(RequestOutcome {
            keep_alive,
            leftover_len,
        });
    }

    // 5b. Fail-closed signed 65536 B slab guard for PUT routes configured with route_require_signed_slab.
    if req.method.eq_ignore_ascii_case("PUT")
        && ctx.cfg.effective_require_signed_slab(req_host, req.target)
    {
        if !has_signed_slab_headers(&req) {
            return Err((
                ProxyError::Unauthorized("missing signed slab headers\n"),
                None,
            ));
        }
        if req.is_chunked || req.content_length != Some(65_536) {
            return Err((
                ProxyError::BadRequest("signed slab requires exact Content-Length 65536\n"),
                None,
            ));
        }
    }

    // 6. Per-route concurrency bulkhead check (Little's Law anti-starvation).
    let bulkheads = ctx.state.current_route_bulkheads();
    let _bulkhead_guard =
        if let Some(bh_idx) = ctx.cfg.match_max_inflight_index(req_host, req.target) {
            if let Some(bh) = bulkheads.get(bh_idx) {
                match bh.try_acquire() {
                    Some(guard) => Some(guard),
                    None => return Err((ProxyError::ServiceUnavailable, Some(1))),
                }
            } else {
                None
            }
        } else {
            None
        };

    // 7. Host-aware reverse proxy route matching + closed-loop LB failover.
    let (route_idx, route) = ctx
        .cfg
        .match_route_index_for_host(req_host, req.target)
        .ok_or((ProxyError::NotFound, None))?;
    let permissions_policy = ctx.cfg.effective_permissions_policy(req_host, req.target);
    let defer_first_byte = ctx.cfg.effective_defer_first_byte(req_host, req.target);

    let req_head_len = write_forwarded_request_head_ext(
        ctx.out_buf,
        &req,
        route,
        client_ip,
        ForwardRequestOptions {
            is_tls,
            blindbind_key_sha256: blindbind_key_sha256.as_deref(),
            request_id: Some(ctx.req_id.as_str()),
            preserve_upgrade: is_websocket,
            keep_alive: false,
        },
    )
    .map_err(|e| (e, None))?;

    let args = ProxiedRouteArgs {
        route_idx,
        req_head_len,
        req_header_end: req.header_end,
        req_is_chunked: req.is_chunked,
        req_content_length: req.content_length,
        effective_max_body,
        method: req.method.to_owned(),
        client_ip,
        permissions_policy,
        defer_first_byte,
        keep_alive_allowed,
        is_head,
        is_websocket,
    };
    if ctx.state.oblivious_shaper.matches_request(req_path) {
        if is_websocket {
            return Err((
                ProxyError::BadRequest("websocket upgrade not supported on oblivious shaper path\n"),
                None,
            ));
        }
        return handle_shaped_route(ctx, &args);
    }
    handle_proxied_route(ctx, &args)
}

fn decode_chunked_wire_bytes(mut src: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let mut out = Vec::new();
    while let Some(pos) = src.windows(2).position(|w| w == b"\r\n") {
        let hex_line = std::str::from_utf8(&src[..pos])
            .map_err(|_| ProxyError::BadRequest("invalid chunk header\n"))?;
        let hex_only = hex_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex_only, 16)
            .map_err(|_| ProxyError::BadRequest("invalid chunk size\n"))?;
        src = &src[pos + 2..];
        if len == 0 {
            break;
        }
        if src.len() < len {
            return Err(ProxyError::BadRequest("truncated chunked body\n"));
        }
        out.extend_from_slice(&src[..len]);
        src = &src[len..];
        if src.starts_with(b"\r\n") {
            src = &src[2..];
        }
    }
    Ok(out)
}

fn handle_shaped_route<H: StackBypassHook>(
    ctx: &mut RequestCtx<'_, H>,
    args: &ProxiedRouteArgs<'_>,
) -> Result<RequestOutcome, (ProxyError, Option<u64>)> {
    let slot = ctx.state.oblivious_shaper.try_reserve_slot().map_err(|e| {
        let retry = if matches!(e, ProxyError::RateLimited) {
            Some(1)
        } else {
            None
        };
        (e, retry)
    })?;

    let req_deadline = Instant::now() + Duration::from_millis(ctx.cfg.max_request_duration_ms);
    let client_idle = Duration::from_millis(ctx.cfg.idle_timeout_ms);
    let body_prefix = &ctx.in_buf[args.req_header_end..ctx.filled];
    let mut pipelined_tail = Vec::new();
    let mut body_buf = Vec::new();

    if args.req_is_chunked {
        let mut wire_buf = Vec::new();
        let opts = StreamTimeoutOpts {
            idle_timeout: client_idle,
            deadline: Some(req_deadline),
            flush_each_write: false,
            is_response: false,
        };
        let (_decoded, prefix_used) = stream_chunked_body_deadline(
            ctx.client,
            &mut wire_buf,
            body_prefix,
            args.effective_max_body,
            ctx.out_buf,
            opts,
        )
        .map_err(|e| (e, None))?;
        if prefix_used < body_prefix.len() {
            pipelined_tail.extend_from_slice(&body_prefix[prefix_used..]);
        }
        body_buf = decode_chunked_wire_bytes(&wire_buf).map_err(|e| (e, None))?;
    } else if let Some(cl) = args.req_content_length {
        if cl > 0 {
            let cap = usize::try_from(cl).map_err(|_| (ProxyError::PayloadTooLarge, None))?;
            body_buf.reserve(cap);
            let opts = StreamTimeoutOpts {
                idle_timeout: client_idle,
                deadline: Some(req_deadline),
                flush_each_write: false,
                is_response: false,
            };
            stream_exact_bytes_deadline(
                ctx.client,
                &mut body_buf,
                body_prefix,
                cl,
                ctx.out_buf,
                CopyErrors {
                    timeout: ProxyError::IdleTimeout,
                    eof: ProxyError::BadRequest("truncated request body\n"),
                    write: ProxyError::UpstreamUnavailable,
                },
                opts,
            )
            .map_err(|e| (e, None))?;
        }
        if (body_prefix.len() as u64) > cl {
            pipelined_tail.extend_from_slice(&body_prefix[cl as usize..]);
        }
    } else if !body_prefix.is_empty() {
        pipelined_tail.extend_from_slice(body_prefix);
    }

    ctx.state
        .stats
        .bytes_in
        .fetch_add(args.req_header_end as u64 + body_buf.len() as u64, Ordering::Relaxed);

    let forwarded_head = ctx.out_buf[..args.req_head_len].to_vec();
    let resp = ctx
        .state
        .oblivious_shaper
        .submit_and_wait(
            slot,
            ShapedUpstreamRequest {
                route_idx: args.route_idx,
                client_ip: args.client_ip,
                method: args.method.clone(),
                forwarded_head,
                body: body_buf,
            },
            Duration::from_millis(ctx.cfg.max_request_duration_ms),
        )
        .map_err(|e| (e, None))?;

    let parsed = parse_response_head(&resp.raw_head, ctx.cfg.max_headers).map_err(|e| (e, None))?;
    let is_tls = ctx.client.is_tls();
    let keep_alive =
        args.keep_alive_allowed && parsed.supports_keep_alive(args.is_head) && !parsed.is_switching_protocols();
    let resp_head_len = write_forwarded_response_head_ext(
        ctx.out_buf,
        &parsed,
        ForwardResponseOptions {
            is_tls,
            permissions_policy: args.permissions_policy,
            request_id: Some(ctx.req_id.as_str()),
            preserve_upgrade: false,
            keep_alive,
        },
    )
    .map_err(|e| (e, None))?;

    *ctx.response_started = true;
    ctx.client
        .write_all(&ctx.out_buf[..resp_head_len])
        .map_err(|e| (ProxyError::Io(e.kind()), None))?;
    if !resp.body.is_empty() {
        ctx.client
            .write_all(&resp.body)
            .map_err(|e| (ProxyError::Io(e.kind()), None))?;
    }
    ctx.state
        .stats
        .bytes_out
        .fetch_add((resp_head_len + resp.body.len()) as u64, Ordering::Relaxed);
    if keep_alive || parsed.is_chunked {
        let _ = ctx.client.flush();
    }

    if keep_alive {
        let leftover_len = pipelined_tail.len();
        if leftover_len > 0 && leftover_len <= ctx.in_buf.len() {
            ctx.in_buf[..leftover_len].copy_from_slice(&pipelined_tail);
        }
        return Ok(RequestOutcome {
            keep_alive: true,
            leftover_len: if leftover_len <= ctx.in_buf.len() {
                leftover_len
            } else {
                0
            },
        });
    }
    Ok(RequestOutcome {
        keep_alive: false,
        leftover_len: 0,
    })
}

fn compact_leftover_if_keepalive<H: StackBypassHook>(
    ctx: &mut RequestCtx<'_, H>,
    consumed_end: usize,
    keep_alive: bool,
) -> usize {
    if !keep_alive || ctx.filled <= consumed_end {
        return 0;
    }
    let leftover_len = ctx.filled - consumed_end;
    ctx.in_buf.copy_within(consumed_end..ctx.filled, 0);
    leftover_len
}

fn handle_proxied_route<H: StackBypassHook>(
    ctx: &mut RequestCtx<'_, H>,
    args: &ProxiedRouteArgs<'_>,
) -> Result<RequestOutcome, (ProxyError, Option<u64>)> {
    let is_tls = ctx.client.is_tls();
    let req_head_len = args.req_head_len;
    let req_header_end = args.req_header_end;
    let req_is_chunked = args.req_is_chunked;
    let req_content_length = args.req_content_length;
    let has_req_body = req_is_chunked || req_content_length.unwrap_or(0) > 0;
    let can_retry_after_send = !has_req_body && is_retry_safe(&args.method, 1, 0);

    let mut pipelined_tail: Vec<u8> = if !has_req_body && ctx.filled > req_header_end {
        ctx.in_buf[req_header_end..ctx.filled].to_vec()
    } else if let Some(cl) = req_content_length {
        let avail = ctx.filled.saturating_sub(req_header_end) as u64;
        if avail > cl {
            let start = req_header_end + cl as usize;
            ctx.in_buf[start..ctx.filled].to_vec()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let pools = ctx.state.current_route_pools();
    let pool = pools
        .get(args.route_idx)
        .ok_or((ProxyError::UpstreamUnavailable, None))?;
    let max_attempts = if pool.len() > 1 { 2 } else { 1 };
    let req_deadline = Instant::now() + Duration::from_millis(ctx.cfg.max_request_duration_ms);
    let connect_timeout = Duration::from_millis(ctx.cfg.upstream_connect_timeout_ms);
    let ttfb_timeout = Duration::from_millis(ctx.cfg.upstream_timeout_ms);
    let stream_idle = Duration::from_millis(ctx.cfg.stream_idle_timeout_ms);
    let client_idle = Duration::from_millis(ctx.cfg.idle_timeout_ms);

    let mut exclude_idx: Option<usize> = None;
    let mut last_err = ProxyError::UpstreamUnavailable;

    for attempt in 0..max_attempts {
        let Some(lease): Option<BackendLease<'_>> = pool.select(args.client_ip, exclude_idx) else {
            return Err((last_err, None));
        };
        let attempt_start = Instant::now();

        let mut upstream = match TcpStream::connect_timeout(&lease.addr(), connect_timeout) {
            Ok(s) => s,
            Err(e) => {
                lease.record_failure();
                let err = if is_timeout(&e) {
                    ProxyError::UpstreamTimeout
                } else {
                    ProxyError::UpstreamUnavailable
                };
                if attempt + 1 < max_attempts && is_retry_safe(&args.method, 0, 0) {
                    exclude_idx = Some(lease.idx());
                    ctx.state.stats.retries.fetch_add(1, Ordering::Relaxed);
                    last_err = err;
                    continue;
                }
                return Err((err, None));
            }
        };

        let _ = upstream.set_nodelay(true);
        let _ = upstream.set_write_timeout(Some(ttfb_timeout));
        let _ = upstream.set_read_timeout(Some(ttfb_timeout));

        if let Err(e) = upstream.write_all(&ctx.out_buf[..req_head_len]) {
            lease.record_failure();
            let err = map_upstream_io(e);
            let sent = req_head_len as u64;
            if attempt + 1 < max_attempts
                && can_retry_after_send
                && is_retry_safe(&args.method, sent, 0)
            {
                exclude_idx = Some(lease.idx());
                ctx.state.stats.retries.fetch_add(1, Ordering::Relaxed);
                last_err = err;
                continue;
            }
            return Err((err, None));
        }

        let mut req_bytes_sent = req_head_len as u64;
        ctx.state
            .stats
            .bytes_in
            .fetch_add(req_header_end as u64, Ordering::Relaxed);

        if has_req_body {
            let body_prefix = &ctx.in_buf[req_header_end..ctx.filled];
            let copied = stream_request_body(
                ctx.client,
                &mut upstream,
                body_prefix,
                ctx.out_buf,
                RequestBodySpec {
                    is_chunked: req_is_chunked,
                    content_length: req_content_length,
                    max_body_bytes: args.effective_max_body,
                    opts: StreamTimeoutOpts {
                        idle_timeout: client_idle,
                        deadline: Some(req_deadline),
                        flush_each_write: false,
                        is_response: false,
                    },
                },
            )
            .map_err(|(err, is_upstream)| {
                if is_upstream {
                    lease.record_failure();
                }
                (err, None)
            })?;
            req_bytes_sent = req_bytes_sent.saturating_add(copied.sent);
            ctx.state
                .stats
                .bytes_in
                .fetch_add(copied.sent, Ordering::Relaxed);
            if let Some(tail) = copied.chunk_tail {
                pipelined_tail = tail;
            }
        }

        let resp_hdr_cap = ctx.cfg.max_header_bytes.min(STREAM_BUFFER_BYTES);
        let resp_deadline = (Instant::now() + ttfb_timeout).min(req_deadline);
        let mut upstream_transport = ClientTransport::Plain(upstream);
        let resp_read = read_headers_with_deadline(
            &mut upstream_transport,
            &mut ctx.in_buf[..resp_hdr_cap],
            0,
            resp_deadline,
            false,
        );

        let resp_filled = match resp_read {
            Ok(Some((filled, _))) => filled,
            Ok(None) => {
                lease.record_failure();
                let err = ProxyError::UpstreamUnavailable;
                if attempt + 1 < max_attempts
                    && can_retry_after_send
                    && is_retry_safe(&args.method, req_bytes_sent, 0)
                {
                    exclude_idx = Some(lease.idx());
                    ctx.state.stats.retries.fetch_add(1, Ordering::Relaxed);
                    last_err = err;
                    continue;
                }
                return Err((err, None));
            }
            Err(e) => {
                lease.record_failure();
                let err = match e {
                    ProxyError::HeaderTimeout => ProxyError::UpstreamTimeout,
                    _ => ProxyError::UpstreamUnavailable,
                };
                if attempt + 1 < max_attempts
                    && can_retry_after_send
                    && is_retry_safe(&args.method, req_bytes_sent, 0)
                {
                    exclude_idx = Some(lease.idx());
                    ctx.state.stats.retries.fetch_add(1, Ordering::Relaxed);
                    last_err = err;
                    continue;
                }
                return Err((err, None));
            }
        };

        let resp = match parse_response_head(&ctx.in_buf[..resp_filled], ctx.cfg.max_headers) {
            Ok(r) => r,
            Err(e) => {
                lease.record_failure();
                if attempt + 1 < max_attempts
                    && can_retry_after_send
                    && is_retry_safe(&args.method, req_bytes_sent, 0)
                {
                    exclude_idx = Some(lease.idx());
                    ctx.state.stats.retries.fetch_add(1, Ordering::Relaxed);
                    last_err = e;
                    continue;
                }
                return Err((e, None));
            }
        };

        let resp_header_end = resp.header_end;
        let resp_is_chunked = resp.is_chunked;
        let resp_is_sse = resp.is_sse();
        let resp_has_no_body = resp.has_no_body(args.is_head);
        let resp_content_length = resp.content_length;
        let resp_is_switching = resp.is_switching_protocols();
        let resp_supports_ka = resp.supports_keep_alive(args.is_head);
        let expects_body =
            !resp_has_no_body && resp_content_length != Some(0) && !resp_is_switching;

        let preserve_upgrade = args.is_websocket && resp_is_switching;
        let keep_alive =
            args.keep_alive_allowed && resp_supports_ka && !resp_is_switching;

        let resp_head_len = write_forwarded_response_head_ext(
            ctx.out_buf,
            &resp,
            ForwardResponseOptions {
                is_tls,
                permissions_policy: args.permissions_policy,
                request_id: Some(ctx.req_id.as_str()),
                preserve_upgrade,
                keep_alive,
            },
        )
        .map_err(|e| {
            lease.record_failure();
            (e, None)
        })?;

        let mut resp_prefix_end = resp_filled;
        if args.defer_first_byte && expects_body && resp_header_end == resp_prefix_end {
            match defer_first_response_byte(
                &mut upstream_transport,
                &mut ctx.in_buf[resp_prefix_end..],
                resp_deadline,
            ) {
                Ok(n) => {
                    resp_prefix_end += n;
                }
                Err(err) => {
                    lease.record_failure();
                    if attempt + 1 < max_attempts
                        && can_retry_after_send
                        && is_retry_safe(&args.method, req_bytes_sent, 0)
                    {
                        exclude_idx = Some(lease.idx());
                        ctx.state.stats.retries.fetch_add(1, Ordering::Relaxed);
                        last_err = err;
                        continue;
                    }
                    return Err((err, None));
                }
            }
        }

        *ctx.response_started = true;
        ctx.client
            .write_all(&ctx.out_buf[..resp_head_len])
            .map_err(|e| (ProxyError::Io(e.kind()), None))?;
        ctx.state
            .stats
            .bytes_out
            .fetch_add(resp_head_len as u64, Ordering::Relaxed);
        if preserve_upgrade || resp_is_sse || resp_is_chunked || keep_alive {
            let _ = ctx.client.flush();
        }

        if preserve_upgrade {
            let resp_prefix = &ctx.in_buf[resp_header_end..resp_prefix_end];
            if !resp_prefix.is_empty() {
                ctx.client
                    .write_all(resp_prefix)
                    .map_err(|e| (ProxyError::Io(e.kind()), None))?;
                let _ = ctx.client.flush();
                ctx.state
                    .stats
                    .bytes_out
                    .fetch_add(resp_prefix.len() as u64, Ordering::Relaxed);
            }
            let ClientTransport::Plain(mut upstream_tcp) = upstream_transport else {
                return Err((ProxyError::UpstreamUnavailable, None));
            };
            if !pipelined_tail.is_empty() {
                upstream_tcp
                    .write_all(&pipelined_tail)
                    .map_err(map_upstream_io)
                    .map_err(|e| (e, None))?;
                let _ = upstream_tcp.flush();
                ctx.state
                    .stats
                    .bytes_in
                    .fetch_add(pipelined_tail.len() as u64, Ordering::Relaxed);
            }
            ctx.state
                .stats
                .websocket_upgrades
                .fetch_add(1, Ordering::Relaxed);
            let (ws_in, ws_out) =
                splice_websocket(ctx.client, &mut upstream_tcp, stream_idle, &ctx.state.shutdown)
                    .map_err(|e| (e, None))?;
            ctx.state.stats.bytes_in.fetch_add(ws_in, Ordering::Relaxed);
            ctx.state.stats.bytes_out.fetch_add(ws_out, Ordering::Relaxed);
            lease.record_success(elapsed_us_nonzero(attempt_start));
            return Ok(RequestOutcome {
                keep_alive: false,
                leftover_len: 0,
            });
        }

        if !resp_has_no_body {
            let _ = upstream_transport.set_read_timeout(Some(stream_idle));
            let resp_prefix = &ctx.in_buf[resp_header_end..resp_prefix_end];
            let copied = stream_response_body(
                &mut upstream_transport,
                ctx.client,
                resp_prefix,
                resp_content_length,
                resp_is_chunked,
                ctx.out_buf,
                StreamTimeoutOpts {
                    idle_timeout: stream_idle,
                    deadline: None,
                    flush_each_write: resp_is_sse || resp_is_chunked,
                    is_response: true,
                },
            )
            .map_err(|(err, is_upstream)| {
                if is_upstream {
                    lease.record_failure();
                }
                (err, None)
            })?;
            ctx.state.stats.bytes_out.fetch_add(copied, Ordering::Relaxed);
        }

        lease.record_success(elapsed_us_nonzero(attempt_start));
        if keep_alive {
            let _ = ctx.client.flush();
            let leftover_len = pipelined_tail.len();
            if leftover_len > 0 && leftover_len <= ctx.in_buf.len() {
                ctx.in_buf[..leftover_len].copy_from_slice(&pipelined_tail);
            }
            return Ok(RequestOutcome {
                keep_alive: true,
                leftover_len: if leftover_len <= ctx.in_buf.len() {
                    leftover_len
                } else {
                    0
                },
            });
        }
        return Ok(RequestOutcome {
            keep_alive: false,
            leftover_len: 0,
        });
    }

    Err((last_err, None))
}

fn elapsed_us_nonzero(start: Instant) -> u64 {
    let us = start.elapsed().as_micros();
    if us > u128::from(u64::MAX) {
        u64::MAX
    } else {
        (us as u64).max(1)
    }
}

fn defer_first_response_byte(
    upstream: &mut ClientTransport,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize, ProxyError> {
    if buf.is_empty() {
        return Ok(0);
    }
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ProxyError::UpstreamTimeout);
        }
        let _ = upstream.set_read_timeout(Some(remaining));
        match upstream.read(buf) {
            Ok(0) => return Err(ProxyError::UpstreamUnavailable),
            Ok(n) => return Ok(n),
            Err(e) if is_timeout(&e) => return Err(ProxyError::UpstreamTimeout),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ProxyError::UpstreamUnavailable),
        }
    }
}

struct RequestBodySpec {
    is_chunked: bool,
    content_length: Option<u64>,
    max_body_bytes: u64,
    opts: StreamTimeoutOpts,
}

struct RequestBodyCopied {
    sent: u64,
    chunk_tail: Option<Vec<u8>>,
}

fn stream_request_body(
    client: &mut ClientTransport,
    upstream: &mut TcpStream,
    body_prefix: &[u8],
    copy_buf: &mut [u8],
    spec: RequestBodySpec,
) -> Result<RequestBodyCopied, (ProxyError, bool)> {
    if spec.is_chunked {
        let (decoded, prefix_used) = stream_chunked_body_deadline(
            client,
            upstream,
            body_prefix,
            spec.max_body_bytes,
            copy_buf,
            spec.opts,
        )
        .map_err(|e| {
            let is_upstream = matches!(e, ProxyError::UpstreamUnavailable);
            (e, is_upstream)
        })?;
        let tail = if prefix_used < body_prefix.len() {
            Some(body_prefix[prefix_used..].to_vec())
        } else {
            None
        };
        return Ok(RequestBodyCopied {
            sent: decoded,
            chunk_tail: tail,
        });
    }
    if let Some(cl) = spec.content_length {
        if cl > 0 {
            let copied = stream_exact_bytes_deadline(
                client,
                upstream,
                body_prefix,
                cl,
                copy_buf,
                CopyErrors {
                    timeout: ProxyError::IdleTimeout,
                    eof: ProxyError::BadRequest("truncated request body\n"),
                    write: ProxyError::UpstreamUnavailable,
                },
                spec.opts,
            )
            .map_err(|e| {
                let is_upstream = matches!(e, ProxyError::UpstreamUnavailable);
                (e, is_upstream)
            })?;
            return Ok(RequestBodyCopied {
                sent: copied,
                chunk_tail: None,
            });
        }
    }
    Ok(RequestBodyCopied {
        sent: 0,
        chunk_tail: None,
    })
}

fn stream_response_body(
    upstream: &mut ClientTransport,
    client: &mut ClientTransport,
    resp_prefix: &[u8],
    content_length: Option<u64>,
    is_chunked: bool,
    copy_buf: &mut [u8],
    opts: StreamTimeoutOpts,
) -> Result<u64, (ProxyError, bool)> {
    if let Some(cl) = content_length {
        if cl == 0 {
            return Ok(0);
        }
        return stream_exact_bytes_deadline(
            upstream,
            client,
            resp_prefix,
            cl,
            copy_buf,
            CopyErrors {
                timeout: ProxyError::UpstreamTimeout,
                eof: ProxyError::UpstreamUnavailable,
                write: ProxyError::Io(io::ErrorKind::BrokenPipe),
            },
            opts,
        )
        .map_err(|e| {
            let is_upstream = matches!(
                e,
                ProxyError::UpstreamTimeout | ProxyError::UpstreamUnavailable
            );
            (e, is_upstream)
        });
    }
    if is_chunked {
        let (_decoded, _) = stream_chunked_body_deadline(
            upstream,
            client,
            resp_prefix,
            u64::MAX,
            copy_buf,
            opts,
        )
        .map_err(|e| {
            let is_upstream = matches!(
                e,
                ProxyError::UpstreamTimeout | ProxyError::UpstreamUnavailable
            );
            (e, is_upstream)
        })?;
        return Ok(_decoded);
    }
    stream_until_eof_deadline(upstream, client, resp_prefix, copy_buf, opts).map_err(|e| {
        let is_upstream = matches!(
            e,
            ProxyError::UpstreamTimeout | ProxyError::UpstreamUnavailable
        );
        (e, is_upstream)
    })
}

fn splice_websocket(
    client: &mut ClientTransport,
    upstream: &mut TcpStream,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> Result<(u64, u64), ProxyError> {
    match client {
        ClientTransport::Plain(client_tcp) => {
            splice_websocket_plain(client_tcp, upstream, idle_timeout, shutdown)
        }
        ClientTransport::Tls(tls_client) => {
            splice_websocket_tls(tls_client, upstream, idle_timeout, shutdown)
        }
    }
}

fn splice_websocket_plain(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> Result<(u64, u64), ProxyError> {
    let mut c_read = client.try_clone()?;
    let mut u_write = upstream.try_clone()?;
    let mut u_read = upstream.try_clone()?;
    let mut c_write = client.try_clone()?;

    let slice = idle_timeout.min(Duration::from_millis(200)).max(Duration::from_millis(1));
    let _ = c_read.set_read_timeout(Some(slice));
    let _ = u_read.set_read_timeout(Some(slice));
    let _ = c_write.set_write_timeout(Some(idle_timeout));
    let _ = u_write.set_write_timeout(Some(idle_timeout));

    let epoch = Instant::now();
    let last_activity_ms = AtomicU64::new(0);
    let idle_ms = idle_timeout.as_millis().min(u128::from(u64::MAX)) as u64;

    let (bytes_in, bytes_out) = thread::scope(|scope| {
        let c2u = scope.spawn(|| -> u64 {
            let mut buf = [0u8; 16_384];
            let mut total = 0u64;
            loop {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                match c_read.read(&mut buf) {
                    Ok(0) => {
                        let _ = u_write.shutdown(Shutdown::Write);
                        break;
                    }
                    Ok(n) => {
                        if u_write.write_all(&buf[..n]).is_err() || u_write.flush().is_err() {
                            break;
                        }
                        total += n as u64;
                        let now_ms = epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        last_activity_ms.store(now_ms, Ordering::Release);
                    }
                    Err(e) if is_timeout(&e) => {
                        let now_ms = epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        let prev = last_activity_ms.load(Ordering::Acquire);
                        if now_ms.saturating_sub(prev) >= idle_ms {
                            let _ = u_write.shutdown(Shutdown::Write);
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        let _ = u_write.shutdown(Shutdown::Write);
                        break;
                    }
                }
            }
            total
        });

        let mut u2c_buf = [0u8; 16_384];
        let mut total_out = 0u64;
        loop {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            match u_read.read(&mut u2c_buf) {
                Ok(0) => {
                    let _ = c_write.shutdown(Shutdown::Write);
                    break;
                }
                Ok(n) => {
                    if c_write.write_all(&u2c_buf[..n]).is_err() || c_write.flush().is_err() {
                        break;
                    }
                    total_out += n as u64;
                    let now_ms = epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                    last_activity_ms.store(now_ms, Ordering::Release);
                }
                Err(e) if is_timeout(&e) => {
                    let now_ms = epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                    let prev = last_activity_ms.load(Ordering::Acquire);
                    if now_ms.saturating_sub(prev) >= idle_ms {
                        let _ = c_write.shutdown(Shutdown::Write);
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let _ = c_write.shutdown(Shutdown::Write);
                    break;
                }
            }
        }

        let total_in = c2u.join().unwrap_or(0);
        (total_in, total_out)
    });

    Ok((bytes_in, bytes_out))
}

fn splice_websocket_tls(
    client: &mut TlsServerStream,
    upstream: &mut TcpStream,
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> Result<(u64, u64), ProxyError> {
    let slice = Duration::from_millis(WS_POLL_SLICE_MS);
    let _ = client.set_read_timeout(Some(slice));
    let _ = upstream.set_read_timeout(Some(slice));
    let _ = client.set_write_timeout(Some(idle_timeout));
    let _ = upstream.set_write_timeout(Some(idle_timeout));

    let mut buf = [0u8; 16_384];
    let mut bytes_in = 0u64;
    let mut bytes_out = 0u64;
    let mut c2u_closed = false;
    let mut u2c_closed = false;
    let mut last_activity = Instant::now();

    while !shutdown.load(Ordering::Acquire) {
        if !c2u_closed {
            match client.read(&mut buf) {
                Ok(0) => {
                    c2u_closed = true;
                    let _ = upstream.shutdown(Shutdown::Write);
                }
                Ok(n) => {
                    if upstream.write_all(&buf[..n]).is_err() || upstream.flush().is_err() {
                        break;
                    }
                    bytes_in += n as u64;
                    last_activity = Instant::now();
                }
                Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    c2u_closed = true;
                    let _ = upstream.shutdown(Shutdown::Write);
                }
            }
        }

        if !u2c_closed {
            match upstream.read(&mut buf) {
                Ok(0) => {
                    u2c_closed = true;
                }
                Ok(n) => {
                    if client.write_all(&buf[..n]).is_err() || client.flush().is_err() {
                        break;
                    }
                    bytes_out += n as u64;
                    last_activity = Instant::now();
                }
                Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    u2c_closed = true;
                }
            }
        }

        if (c2u_closed && u2c_closed) || last_activity.elapsed() >= idle_timeout {
            break;
        }
    }

    Ok((bytes_in, bytes_out))
}

fn file_mtime_ns(meta: &std::fs::Metadata) -> Option<u128> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
}

fn get_or_compute_static_digest<H: StackBypassHook>(
    state: &ProxyState<H>,
    path: &Path,
    file: &mut File,
    file_len: u64,
    mtime_ns: Option<u128>,
    scratch_buf: &mut [u8],
) -> Result<(CachedFileDigest, bool), ProxyError> {
    if let Ok(mut cache) = state.static_cache.lock() {
        if let Some(hit) = cache.lookup_if_fresh(path, file_len, mtime_ns) {
            return Ok((hit, true));
        }
    }

    let digest = hash_open_file(file, file_len, scratch_buf)?;
    let sha256_hex = hex_encode(&digest);
    let sha256_b64 = base64_encode(&digest);
    let etag = format!("\"{}\"", sha256_hex);
    let entry = CachedFileDigest {
        size_bytes: file_len,
        mtime_ns,
        sha256_hex,
        sha256_b64,
        etag,
        last_used: 0,
    };
    if let Ok(mut cache) = state.static_cache.lock() {
        cache.insert(path, entry.clone());
    }
    Ok((entry, false))
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    for raw in if_none_match.split(',') {
        let tok = raw.trim();
        if tok == "*" {
            return true;
        }
        let norm = tok.strip_prefix("W/").unwrap_or(tok).trim();
        if norm == etag {
            return true;
        }
    }
    false
}

fn hash_open_file(file: &mut File, file_len: u64, buf: &mut [u8]) -> Result<[u8; 32], ProxyError> {
    let mut hasher = Sha256::new();
    let mut remaining = file_len;
    while remaining > 0 {
        let want = buf.len().min(remaining as usize);
        let n = match file.read(&mut buf[..want]) {
            Ok(0) => return Err(ProxyError::Io(io::ErrorKind::UnexpectedEof)),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProxyError::Io(e.kind())),
        };
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hasher.finalize())
}

fn serve_integrity_manifest<H: StackBypassHook>(
    ctx: &mut ManifestCtx<'_, H>,
    req_host: Option<&str>,
    is_head: bool,
) -> Result<(), ProxyError> {
    let is_tls = ctx.client.is_tls();
    let host_only = req_host.map(strip_host_port).unwrap_or("");
    let cert_info = ctx
        .state
        .tls_store
        .as_ref()
        .and_then(|store| store.leaf_cert_info(req_host.map(strip_host_port)));

    let mut body = String::with_capacity(512);
    let _ = write!(
        body,
        "{{\"schema\":\"zero-proxy.integrity.v1\",\"host\":{},\"tls_min_version\":{},",
        json_escape_str(host_only),
        json_escape_str(ctx.cfg.tls_min_version.as_str())
    );
    if let Some(info) = cert_info {
        let cn_json = match &info.cn {
            Some(cn) => json_escape_str(cn),
            None => "null".to_owned(),
        };
        let _ = write!(
            body,
            "\"cert_spki_sha256\":{},\"cert_spki_sha256_hex\":{},\"cert_sha256_hex\":{},\"cert_serial_hex\":{},\"cert_cn\":{},\"cert_days_remaining\":{},",
            json_escape_str(&info.spki_sha256_b64),
            json_escape_str(&info.spki_sha256_hex),
            json_escape_str(&info.cert_sha256_hex),
            json_escape_str(&info.serial_hex),
            cn_json,
            info.days_remaining
        );
    } else {
        body.push_str(
            "\"cert_spki_sha256\":null,\"cert_spki_sha256_hex\":null,\"cert_sha256_hex\":null,\"cert_serial_hex\":null,\"cert_cn\":null,\"cert_days_remaining\":null,",
        );
    }

    body.push_str("\"static_assets\":[");
    let mut first = true;
    for st in &ctx.cfg.static_routes {
        if !st.matches_host(req_host) {
            continue;
        }
        let Ok(mut file) = File::open(&st.file_path) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let size_bytes = meta.len();
        let mtime_ns = file_mtime_ns(&meta);
        let Ok((cached, cache_hit)) = get_or_compute_static_digest(
            ctx.state,
            &st.file_path,
            &mut file,
            size_bytes,
            mtime_ns,
            ctx.out_buf,
        ) else {
            continue;
        };
        if cache_hit {
            ctx.state
                .stats
                .static_cache_hits
                .fetch_add(1, Ordering::Relaxed);
        }
        if !first {
            body.push(',');
        }
        first = false;
        let content_digest = format!("sha-256=:{}:", cached.sha256_b64);
        let _ = write!(
            body,
            "{{\"path\":{},\"size_bytes\":{},\"sha256_hex\":{},\"content_digest\":{}}}",
            json_escape_str(&st.path),
            size_bytes,
            json_escape_str(&cached.sha256_hex),
            json_escape_str(&content_digest)
        );
    }
    body.push_str("]}\n");

    write_json_manifest_response(ctx, &body, is_tls, is_head)
}

fn read_os_random_32() -> Result<[u8; 32], ProxyError> {
    #[cfg(miri)]
    {
        Ok([0x42u8; 32])
    }
    #[cfg(not(miri))]
    {
        let mut seed = [0u8; 32];
        let mut f = File::open("/dev/urandom")
            .map_err(|_| ProxyError::Config("failed to open /dev/urandom for blindbind seed"))?;
        f.read_exact(&mut seed)
            .map_err(|_| ProxyError::Config("failed to read blindbind seed from /dev/urandom"))?;
        Ok(seed)
    }
}

fn load_or_generate_blindbind_keypair(seed_file: Option<&Path>) -> Result<HybridKeyPair, ProxyError> {
    if let Some(path) = seed_file {
        if path.exists() {
            let mut raw = std::fs::read(path)
                .map_err(|_| ProxyError::Config("failed to read blindbind_seed_file"))?;
            if raw.len() != 32 {
                zeroize_bytes(&mut raw);
                return Err(ProxyError::Config(
                    "blindbind_seed_file must be exactly 32 bytes",
                ));
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw);
            zeroize_bytes(&mut raw);
            let kp = HybridKeyPair::from_master_seed(&seed);
            zeroize_bytes(&mut seed);
            return Ok(kp);
        }
        let mut seed = read_os_random_32()?;
        let write_res = write_atomic_0600(path, &seed)
            .map_err(|_| ProxyError::Config("failed to persist blindbind_seed_file"));
        if let Err(err) = write_res {
            zeroize_bytes(&mut seed);
            return Err(err);
        }
        let kp = HybridKeyPair::from_master_seed(&seed);
        zeroize_bytes(&mut seed);
        return Ok(kp);
    }

    let mut seed = read_os_random_32()?;
    let kp = HybridKeyPair::from_master_seed(&seed);
    zeroize_bytes(&mut seed);
    Ok(kp)
}

fn verify_optional_client_blindbind(
    client: &ClientTransport,
    req_host: Option<&str>,
    headers: &[HeaderView<'_>],
) -> Result<Option<String>, ProxyError> {
    let Some((client_pk, proof)) = parse_blindbind_headers(headers)? else {
        return Ok(None);
    };
    let context = normalize_blindbind_context(req_host);
    let mut secret = match client.export_tls13_keying_material(EXPORTER_LABEL, context.as_bytes()) {
        Ok(Some(secret)) => secret,
        Ok(None) | Err(_) => {
            return Err(ProxyError::Unauthorized(
                "blindbind proof requires TLS 1.3\n",
            ));
        }
    };
    let verify_res = verify_binding(
        &client_pk,
        &secret,
        Role::Client,
        context.as_bytes(),
        &proof,
    );
    zeroize_bytes(&mut secret);
    verify_res.map_err(|_| ProxyError::Unauthorized("blindbind verification failed\n"))?;
    let pk_bytes = client_pk.to_bytes();
    Ok(Some(hex_encode(&sha256(&pk_bytes))))
}

fn has_non_empty_header_quad(req: &ParsedRequest<'_>, names: [&str; 4]) -> bool {
    names
        .iter()
        .all(|name| req.header(name).is_some_and(|val| !val.trim().is_empty()))
}

fn has_signed_slab_headers(req: &ParsedRequest<'_>) -> bool {
    has_non_empty_header_quad(
        req,
        [
            "x-mailbox-pub",
            "x-mailbox-ts",
            "x-mailbox-nonce",
            "x-mailbox-sig",
        ],
    ) || has_non_empty_header_quad(
        req,
        [
            "x-blind-pubkey",
            "x-blind-ts",
            "x-blind-nonce",
            "x-blind-sig",
        ],
    )
}

fn serve_blindbind_manifest<H: StackBypassHook>(
    ctx: &mut ManifestCtx<'_, H>,
    req_host: Option<&str>,
    is_head: bool,
) -> Result<(), ProxyError> {
    let is_tls = ctx.client.is_tls();
    let context = normalize_blindbind_context(req_host);
    let pk_bytes = ctx.state.blindbind_keypair.public_key().to_bytes();
    let pk_sha256_hex = hex_encode(&sha256(&pk_bytes));
    let pk_b64url = base64url_encode(&pk_bytes);

    let proof_b64url =
        match ctx
            .client
            .export_tls13_keying_material(EXPORTER_LABEL, context.as_bytes())
        {
            Ok(Some(mut secret)) => {
                let bind_res =
                    ctx.state
                        .blindbind_keypair
                        .bind(&secret, Role::Server, context.as_bytes());
                zeroize_bytes(&mut secret);
                let proof = bind_res
                    .map_err(|_| ProxyError::Tls("blindbind server signing failed"))?;
                Some(base64url_encode(&proof.to_bytes()))
            }
            Ok(None) | Err(_) => None,
        };

    let label_str = std::str::from_utf8(EXPORTER_LABEL).unwrap_or("");
    let mut body = String::with_capacity(10_500);
    let _ = write!(
        body,
        "{{\"schema\":\"zero-proxy.blindbind.v1\",\"host\":{},\"exporter_label\":{},\"role\":\"server\",\"pubkey_bytes\":{},\"proof_bytes\":{},\"pubkey_sha256_hex\":{},\"pubkey_b64url\":{},\"tls13_bound\":{},\"proof_b64url\":",
        json_escape_str(&context),
        json_escape_str(label_str),
        HYBRID_PUBLIC_KEY_LEN,
        HYBRID_PROOF_LEN,
        json_escape_str(&pk_sha256_hex),
        json_escape_str(&pk_b64url),
        if proof_b64url.is_some() { "true" } else { "false" },
    );
    match proof_b64url {
        Some(ref proof_tok) => body.push_str(&json_escape_str(proof_tok)),
        None => body.push_str("null"),
    }
    body.push_str("}\n");

    write_json_manifest_response(ctx, &body, is_tls, is_head)
}

fn write_json_manifest_response<H: StackBypassHook>(
    ctx: &mut ManifestCtx<'_, H>,
    body: &str,
    is_tls: bool,
    is_head: bool,
) -> Result<(), ProxyError> {
    let body_digest = sha256(body.as_bytes());
    let body_digest_b64 = base64_encode(&body_digest);
    let head_len =
        write_integrity_response_head(ctx.out_buf, body.len() as u64, &body_digest_b64, is_tls)?;

    *ctx.response_started = true;
    ctx.client.write_all(&ctx.out_buf[..head_len])?;
    ctx.state
        .stats
        .bytes_out
        .fetch_add(head_len as u64, Ordering::Relaxed);
    if !is_head {
        ctx.client.write_all(body.as_bytes())?;
        ctx.state
            .stats
            .bytes_out
            .fetch_add(body.len() as u64, Ordering::Relaxed);
    }
    Ok(())
}

fn serve_static_path<H: StackBypassHook>(
    ctx: &mut RequestCtx<'_, H>,
    file_path: &Path,
    allow_cors: bool,
    is_head: bool,
    if_none_match: Option<&str>,
    keep_alive: bool,
) -> Result<(), ProxyError> {
    let mut file = File::open(file_path).map_err(|_| ProxyError::NotFound)?;
    let meta = file.metadata().map_err(|_| ProxyError::NotFound)?;
    if !meta.is_file() {
        return Err(ProxyError::Forbidden);
    }
    let file_len = meta.len();
    let mtime_ns = file_mtime_ns(&meta);
    let (cached, cache_hit) = get_or_compute_static_digest(
        ctx.state,
        file_path,
        &mut file,
        file_len,
        mtime_ns,
        ctx.out_buf,
    )?;
    if cache_hit {
        ctx.state
            .stats
            .static_cache_hits
            .fetch_add(1, Ordering::Relaxed);
    }

    let is_tls = ctx.client.is_tls();

    if let Some(inm) = if_none_match {
        if etag_matches(inm, &cached.etag) {
            ctx.state
                .stats
                .static_not_modified
                .fetch_add(1, Ordering::Relaxed);
            let head_len =
                write_not_modified_response(ctx.out_buf, &cached.etag, is_tls, allow_cors, keep_alive)?;
            *ctx.response_started = true;
            ctx.client.write_all(&ctx.out_buf[..head_len])?;
            if keep_alive {
                let _ = ctx.client.flush();
            }
            ctx.state
                .stats
                .bytes_out
                .fetch_add(head_len as u64, Ordering::Relaxed);
            return Ok(());
        }
    }

    if !cache_hit && !is_head && file_len > 0 {
        file.seek(SeekFrom::Start(0))?;
    }

    let content_type = content_type_for_path(file_path);
    let head_len = write_static_response_head_cached(
        ctx.out_buf,
        content_type,
        file_len,
        StaticResponseOptions {
            content_digest_b64: Some(&cached.sha256_b64),
            csp: ctx.cfg.static_csp.as_deref(),
            etag: Some(&cached.etag),
            is_tls,
            allow_cors,
            keep_alive,
        },
    )?;

    *ctx.response_started = true;
    ctx.client.write_all(&ctx.out_buf[..head_len])?;
    ctx.state
        .stats
        .bytes_out
        .fetch_add(head_len as u64, Ordering::Relaxed);

    if !is_head && file_len > 0 {
        let idle = Duration::from_millis(ctx.cfg.idle_timeout_ms);
        let copied = stream_exact_bytes_deadline(
            &mut file,
            ctx.client,
            b"",
            file_len,
            ctx.out_buf,
            CopyErrors {
                timeout: ProxyError::IdleTimeout,
                eof: ProxyError::Io(io::ErrorKind::UnexpectedEof),
                write: ProxyError::Io(io::ErrorKind::BrokenPipe),
            },
            StreamTimeoutOpts {
                idle_timeout: idle,
                deadline: None,
                flush_each_write: false,
                is_response: true,
            },
        )?;
        ctx.state.stats.bytes_out.fetch_add(copied, Ordering::Relaxed);
    }
    if keep_alive {
        let _ = ctx.client.flush();
    }
    Ok(())
}

fn read_keepalive_headers(
    stream: &mut ClientTransport,
    buf: &mut [u8],
    initial_filled: usize,
    idle_wait_ms: u64,
    header_timeout_ms: u64,
    is_keepalive_turn: bool,
) -> Result<Option<usize>, ProxyError> {
    if !is_keepalive_turn {
        let deadline = Instant::now() + Duration::from_millis(header_timeout_ms);
        return Ok(
            read_headers_with_deadline(stream, buf, initial_filled, deadline, false)?
                .map(|(filled, _)| filled),
        );
    }

    if initial_filled > 0 {
        if scan_header_terminator(&buf[..initial_filled])?.is_some() {
            return Ok(Some(initial_filled));
        }
        if initial_filled >= buf.len() {
            return Err(ProxyError::HeadersTooLarge);
        }
        let deadline = Instant::now() + Duration::from_millis(header_timeout_ms);
        return Ok(
            read_headers_with_deadline(stream, buf, initial_filled, deadline, false)?
                .map(|(filled, _)| filled),
        );
    }

    let idle_deadline = Instant::now() + Duration::from_millis(idle_wait_ms);
    loop {
        let remaining = idle_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(buf) {
            Ok(0) => return Ok(None),
            Ok(n) => {
                if scan_header_terminator(&buf[..n])?.is_some() {
                    return Ok(Some(n));
                }
                if n == buf.len() {
                    return Err(ProxyError::HeadersTooLarge);
                }
                let hdr_deadline = Instant::now() + Duration::from_millis(header_timeout_ms);
                return Ok(
                    read_headers_with_deadline(stream, buf, n, hdr_deadline, false)?
                        .map(|(filled, _)| filled),
                );
            }
            Err(e) if is_timeout(&e) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProxyError::Io(e.kind())),
        }
    }
}

fn read_headers_with_deadline(
    stream: &mut ClientTransport,
    buf: &mut [u8],
    initial_filled: usize,
    deadline: Instant,
    idle_eof_ok: bool,
) -> Result<Option<(usize, usize)>, ProxyError> {
    let mut filled = initial_filled;
    if filled > 0 {
        if let Some(end) = scan_header_terminator(&buf[..filled])? {
            return Ok(Some((filled, end)));
        }
        if filled >= buf.len() {
            return Err(ProxyError::HeadersTooLarge);
        }
    }
    loop {
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            if idle_eof_ok && filled == 0 {
                return Ok(None);
            }
            return Err(ProxyError::HeaderTimeout);
        }
        stream.set_read_timeout(Some(remaining))?;

        let n = match stream.read(&mut buf[filled..]) {
            Ok(n) => n,
            Err(e) if is_timeout(&e) => {
                if idle_eof_ok && filled == 0 {
                    return Ok(None);
                }
                return Err(ProxyError::HeaderTimeout);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProxyError::Io(e.kind())),
        };

        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(ProxyError::BadRequest("truncated request headers\n"));
        }
        filled += n;

        if let Some(end) = scan_header_terminator(&buf[..filled])? {
            return Ok(Some((filled, end)));
        }

        if filled == buf.len() {
            return Err(ProxyError::HeadersTooLarge);
        }
    }
}

fn next_read_timeout(opts: StreamTimeoutOpts, timeout_err: ProxyError) -> Result<Duration, ProxyError> {
    if let Some(deadline) = opts.deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(timeout_err);
        }
        Ok(opts.idle_timeout.min(rem))
    } else {
        Ok(opts.idle_timeout)
    }
}

fn stream_exact_bytes_deadline<R: TimeoutSource, W: Write>(
    reader: &mut R,
    writer: &mut W,
    initial_prefix: &[u8],
    total_len: u64,
    copy_buf: &mut [u8],
    errs: CopyErrors,
    opts: StreamTimeoutOpts,
) -> Result<u64, ProxyError> {
    let mut remaining = total_len;
    let mut copied = 0u64;

    if !initial_prefix.is_empty() && remaining > 0 {
        let take = initial_prefix.len().min(remaining as usize);
        writer
            .write_all(&initial_prefix[..take])
            .map_err(|_| errs.write)?;
        if opts.flush_each_write {
            writer.flush().map_err(|_| errs.write)?;
        }
        remaining -= take as u64;
        copied += take as u64;
    }

    while remaining > 0 {
        let wait = next_read_timeout(opts, errs.timeout)?;
        let _ = reader.set_io_read_timeout(Some(wait));
        let want = copy_buf.len().min(remaining as usize);
        let n = match reader.read(&mut copy_buf[..want]) {
            Ok(0) => return Err(errs.eof),
            Ok(n) => n,
            Err(e) if is_timeout(&e) => return Err(errs.timeout),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if opts.is_response {
                    return Err(ProxyError::UpstreamUnavailable);
                }
                return Err(ProxyError::Io(e.kind()));
            }
        };
        writer.write_all(&copy_buf[..n]).map_err(|_| errs.write)?;
        if opts.flush_each_write {
            writer.flush().map_err(|_| errs.write)?;
        }
        remaining -= n as u64;
        copied += n as u64;
    }

    Ok(copied)
}

fn stream_until_eof_deadline<R: TimeoutSource, W: Write>(
    reader: &mut R,
    writer: &mut W,
    initial_prefix: &[u8],
    copy_buf: &mut [u8],
    opts: StreamTimeoutOpts,
) -> Result<u64, ProxyError> {
    let mut copied = 0u64;
    if !initial_prefix.is_empty() {
        writer.write_all(initial_prefix)?;
        if opts.flush_each_write {
            writer.flush()?;
        }
        copied += initial_prefix.len() as u64;
    }
    loop {
        let wait = next_read_timeout(opts, ProxyError::UpstreamTimeout)?;
        let _ = reader.set_io_read_timeout(Some(wait));
        let n = match reader.read(copy_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if is_timeout(&e) => return Err(ProxyError::UpstreamTimeout),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ProxyError::UpstreamUnavailable),
        };
        writer.write_all(&copy_buf[..n])?;
        if opts.flush_each_write {
            writer.flush()?;
        }
        copied += n as u64;
    }
    Ok(copied)
}

fn stream_chunked_body_deadline<R: TimeoutSource, W: Write>(
    reader: &mut R,
    writer: &mut W,
    initial_prefix: &[u8],
    max_body_bytes: u64,
    copy_buf: &mut [u8],
    opts: StreamTimeoutOpts,
) -> Result<(u64, usize), ProxyError> {
    struct PrefixedReader<'a, R> {
        prefix: &'a [u8],
        pos: usize,
        inner: &'a mut R,
        opts: StreamTimeoutOpts,
    }
    impl<R: TimeoutSource> PrefixedReader<'_, R> {
        fn timeout_err(&self) -> ProxyError {
            if self.opts.is_response {
                ProxyError::UpstreamTimeout
            } else {
                ProxyError::IdleTimeout
            }
        }

        fn eof_err(&self, msg: &'static str) -> ProxyError {
            if self.opts.is_response {
                ProxyError::UpstreamUnavailable
            } else {
                ProxyError::BadRequest(msg)
            }
        }

        fn write_err(&self) -> ProxyError {
            if self.opts.is_response {
                ProxyError::Io(io::ErrorKind::BrokenPipe)
            } else {
                ProxyError::UpstreamUnavailable
            }
        }

        fn read_byte(&mut self) -> Result<u8, ProxyError> {
            if self.pos < self.prefix.len() {
                let b = self.prefix[self.pos];
                self.pos += 1;
                return Ok(b);
            }
            let mut single = [0u8; 1];
            loop {
                let wait = next_read_timeout(self.opts, self.timeout_err())?;
                let _ = self.inner.set_io_read_timeout(Some(wait));
                match self.inner.read(&mut single) {
                    Ok(0) => return Err(self.eof_err("truncated chunked body\n")),
                    Ok(_) => return Ok(single[0]),
                    Err(e) if is_timeout(&e) => return Err(self.timeout_err()),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        if self.opts.is_response {
                            return Err(ProxyError::UpstreamUnavailable);
                        }
                        return Err(ProxyError::Io(e.kind()));
                    }
                }
            }
        }

        fn read_exact_chunk(
            &mut self,
            remaining: u64,
            writer: &mut impl Write,
            buf: &mut [u8],
        ) -> Result<(), ProxyError> {
            let rem_prefix = &self.prefix[self.pos..];
            let used_prefix = rem_prefix.len().min(remaining as usize);
            let mut chunk_opts = self.opts;
            chunk_opts.flush_each_write = false;
            stream_exact_bytes_deadline(
                self.inner,
                writer,
                rem_prefix,
                remaining,
                buf,
                CopyErrors {
                    timeout: self.timeout_err(),
                    eof: self.eof_err("truncated chunk data\n"),
                    write: self.write_err(),
                },
                chunk_opts,
            )?;
            self.pos += used_prefix;
            Ok(())
        }
    }

    let mut src = PrefixedReader {
        prefix: initial_prefix,
        pos: 0,
        inner: reader,
        opts,
    };
    let mut total_decoded = 0u64;
    let mut line_buf = [0u8; 64];

    loop {
        let mut line_len = 0usize;
        loop {
            let b = src.read_byte()?;
            if b == b'\r' {
                let lf = src.read_byte()?;
                if lf != b'\n' {
                    return Err(src.eof_err("bare CR in chunk size\n"));
                }
                break;
            }
            if b == b'\n' {
                return Err(src.eof_err("bare LF in chunk size\n"));
            }
            if line_len >= line_buf.len() {
                return Err(src.eof_err("chunk size line too long\n"));
            }
            line_buf[line_len] = b;
            line_len += 1;
        }

        let size_line = &line_buf[..line_len];
        let hex_part = match size_line.iter().position(|&b| b == b';') {
            Some(semi) => &size_line[..semi],
            None => size_line,
        };
        let chunk_size =
            parse_hex_u64(hex_part).ok_or_else(|| src.eof_err("invalid chunk size\n"))?;

        if chunk_size == 0 {
            let cr = src.read_byte()?;
            let lf = src.read_byte()?;
            if cr != b'\r' || lf != b'\n' {
                return Err(src.eof_err("invalid chunked terminator\n"));
            }
            writer
                .write_all(b"0\r\n\r\n")
                .map_err(|_| src.write_err())?;
            if opts.flush_each_write {
                writer.flush().map_err(|_| src.write_err())?;
            }
            return Ok((total_decoded, src.pos));
        }

        total_decoded = total_decoded
            .checked_add(chunk_size)
            .ok_or(ProxyError::PayloadTooLarge)?;
        if total_decoded > max_body_bytes {
            return Err(ProxyError::PayloadTooLarge);
        }

        let mut hdr_buf = [0u8; 24];
        let mut hdr_cur = io::Cursor::new(&mut hdr_buf[..]);
        write!(hdr_cur, "{:x}\r\n", chunk_size).map_err(|_| src.write_err())?;
        let hdr_n = hdr_cur.position() as usize;
        writer
            .write_all(&hdr_buf[..hdr_n])
            .map_err(|_| src.write_err())?;

        src.read_exact_chunk(chunk_size, writer, copy_buf)?;

        let cr = src.read_byte()?;
        let lf = src.read_byte()?;
        if cr != b'\r' || lf != b'\n' {
            return Err(src.eof_err("missing CRLF after chunk data\n"));
        }
        writer.write_all(b"\r\n").map_err(|_| src.write_err())?;
        if opts.flush_each_write {
            writer.flush().map_err(|_| src.write_err())?;
        }
    }
}

fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            b'A'..=b'F' => u64::from(b - b'A' + 10),
            _ => return None,
        };
        acc = acc.checked_mul(16)?.checked_add(digit)?;
    }
    Some(acc)
}

fn is_timeout(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn map_upstream_io(err: io::Error) -> ProxyError {
    if is_timeout(&err) {
        ProxyError::UpstreamTimeout
    } else {
        ProxyError::UpstreamUnavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acme::parse_json;
    use std::net::Ipv4Addr;

    fn make_copy_errs(eof_msg: &'static str) -> CopyErrors {
        CopyErrors {
            timeout: ProxyError::IdleTimeout,
            eof: ProxyError::BadRequest(eof_msg),
            write: ProxyError::UpstreamUnavailable,
        }
    }

    fn default_req_stream_opts() -> StreamTimeoutOpts {
        StreamTimeoutOpts {
            idle_timeout: Duration::from_secs(5),
            deadline: Some(Instant::now() + Duration::from_secs(5)),
            flush_each_write: false,
            is_response: false,
        }
    }

    #[test]
    fn stream_exact_bytes_prefix_and_truncation() {
        let mut reader = io::Cursor::new(b"world!EXTRA".to_vec());
        let mut writer = Vec::new();
        let mut buf = [0u8; 4];
        let copied = stream_exact_bytes_deadline(
            &mut reader,
            &mut writer,
            b"hello ",
            12,
            &mut buf,
            make_copy_errs("eof"),
            default_req_stream_opts(),
        )
        .expect("exact copy");
        assert_eq!((copied, writer.as_slice()), (12, b"hello world!".as_slice()));

        let mut short_reader = io::Cursor::new(b"ab".to_vec());
        let mut out = Vec::new();
        let err = stream_exact_bytes_deadline(
            &mut short_reader,
            &mut out,
            b"",
            5,
            &mut buf,
            make_copy_errs("truncated"),
            default_req_stream_opts(),
        )
        .unwrap_err();
        assert_eq!(err, ProxyError::BadRequest("truncated"));
    }

    #[test]
    fn stream_chunked_enforces_limit_and_crlf() {
        let mut reader = io::Cursor::new(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec());
        let mut writer = Vec::new();
        let mut buf = [0u8; 16];
        let (decoded, used) = stream_chunked_body_deadline(
            &mut reader,
            &mut writer,
            b"",
            32,
            &mut buf,
            default_req_stream_opts(),
        )
        .expect("valid chunked body");
        assert_eq!(decoded, 11);
        assert_eq!(used, 0);
        assert_eq!(writer, b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");

        let mut big = io::Cursor::new(b"a\r\n0123456789\r\n0\r\n\r\n".to_vec());
        let mut out = Vec::new();
        let err = stream_chunked_body_deadline(
            &mut big,
            &mut out,
            b"",
            8,
            &mut buf,
            default_req_stream_opts(),
        )
        .unwrap_err();
        assert_eq!(err, ProxyError::PayloadTooLarge);

        let mut bad = io::Cursor::new(b"1\na\r\n0\r\n\r\n".to_vec());
        let err2 = stream_chunked_body_deadline(
            &mut bad,
            &mut out,
            b"",
            32,
            &mut buf,
            default_req_stream_opts(),
        )
        .unwrap_err();
        assert_eq!(err2.status_code(), 400);
    }

    #[test]
    fn bounded_connection_counter_respects_cap() {
        let counter = AtomicUsize::new(0);
        assert!(try_increment_bounded(&counter, 2));
        assert!(try_increment_bounded(&counter, 2));
        assert!(!try_increment_bounded(&counter, 2));
        assert_eq!(counter.load(Ordering::Acquire), 2);
    }

    #[test]
    fn static_digest_cache_lru_and_etag_matching() {
        let mut cache = StaticDigestCache::default();
        for i in 0..=STATIC_CACHE_CAP {
            let p = PathBuf::from(format!("/tmp/static_{}.txt", i));
            cache.insert(
                &p,
                CachedFileDigest {
                    size_bytes: 10,
                    mtime_ns: Some(100),
                    sha256_hex: format!("{:064x}", i),
                    sha256_b64: "AAAA".to_owned(),
                    etag: format!("\"{:064x}\"", i),
                    last_used: 0,
                },
            );
        }
        assert_eq!(cache.entries.len(), STATIC_CACHE_CAP);
        assert!(
            cache
                .lookup_if_fresh(Path::new("/tmp/static_0.txt"), 10, Some(100))
                .is_none(),
            "oldest entry must be evicted"
        );
        assert!(
            cache
                .lookup_if_fresh(
                    Path::new(&format!("/tmp/static_{}.txt", STATIC_CACHE_CAP)),
                    10,
                    Some(100)
                )
                .is_some()
        );
        assert!(
            cache
                .lookup_if_fresh(
                    Path::new(&format!("/tmp/static_{}.txt", STATIC_CACHE_CAP)),
                    11,
                    Some(100)
                )
                .is_none(),
            "size change must invalidate cache entry"
        );

        assert!(etag_matches("\"abc\"", "\"abc\""));
        assert!(etag_matches("W/\"abc\"", "\"abc\""));
        assert!(etag_matches("\"other\", \"abc\"", "\"abc\""));
        assert!(etag_matches("*", "\"abc\""));
        assert!(!etag_matches("\"xyz\"", "\"abc\""));
    }

    #[test]
    fn acme_backoff_schedule_and_admin_metrics_json() {
        assert_eq!(acme_backoff_secs(0), 60);
        assert_eq!(acme_backoff_secs(1), 300);
        assert_eq!(acme_backoff_secs(2), 900);
        assert_eq!(acme_backoff_secs(3), 3600);
        assert_eq!(acme_backoff_secs(10), 3600);
        assert_eq!(acme_retry_delay_secs(2, 43_200), 900);
        assert_eq!(acme_retry_delay_secs(2, 5), 5);

        let mut cfg = ProxyConfig {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            rate_limit_rps: 0,
            ..ProxyConfig::default()
        };
        cfg.add_route_spec("/api/=127.0.0.1:9001,127.0.0.1:9002@2")
            .expect("route");
        cfg.add_route_max_inflight_spec("/api/=8").expect("inflight");
        let server = ProxyServer::bind(cfg).expect("bind");
        let json_str = build_admin_metrics_json(&server.state);
        let parsed = parse_json(&json_str).expect("valid admin metrics json");
        assert!(parsed.get("stats").is_some());
        let pools = parsed
            .get("pools")
            .and_then(|v| v.as_array())
            .expect("pools array");
        assert_eq!(pools.len(), 1);
        let backends = pools[0]
            .get("backends")
            .and_then(|v| v.as_array())
            .expect("backends");
        assert_eq!(backends.len(), 2);
        let bulkheads = parsed
            .get("bulkheads")
            .and_then(|v| v.as_array())
            .expect("bulkheads");
        assert_eq!(bulkheads.len(), 1);
        let acme_obj = parsed.get("acme").expect("acme metrics object");
        assert_eq!(acme_obj.get_str("leaf_curve"), Some("P-384"));
        assert_eq!(acme_obj.get("profile"), Some(&crate::acme::JsonValue::Null));

        let mut cfg_mtc = ProxyConfig {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            rate_limit_rps: 0,
            acme_profile: Some("mtc".to_owned()),
            ..ProxyConfig::default()
        };
        cfg_mtc.add_route_spec("/=127.0.0.1:9001").expect("route");
        let server_mtc = ProxyServer::bind(cfg_mtc).expect("bind mtc");
        let parsed_mtc = parse_json(&build_admin_metrics_json(&server_mtc.state))
            .expect("valid mtc admin metrics");
        let acme_mtc = parsed_mtc.get("acme").expect("acme mtc metrics");
        assert_eq!(acme_mtc.get_str("leaf_curve"), Some("P-384"));
        assert_eq!(acme_mtc.get_str("profile"), Some("mtc"));
    }
}
