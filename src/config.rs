use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::error::ProxyError;
use crate::lb::{validate_health_header, LbStrategy};
use crate::oblivious_shaper::{
    ShaperSettings, DEFAULT_OBLIVIOUS_COVER_CAP, DEFAULT_OBLIVIOUS_COVER_HEADER,
    DEFAULT_OBLIVIOUS_FRAME_BYTES, DEFAULT_OBLIVIOUS_PAD_HEADER, DEFAULT_OBLIVIOUS_QUEUE_CAP,
    DEFAULT_OBLIVIOUS_SHAPER_HZ, DEFAULT_OBLIVIOUS_SHAPER_PATH,
};
use crate::ratelimit::{parse_cidr, MAX_BURST_TOKENS};
use crate::static_dir::{
    canonicalize_mounts_strict, finalize_mounts, match_mount, parse_static_dir_spec,
    StaticDirMount,
};

/// Hard ceiling for the reusable fixed header/stream buffer (`64 KiB`).
pub const STREAM_BUFFER_BYTES: usize = 65_536;

/// Default maximum HTTP request header size (`16 KiB`).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Default maximum HTTP request body size (`1 MiB`).
pub const DEFAULT_MAX_BODY_BYTES: u64 = 1_048_576;

/// Default absolute Slowloris header-read deadline (`5 s`).
pub const DEFAULT_HEADER_TIMEOUT_MS: u64 = 5_000;

/// Default connection idle timeout during body streaming (`30 s`).
pub const DEFAULT_IDLE_TIMEOUT_MS: u64 = 30_000;

/// Default upstream TTFB / header read timeout (`10 s`).
pub const DEFAULT_UPSTREAM_TIMEOUT_MS: u64 = 10_000;

/// Default upstream TCP connect timeout (`1 s`).
pub const DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS: u64 = 1_000;

/// Default upstream body / SSE streaming idle timeout (`60 s`).
pub const DEFAULT_STREAM_IDLE_TIMEOUT_MS: u64 = 60_000;

/// Default absolute maximum request duration (`60 s`).
pub const DEFAULT_MAX_REQUEST_DURATION_MS: u64 = 60_000;

/// Default HTTP/1.1 client keep-alive idle timeout (`15 s`).
pub const DEFAULT_KEEPALIVE_IDLE_MS: u64 = 15_000;

/// Default maximum requests served per keep-alive client connection.
pub const DEFAULT_KEEPALIVE_MAX_REQUESTS: usize = 100;

/// Default active background upstream health probe interval (`2 s`).
pub const DEFAULT_HEALTH_CHECK_INTERVAL_MS: u64 = 2_000;

/// Default per-IP token-bucket rate (`100 req/s`).
pub const DEFAULT_RATE_LIMIT_RPS: u64 = 100;

/// Default fixed power-of-2 atomic rate-limiter shards (`4096`).
pub const DEFAULT_RATE_LIMIT_SHARDS: usize = 4096;

/// Default maximum concurrent active client connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;

/// Default maximum concurrent active client connections per IP shard.
pub const DEFAULT_MAX_CONNS_PER_IP: u32 = 64;

/// Maximum number of HTTP headers parsed without heap allocation.
pub const MAX_HEADERS_CAP: usize = 64;

/// Default ACME v2 directory URL (override with `--acme-directory` / `acme_directory`).
pub const DEFAULT_ACME_DIRECTORY: &str = "https://acme.example.com/directory";

/// Default certificate renewal threshold in days before expiration.
pub const DEFAULT_ACME_RENEW_DAYS: u32 = 30;

/// Default background ACME renewal check interval (`12 hours`).
pub const DEFAULT_ACME_CHECK_INTERVAL_SECS: u64 = 12 * 3600;

/// Default graceful `SIGTERM`/`SIGINT` connection drain timeout (`10 s`).
pub const DEFAULT_DRAIN_TIMEOUT_MS: u64 = 10_000;

/// Minimum TLS protocol version accepted on the TLS listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMinVersion {
    #[default]
    Tls12,
    Tls13,
}

impl TlsMinVersion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls12 => "1.2",
            Self::Tls13 => "1.3",
        }
    }
}

/// Single prefix-to-upstream routing rule (optionally host-scoped, strip or preserve prefix).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub host: Option<String>,
    pub prefix: String,
    pub upstream: SocketAddr,
    pub upstreams: Vec<(SocketAddr, u32)>,
    pub strip_prefix: bool,
}

/// Bidirectional UDP front-door route mapping a listen socket to one or more weighted backends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpRoute {
    pub listen: SocketAddr,
    pub upstreams: Vec<(SocketAddr, u32)>,
}

/// Static file serving rule mapping an exact request path (optionally host-scoped) to a local file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticRoute {
    pub host: Option<String>,
    pub path: String,
    pub file_path: PathBuf,
}

impl StaticRoute {
    /// Returns true if this static route applies to `host_header`.
    pub fn matches_host(&self, host_header: Option<&str>) -> bool {
        host_matches_header(self.host.as_deref(), host_header)
    }
}

pub(crate) fn host_matches_header(expected: Option<&str>, host_header: Option<&str>) -> bool {
    match (expected, host_header) {
        (None, _) => true,
        (Some(exp), Some(actual)) => exp.eq_ignore_ascii_case(strip_host_port(actual)),
        (Some(_), None) => false,
    }
}

/// Per-host `301 Moved Permanently` redirect rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRedirect {
    pub host: String,
    pub target_base: String,
}

/// Per-path `308 Permanent Redirect` rule (e.g. `/app -> /app/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRedirect {
    pub host: Option<String>,
    pub from: String,
    pub to: String,
}

/// Generic host-optional prefix-scoped rule sorted longest-prefix-first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixRule<T> {
    pub host: Option<String>,
    pub prefix: String,
    pub value: T,
}

/// Zero-allocation result of matching a request target against the route table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteMatch<'a> {
    pub upstream: SocketAddr,
    pub prepend_slash: bool,
    pub tail: &'a str,
}

/// Action returned by CLI parsing.
#[derive(Debug, Clone, PartialEq)]
pub enum CliAction {
    Help,
    Run(Box<ProxyConfig>),
}

/// Per-host isolated token-bucket rate limit rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRateLimit {
    pub host: String,
    pub rps: u64,
    pub burst: u64,
}

/// Complete validated runtime configuration for `zero-proxy`.
#[derive(Clone, PartialEq)]
pub struct ProxyConfig {
    pub listen: SocketAddr,
    pub http_listen: Option<SocketAddr>,
    pub config_path: Option<PathBuf>,
    pub include_dir: Option<PathBuf>,
    #[doc(hidden)]
    pub include_dir_loaded: bool,
    pub routes: Vec<Route>,
    pub udp_routes: Vec<UdpRoute>,
    pub route_max_bodies: Vec<PrefixRule<u64>>,
    pub route_permissions_policies: Vec<PrefixRule<String>>,
    pub route_defer_first_byte: Vec<PrefixRule<bool>>,
    pub route_max_inflight: Vec<PrefixRule<usize>>,
    pub route_require_signed_slabs: Vec<PrefixRule<bool>>,
    pub host_rate_limits: Vec<HostRateLimit>,
    pub static_routes: Vec<StaticRoute>,
    pub static_dirs: Vec<StaticDirMount>,
    pub redirects: Vec<HostRedirect>,
    pub path_redirects: Vec<PathRedirect>,
    pub cert_dir: Option<PathBuf>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_min_version: TlsMinVersion,
    pub tls_require_pqc: bool,
    pub blindbind_seed_file: Option<PathBuf>,
    pub static_csp: Option<String>,
    pub static_cors_prefix: Option<String>,
    pub acme_domains: Vec<String>,
    pub acme_email: Option<String>,
    pub acme_directory: String,
    pub acme_profile: Option<String>,
    pub acme_ca_cert: Option<PathBuf>,
    pub acme_renew_days: u32,
    pub acme_check_interval_secs: u64,
    pub max_header_bytes: usize,
    pub max_body_bytes: u64,
    pub header_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    pub upstream_timeout_ms: u64,
    pub upstream_connect_timeout_ms: u64,
    pub stream_idle_timeout_ms: u64,
    pub max_request_duration_ms: u64,
    pub keepalive_idle_ms: u64,
    pub keepalive_max_requests: usize,
    pub drain_timeout_ms: u64,
    pub admin_listen: Option<SocketAddr>,
    pub trusted_proxies: Vec<String>,
    pub lb_strategy: LbStrategy,
    pub health_check_path: Option<String>,
    pub health_check_header: Option<(String, String)>,
    pub health_check_interval_ms: u64,
    pub rate_limit_rps: u64,
    pub rate_limit_burst: u64,
    pub rate_limit_shards: usize,
    pub max_connections: usize,
    pub max_conns_per_ip: u32,
    pub max_headers: usize,
    pub oblivious_shaper_hz: f64,
    pub oblivious_shaper_frame_bytes: usize,
    pub oblivious_cover_cap: f64,
    pub oblivious_queue_cap: usize,
    pub oblivious_shaper_path: String,
    pub oblivious_pad_header: String,
    pub oblivious_cover_header: String,
    pub oblivious_poisson_jitter: bool,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_health_header = self
            .health_check_header
            .as_ref()
            .map(|(name, _)| (name.as_str(), "<redacted>"));
        f.debug_struct("ProxyConfig")
            .field("listen", &self.listen)
            .field("http_listen", &self.http_listen)
            .field("config_path", &self.config_path)
            .field("include_dir", &self.include_dir)
            .field("routes", &self.routes)
            .field("udp_routes", &self.udp_routes)
            .field("host_rate_limits", &self.host_rate_limits)
            .field("static_routes", &self.static_routes)
            .field("static_dirs", &self.static_dirs)
            .field("redirects", &self.redirects)
            .field("path_redirects", &self.path_redirects)
            .field("admin_listen", &self.admin_listen)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("tls_require_pqc", &self.tls_require_pqc)
            .field("acme_profile", &self.acme_profile)
            .field("lb_strategy", &self.lb_strategy)
            .field("health_check_path", &self.health_check_path)
            .field("health_check_header", &redacted_health_header)
            .field("health_check_interval_ms", &self.health_check_interval_ms)
            .field("rate_limit_rps", &self.rate_limit_rps)
            .field("rate_limit_burst", &self.rate_limit_burst)
            .field("rate_limit_shards", &self.rate_limit_shards)
            .field("oblivious_shaper_hz", &self.oblivious_shaper_hz)
            .field(
                "oblivious_shaper_frame_bytes",
                &self.oblivious_shaper_frame_bytes,
            )
            .field("oblivious_cover_cap", &self.oblivious_cover_cap)
            .field("oblivious_queue_cap", &self.oblivious_queue_cap)
            .field("oblivious_shaper_path", &self.oblivious_shaper_path)
            .field("oblivious_pad_header", &self.oblivious_pad_header)
            .field("oblivious_cover_header", &self.oblivious_cover_header)
            .field("oblivious_poisson_jitter", &self.oblivious_poisson_jitter)
            .finish_non_exhaustive()
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            http_listen: None,
            config_path: None,
            include_dir: None,
            include_dir_loaded: false,
            routes: Vec::new(),
            udp_routes: Vec::new(),
            route_max_bodies: Vec::new(),
            route_permissions_policies: Vec::new(),
            route_defer_first_byte: Vec::new(),
            route_max_inflight: Vec::new(),
            route_require_signed_slabs: Vec::new(),
            host_rate_limits: Vec::new(),
            static_routes: Vec::new(),
            static_dirs: Vec::new(),
            redirects: Vec::new(),
            path_redirects: Vec::new(),
            cert_dir: None,
            tls_cert: None,
            tls_key: None,
            tls_min_version: TlsMinVersion::Tls12,
            tls_require_pqc: false,
            blindbind_seed_file: None,
            static_csp: None,
            static_cors_prefix: None,
            acme_domains: Vec::new(),
            acme_email: None,
            acme_directory: DEFAULT_ACME_DIRECTORY.to_owned(),
            acme_profile: None,
            acme_ca_cert: None,
            acme_renew_days: DEFAULT_ACME_RENEW_DAYS,
            acme_check_interval_secs: DEFAULT_ACME_CHECK_INTERVAL_SECS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            header_timeout_ms: DEFAULT_HEADER_TIMEOUT_MS,
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
            upstream_timeout_ms: DEFAULT_UPSTREAM_TIMEOUT_MS,
            upstream_connect_timeout_ms: DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS,
            stream_idle_timeout_ms: DEFAULT_STREAM_IDLE_TIMEOUT_MS,
            max_request_duration_ms: DEFAULT_MAX_REQUEST_DURATION_MS,
            keepalive_idle_ms: DEFAULT_KEEPALIVE_IDLE_MS,
            keepalive_max_requests: DEFAULT_KEEPALIVE_MAX_REQUESTS,
            drain_timeout_ms: DEFAULT_DRAIN_TIMEOUT_MS,
            admin_listen: None,
            trusted_proxies: Vec::new(),
            lb_strategy: LbStrategy::P2cEwma,
            health_check_path: None,
            health_check_header: None,
            health_check_interval_ms: DEFAULT_HEALTH_CHECK_INTERVAL_MS,
            rate_limit_rps: DEFAULT_RATE_LIMIT_RPS,
            rate_limit_burst: DEFAULT_RATE_LIMIT_RPS,
            rate_limit_shards: DEFAULT_RATE_LIMIT_SHARDS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_conns_per_ip: DEFAULT_MAX_CONNS_PER_IP,
            max_headers: MAX_HEADERS_CAP,
            oblivious_shaper_hz: DEFAULT_OBLIVIOUS_SHAPER_HZ,
            oblivious_shaper_frame_bytes: DEFAULT_OBLIVIOUS_FRAME_BYTES,
            oblivious_cover_cap: DEFAULT_OBLIVIOUS_COVER_CAP,
            oblivious_queue_cap: DEFAULT_OBLIVIOUS_QUEUE_CAP,
            oblivious_shaper_path: DEFAULT_OBLIVIOUS_SHAPER_PATH.to_owned(),
            oblivious_pad_header: DEFAULT_OBLIVIOUS_PAD_HEADER.to_owned(),
            oblivious_cover_header: DEFAULT_OBLIVIOUS_COVER_HEADER.to_owned(),
            oblivious_poisson_jitter: true,
        }
    }
}

impl ProxyConfig {
    /// Returns true if TLS termination is enabled on the main listener.
    pub fn tls_enabled(&self) -> bool {
        self.cert_dir.is_some()
            || self.tls_cert.is_some()
            || self.tls_key.is_some()
            || !self.acme_domains.is_empty()
    }

    /// Parses CLI arguments (excluding argv[0]), loading `--config` first if provided,
    /// then applying CLI flag overrides and validating all invariants fail-closed.
    pub fn from_args<I, S>(args: I) -> Result<CliAction, ProxyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let raw: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();

        for arg in &raw {
            if arg == "-h" || arg == "--help" {
                return Ok(CliAction::Help);
            }
        }

        let mut cfg = Self::default();
        let mut burst_explicit = false;

        // First pass: load --config file(s) so subsequent CLI flags always override file values.
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == "--config" {
                let path = raw
                    .get(i + 1)
                    .ok_or(ProxyError::Config("missing value for --config"))?;
                let pb = PathBuf::from(path);
                cfg.load_config_file(&pb, &mut burst_explicit)?;
                cfg.config_path = Some(pb);
                i += 2;
            } else {
                i += 1;
            }
        }

        // Second pass: apply CLI flags.
        let mut j = 0;
        while j < raw.len() {
            let flag = raw[j].as_str();
            if flag == "--config" {
                j += 2;
                continue;
            }
            if flag == "--tls-require-pqc" {
                if let Some(next) = raw.get(j + 1) {
                    if !next.starts_with('-') {
                        cfg.tls_require_pqc =
                            parse_bool_strict(next, "invalid --tls-require-pqc")?;
                        j += 2;
                        continue;
                    }
                }
                cfg.tls_require_pqc = true;
                j += 1;
                continue;
            }
            let val = raw
                .get(j + 1)
                .ok_or(ProxyError::Config("missing value for CLI flag"))?;
            match flag {
                "--listen" => cfg.listen = parse_socket_addr(val)?,
                "--http-listen" => cfg.http_listen = Some(parse_socket_addr(val)?),
                "--include-dir" => cfg.set_include_dir(val)?,
                "--route" | "--upstream" => cfg.add_route_spec(val)?,
                "--udp-route" => cfg.add_udp_route_spec(val)?,
                "--route-preserve" => cfg.add_route_preserve_spec(val)?,
                "--route-max-body" => cfg.add_route_max_body_spec(val)?,
                "--route-permissions-policy" => cfg.add_route_permissions_policy_spec(val)?,
                "--route-defer-first-byte" => cfg.add_route_defer_first_byte_spec(val)?,
                "--route-max-inflight" => cfg.add_route_max_inflight_spec(val)?,
                "--route-require-signed-slab" => cfg.add_route_require_signed_slab_spec(val)?,
                "--static" => cfg.add_static_spec(val)?,
                "--static-dir" => cfg.add_static_dir_spec(val)?,
                "--redirect" => cfg.add_redirect_spec(val)?,
                "--path-redirect" => cfg.add_path_redirect_spec(val)?,
                "--cert-dir" => cfg.cert_dir = Some(PathBuf::from(val)),
                "--tls-cert" => cfg.tls_cert = Some(PathBuf::from(val)),
                "--tls-key" => cfg.tls_key = Some(PathBuf::from(val)),
                "--tls-min-version" => cfg.tls_min_version = parse_tls_min_version(val)?,
                "--blindbind-seed-file" => cfg.blindbind_seed_file = Some(PathBuf::from(val)),
                "--static-csp" => cfg.static_csp = Some(validate_header_value(val)?),
                "--static-cors-prefix" => cfg.static_cors_prefix = Some(normalize_prefix(val)?),
                "--acme-domain" => cfg.add_acme_domain(val)?,
                "--acme-email" => cfg.acme_email = Some(val.to_owned()),
                "--acme-directory" => cfg.acme_directory = validate_http_url(val)?,
                "--acme-profile" => cfg.acme_profile = Some(validate_acme_profile(val)?),
                "--acme-ca-cert" => cfg.acme_ca_cert = Some(PathBuf::from(val)),
                "--acme-renew-days" => {
                    cfg.acme_renew_days = parse_u32(val, "invalid --acme-renew-days")?;
                }
                "--acme-check-interval-secs" => {
                    cfg.acme_check_interval_secs =
                        parse_u64(val, "invalid --acme-check-interval-secs")?;
                }
                "--max-body" => cfg.max_body_bytes = parse_u64(val, "invalid --max-body")?,
                "--max-header-bytes" => {
                    cfg.max_header_bytes = parse_usize(val, "invalid --max-header-bytes")?;
                }
                "--header-timeout-ms" => {
                    cfg.header_timeout_ms = parse_u64(val, "invalid --header-timeout-ms")?;
                }
                "--idle-timeout-ms" => {
                    cfg.idle_timeout_ms = parse_u64(val, "invalid --idle-timeout-ms")?;
                }
                "--upstream-timeout-ms" => {
                    cfg.upstream_timeout_ms = parse_u64(val, "invalid --upstream-timeout-ms")?;
                }
                "--upstream-connect-timeout-ms" => {
                    cfg.upstream_connect_timeout_ms =
                        parse_u64(val, "invalid --upstream-connect-timeout-ms")?;
                }
                "--stream-idle-timeout-ms" => {
                    cfg.stream_idle_timeout_ms =
                        parse_u64(val, "invalid --stream-idle-timeout-ms")?;
                }
                "--max-request-duration-ms" => {
                    cfg.max_request_duration_ms =
                        parse_u64(val, "invalid --max-request-duration-ms")?;
                }
                "--keepalive-idle-ms" => {
                    cfg.keepalive_idle_ms = parse_u64(val, "invalid --keepalive-idle-ms")?;
                }
                "--keepalive-max-requests" => {
                    cfg.keepalive_max_requests =
                        parse_usize(val, "invalid --keepalive-max-requests")?;
                }
                "--drain-timeout-ms" => {
                    cfg.drain_timeout_ms = parse_u64(val, "invalid --drain-timeout-ms")?;
                }
                "--admin-listen" => {
                    cfg.admin_listen = Some(parse_socket_addr(val)?);
                }
                "--trusted-proxy" | "--trusted-proxies" => {
                    cfg.add_trusted_proxies(val)?;
                }
                "--lb-strategy" => {
                    cfg.lb_strategy = parse_lb_strategy(val)?;
                }
                "--health-check-path" => {
                    cfg.health_check_path = Some(normalize_health_check_path(val)?);
                }
                "--health-check-header" => {
                    cfg.set_health_check_header(val)?;
                }
                "--health-check-interval-ms" => {
                    cfg.health_check_interval_ms =
                        parse_u64(val, "invalid --health-check-interval-ms")?;
                }
                "--host-rps" => {
                    cfg.add_host_rps_spec(val)?;
                }
                "--rps" => {
                    cfg.rate_limit_rps = parse_u64(val, "invalid --rps")?;
                    if !burst_explicit {
                        cfg.rate_limit_burst = cfg.rate_limit_rps;
                    }
                }
                "--burst" => {
                    cfg.rate_limit_burst = parse_u64(val, "invalid --burst")?;
                    burst_explicit = true;
                }
                "--shards" => cfg.rate_limit_shards = parse_usize(val, "invalid --shards")?,
                "--max-connections" => {
                    cfg.max_connections = parse_usize(val, "invalid --max-connections")?;
                }
                "--max-conns-per-ip" => {
                    cfg.max_conns_per_ip = parse_u32(val, "invalid --max-conns-per-ip")?;
                }
                "--max-headers" => {
                    cfg.max_headers = parse_usize(val, "invalid --max-headers")?;
                }
                "--oblivious-shaper-hz" => {
                    cfg.oblivious_shaper_hz = parse_f64(val, "invalid --oblivious-shaper-hz")?;
                }
                "--oblivious-shaper-frame-bytes" => {
                    cfg.oblivious_shaper_frame_bytes =
                        parse_usize(val, "invalid --oblivious-shaper-frame-bytes")?;
                }
                "--oblivious-cover-cap" => {
                    cfg.oblivious_cover_cap = parse_f64(val, "invalid --oblivious-cover-cap")?;
                }
                "--oblivious-queue-cap" => {
                    cfg.oblivious_queue_cap = parse_usize(val, "invalid --oblivious-queue-cap")?;
                }
                "--oblivious-shaper-path" => {
                    cfg.oblivious_shaper_path = val.trim().to_owned();
                }
                "--oblivious-pad-header" => {
                    cfg.oblivious_pad_header = val.trim().to_owned();
                }
                "--oblivious-cover-header" => {
                    cfg.oblivious_cover_header = val.trim().to_owned();
                }
                "--oblivious-poisson-jitter" => {
                    cfg.oblivious_poisson_jitter =
                        parse_bool_strict(val, "invalid --oblivious-poisson-jitter")?;
                }
                _ => return Err(ProxyError::Config("unknown CLI flag")),
            }
            j += 2;
        }

        cfg.finalize_with_burst_flag(burst_explicit)?;
        Ok(CliAction::Run(Box::new(cfg)))
    }

    /// Reloads configuration from `self.config_path`, keeping live listening addresses intact.
    pub fn reload_from_file(&self) -> Result<Self, ProxyError> {
        let Some(path) = self.config_path.as_ref() else {
            return Ok(self.clone());
        };
        let mut next = Self::default();
        let mut burst_explicit = false;
        next.load_config_file(path, &mut burst_explicit)?;
        next.listen = self.listen;
        next.http_listen = self.http_listen;
        next.admin_listen = self.admin_listen;
        next.config_path = Some(path.clone());
        if next.include_dir.is_none() {
            next.include_dir = self.include_dir.clone();
        }
        if next.cert_dir.is_none() {
            next.cert_dir = self.cert_dir.clone();
        }
        if next.tls_cert.is_none() && next.tls_key.is_none() {
            next.tls_cert = self.tls_cert.clone();
            next.tls_key = self.tls_key.clone();
        }
        if next.blindbind_seed_file.is_none() {
            next.blindbind_seed_file = self.blindbind_seed_file.clone();
        }
        next.finalize_with_burst_flag(burst_explicit)?;
        Ok(next)
    }

    /// Parses a `key=value` (plus `static <path>=<file>` / `redirect <host> -> <url>`)
    /// configuration string into `self`.
    pub fn apply_config_str(
        &mut self,
        contents: &str,
        burst_explicit: &mut bool,
    ) -> Result<(), ProxyError> {
        self.apply_config_str_with_include(contents, burst_explicit, true)
    }

    fn apply_config_str_with_include(
        &mut self,
        contents: &str,
        burst_explicit: &mut bool,
        allow_include_dir: bool,
    ) -> Result<(), ProxyError> {
        for raw_line in contents.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "include_dir") {
                if !allow_include_dir {
                    return Err(ProxyError::Config(
                        "nested include_dir is forbidden in included config files",
                    ));
                }
                self.set_include_dir(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "host_rps") {
                self.add_host_rps_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "static_dir") {
                self.add_static_dir_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "static") {
                self.add_static_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "redirect") {
                self.add_redirect_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "path_redirect") {
                self.add_path_redirect_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "route_preserve") {
                self.add_route_preserve_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "route_max_body") {
                self.add_route_max_body_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "route_permissions_policy") {
                self.add_route_permissions_policy_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "route_defer_first_byte") {
                self.add_route_defer_first_byte_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "route_max_inflight") {
                self.add_route_max_inflight_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "route_require_signed_slab") {
                self.add_route_require_signed_slab_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "route") {
                self.add_route_spec(rest)?;
                continue;
            }
            if let Some(rest) = strip_directive_prefix(line, "udp_route") {
                self.add_udp_route_spec(rest)?;
                continue;
            }
            let (key, val) = line
                .split_once('=')
                .ok_or(ProxyError::Config("config line must be key=value"))?;
            let key = key.trim();
            let val = val.trim();
            if val.is_empty() {
                return Err(ProxyError::Config("config value cannot be empty"));
            }
            match key {
                "listen" => self.listen = parse_socket_addr(val)?,
                "http_listen" => self.http_listen = Some(parse_socket_addr(val)?),
                "include_dir" => {
                    if !allow_include_dir {
                        return Err(ProxyError::Config(
                            "nested include_dir is forbidden in included config files",
                        ));
                    }
                    self.set_include_dir(val)?;
                }
                "route" | "upstream" => self.add_route_spec(val)?,
                "udp_route" => self.add_udp_route_spec(val)?,
                "route_preserve" => self.add_route_preserve_spec(val)?,
                "route_max_body" => self.add_route_max_body_spec(val)?,
                "route_permissions_policy" => self.add_route_permissions_policy_spec(val)?,
                "route_defer_first_byte" => self.add_route_defer_first_byte_spec(val)?,
                "route_max_inflight" => self.add_route_max_inflight_spec(val)?,
                "route_require_signed_slab" => self.add_route_require_signed_slab_spec(val)?,
                "static" => self.add_static_spec(val)?,
                "redirect" => self.add_redirect_spec(val)?,
                "path_redirect" => self.add_path_redirect_spec(val)?,
                "cert_dir" => self.cert_dir = Some(PathBuf::from(val)),
                "tls_cert" => self.tls_cert = Some(PathBuf::from(val)),
                "tls_key" => self.tls_key = Some(PathBuf::from(val)),
                "tls_min_version" => self.tls_min_version = parse_tls_min_version(val)?,
                "tls_require_pqc" => {
                    self.tls_require_pqc = parse_bool_strict(val, "invalid tls_require_pqc")?;
                }
                "blindbind_seed_file" => self.blindbind_seed_file = Some(PathBuf::from(val)),
                "static_csp" => self.static_csp = Some(validate_header_value(val)?),
                "static_cors_prefix" => self.static_cors_prefix = Some(normalize_prefix(val)?),
                "acme_domain" => self.add_acme_domain(val)?,
                "acme_email" => self.acme_email = Some(val.to_owned()),
                "acme_directory" => self.acme_directory = validate_http_url(val)?,
                "acme_profile" => self.acme_profile = Some(validate_acme_profile(val)?),
                "acme_ca_cert" => self.acme_ca_cert = Some(PathBuf::from(val)),
                "acme_renew_days" => {
                    self.acme_renew_days = parse_u32(val, "invalid acme_renew_days")?;
                }
                "acme_check_interval_secs" => {
                    self.acme_check_interval_secs =
                        parse_u64(val, "invalid acme_check_interval_secs")?;
                }
                "max_body" => self.max_body_bytes = parse_u64(val, "invalid max_body")?,
                "max_header_bytes" => {
                    self.max_header_bytes = parse_usize(val, "invalid max_header_bytes")?;
                }
                "header_timeout_ms" => {
                    self.header_timeout_ms = parse_u64(val, "invalid header_timeout_ms")?;
                }
                "idle_timeout_ms" => {
                    self.idle_timeout_ms = parse_u64(val, "invalid idle_timeout_ms")?;
                }
                "upstream_timeout_ms" => {
                    self.upstream_timeout_ms = parse_u64(val, "invalid upstream_timeout_ms")?;
                }
                "upstream_connect_timeout_ms" => {
                    self.upstream_connect_timeout_ms =
                        parse_u64(val, "invalid upstream_connect_timeout_ms")?;
                }
                "stream_idle_timeout_ms" => {
                    self.stream_idle_timeout_ms =
                        parse_u64(val, "invalid stream_idle_timeout_ms")?;
                }
                "max_request_duration_ms" => {
                    self.max_request_duration_ms =
                        parse_u64(val, "invalid max_request_duration_ms")?;
                }
                "keepalive_idle_ms" => {
                    self.keepalive_idle_ms = parse_u64(val, "invalid keepalive_idle_ms")?;
                }
                "keepalive_max_requests" => {
                    self.keepalive_max_requests =
                        parse_usize(val, "invalid keepalive_max_requests")?;
                }
                "drain_timeout_ms" => {
                    self.drain_timeout_ms = parse_u64(val, "invalid drain_timeout_ms")?;
                }
                "admin_listen" => {
                    self.admin_listen = Some(parse_socket_addr(val)?);
                }
                "trusted_proxy" | "trusted_proxies" => {
                    self.add_trusted_proxies(val)?;
                }
                "lb_strategy" => {
                    self.lb_strategy = parse_lb_strategy(val)?;
                }
                "health_check_path" => {
                    self.health_check_path = Some(normalize_health_check_path(val)?);
                }
                "health_check_header" => {
                    self.set_health_check_header(val)?;
                }
                "health_check_interval_ms" => {
                    self.health_check_interval_ms =
                        parse_u64(val, "invalid health_check_interval_ms")?;
                }
                "host_rps" => {
                    self.add_host_rps_spec(val)?;
                }
                "rps" => {
                    self.rate_limit_rps = parse_u64(val, "invalid rps")?;
                    if !*burst_explicit {
                        self.rate_limit_burst = self.rate_limit_rps;
                    }
                }
                "burst" => {
                    self.rate_limit_burst = parse_u64(val, "invalid burst")?;
                    *burst_explicit = true;
                }
                "shards" => self.rate_limit_shards = parse_usize(val, "invalid shards")?,
                "max_connections" => {
                    self.max_connections = parse_usize(val, "invalid max_connections")?;
                }
                "max_conns_per_ip" => {
                    self.max_conns_per_ip = parse_u32(val, "invalid max_conns_per_ip")?;
                }
                "max_headers" => self.max_headers = parse_usize(val, "invalid max_headers")?,
                "oblivious_shaper_hz" => {
                    self.oblivious_shaper_hz = parse_f64(val, "invalid oblivious_shaper_hz")?;
                }
                "oblivious_shaper_frame_bytes" => {
                    self.oblivious_shaper_frame_bytes =
                        parse_usize(val, "invalid oblivious_shaper_frame_bytes")?;
                }
                "oblivious_cover_cap" => {
                    self.oblivious_cover_cap = parse_f64(val, "invalid oblivious_cover_cap")?;
                }
                "oblivious_queue_cap" => {
                    self.oblivious_queue_cap = parse_usize(val, "invalid oblivious_queue_cap")?;
                }
                "oblivious_shaper_path" => {
                    self.oblivious_shaper_path = val.trim().to_owned();
                }
                "oblivious_pad_header" => {
                    self.oblivious_pad_header = val.trim().to_owned();
                }
                "oblivious_cover_header" => {
                    self.oblivious_cover_header = val.trim().to_owned();
                }
                "oblivious_poisson_jitter" => {
                    self.oblivious_poisson_jitter =
                        parse_bool_strict(val, "invalid oblivious_poisson_jitter")?;
                }
                _ => return Err(ProxyError::Config("unknown config key")),
            }
        }
        Ok(())
    }

    fn load_config_file(
        &mut self,
        path: &Path,
        burst_explicit: &mut bool,
    ) -> Result<(), ProxyError> {
        let contents =
            fs::read_to_string(path).map_err(|_| ProxyError::Config("failed to read config file"))?;
        self.apply_config_str(&contents, burst_explicit)
    }

    /// Parses and adds a single strip-prefix route specification `[host] <prefix>=<ip:port>`.
    pub fn add_route_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        self.add_route_with_mode(spec, true)
    }

    /// Parses and adds a bidirectional UDP load-balanced route `<listen_addr> -> <backend1>[,<backend2>...]`.
    pub fn add_udp_route_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let (raw_listen, raw_backends) = spec.split_once("->").ok_or(ProxyError::Config(
            "udp_route must be <listen_addr> -> <backend1>[,<backend2>...]",
        ))?;
        let listen = parse_socket_addr(raw_listen.trim())?;
        let upstreams = parse_upstream_pool(raw_backends.trim())?;
        if upstreams.iter().any(|(addr, _)| *addr == listen) {
            return Err(ProxyError::Config(
                "udp_route backend cannot equal listen address",
            ));
        }
        if self.udp_routes.iter().any(|r| r.listen == listen) {
            return Err(ProxyError::Config("duplicate udp_route listen address"));
        }
        self.udp_routes.push(UdpRoute { listen, upstreams });
        Ok(())
    }

    /// Parses and adds a preserve-prefix route specification `[host] <prefix>=<ip:port>`.
    pub fn add_route_preserve_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        self.add_route_with_mode(spec, false)
    }

    fn add_route_with_mode(&mut self, spec: &str, strip_prefix: bool) -> Result<(), ProxyError> {
        let (raw_lhs, raw_addr) = spec
            .split_once('=')
            .ok_or(ProxyError::Config("route must be [host] <prefix>=<ip:port>"))?;
        let (host, raw_prefix) = split_optional_host_and_path(raw_lhs.trim())?;
        let prefix = normalize_prefix(raw_prefix)?;
        let upstreams = parse_upstream_pool(raw_addr.trim())?;
        let upstream = upstreams[0].0;
        if self
            .routes
            .iter()
            .any(|r| r.host == host && r.prefix == prefix)
        {
            return Err(ProxyError::Config("duplicate route prefix"));
        }
        self.routes.push(Route {
            host,
            prefix,
            upstream,
            upstreams,
            strip_prefix,
        });
        Ok(())
    }

    /// Parses and adds a per-route `max_body` override (`[host] <prefix>=<bytes>`).
    pub fn add_route_max_body_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let (raw_lhs, raw_bytes) = spec
            .split_once('=')
            .ok_or(ProxyError::Config("route_max_body must be [host] <prefix>=<bytes>"))?;
        let (host, raw_prefix) = split_optional_host_and_path(raw_lhs.trim())?;
        let prefix = normalize_prefix(raw_prefix)?;
        let bytes = parse_u64(raw_bytes.trim(), "invalid route_max_body")?;
        push_prefix_rule(
            &mut self.route_max_bodies,
            host,
            prefix,
            bytes,
            "duplicate route_max_body prefix",
        )
    }

    /// Parses and adds a per-route `Permissions-Policy` override (`[host] <prefix>=<policy>`).
    pub fn add_route_permissions_policy_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let (raw_lhs, raw_policy) = spec.split_once('=').ok_or(ProxyError::Config(
            "route_permissions_policy must be [host] <prefix>=<policy>",
        ))?;
        let (host, raw_prefix) = split_optional_host_and_path(raw_lhs.trim())?;
        let prefix = normalize_prefix(raw_prefix)?;
        let policy = validate_header_value(raw_policy)?;
        push_prefix_rule(
            &mut self.route_permissions_policies,
            host,
            prefix,
            policy,
            "duplicate route_permissions_policy prefix",
        )
    }

    /// Parses and adds a per-route `defer_first_byte` override (`[host] <prefix>=<true|false>`).
    pub fn add_route_defer_first_byte_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let (raw_lhs, raw_val) = spec.split_once('=').ok_or(ProxyError::Config(
            "route_defer_first_byte must be [host] <prefix>=<true|false>",
        ))?;
        let (host, raw_prefix) = split_optional_host_and_path(raw_lhs.trim())?;
        let prefix = normalize_prefix(raw_prefix)?;
        let enabled = parse_bool_strict(raw_val, "invalid route_defer_first_byte")?;
        push_prefix_rule(
            &mut self.route_defer_first_byte,
            host,
            prefix,
            enabled,
            "duplicate route_defer_first_byte prefix",
        )
    }

    /// Parses and adds a per-route max inflight bulkhead cap (`[host] <prefix>=<n>`).
    pub fn add_route_max_inflight_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let (raw_lhs, raw_val) = spec.split_once('=').ok_or(ProxyError::Config(
            "route_max_inflight must be [host] <prefix>=<n>",
        ))?;
        let (host, raw_prefix) = split_optional_host_and_path(raw_lhs.trim())?;
        let prefix = normalize_prefix(raw_prefix)?;
        let cap = parse_usize(raw_val.trim(), "invalid route_max_inflight")?;
        push_prefix_rule(
            &mut self.route_max_inflight,
            host,
            prefix,
            cap,
            "duplicate route_max_inflight prefix",
        )
    }

    /// Parses and adds a per-route signed-slab guard (`[host] <prefix>` or `[host] <prefix>=<true|false>`).
    pub fn add_route_require_signed_slab_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let (raw_lhs, enabled) = match spec.split_once('=') {
            Some((lhs, raw_val)) => (
                lhs.trim(),
                parse_bool_strict(raw_val, "invalid route_require_signed_slab")?,
            ),
            None => (spec.trim(), true),
        };
        let (host, raw_prefix) = split_optional_host_and_path(raw_lhs)?;
        let prefix = normalize_prefix(raw_prefix)?;
        push_prefix_rule(
            &mut self.route_require_signed_slabs,
            host,
            prefix,
            enabled,
            "duplicate route_require_signed_slab prefix",
        )
    }

    /// Parses and adds comma-separated trusted proxy CIDR/IP entries.
    pub fn add_trusted_proxies(&mut self, raw: &str) -> Result<(), ProxyError> {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return Err(ProxyError::Config("empty trusted_proxies entry"));
            }
            let _ = parse_cidr(trimmed)?;
            if !self.trusted_proxies.iter().any(|p| p == trimmed) {
                self.trusted_proxies.push(trimmed.to_owned());
            }
        }
        Ok(())
    }

    /// Parses and adds a static file route of the form `[host] <path>=<file_path>`.
    pub fn add_static_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let (raw_lhs, raw_file) = spec
            .split_once('=')
            .ok_or(ProxyError::Config("static route must be [host] <path>=<file>"))?;
        let (host, raw_path) = split_optional_host_and_path(raw_lhs.trim())?;
        let path = normalize_static_path(raw_path)?;
        let file = raw_file.trim();
        if file.is_empty() || file.bytes().any(|b| b == 0) {
            return Err(ProxyError::Config("invalid static file path"));
        }
        if self
            .static_routes
            .iter()
            .any(|r| r.host == host && r.path == path)
        {
            return Err(ProxyError::Config("duplicate static route path"));
        }
        self.static_routes.push(StaticRoute {
            host,
            path,
            file_path: PathBuf::from(file),
        });
        Ok(())
    }

    /// Parses and adds a directory-backed static mount `[host] <url_prefix>=<fs_dir>`.
    pub fn add_static_dir_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let mount = parse_static_dir_spec(spec)?;
        if self
            .static_dirs
            .iter()
            .any(|m| m.host == mount.host && m.url_prefix == mount.url_prefix)
        {
            return Err(ProxyError::Config("duplicate static_dir prefix"));
        }
        self.static_dirs.push(mount);
        Ok(())
    }

    /// Parses and adds a per-host `301` redirect (`<host> -> <target_base>` or `<host>=<target_base>`).
    pub fn add_redirect_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let (raw_host, raw_target) = if let Some(pair) = spec.split_once("->") {
            pair
        } else if let Some(pair) = spec.split_once('=') {
            pair
        } else {
            return Err(ProxyError::Config(
                "redirect must be <host> -> <https://target>",
            ));
        };
        let host = normalize_hostname(raw_host.trim())?;
        let target_base = validate_http_url(raw_target.trim())?
            .trim_end_matches('/')
            .to_owned();
        if self.redirects.iter().any(|r| r.host == host) {
            return Err(ProxyError::Config("duplicate redirect host"));
        }
        self.redirects.push(HostRedirect { host, target_base });
        Ok(())
    }

    /// Parses and adds a per-path `308 Permanent Redirect` (`[host] <from> -> <to>`).
    pub fn add_path_redirect_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let (raw_lhs, raw_to) = if let Some(pair) = spec.split_once("->") {
            pair
        } else if let Some(pair) = spec.split_once('=') {
            pair
        } else {
            return Err(ProxyError::Config(
                "path_redirect must be [host] <from> -> <to>",
            ));
        };
        let (host, raw_from) = split_optional_host_and_path(raw_lhs.trim())?;
        let from = normalize_static_path(raw_from)?;
        let to = normalize_redirect_location(raw_to.trim())?;
        if self
            .path_redirects
            .iter()
            .any(|r| r.host == host && r.from == from)
        {
            return Err(ProxyError::Config("duplicate path_redirect source"));
        }
        self.path_redirects.push(PathRedirect { host, from, to });
        Ok(())
    }

    /// Adds a domain to the ACME auto-issuance list.
    pub fn add_acme_domain(&mut self, raw: &str) -> Result<(), ProxyError> {
        for part in raw.split(',') {
            let domain = normalize_hostname(part.trim())?;
            if !self.acme_domains.iter().any(|d| d == &domain) {
                self.acme_domains.push(domain);
            }
        }
        Ok(())
    }

    /// Sets the directory from which `*.conf` tenant configs are loaded during `finalize()`.
    pub fn set_include_dir(&mut self, raw: &str) -> Result<(), ProxyError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0) {
            return Err(ProxyError::Config("invalid include_dir path"));
        }
        self.include_dir = Some(PathBuf::from(trimmed));
        self.include_dir_loaded = false;
        Ok(())
    }

    /// Parses and adds a per-host isolated rate limit `<host>=<rps>[:<burst>]`.
    pub fn add_host_rps_spec(&mut self, spec: &str) -> Result<(), ProxyError> {
        let (raw_host, raw_limit) = spec
            .split_once('=')
            .ok_or(ProxyError::Config("host_rps must be <host>=<rps>[:<burst>]"))?;
        let host = normalize_hostname(raw_host.trim())?;
        let limit_str = raw_limit.trim();
        let (rps, burst) = if let Some((raw_rps, raw_burst)) = limit_str.split_once(':') {
            let rps = parse_u64(raw_rps.trim(), "invalid host_rps rps")?;
            let burst = parse_u64(raw_burst.trim(), "invalid host_rps burst")?;
            (rps, burst)
        } else {
            let rps = parse_u64(limit_str, "invalid host_rps rps")?;
            (rps, rps)
        };
        if rps == 0 {
            return Err(ProxyError::Config("host_rps rate must be > 0"));
        }
        if burst == 0 || burst > MAX_BURST_TOKENS {
            return Err(ProxyError::Config(
                "host_rps burst must be in 1..=67108",
            ));
        }
        if self.host_rate_limits.iter().any(|h| h.host == host) {
            return Err(ProxyError::Config("duplicate host_rps host"));
        }
        self.host_rate_limits.push(HostRateLimit { host, rps, burst });
        Ok(())
    }

    /// Parses and validates an authenticated active health-probe header `<Name>: <Value>`.
    pub fn set_health_check_header(&mut self, raw: &str) -> Result<(), ProxyError> {
        let (raw_name, raw_val) = raw
            .split_once(':')
            .ok_or(ProxyError::Config("health_check_header must be <Name>: <Value>"))?;
        let clean = validate_health_header(raw_name.trim_matches(' '), raw_val)
            .map_err(ProxyError::Config)?;
        self.health_check_header = Some(clean);
        Ok(())
    }

    fn load_include_dir(
        &mut self,
        dir: &Path,
        burst_explicit: &mut bool,
    ) -> Result<(), ProxyError> {
        let dir_meta = fs::symlink_metadata(dir)
            .map_err(|_| ProxyError::Config("failed to inspect include_dir"))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(ProxyError::Config(
                "include_dir must be a real directory (not a symlink)",
            ));
        }
        let read_dir =
            fs::read_dir(dir).map_err(|_| ProxyError::Config("failed to read include_dir"))?;
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in read_dir {
            let entry =
                entry_res.map_err(|_| ProxyError::Config("unreadable entry in include_dir"))?;
            let file_name = entry.file_name();
            let name_str = file_name
                .to_str()
                .ok_or(ProxyError::Config("non-utf8 filename in include_dir"))?;
            if name_str.starts_with('.') {
                continue;
            }
            let entry_path = entry.path();
            let meta = fs::symlink_metadata(&entry_path)
                .map_err(|_| ProxyError::Config("failed to stat entry in include_dir"))?;
            if meta.file_type().is_symlink() {
                return Err(ProxyError::Config("symlinks are forbidden in include_dir"));
            }
            if !name_str.ends_with(".conf") {
                continue;
            }
            if !meta.file_type().is_file() {
                return Err(ProxyError::Config(
                    "include_dir .conf entry must be a regular file",
                ));
            }
            files.push((name_str.to_owned(), entry_path));
        }
        files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        for (_, path) in files {
            let contents = fs::read_to_string(&path)
                .map_err(|_| ProxyError::Config("failed to read included config file"))?;
            self.apply_config_str_with_include(&contents, burst_explicit, false)?;
        }
        Ok(())
    }

    /// Sorts routes by longest-prefix-first and validates all configuration bounds fail-closed.
    pub fn finalize(&mut self) -> Result<(), ProxyError> {
        self.finalize_with_burst_flag(false)
    }

    fn finalize_with_burst_flag(&mut self, mut burst_explicit: bool) -> Result<(), ProxyError> {
        if !self.include_dir_loaded {
            if let Some(dir) = self.include_dir.clone() {
                self.load_include_dir(&dir, &mut burst_explicit)?;
            }
            self.include_dir_loaded = true;
        }
        if self.routes.is_empty()
            && self.udp_routes.is_empty()
            && self.static_routes.is_empty()
            && self.static_dirs.is_empty()
            && self.redirects.is_empty()
            && self.path_redirects.is_empty()
        {
            return Err(ProxyError::Config(
                "at least one route, udp_route, static file, static_dir, or redirect must be configured",
            ));
        }
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            return Err(ProxyError::Config(
                "tls_cert and tls_key must both be set together",
            ));
        }
        if !self.acme_domains.is_empty() && self.cert_dir.is_none() {
            return Err(ProxyError::Config(
                "cert_dir must be set when acme_domain is configured",
            ));
        }
        if self.acme_check_interval_secs == 0 {
            return Err(ProxyError::Config("acme_check_interval_secs must be > 0"));
        }
        if self.max_header_bytes < 64 || self.max_header_bytes > STREAM_BUFFER_BYTES {
            return Err(ProxyError::Config(
                "max_header_bytes must be between 64 and 65536",
            ));
        }
        if self.header_timeout_ms == 0
            || self.idle_timeout_ms == 0
            || self.upstream_timeout_ms == 0
            || self.upstream_connect_timeout_ms == 0
            || self.stream_idle_timeout_ms == 0
            || self.max_request_duration_ms == 0
            || self.keepalive_idle_ms == 0
            || self.health_check_interval_ms == 0
            || self.drain_timeout_ms == 0
        {
            return Err(ProxyError::Config("timeouts must be > 0 ms"));
        }
        if let Some(addr) = self.admin_listen {
            if !addr.ip().is_loopback() {
                return Err(ProxyError::Config("admin_listen must be a loopback address"));
            }
        }
        if let Some(ref path) = self.health_check_path {
            let _ = normalize_health_check_path(path)?;
        }
        if let Some((ref name, ref val)) = self.health_check_header {
            let clean = validate_health_header(name, val).map_err(ProxyError::Config)?;
            self.health_check_header = Some(clean);
        }
        for i in 0..self.host_rate_limits.len() {
            let norm_host = normalize_hostname(self.host_rate_limits[i].host.trim())?;
            let rps = self.host_rate_limits[i].rps;
            let burst = self.host_rate_limits[i].burst;
            if rps == 0 {
                return Err(ProxyError::Config("host_rps rate must be > 0"));
            }
            if burst == 0 || burst > MAX_BURST_TOKENS {
                return Err(ProxyError::Config(
                    "host_rps burst must be in 1..=67108",
                ));
            }
            if self.host_rate_limits[..i]
                .iter()
                .any(|prev| prev.host == norm_host)
            {
                return Err(ProxyError::Config("duplicate host_rps host"));
            }
            self.host_rate_limits[i].host = norm_host;
        }
        for cidr in &self.trusted_proxies {
            let _ = parse_cidr(cidr)?;
        }
        if self.rate_limit_shards == 0 || !self.rate_limit_shards.is_power_of_two() {
            return Err(ProxyError::Config("shards must be a power of 2"));
        }
        if self.rate_limit_rps > 0
            && (self.rate_limit_burst == 0 || self.rate_limit_burst > MAX_BURST_TOKENS)
        {
            return Err(ProxyError::Config(
                "burst must be in 1..=67108 when rps > 0",
            ));
        }
        if self.max_connections == 0 {
            return Err(ProxyError::Config("max_connections must be > 0"));
        }
        if self.max_conns_per_ip == 0 {
            return Err(ProxyError::Config("max_conns_per_ip must be > 0"));
        }
        if self.max_headers == 0 || self.max_headers > MAX_HEADERS_CAP {
            return Err(ProxyError::Config("max_headers must be in 1..=64"));
        }
        for route in &mut self.routes {
            route.prefix = normalize_prefix(&route.prefix)?;
            if route.upstreams.is_empty() {
                route.upstreams.push((route.upstream, 1));
            } else {
                for &(_, weight) in &route.upstreams {
                    if weight == 0 {
                        return Err(ProxyError::Config("upstream weight must be > 0"));
                    }
                }
                route.upstream = route.upstreams[0].0;
            }
        }
        for (idx, udp_route) in self.udp_routes.iter().enumerate() {
            if udp_route.upstreams.is_empty() {
                return Err(ProxyError::Config(
                    "udp_route must specify at least one backend",
                ));
            }
            for &(addr, weight) in &udp_route.upstreams {
                if weight == 0 {
                    return Err(ProxyError::Config("udp_route backend weight must be > 0"));
                }
                if addr == udp_route.listen {
                    return Err(ProxyError::Config(
                        "udp_route backend cannot equal listen address",
                    ));
                }
            }
            if self.udp_routes[..idx]
                .iter()
                .any(|prev| prev.listen == udp_route.listen)
            {
                return Err(ProxyError::Config("duplicate udp_route listen address"));
            }
        }
        // Sort longest prefix first, with host-scoped routes taking precedence over wildcard routes.
        self.routes.sort_by(|a, b| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then_with(|| b.host.is_some().cmp(&a.host.is_some()))
                .then_with(|| a.host.cmp(&b.host))
                .then_with(|| a.prefix.cmp(&b.prefix))
        });
        for pair in self.routes.windows(2) {
            if pair[0].host == pair[1].host && pair[0].prefix == pair[1].prefix {
                return Err(ProxyError::Config("duplicate route prefix"));
            }
        }
        finalize_prefix_rules(
            &mut self.route_max_bodies,
            "duplicate route_max_body prefix",
        )?;
        finalize_prefix_rules(
            &mut self.route_permissions_policies,
            "duplicate route_permissions_policy prefix",
        )?;
        finalize_prefix_rules(
            &mut self.route_defer_first_byte,
            "duplicate route_defer_first_byte prefix",
        )?;
        finalize_prefix_rules(
            &mut self.route_max_inflight,
            "duplicate route_max_inflight prefix",
        )?;
        finalize_prefix_rules(
            &mut self.route_require_signed_slabs,
            "duplicate route_require_signed_slab prefix",
        )?;
        finalize_mounts(&mut self.static_dirs)?;
        self.shaper_settings().validate()?;
        Ok(())
    }

    /// Strictly canonicalizes every configured `static_dir` mount root directory, failing closed
    /// if any mount directory does not exist or is not a directory.
    pub fn canonicalize_static_dirs(&mut self) -> Result<(), ProxyError> {
        canonicalize_mounts_strict(&mut self.static_dirs)
    }

    /// Returns the validated L4 oblivious shaper configuration view.
    pub fn shaper_settings(&self) -> ShaperSettings {
        ShaperSettings {
            hz: self.oblivious_shaper_hz,
            frame_bytes: self.oblivious_shaper_frame_bytes,
            cover_cap: self.oblivious_cover_cap,
            queue_cap: self.oblivious_queue_cap,
            path: self.oblivious_shaper_path.clone(),
            pad_header: self.oblivious_pad_header.clone(),
            cover_header: self.oblivious_cover_header.clone(),
            poisson_jitter: self.oblivious_poisson_jitter,
        }
    }

    /// Matches a request `Host` header (stripping optional `:port`) against configured `301` redirects.
    pub fn match_redirect(&self, host_header: &str) -> Option<&HostRedirect> {
        let host_only = strip_host_port(host_header);
        self.redirects
            .iter()
            .find(|r| r.host.eq_ignore_ascii_case(host_only))
    }

    /// Matches a request target (ignoring `?query`) against configured `308` path redirects.
    pub fn match_path_redirect(
        &self,
        host_header: Option<&str>,
        target: &str,
    ) -> Option<&PathRedirect> {
        let path_end = target.find('?').unwrap_or(target.len());
        let path = &target[..path_end];
        if let Some(h) = host_header {
            let host_only = strip_host_port(h);
            if let Some(found) = self.path_redirects.iter().find(|r| {
                r.from == path
                    && r.host
                        .as_deref()
                        .map(|expected| expected.eq_ignore_ascii_case(host_only))
                        .unwrap_or(false)
            }) {
                return Some(found);
            }
        }
        self.path_redirects
            .iter()
            .find(|r| r.host.is_none() && r.from == path)
    }

    /// Matches a request target (ignoring `?query`) against configured static file routes.
    pub fn match_static(&self, target: &str) -> Option<&StaticRoute> {
        self.match_static_for_host(None, target)
    }

    /// Matches a request target (ignoring `?query`) against host-scoped or wildcard static routes.
    pub fn match_static_for_host(
        &self,
        host_header: Option<&str>,
        target: &str,
    ) -> Option<&StaticRoute> {
        let path_end = target.find('?').unwrap_or(target.len());
        let path = &target[..path_end];
        if let Some(h) = host_header {
            let host_only = strip_host_port(h);
            if let Some(found) = self.static_routes.iter().find(|s| {
                s.path == path
                    && s.host
                        .as_deref()
                        .map(|expected| expected.eq_ignore_ascii_case(host_only))
                        .unwrap_or(false)
            }) {
                return Some(found);
            }
        }
        self.static_routes
            .iter()
            .find(|s| s.host.is_none() && s.path == path)
    }

    /// Matches a request target (ignoring `?query`) against longest-prefix `static_dir` mounts.
    pub fn match_static_dir_for_host(
        &self,
        host_header: Option<&str>,
        target: &str,
    ) -> Option<&StaticDirMount> {
        match_mount(&self.static_dirs, host_header, target)
    }

    /// Matches a request target (path + optional `?query`) using longest-prefix routing
    /// and returns a zero-allocation rewritten upstream target view.
    pub fn match_route<'a>(&self, target: &'a str) -> Option<RouteMatch<'a>> {
        self.match_route_for_host(None, target)
    }

    /// Matches a request target (path + optional `?query`) using host-aware longest-prefix routing.
    pub fn match_route_for_host<'a>(
        &self,
        host_header: Option<&str>,
        target: &'a str,
    ) -> Option<RouteMatch<'a>> {
        self.match_route_index_for_host(host_header, target)
            .map(|(_, m)| m)
    }

    /// Matches a request target and returns both the matched route index and `RouteMatch`.
    pub fn match_route_index_for_host<'a>(
        &self,
        host_header: Option<&str>,
        target: &'a str,
    ) -> Option<(usize, RouteMatch<'a>)> {
        let path_end = target.find('?').unwrap_or(target.len());
        let path = &target[..path_end];
        let host_only = host_header.map(strip_host_port);

        for (idx, route) in self.routes.iter().enumerate() {
            if let Some(ref expected) = route.host {
                match host_only {
                    Some(actual) if expected.eq_ignore_ascii_case(actual) => {}
                    _ => continue,
                }
            }
            if route.prefix == "/" {
                return Some((
                    idx,
                    RouteMatch {
                        upstream: route.upstream,
                        prepend_slash: false,
                        tail: target,
                    },
                ));
            }
            if let Some(rest_path) = path.strip_prefix(&route.prefix) {
                if rest_path.is_empty() {
                    if route.strip_prefix {
                        return Some((
                            idx,
                            RouteMatch {
                                upstream: route.upstream,
                                prepend_slash: true,
                                tail: &target[path_end..],
                            },
                        ));
                    }
                    return Some((
                        idx,
                        RouteMatch {
                            upstream: route.upstream,
                            prepend_slash: false,
                            tail: target,
                        },
                    ));
                }
                if rest_path.starts_with('/') {
                    if route.strip_prefix {
                        return Some((
                            idx,
                            RouteMatch {
                                upstream: route.upstream,
                                prepend_slash: false,
                                tail: &target[route.prefix.len()..],
                            },
                        ));
                    }
                    return Some((
                        idx,
                        RouteMatch {
                            upstream: route.upstream,
                            prepend_slash: false,
                            tail: target,
                        },
                    ));
                }
            }
        }
        None
    }

    /// Returns the effective `max_body` limit for `(host_header, target)`, falling back to global `max_body_bytes`.
    pub fn effective_max_body_bytes(&self, host_header: Option<&str>, target: &str) -> u64 {
        match_prefix_rule(&self.route_max_bodies, host_header, target)
            .copied()
            .unwrap_or(self.max_body_bytes)
    }

    /// Returns an optional per-route `Permissions-Policy` header override for `(host_header, target)`.
    pub fn effective_permissions_policy(
        &self,
        host_header: Option<&str>,
        target: &str,
    ) -> Option<&str> {
        match_prefix_rule(&self.route_permissions_policies, host_header, target).map(String::as_str)
    }

    /// Returns whether response-head emission waits for the first non-empty body byte (default `true`).
    pub fn effective_defer_first_byte(&self, host_header: Option<&str>, target: &str) -> bool {
        match_prefix_rule(&self.route_defer_first_byte, host_header, target)
            .copied()
            .unwrap_or(true)
    }

    /// Returns the per-route max inflight concurrency bulkhead cap (`0` = unlimited).
    pub fn effective_max_inflight(&self, host_header: Option<&str>, target: &str) -> usize {
        match_prefix_rule(&self.route_max_inflight, host_header, target)
            .copied()
            .unwrap_or(0)
    }

    /// Returns whether `PUT` requests under `(host_header, target)` require signed 65536 B slab headers.
    pub fn effective_require_signed_slab(&self, host_header: Option<&str>, target: &str) -> bool {
        match_prefix_rule(&self.route_require_signed_slabs, host_header, target)
            .copied()
            .unwrap_or(false)
    }

    /// Returns the matching index into `self.route_max_inflight`, if any.
    pub fn match_max_inflight_index(
        &self,
        host_header: Option<&str>,
        target: &str,
    ) -> Option<usize> {
        let path_end = target.find('?').unwrap_or(target.len());
        let path = &target[..path_end];
        let host_only = host_header.map(strip_host_port);
        for (idx, rule) in self.route_max_inflight.iter().enumerate() {
            if let Some(ref expected) = rule.host {
                match host_only {
                    Some(actual) if expected.eq_ignore_ascii_case(actual) => {}
                    _ => continue,
                }
            }
            if prefix_matches_path(&rule.prefix, path) {
                return Some(idx);
            }
        }
        None
    }

    /// Returns true if a static asset path falls under the configured `static_cors_prefix`.
    pub fn static_allows_cors(&self, path: &str) -> bool {
        let Some(prefix) = self.static_cors_prefix.as_deref() else {
            return false;
        };
        if prefix == "/" {
            return path.starts_with('/');
        }
        path == prefix
            || (path.starts_with(prefix)
                && (prefix.ends_with('/') || path.as_bytes().get(prefix.len()) == Some(&b'/')))
    }

    /// Returns CLI usage text.
    pub const fn usage() -> &'static str {
        "zero-proxy - zero-dependency, zero-spill TLS 1.3 + ACME v2 HTTP/1.1 reverse proxy\n\n\
         USAGE:\n\
           zero-proxy [--config <file>] [--listen <ip:port>] [--route <prefix>=<ip:port>] [OPTIONS]\n\n\
         OPTIONS:\n\
           --config <path>                  Path to config file (reloaded on SIGHUP)\n\
           --include-dir <dir>              Directory of sorted *.conf tenant files\n\
           --listen <ip:port>               Primary HTTP/HTTPS bind address (default: 127.0.0.1:8080)\n\
           --http-listen <ip:port>          Optional HTTP :80 listener (ACME HTTP-01 + 301->HTTPS)\n\
           --route [host] <prefix>=<ip:port>          Strip-prefix reverse-proxy route (alias: --upstream)\n\
           --udp-route <listen>-><b1>[,<b2>...]       Bidirectional UDP load-balanced route\n\
           --route-preserve [host] <prefix>=<ip:port> Preserve-path reverse-proxy route (repeatable)\n\
           --route-max-body [host] <prefix>=<bytes>   Per-route max_body override (repeatable)\n\
           --route-permissions-policy [host] <p>=<v>  Per-route Permissions-Policy override\n\
           --route-defer-first-byte [host] <p>=<bool> Defer response head until first body byte\n\
           --route-max-inflight [host] <p>=<n>        Per-route max inflight concurrency bulkhead\n\
           --route-require-signed-slab [host] <p>     Require signed 65536 B PUT slab headers\n\
           --static [host] <path>=<file>              Static file route (optionally host-scoped)\n\
           --static-dir [host] <prefix>=<dir>         Directory-backed static mount (optionally host-scoped)\n\
           --static-cors-prefix <prefix>              Static path prefix emitting Access-Control-Allow-Origin: *\n\
           --redirect <host>-><url>                   Per-host 301 redirect\n\
           --path-redirect [host] <from>-><to>        Per-path 308 redirect (e.g. /app->/app/)\n\
           --cert-dir <dir>                 PEM cert directory for SNI & ACME auto-renewal\n\
           --tls-cert <file>                Default PEM certificate chain file\n\
           --tls-key <file>                 Default PEM private key file\n\
           --tls-min-version <1.2|1.3>      Minimum TLS protocol version (default: 1.2)\n\
           --tls-require-pqc [bool]         Fail closed unless PQC TLS groups (X25519MLKEM768:MLKEM1024) are active\n\
           --blindbind-seed-file <file>     Optional 32-byte BlindBind hybrid keypair seed file\n\
           --static-csp <policy>            Optional Content-Security-Policy for static files\n\
           --acme-domain <host>             ACME v2 managed domain (repeatable)\n\
           --acme-email <email>             ACME account contact email\n\
           --acme-directory <url>           ACME v2 directory URL (RFC 8555)\n\
           --acme-profile <name>            Optional ACME order profile (e.g. tlsserver, shortlived, mtc)\n\
           --acme-ca-cert <file>            Optional custom CA PEM for ACME directory HTTPS\n\
           --acme-renew-days <days>         Renew cert when < days remain (default: 30)\n\
           --acme-check-interval-secs <s>   Renewal check interval in secs (default: 43200)\n\
           --max-body <bytes>               Max request body bytes (default: 1048576)\n\
           --max-header-bytes <bytes>       Max request header bytes (default: 16384, max: 65536)\n\
           --header-timeout-ms <ms>         Slowloris header deadline in ms (default: 5000)\n\
           --idle-timeout-ms <ms>           Body streaming idle timeout in ms (default: 30000)\n\
           --upstream-timeout-ms <ms>       Upstream TTFB/header timeout in ms (default: 10000)\n\
           --upstream-connect-timeout-ms <ms> Upstream TCP connect timeout in ms (default: 1000)\n\
           --stream-idle-timeout-ms <ms>    Upstream body/SSE idle timeout in ms (default: 60000)\n\
           --max-request-duration-ms <ms>   Absolute max request duration in ms (default: 60000)\n\
           --keepalive-idle-ms <ms>         Client keep-alive idle timeout in ms (default: 15000)\n\
           --keepalive-max-requests <n>     Max requests per keep-alive conn (default: 100)\n\
           --drain-timeout-ms <ms>          Graceful SIGTERM drain timeout in ms (default: 10000)\n\
           --admin-listen <ip:port>         Loopback admin /healthz /readyz /metrics listener\n\
           --trusted-proxies <cidrs>        Comma-separated trusted proxy CIDRs for XFF\n\
           --lb-strategy <strategy>         p2c_ewma (default), round_robin, or ip_hash\n\
           --health-check-path <path>       Optional active HTTP GET health check path\n\
           --health-check-header <N: V>     Optional HTTP header sent on active health probes\n\
           --health-check-interval-ms <ms>  Active health probe interval in ms (default: 2000)\n\
           --host-rps <host>=<rps>[:burst]  Isolated per-host rate limit (repeatable)\n\
           --rps <n>                        Per-IP requests/sec, 0 disables (default: 100)\n\
           --burst <n>                      Per-IP token bucket burst (default: matches --rps)\n\
           --shards <pow2>                  Fixed atomic rate-limiter shards (default: 4096)\n\
           --max-connections <n>            Max concurrent active connections (default: 1024)\n\
           --max-conns-per-ip <n>           Max concurrent connections per IP (default: 64)\n\
           --max-headers <n>                Max parsed request headers (default: 64)\n\
           --oblivious-shaper-hz <hz>       L4 oblivious edge shaper tick rate in Hz, 0 disables (default: 0)\n\
           --oblivious-shaper-frame-bytes <n> Fixed wire frame size in bytes (default: 4096)\n\
           --oblivious-cover-cap <ratio>    Max cover-to-real amplification cap (default: 4.0)\n\
           --oblivious-queue-cap <n>        Bounded FIFO queue capacity before HTTP 429 (default: 64)\n\
           --oblivious-shaper-path <path>   Endpoint path shaped by L4 multiplexer (default: /api/v1/oblivious)\n\
           --oblivious-pad-header <name>    Header name recording appended pad bytes (default: X-Oblivious-Pad)\n\
           --oblivious-cover-header <name>  Header name tagging synthetic cover frames (default: X-Oblivious-Cover)\n\
           --oblivious-poisson-jitter <b>   Use exponential Poisson pacing (default: true)\n\
           -h, --help                       Print this help message\n"
    }
}

fn push_prefix_rule<T>(
    rules: &mut Vec<PrefixRule<T>>,
    host: Option<String>,
    prefix: String,
    value: T,
    dup_err: &'static str,
) -> Result<(), ProxyError> {
    if rules.iter().any(|r| r.host == host && r.prefix == prefix) {
        return Err(ProxyError::Config(dup_err));
    }
    rules.push(PrefixRule {
        host,
        prefix,
        value,
    });
    Ok(())
}

pub(crate) fn sort_and_dedup_host_prefixes<T>(
    items: &mut [T],
    prepare: fn(&mut T) -> Result<(), ProxyError>,
    host_of: fn(&T) -> Option<&str>,
    prefix_of: fn(&T) -> &str,
    dup_err: &'static str,
) -> Result<(), ProxyError> {
    for item in items.iter_mut() {
        prepare(item)?;
    }
    items.sort_by(|a, b| {
        prefix_of(b)
            .len()
            .cmp(&prefix_of(a).len())
            .then_with(|| host_of(b).is_some().cmp(&host_of(a).is_some()))
            .then_with(|| host_of(a).cmp(&host_of(b)))
            .then_with(|| prefix_of(a).cmp(prefix_of(b)))
    });
    for pair in items.windows(2) {
        if host_of(&pair[0]) == host_of(&pair[1]) && prefix_of(&pair[0]) == prefix_of(&pair[1]) {
            return Err(ProxyError::Config(dup_err));
        }
    }
    Ok(())
}

fn prepare_prefix_rule<T>(rule: &mut PrefixRule<T>) -> Result<(), ProxyError> {
    rule.prefix = normalize_prefix(&rule.prefix)?;
    Ok(())
}

fn prefix_rule_host<T>(rule: &PrefixRule<T>) -> Option<&str> {
    rule.host.as_deref()
}

fn prefix_rule_path<T>(rule: &PrefixRule<T>) -> &str {
    rule.prefix.as_str()
}

fn finalize_prefix_rules<T>(
    rules: &mut [PrefixRule<T>],
    dup_err: &'static str,
) -> Result<(), ProxyError> {
    sort_and_dedup_host_prefixes(
        rules,
        prepare_prefix_rule,
        prefix_rule_host,
        prefix_rule_path,
        dup_err,
    )
}

fn match_prefix_rule<'a, T>(
    rules: &'a [PrefixRule<T>],
    host_header: Option<&str>,
    target: &str,
) -> Option<&'a T> {
    let path_end = target.find('?').unwrap_or(target.len());
    let path = &target[..path_end];
    let host_only = host_header.map(strip_host_port);
    for rule in rules {
        if let Some(ref expected) = rule.host {
            match host_only {
                Some(actual) if expected.eq_ignore_ascii_case(actual) => {}
                _ => continue,
            }
        }
        if prefix_matches_path(&rule.prefix, path) {
            return Some(&rule.value);
        }
    }
    None
}

pub(crate) fn prefix_matches_path(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    match path.strip_prefix(prefix) {
        Some("") => true,
        Some(rest) => rest.starts_with('/'),
        None => false,
    }
}

pub(crate) fn split_optional_host_and_path(raw: &str) -> Result<(Option<String>, &str), ProxyError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') {
        return Ok((None, trimmed));
    }
    let mut parts = trimmed.split_whitespace();
    let Some(raw_host) = parts.next() else {
        return Err(ProxyError::Config("missing route path"));
    };
    let Some(raw_path) = parts.next() else {
        return Err(ProxyError::Config("route path must start with '/'"));
    };
    if parts.next().is_some() {
        return Err(ProxyError::Config("unexpected extra token in host/path spec"));
    }
    let host = normalize_hostname(raw_host)?;
    Ok((Some(host), raw_path))
}

fn parse_tls_min_version(raw: &str) -> Result<TlsMinVersion, ProxyError> {
    match raw.trim() {
        "1.2" | "tls1.2" | "TLS1.2" => Ok(TlsMinVersion::Tls12),
        "1.3" | "tls1.3" | "TLS1.3" => Ok(TlsMinVersion::Tls13),
        _ => Err(ProxyError::Config("tls_min_version must be 1.2 or 1.3")),
    }
}

fn validate_header_value(raw: &str) -> Result<String, ProxyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
    {
        return Err(ProxyError::Config("invalid HTTP header value in config"));
    }
    Ok(trimmed.to_owned())
}

fn validate_ascii_target(
    raw: &str,
    allow_relative: bool,
    prefix_err: &'static str,
    char_err: &'static str,
) -> Result<String, ProxyError> {
    let trimmed = raw.trim();
    let ok_prefix = trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
        || (allow_relative && trimmed.starts_with('/'));
    if trimmed.is_empty() || !ok_prefix {
        return Err(ProxyError::Config(prefix_err));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(ProxyError::Config(char_err));
    }
    Ok(trimmed.to_owned())
}

fn normalize_redirect_location(raw: &str) -> Result<String, ProxyError> {
    validate_ascii_target(
        raw,
        true,
        "path_redirect target must start with '/', https://, or http://",
        "path_redirect target contains invalid characters",
    )
}

fn strip_directive_prefix<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(keyword)?;
    let first = rest.bytes().next()?;
    if first != b' ' && first != b'\t' {
        return None;
    }
    let trimmed = rest.trim();
    if trimmed.starts_with('=') {
        return None;
    }
    Some(trimmed)
}

/// Strips optional `:port` from an HTTP `Host` header value (handling IPv6 brackets).
pub fn strip_host_port(host_header: &str) -> &str {
    let trimmed = host_header.trim();
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some(close) = after_open.find(']') {
            return &trimmed[..close + 2];
        }
        return trimmed;
    }
    match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed,
    }
}

pub(crate) fn validate_slash_path<'a>(
    raw: &'a str,
    forbid_backslash: bool,
    slash_err: &'static str,
    char_err: &'static str,
) -> Result<&'a str, ProxyError> {
    if !raw.starts_with('/') {
        return Err(ProxyError::Config(slash_err));
    }
    if raw.bytes().any(|b| {
        b <= 0x20 || b >= 0x7f || b == b'?' || b == b'#' || (forbid_backslash && b == b'\\')
    }) {
        return Err(ProxyError::Config(char_err));
    }
    Ok(raw)
}

fn normalize_prefix(raw: &str) -> Result<String, ProxyError> {
    let valid = validate_slash_path(
        raw,
        false,
        "route prefix must start with '/'",
        "route prefix contains invalid characters",
    )?;
    let trimmed = valid.trim_end_matches('/');
    Ok(if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    })
}

fn normalize_static_path(raw: &str) -> Result<String, ProxyError> {
    let valid = validate_slash_path(
        raw,
        true,
        "static path must start with '/'",
        "static path contains invalid characters",
    )?;
    if valid.contains("..") {
        return Err(ProxyError::Config("static path cannot contain '..'"));
    }
    Ok(valid.to_owned())
}

fn normalize_hostname(raw: &str) -> Result<String, ProxyError> {
    if raw.is_empty() || raw.len() > 253 {
        return Err(ProxyError::Config("invalid hostname"));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(ProxyError::Config("hostname contains invalid characters"));
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err(ProxyError::Config("malformed hostname"));
    }
    Ok(raw.to_ascii_lowercase())
}

fn validate_http_url(raw: &str) -> Result<String, ProxyError> {
    validate_ascii_target(
        raw,
        false,
        "URL must start with https:// or http://",
        "URL contains invalid characters",
    )
}

fn validate_acme_profile(raw: &str) -> Result<String, ProxyError> {
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ProxyError::Config(
            "invalid acme_profile (expected 1..=64 ASCII [A-Za-z0-9_-])",
        ));
    }
    Ok(raw.to_owned())
}

fn parse_upstream_pool(raw: &str) -> Result<Vec<(SocketAddr, u32)>, ProxyError> {
    let mut pool = Vec::new();
    for entry in raw.split(',') {
        let item = entry.trim();
        if item.is_empty() {
            return Err(ProxyError::Config("empty upstream entry in route pool"));
        }
        let (addr_str, weight) = match item.split_once('@') {
            Some((a, w)) => {
                let parsed_w = parse_u32(w.trim(), "invalid upstream weight")?;
                if parsed_w == 0 {
                    return Err(ProxyError::Config("upstream weight must be > 0"));
                }
                (a.trim(), parsed_w)
            }
            None => (item, 1),
        };
        let addr = parse_socket_addr(addr_str)?;
        pool.push((addr, weight));
    }
    if pool.is_empty() {
        return Err(ProxyError::Config("route must specify at least one upstream"));
    }
    Ok(pool)
}

fn parse_lb_strategy(raw: &str) -> Result<LbStrategy, ProxyError> {
    LbStrategy::parse(raw.trim()).ok_or(ProxyError::Config(
        "lb_strategy must be p2c_ewma, round_robin, or ip_hash",
    ))
}

fn parse_bool_strict(raw: &str, msg: &'static str) -> Result<bool, ProxyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(ProxyError::Config(msg)),
    }
}

fn normalize_health_check_path(raw: &str) -> Result<String, ProxyError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/')
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || b == b'#' || b == b'\\')
    {
        return Err(ProxyError::Config("invalid health_check_path"));
    }
    Ok(trimmed.to_owned())
}

fn parse_socket_addr(val: &str) -> Result<SocketAddr, ProxyError> {
    val.parse::<SocketAddr>()
        .map_err(|_| ProxyError::Config("invalid socket address (expected ip:port)"))
}

fn parse_u32(val: &str, msg: &'static str) -> Result<u32, ProxyError> {
    val.parse::<u32>().map_err(|_| ProxyError::Config(msg))
}

fn parse_u64(val: &str, msg: &'static str) -> Result<u64, ProxyError> {
    val.parse::<u64>().map_err(|_| ProxyError::Config(msg))
}

fn parse_usize(val: &str, msg: &'static str) -> Result<usize, ProxyError> {
    val.parse::<usize>().map_err(|_| ProxyError::Config(msg))
}

fn parse_f64(val: &str, msg: &'static str) -> Result<f64, ProxyError> {
    val.parse::<f64>().map_err(|_| ProxyError::Config(msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cli_and_longest_prefix_stripping() {
        let action = ProxyConfig::from_args([
            "--listen",
            "127.0.0.1:8080",
            "--route",
            "/app/=127.0.0.1:9002",
            "--upstream",
            "/app/v2/=127.0.0.1:9004",
            "--route",
            "/=127.0.0.1:9000",
            "--max-body",
            "70000",
            "--rps",
            "25",
        ])
        .expect("valid cli");

        let cfg = match action {
            CliAction::Run(c) => *c,
            CliAction::Help => panic!("expected Run"),
        };

        assert_eq!(cfg.max_body_bytes, 70_000);
        assert_eq!(cfg.rate_limit_rps, 25);
        assert_eq!(cfg.rate_limit_burst, 25);

        let m1 = cfg.match_route("/app/feed?limit=5").expect("match /app/");
        assert_eq!(m1.upstream.port(), 9002);
        assert!(!m1.prepend_slash);
        assert_eq!(m1.tail, "/feed?limit=5");

        let m2 = cfg.match_route("/app/v2/items").expect("match /app/v2/");
        assert_eq!(m2.upstream.port(), 9004);
        assert!(!m2.prepend_slash);
        assert_eq!(m2.tail, "/items");

        let m3 = cfg.match_route("/app?tab=1").expect("match exact /app");
        assert_eq!(m3.upstream.port(), 9002);
        assert!(m3.prepend_slash);
        assert_eq!(m3.tail, "?tab=1");

        // Must NOT falsely match `/app` prefix for `/apple`.
        let m4 = cfg.match_route("/apple").expect("fallback to /");
        assert_eq!(m4.upstream.port(), 9000);
        assert_eq!(m4.tail, "/apple");
    }

    #[test]
    fn parse_key_value_config_and_reject_invalid() {
        let mut cfg = ProxyConfig::default();
        let mut burst_explicit = false;
        cfg.apply_config_str(
            "\
            # zero-proxy route table\n\
            listen = 127.0.0.1:8080\n\
            max_body = 70000\n\
            rps = 100\n\
            burst = 150\n\
            route = /api/=127.0.0.1:9001\n\
            route = /app/=127.0.0.1:9002\n\
            route = /auth/=127.0.0.1:9003\n\
            route = /billing/=127.0.0.1:9004\n\
            ",
            &mut burst_explicit,
        )
        .expect("valid config");
        cfg.finalize().expect("valid finalize");
        assert_eq!(cfg.routes.len(), 4);
        assert_eq!(cfg.rate_limit_burst, 150);

        // Fail-closed on unknown key, duplicate prefix, non-pow2 shards, missing routes.
        let mut bad = ProxyConfig::default();
        let mut be = false;
        assert!(bad.apply_config_str("bogus=1", &mut be).is_err());
        assert!(ProxyConfig::from_args(["--rps", "10"]).is_err());
        assert!(ProxyConfig::from_args(["--route", "/a=127.0.0.1:80", "--shards", "3"]).is_err());
        assert!(
            ProxyConfig::from_args([
                "--route",
                "/a/=127.0.0.1:80",
                "--route",
                "/a=127.0.0.1:81"
            ])
            .is_err()
        );
    }

    #[test]
    fn parse_static_redirects_tls_and_acme_directives() {
        let mut cfg = ProxyConfig::default();
        let mut burst_explicit = false;
        cfg.apply_config_str(
            "\
            listen = 0.0.0.0:443\n\
            http_listen = 0.0.0.0:80\n\
            cert_dir = /var/lib/zero-proxy/certs\n\
            acme_domain = example.com\n\
            acme_domain = www.example.com\n\
            acme_email = ops@example.com\n\
            static /=/srv/www/index.html\n\
            static /app.js=/srv/www/app.js\n\
            static_cors_prefix = /static\n\
            redirect www.example.com -> https://example.com\n\
            route = /api/=127.0.0.1:9001\n\
            ",
            &mut burst_explicit,
        )
        .expect("valid proxy config");
        cfg.finalize().expect("valid finalize");
        assert!(cfg.tls_enabled());
        assert_eq!(cfg.acme_domains, vec!["example.com", "www.example.com"]);
        assert_eq!(cfg.static_routes.len(), 2);
        assert!(cfg.static_allows_cors("/static/app.js"));
        assert!(!cfg.static_allows_cors("/static_other/app.js"));
        assert!(!cfg.static_allows_cors("/index.html"));
        assert_eq!(
            cfg.match_static("/app.js?v=1")
                .expect("static match")
                .file_path,
            PathBuf::from("/srv/www/app.js")
        );
        let redir = cfg
            .match_redirect("WWW.EXAMPLE.COM:443")
            .expect("redirect match");
        assert_eq!(redir.target_base, "https://example.com");
    }

    #[test]
    fn parse_host_isolation_preserve_path_and_tls13_options() {
        let mut cfg = ProxyConfig::default();
        let mut burst_explicit = false;
        cfg.apply_config_str(
            "\
            listen = 0.0.0.0:443\n\
            tls_min_version = 1.3\n\
            static_csp = default-src 'none'; script-src 'self'\n\
            static example.com /=/srv/www/index.html\n\
            static example.com /app.js=/srv/www/app.js\n\
            path_redirect /app -> /app/\n\
            route_preserve = /api/v1/pricing=127.0.0.1:3002\n\
            route_preserve = /api/=127.0.0.1:3001\n\
            route = /app/=127.0.0.1:9002\n\
            ",
            &mut burst_explicit,
        )
        .expect("valid host-isolated config");
        cfg.finalize().expect("valid finalize");

        assert_eq!(cfg.tls_min_version, TlsMinVersion::Tls13);
        assert_eq!(
            cfg.static_csp.as_deref(),
            Some("default-src 'none'; script-src 'self'")
        );
        assert!(cfg.match_static_for_host(Some("example.com"), "/").is_some());
        assert!(cfg.match_static_for_host(Some("other.example.net"), "/").is_none());
        assert_eq!(
            cfg.match_path_redirect(Some("example.com"), "/app?a=1")
                .expect("308 match")
                .to,
            "/app/"
        );

        let pricing = cfg
            .match_route_for_host(Some("example.com"), "/api/v1/pricing?x=1")
            .expect("pricing route");
        assert_eq!(pricing.upstream.port(), 3002);
        assert!(!pricing.prepend_slash);
        assert_eq!(pricing.tail, "/api/v1/pricing?x=1");

        let query = cfg
            .match_route_for_host(Some("example.com"), "/api/v1/query")
            .expect("api preserve route");
        assert_eq!(query.upstream.port(), 3001);
        assert_eq!(query.tail, "/api/v1/query");

        let app = cfg
            .match_route_for_host(Some("example.com"), "/app/feed")
            .expect("app strip route");
        assert_eq!(app.upstream.port(), 9002);
        assert_eq!(app.tail, "/feed");
    }

    #[test]
    fn parse_max_conns_per_ip_cli_config_and_fail_closed() {
        let def = ProxyConfig::default();
        assert_eq!(def.max_conns_per_ip, DEFAULT_MAX_CONNS_PER_IP);
        assert_eq!(def.max_conns_per_ip, 64);

        let action = ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:8080",
            "--max-conns-per-ip",
            "12",
        ])
        .expect("valid cli");
        let CliAction::Run(cfg) = action else {
            panic!("expected Run");
        };
        assert_eq!(cfg.max_conns_per_ip, 12);

        let mut file_cfg = ProxyConfig::default();
        let mut be = false;
        file_cfg
            .apply_config_str(
                "max_conns_per_ip = 32\nroute = /=127.0.0.1:8080\n",
                &mut be,
            )
            .expect("valid config file");
        file_cfg.finalize().expect("valid finalize");
        assert_eq!(file_cfg.max_conns_per_ip, 32);

        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:8080",
            "--max-conns-per-ip",
            "0",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:8080",
            "--max-conns-per-ip",
            "abc",
        ])
        .is_err());
    }

    #[test]
    fn parse_route_max_body_and_permissions_policy_directives() {
        let mut cfg = ProxyConfig::default();
        let mut be = false;
        cfg.apply_config_str(
            "\
            max_body = 4194304\n\
            route /api/=127.0.0.1:9001\n\
            route /media/=127.0.0.1:9002\n\
            route_max_body /media/=70000\n\
            route_max_body /media/api/v1/clips=8192\n\
            route_permissions_policy /media/=geolocation=(), microphone=(self), camera=(self), payment=()\n\
            ",
            &mut be,
        )
        .expect("valid route directives");
        cfg.finalize().expect("valid finalize");

        assert_eq!(cfg.effective_max_body_bytes(None, "/media/upload"), 70_000);
        assert_eq!(
            cfg.effective_max_body_bytes(None, "/media/api/v1/clips?x=1"),
            8_192
        );
        assert_eq!(cfg.effective_max_body_bytes(None, "/api/send"), 4_194_304);
        assert_eq!(cfg.effective_max_body_bytes(None, "/median"), 4_194_304);

        assert_eq!(
            cfg.effective_permissions_policy(None, "/media/"),
            Some("geolocation=(), microphone=(self), camera=(self), payment=()")
        );
        assert_eq!(cfg.effective_permissions_policy(None, "/api/"), None);
        assert_eq!(cfg.effective_permissions_policy(None, "/median"), None);

        // CLI flag equivalents and fail-closed validation.
        let action = ProxyConfig::from_args([
            "--route",
            "/media/=127.0.0.1:9002",
            "--route-max-body",
            "example.com /media/=70000",
            "--route-permissions-policy",
            "example.com /media/=camera=(self), microphone=(self)",
            "--static-cors-prefix",
            "/static/",
        ])
        .expect("valid cli flags");
        let CliAction::Run(cli_cfg) = action else {
            panic!("expected Run");
        };
        assert_eq!(
            cli_cfg.effective_max_body_bytes(Some("example.com:443"), "/media/x"),
            70_000
        );
        assert_eq!(
            cli_cfg.effective_max_body_bytes(Some("other.example"), "/media/x"),
            DEFAULT_MAX_BODY_BYTES
        );
        assert_eq!(
            cli_cfg.effective_permissions_policy(Some("example.com"), "/media/"),
            Some("camera=(self), microphone=(self)")
        );
        assert!(cli_cfg.static_allows_cors("/static/bundle.js"));
        assert!(!cli_cfg.static_allows_cors("/assets/bundle.js"));

        // Fail closed on duplicate prefix, invalid header chars, invalid numbers.
        assert!(ProxyConfig::from_args([
            "--route",
            "/media/=127.0.0.1:9002",
            "--route-max-body",
            "/media/=abc",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/media/=127.0.0.1:9002",
            "--route-permissions-policy",
            "/media/=camera=(self)\r\nX-Injected: 1",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/media/=127.0.0.1:9002",
            "--route-max-body",
            "/media/=100",
            "--route-max-body",
            "/media=200",
        ])
        .is_err());
    }

    #[test]
    fn parse_multi_backend_pools_split_timeouts_and_resilience_flags() {
        let action = ProxyConfig::from_args([
            "--route",
            "/api/=127.0.0.1:9001@3,127.0.0.2:9002@1",
            "--route-defer-first-byte",
            "/api/=false",
            "--route-max-inflight",
            "/api/=32",
            "--upstream-connect-timeout-ms",
            "750",
            "--stream-idle-timeout-ms",
            "45000",
            "--max-request-duration-ms",
            "90000",
            "--keepalive-idle-ms",
            "12000",
            "--keepalive-max-requests",
            "50",
            "--admin-listen",
            "127.0.0.1:9090",
            "--trusted-proxies",
            "127.0.0.1/32,10.0.0.0/8",
            "--lb-strategy",
            "round_robin",
            "--health-check-path",
            "/healthz",
            "--health-check-interval-ms",
            "1500",
        ])
        .expect("valid resilience cli");

        let CliAction::Run(cfg) = action else {
            panic!("expected Run");
        };
        assert_eq!(cfg.routes[0].upstream.port(), 9001);
        assert_eq!(
            cfg.routes[0].upstreams,
            vec![
                ("127.0.0.1:9001".parse().unwrap(), 3),
                ("127.0.0.2:9002".parse().unwrap(), 1),
            ]
        );
        assert!(!cfg.effective_defer_first_byte(None, "/api/stream"));
        assert!(cfg.effective_defer_first_byte(None, "/other"));
        assert_eq!(cfg.effective_max_inflight(None, "/api/stream"), 32);
        assert_eq!(cfg.effective_max_inflight(None, "/other"), 0);
        assert_eq!(cfg.upstream_connect_timeout_ms, 750);
        assert_eq!(cfg.stream_idle_timeout_ms, 45_000);
        assert_eq!(cfg.max_request_duration_ms, 90_000);
        assert_eq!(cfg.keepalive_idle_ms, 12_000);
        assert_eq!(cfg.keepalive_max_requests, 50);
        assert_eq!(cfg.admin_listen, Some("127.0.0.1:9090".parse().unwrap()));
        assert_eq!(
            cfg.trusted_proxies,
            vec!["127.0.0.1/32".to_owned(), "10.0.0.0/8".to_owned()]
        );
        assert_eq!(cfg.lb_strategy, LbStrategy::RoundRobin);
        assert_eq!(cfg.health_check_path.as_deref(), Some("/healthz"));
        assert_eq!(cfg.health_check_interval_ms, 1_500);

        // Fail closed on non-loopback admin_listen, zero weight, bad trusted CIDR, zero timeouts.
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9000",
            "--admin-listen",
            "0.0.0.0:9090",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9000@0",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9000",
            "--trusted-proxies",
            "not-a-cidr",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9000",
            "--upstream-connect-timeout-ms",
            "0",
        ])
        .is_err());
    }

    #[test]
    fn parse_host_rps_and_health_check_header_and_debug_redaction() {
        let action = ProxyConfig::from_args([
            "--route",
            "Tenant-A.Local /=127.0.0.1:9001",
            "--host-rps",
            "Tenant-A.Local=15:30",
            "--host-rps",
            "tenant-b.local=40",
            "--health-check-path",
            "/healthz",
            "--health-check-header",
            "X-Probe-Key: super-secret-token",
        ])
        .expect("valid host_rps and health_check_header");
        let CliAction::Run(cfg) = action else {
            panic!("expected Run");
        };
        assert_eq!(
            cfg.host_rate_limits,
            vec![
                HostRateLimit {
                    host: "tenant-a.local".to_owned(),
                    rps: 15,
                    burst: 30,
                },
                HostRateLimit {
                    host: "tenant-b.local".to_owned(),
                    rps: 40,
                    burst: 40,
                },
            ]
        );
        assert_eq!(
            cfg.health_check_header,
            Some(("X-Probe-Key".to_owned(), "super-secret-token".to_owned()))
        );
        let debug_dump = format!("{:?}", cfg);
        assert!(debug_dump.contains("<redacted>"));
        assert!(!debug_dump.contains("super-secret-token"));

        // Fail closed on invalid host_rps and header smuggling.
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9001",
            "--host-rps",
            "tenant-a.local=0:10",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9001",
            "--host-rps",
            "tenant-a.local=10:0",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9001",
            "--host-rps",
            "tenant-a.local=10:67109",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9001",
            "--host-rps",
            "tenant-a.local=10",
            "--host-rps",
            "TENANT-A.LOCAL=20",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9001",
            "--health-check-header",
            "MissingColon",
        ])
        .is_err());
        assert!(ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9001",
            "--health-check-header",
            "X-Probe-Key: secret\r\nX-Injected: 1",
        ])
        .is_err());
    }

    #[test]
    fn include_dir_loads_sorted_rejects_nested_and_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "zero_proxy_inc_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let tenants = base.join("tenants.d");
        fs::create_dir_all(&tenants).expect("create tenants dir");

        let main_conf = base.join("main.conf");
        fs::write(
            &main_conf,
            format!(
                "listen = 127.0.0.1:0\ninclude_dir = {}\n",
                tenants.display()
            ),
        )
        .expect("write main.conf");
        fs::write(
            tenants.join("02-b.conf"),
            "route = b.local /=127.0.0.1:9002\nhost_rps = b.local=20:40\n",
        )
        .expect("write 02-b");
        fs::write(
            tenants.join("01-a.conf"),
            "route = a.local /=127.0.0.1:9001\nhost_rps = a.local=10:10\n",
        )
        .expect("write 01-a");
        fs::write(tenants.join(".hidden.conf"), "this is invalid syntax!\n")
            .expect("write hidden dotfile");
        fs::write(tenants.join("README.txt"), "not a conf file!\n")
            .expect("write non-conf file");

        let action = ProxyConfig::from_args(["--config", main_conf.to_str().unwrap()])
            .expect("load valid include_dir");
        let CliAction::Run(mut cfg) = action else {
            panic!("expected Run");
        };
        assert_eq!(cfg.routes.len(), 2);
        assert_eq!(cfg.host_rate_limits[0].host, "a.local");
        assert_eq!(cfg.host_rate_limits[1].host, "b.local");
        // Idempotent second finalize() (as called in ProxyServer::bind).
        cfg.finalize().expect("idempotent finalize");
        assert_eq!(cfg.routes.len(), 2);

        // Nested include_dir inside an included file must fail closed.
        fs::write(
            tenants.join("03-nested.conf"),
            format!("include_dir = {}\n", tenants.display()),
        )
        .expect("write nested include_dir");
        assert!(cfg.reload_from_file().is_err());
        let _ = fs::remove_file(tenants.join("03-nested.conf"));

        // Non-regular directory named *.conf must fail closed.
        let dir_conf = tenants.join("04-dir.conf");
        fs::create_dir_all(&dir_conf).expect("create dir.conf");
        assert!(cfg.reload_from_file().is_err());
        let _ = fs::remove_dir_all(&dir_conf);

        // Symlink inside include_dir must fail closed.
        #[cfg(unix)]
        {
            let link_path = tenants.join("05-link.conf");
            std::os::unix::fs::symlink(tenants.join("01-a.conf"), &link_path)
                .expect("create symlink");
            assert!(cfg.reload_from_file().is_err());
            let _ = fs::remove_file(&link_path);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parse_route_require_signed_slab_directive_kv_and_cli() {
        let mut cfg = ProxyConfig::default();
        let mut burst_explicit = false;
        cfg.apply_config_str(
            "route = /=127.0.0.1:9000\n\
             route_require_signed_slab /live/api/v1/slabs\n\
             route_require_signed_slab = example.com /tenant/slabs\n\
             route_require_signed_slab example.com /tenant/slabs/open=false\n",
            &mut burst_explicit,
        )
        .expect("parse route_require_signed_slab");
        cfg.finalize().expect("finalize");

        assert!(cfg.effective_require_signed_slab(None, "/live/api/v1/slabs/s1/0/0"));
        assert!(!cfg.effective_require_signed_slab(None, "/live/api/v1/streams"));
        assert!(cfg.effective_require_signed_slab(Some("example.com:443"), "/tenant/slabs/a"));
        assert!(!cfg.effective_require_signed_slab(Some("example.com"), "/tenant/slabs/open/a"));

        let cli = ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9000",
            "--route-require-signed-slab",
            "/live/api/v1/slabs",
        ])
        .expect("cli parse");
        let CliAction::Run(cli_cfg) = cli else {
            panic!("expected Run");
        };
        assert!(cli_cfg.effective_require_signed_slab(None, "/live/api/v1/slabs/abc/1/2"));

        assert!(cfg
            .add_route_require_signed_slab_spec("/live/api/v1/slabs")
            .is_err());
        assert!(cfg
            .add_route_require_signed_slab_spec("/bad=maybe")
            .is_err());
    }

    #[test]
    fn parse_acme_profile_cli_config_and_fail_closed() {
        assert_eq!(ProxyConfig::default().acme_profile, None);

        let CliAction::Run(cli_cfg) = ProxyConfig::from_args([
            "--route",
            "/=127.0.0.1:9000",
            "--acme-profile",
            "mtc",
        ])
        .expect("valid --acme-profile mtc")
        else {
            panic!("expected Run");
        };
        assert_eq!(cli_cfg.acme_profile.as_deref(), Some("mtc"));

        let mut kv_cfg = ProxyConfig::default();
        let mut burst_explicit = false;
        kv_cfg
            .apply_config_str(
                "route = /=127.0.0.1:9000\nacme_profile = tls_server-2027\n",
                &mut burst_explicit,
            )
            .expect("valid acme_profile in config");
        assert_eq!(kv_cfg.acme_profile.as_deref(), Some("tls_server-2027"));

        let over_64 = "a".repeat(65);
        for bad in [
            "",
            " mtc",
            "mtc ",
            "bad profile",
            "bad\"quote",
            "bad\nctrl",
            "bad/slash",
            over_64.as_str(),
        ] {
            assert!(
                ProxyConfig::from_args([
                    "--route",
                    "/=127.0.0.1:9000",
                    "--acme-profile",
                    bad,
                ])
                .is_err(),
                "expected --acme-profile {:?} to fail closed",
                bad
            );
        }
    }
}
