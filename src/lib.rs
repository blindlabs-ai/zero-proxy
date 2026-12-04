#[forbid(unsafe_code)]
pub mod acme;
#[forbid(unsafe_code)]
pub mod ratelimit;
pub mod tls;
#[forbid(unsafe_code)]
#[deny(missing_docs)]
pub mod xdp;
#[forbid(unsafe_code)]
pub mod blindbind;
#[forbid(unsafe_code)]
pub mod config;
#[forbid(unsafe_code)]
pub mod error;
#[forbid(unsafe_code)]
pub mod http;
pub mod lb;
#[forbid(unsafe_code)]
pub mod oblivious_shaper;
#[forbid(unsafe_code)]
pub mod proxy;
#[forbid(unsafe_code)]
pub mod udp_lb;
pub mod udp_sockbuf;
pub use acme::AcmeChallengeStore;
pub use config::{
    CliAction, HostRedirect, PathRedirect, PrefixRule, ProxyConfig, Route, RouteMatch, StaticRoute,
    TlsMinVersion, UdpRoute,
};
pub use error::ProxyError;
pub use lb::{
    is_retry_safe, spawn_health_probes, BackendLease, BackendStats, BulkheadGuard,
    HealthCheckConfig, LbStrategy, RouteBulkhead, UpstreamPool, UpstreamPoolConfig, UpstreamTarget,
};
pub use oblivious_shaper::{
    ObliviousShaper, ObliviousShaperSnapshot, ObliviousShaperStats, ShaperSettings,
    MAX_COVER_BW_RATIO,
};
pub use proxy::{ProxyHandle, ProxyServer, ProxyStats, StatsSnapshot};
pub use ratelimit::{ConnGuard, IpConnLimiter, RateLimiter, TrustedProxyNet};
pub use tls::{LeafCertIntegrity, TlsCertStore, TlsClientStream};
pub use udp_lb::{
    render_udp_metrics, render_udp_metrics_routes, serve_udp_route, BvpnClientPacket, UdpLbConfig,
    UdpLbCounters, UdpLbSnapshot, UdpRelay, UdpRelayHandle, DEFAULT_UDP_IDLE_SECS,
    MAX_UDP_SESSIONS,
};
pub use udp_sockbuf::{
    read_udp_socket_buffers, tune_udp_socket_buffers, UDP_SOCKBUF_LADDER_BYTES,
};
