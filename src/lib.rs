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
pub mod proxy;
pub use acme::AcmeChallengeStore;
pub use config::{
    CliAction, HostRedirect, PathRedirect, PrefixRule, ProxyConfig, Route, RouteMatch, StaticRoute,
    TlsMinVersion,
};
pub use error::ProxyError;
pub use lb::{
    is_retry_safe, spawn_health_probes, BackendLease, BackendStats, BulkheadGuard,
    HealthCheckConfig, LbStrategy, RouteBulkhead, UpstreamPool, UpstreamPoolConfig, UpstreamTarget,
};
pub use proxy::{ProxyHandle, ProxyServer, ProxyStats, StatsSnapshot};
pub use ratelimit::{ConnGuard, IpConnLimiter, RateLimiter, TrustedProxyNet};
pub use tls::{LeafCertIntegrity, TlsCertStore, TlsClientStream};
