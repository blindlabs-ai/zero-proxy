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
#[deny(missing_docs)]
pub mod bypass_hooks;
#[forbid(unsafe_code)]
pub mod config;
#[forbid(unsafe_code)]
pub mod error;
#[forbid(unsafe_code)]
pub mod http;
pub mod lb;
#[forbid(unsafe_code)]
pub mod oblivious_shaper;
pub mod bpf_filter;
#[forbid(unsafe_code)]
pub mod proxy;
#[forbid(unsafe_code)]
pub mod static_dir;
#[forbid(unsafe_code)]
pub mod udp_lb;
pub mod udp_sockbuf;
#[forbid(unsafe_code)]
#[deny(missing_docs)]
pub mod umem_handoff;
pub use proxy_core as rattle_core;
pub use acme::AcmeChallengeStore;
pub use bpf_filter::{
    attach_udp_magic_socket_filter, build_udp_magic_cbpf_filter, build_udp_magic_xdp_prog,
    build_udp_session_sk_reuseport_prog, BpfInsn, BpfPluginSpec, UdpMagicFilterSpec,
    UdpSessionSteerSpec, DEFAULT_MIN_MAGIC_PAYLOAD_BYTES,
};
pub use bypass_hooks::{
    default_bypass_hook, BypassAction, BypassDispatchSnapshot, BypassDispatchTable,
    DefaultBypassHook, KernelSafetyBypassHook, MagicPrefixUmemHook, PacketMeta, PacketProto,
    PassThroughBypassHook, StackBypassHook, StaticBypassChain,
};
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
    DEFAULT_OBLIVIOUS_COVER_HEADER, DEFAULT_OBLIVIOUS_PAD_HEADER, DEFAULT_OBLIVIOUS_SHAPER_PATH,
    MAX_COVER_BW_RATIO,
};
pub use proxy::{ProxyHandle, ProxyServer, ProxyStats, StatsSnapshot};
pub use static_dir::StaticDirMount;
pub use ratelimit::{ConnGuard, IpConnLimiter, RateLimiter, TrustedProxyNet};
pub use tls::{LeafCertIntegrity, TlsCertStore, TlsClientStream};
pub use udp_lb::{
    render_udp_metrics, render_udp_metrics_routes, serve_udp_route,
    serve_udp_route_with_classifier, FramedMagicUdpClassifier, PassThroughUdpClassifier,
    UdpClientPacket, UdpDatagramClassifier, UdpLbConfig, UdpLbCounters, UdpLbSnapshot, UdpRelay,
    UdpRelayHandle, DEFAULT_UDP_IDLE_SECS, MAX_UDP_SESSIONS,
};
pub use udp_sockbuf::{
    read_udp_socket_buffers, tune_udp_socket_buffers, UDP_SOCKBUF_LADDER_BYTES,
};
pub use umem_handoff::{
    FairShareBudget, HandoffStats, HandoffVerdict, UmemArena, UmemDesc, UmemHandoffPipeline,
    UmemPacketHook, UmemSpscRing, DEFAULT_FAIR_SHARE_CPU_CAP_PCT, UMEM_FLAG_LOCAL_DNS,
    UMEM_FLAG_PROXY_HANDOFF, UMEM_FLAG_TUNNEL, UMEM_FRAME_SIZE,
};
