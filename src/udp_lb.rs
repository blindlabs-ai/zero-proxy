#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fmt::Write as _;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::error::ProxyError;
use crate::lb::{LbStrategy, UpstreamTarget};
use crate::ratelimit::RateLimiter;

/// Maximum concurrent active UDP NAT sessions per UDP listener.
pub const MAX_UDP_SESSIONS: usize = 16_384;

/// Default idle session eviction timeout in seconds (`180 s`).
pub const DEFAULT_UDP_IDLE_SECS: u64 = 180;

/// MTU-safe stack datagram buffer size (`2048 B`).
pub const UDP_PACKET_BUF_BYTES: usize = 2048;

/// Default per-IP UDP packet rate limit (packets/sec).
pub const DEFAULT_UDP_PPS_RATE: u64 = 100_000;

/// Default per-IP UDP packet burst capacity (bounded by `RateLimiter::MAX_BURST_TOKENS = 67_108`).
pub const DEFAULT_UDP_PPS_BURST: u64 = 65_536;

/// Default rate-limiter shard count (power of 2).
pub const DEFAULT_UDP_RATE_SHARDS: usize = 4096;

/// Canonical BlindVPN L3 wire magic header (`BVPN0001`).
pub const BVPN_MAGIC: [u8; 8] = *b"BVPN0001";

/// Minimum BVPN wire header length (`28 B`).
pub const BVPN_HEADER_MIN_LEN: usize = 28;

/// BVPN data datagram message type (`0x01`).
pub const BVPN_MSG_DATA: u8 = 0x01;

/// BVPN keepalive datagram message type (`0x02`).
pub const BVPN_MSG_KEEPALIVE: u8 = 0x02;

/// BVPN handshake init datagram message type (`0x10`).
pub const BVPN_MSG_HANDSHAKE_INIT: u8 = 0x10;

/// BVPN handshake response datagram message type (`0x11`).
pub const BVPN_MSG_HANDSHAKE_RESP: u8 = 0x11;

/// Exact byte length of a `BVPN0001` `MSG_HANDSHAKE_INIT` packet (`130 B`).
pub const BVPN_HANDSHAKE_INIT_LEN: usize = 130;

/// Exact byte length of a `BVPN0001` `MSG_HANDSHAKE_RESP` packet (`76 B`).
pub const BVPN_HANDSHAKE_RESP_LEN: usize = 76;

/// Minimum byte length of an authenticated `MSG_DATA` / `MSG_KEEPALIVE` frame (`44 B`).
pub const BVPN_DATA_MIN_LEN: usize = 44;

const BVPN_DATA_SESSION_ID_OFFSET: usize = 12;
const BVPN_RESP_SESSION_ID_OFFSET: usize = 42;
const DEFAULT_EWMA_COLD_US: u64 = 100;
const REPLY_DRAIN_BUDGET: usize = 256;
const LISTEN_READ_TIMEOUT_MS: u64 = 50;
const REPLY_IDLE_FAST_US: u64 = 50;
const REPLY_IDLE_MED_US: u64 = 500;
const REPLY_IDLE_SLOW_MS: u64 = 2;
const REPLY_IDLE_MAX_MS: u64 = 10;
const REPLY_IDLE_EMPTY_MS: u64 = 100;
const BVPN_WAKE_FRAME: [u8; 10] = [b'B', b'V', b'P', b'N', b'0', b'0', b'0', b'1', 0x00, 0x00];

fn env_direct_kernel_udp_enabled() -> bool {
    matches!(
        std::env::var("BVPN_DIRECT_KERNEL_UDP")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Returns true if `err` is a transient UDP socket condition that must not drop sessions
/// or poison backend health (`WouldBlock`, `TimedOut`, `Interrupted`, `EAGAIN`, `ENOBUFS`).
fn is_transient_udp_err(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    ) || matches!(
        err.raw_os_error(),
        Some(11 | 35 | 55 | 105 | 10035 | 10055)
    )
}

/// Executes a UDP send once and performs a single `yield_now()` retry on transient errors.
fn send_with_transient_retry<F>(mut op: F) -> std::io::Result<usize>
where
    F: FnMut() -> std::io::Result<usize>,
{
    match op() {
        Ok(sent) => Ok(sent),
        Err(err) if is_transient_udp_err(&err) => {
            thread::yield_now();
            op()
        }
        Err(err) => Err(err),
    }
}

/// Parsed `BVPN0001` client packet classification (zero-copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BvpnClientPacket {
    HandshakeInit,
    Data { session_id: u64 },
    Keepalive { session_id: u64 },
}

/// Validates a client-to-server `BVPN0001` datagram without heap allocation.
pub fn parse_bvpn_client_packet(pkt: &[u8]) -> Option<BvpnClientPacket> {
    if pkt.len() < BVPN_HEADER_MIN_LEN || pkt[..8] != BVPN_MAGIC {
        return None;
    }
    match pkt[8] {
        BVPN_MSG_HANDSHAKE_INIT if pkt.len() == BVPN_HANDSHAKE_INIT_LEN => {
            Some(BvpnClientPacket::HandshakeInit)
        }
        BVPN_MSG_DATA if pkt.len() >= BVPN_DATA_MIN_LEN => {
            let sid = read_u64_le(pkt, BVPN_DATA_SESSION_ID_OFFSET)?;
            Some(BvpnClientPacket::Data { session_id: sid })
        }
        BVPN_MSG_KEEPALIVE if pkt.len() >= BVPN_DATA_MIN_LEN => {
            let sid = read_u64_le(pkt, BVPN_DATA_SESSION_ID_OFFSET)?;
            Some(BvpnClientPacket::Keepalive { session_id: sid })
        }
        _ => None,
    }
}

/// Extracts `session_id` from a backend-to-client `BVPN0001` `MSG_HANDSHAKE_RESP` datagram.
pub fn extract_bvpn_resp_session_id(pkt: &[u8]) -> Option<u64> {
    if pkt.len() == BVPN_HANDSHAKE_RESP_LEN
        && pkt[..8] == BVPN_MAGIC
        && pkt[8] == BVPN_MSG_HANDSHAKE_RESP
    {
        read_u64_le(pkt, BVPN_RESP_SESSION_ID_OFFSET)
    } else {
        None
    }
}

fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    let slice = buf.get(offset..offset + 8)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

/// Configuration for a single bidirectional UDP load-balanced front-door listener.
#[derive(Debug, Clone)]
pub struct UdpLbConfig {
    pub listen_addr: SocketAddr,
    pub upstreams: Vec<UpstreamTarget>,
    pub strategy: LbStrategy,
    pub max_sessions: usize,
    pub idle_timeout: Duration,
    pub pps_limit: u64,
    pub pps_burst: u64,
    pub rate_limit_shards: usize,
    pub require_bvpn_magic: bool,
    pub kernel_bypass: bool,
    pub socket_tuner: Option<fn(&UdpSocket)>,
}

impl PartialEq for UdpLbConfig {
    fn eq(&self, other: &Self) -> bool {
        let tuner_eq = match (self.socket_tuner, other.socket_tuner) {
            (None, None) => true,
            (Some(a), Some(b)) => std::ptr::fn_addr_eq(a, b),
            _ => false,
        };
        self.listen_addr == other.listen_addr
            && self.upstreams == other.upstreams
            && self.strategy == other.strategy
            && self.max_sessions == other.max_sessions
            && self.idle_timeout == other.idle_timeout
            && self.pps_limit == other.pps_limit
            && self.pps_burst == other.pps_burst
            && self.rate_limit_shards == other.rate_limit_shards
            && self.require_bvpn_magic == other.require_bvpn_magic
            && self.kernel_bypass == other.kernel_bypass
            && tuner_eq
    }
}

impl Eq for UdpLbConfig {}

impl UdpLbConfig {
    /// Creates a production-safe UDP load-balancer config with `BVPN0001` pre-alloc filtering.
    pub fn new(listen_addr: SocketAddr, upstreams: Vec<UpstreamTarget>) -> Self {
        Self {
            listen_addr,
            upstreams,
            strategy: LbStrategy::P2cEwma,
            max_sessions: MAX_UDP_SESSIONS,
            idle_timeout: Duration::from_secs(DEFAULT_UDP_IDLE_SECS),
            pps_limit: DEFAULT_UDP_PPS_RATE,
            pps_burst: DEFAULT_UDP_PPS_BURST,
            rate_limit_shards: DEFAULT_UDP_RATE_SHARDS,
            require_bvpn_magic: true,
            kernel_bypass: false,
            socket_tuner: None,
        }
    }

    fn validate(&self) -> Result<(), ProxyError> {
        if self.upstreams.is_empty() {
            return Err(ProxyError::Config(
                "udp_route must specify at least one backend",
            ));
        }
        for target in &self.upstreams {
            if target.weight == 0 {
                return Err(ProxyError::Config("udp_route backend weight must be > 0"));
            }
        }
        if self.max_sessions == 0 || self.max_sessions > MAX_UDP_SESSIONS {
            return Err(ProxyError::Config(
                "udp max_sessions must be in 1..=16384",
            ));
        }
        if self.idle_timeout.is_zero() {
            return Err(ProxyError::Config("udp idle_timeout must be > 0"));
        }
        Ok(())
    }
}

/// Lock-free atomic telemetry counters for a UDP front-door route.
#[derive(Debug, Default)]
pub struct UdpLbCounters {
    pub packets_in: AtomicU64,
    pub packets_out: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub sessions_active: AtomicU64,
    pub rate_limited_drops: AtomicU64,
    pub dropped_invalid_magic: AtomicU64,
    pub dropped_table_full: AtomicU64,
    pub transient_send_drops: AtomicU64,
    pub backend_errors: AtomicU64,
    pub bpf_filter_attached: AtomicU64,
    pub kernel_bypass_active: AtomicU64,
    pub reply_idle_wakeups: AtomicU64,
}

impl UdpLbCounters {
    /// Returns a consistent atomic snapshot of all UDP relay counters.
    pub fn snapshot(&self) -> UdpLbSnapshot {
        UdpLbSnapshot {
            packets_in: self.packets_in.load(Ordering::Relaxed),
            packets_out: self.packets_out.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            sessions_active: self.sessions_active.load(Ordering::Acquire),
            rate_limited_drops: self.rate_limited_drops.load(Ordering::Relaxed),
            dropped_invalid_magic: self.dropped_invalid_magic.load(Ordering::Relaxed),
            dropped_table_full: self.dropped_table_full.load(Ordering::Relaxed),
            transient_send_drops: self.transient_send_drops.load(Ordering::Relaxed),
            backend_errors: self.backend_errors.load(Ordering::Relaxed),
            bpf_filter_attached: self.bpf_filter_attached.load(Ordering::Acquire),
            kernel_bypass_active: self.kernel_bypass_active.load(Ordering::Acquire),
            reply_idle_wakeups: self.reply_idle_wakeups.load(Ordering::Relaxed),
        }
    }

    /// Renders a Prometheus text exposition block for this UDP route's counters.
    pub fn render_udp_metrics(&self) -> String {
        render_udp_metrics(self)
    }
}

/// Point-in-time snapshot of [`UdpLbCounters`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UdpLbSnapshot {
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub sessions_active: u64,
    pub rate_limited_drops: u64,
    pub dropped_invalid_magic: u64,
    pub dropped_table_full: u64,
    pub transient_send_drops: u64,
    pub backend_errors: u64,
    pub bpf_filter_attached: u64,
    pub kernel_bypass_active: u64,
    pub reply_idle_wakeups: u64,
}

impl UdpLbSnapshot {
    /// Returns the total count of dropped packets across rate-limit, magic, table-full, and transient send guards.
    pub const fn total_drops(&self) -> u64 {
        self.rate_limited_drops
            .saturating_add(self.dropped_invalid_magic)
            .saturating_add(self.dropped_table_full)
            .saturating_add(self.transient_send_drops)
    }
}

/// Renders the Prometheus exposition text block for a [`UdpLbCounters`] instance.
pub fn render_udp_metrics(counters: &UdpLbCounters) -> String {
    let snap = counters.snapshot();
    let mut out = String::with_capacity(512);
    append_prometheus_block(&mut out, None, &snap);
    out
}

/// Renders an aggregated Prometheus exposition text block across multiple UDP routes.
pub fn render_udp_metrics_routes(routes: &[(SocketAddr, Arc<UdpLbCounters>)]) -> String {
    let mut total = UdpLbSnapshot::default();
    let mut per_route = String::with_capacity(routes.len() * 256);
    for (addr, counters) in routes {
        let snap = counters.snapshot();
        total.packets_in = total.packets_in.saturating_add(snap.packets_in);
        total.packets_out = total.packets_out.saturating_add(snap.packets_out);
        total.bytes_in = total.bytes_in.saturating_add(snap.bytes_in);
        total.bytes_out = total.bytes_out.saturating_add(snap.bytes_out);
        total.sessions_active = total.sessions_active.saturating_add(snap.sessions_active);
        total.rate_limited_drops = total
            .rate_limited_drops
            .saturating_add(snap.rate_limited_drops);
        total.dropped_invalid_magic = total
            .dropped_invalid_magic
            .saturating_add(snap.dropped_invalid_magic);
        total.dropped_table_full = total
            .dropped_table_full
            .saturating_add(snap.dropped_table_full);
        total.transient_send_drops = total
            .transient_send_drops
            .saturating_add(snap.transient_send_drops);
        total.backend_errors = total.backend_errors.saturating_add(snap.backend_errors);
        total.bpf_filter_attached = total
            .bpf_filter_attached
            .saturating_add(snap.bpf_filter_attached);
        total.kernel_bypass_active = total
            .kernel_bypass_active
            .saturating_add(snap.kernel_bypass_active);
        total.reply_idle_wakeups = total
            .reply_idle_wakeups
            .saturating_add(snap.reply_idle_wakeups);
        append_prometheus_block(&mut per_route, Some(*addr), &snap);
    }

    let mut out = String::with_capacity(512 + per_route.len());
    append_prometheus_block(&mut out, None, &total);
    if !routes.is_empty() {
        out.push_str(&per_route);
    }
    out
}

fn append_prometheus_block(out: &mut String, route_label: Option<SocketAddr>, s: &UdpLbSnapshot) {
    if let Some(addr) = route_label {
        let _ = writeln!(
            out,
            "zero_proxy_udp_packets_in{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_packets_out{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_bytes_in{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_bytes_out{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_sessions_active{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_drops{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_rate_limited_drops{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_invalid_magic_drops{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_table_full_drops{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_transient_send_drops{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_backend_errors{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_bpf_filter_attached{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_kernel_bypass_active{{listen=\"{}\"}} {}\n\
             zero_proxy_udp_reply_idle_wakeups{{listen=\"{}\"}} {}",
            addr,
            s.packets_in,
            addr,
            s.packets_out,
            addr,
            s.bytes_in,
            addr,
            s.bytes_out,
            addr,
            s.sessions_active,
            addr,
            s.total_drops(),
            addr,
            s.rate_limited_drops,
            addr,
            s.dropped_invalid_magic,
            addr,
            s.dropped_table_full,
            addr,
            s.transient_send_drops,
            addr,
            s.backend_errors,
            addr,
            s.bpf_filter_attached,
            addr,
            s.kernel_bypass_active,
            addr,
            s.reply_idle_wakeups
        );
        return;
    }

    let _ = writeln!(
        out,
        "# TYPE zero_proxy_udp_packets_in counter\n\
         zero_proxy_udp_packets_in {}\n\
         # TYPE zero_proxy_udp_packets_out counter\n\
         zero_proxy_udp_packets_out {}\n\
         # TYPE zero_proxy_udp_bytes_in counter\n\
         zero_proxy_udp_bytes_in {}\n\
         # TYPE zero_proxy_udp_bytes_out counter\n\
         zero_proxy_udp_bytes_out {}\n\
         # TYPE zero_proxy_udp_sessions_active gauge\n\
         zero_proxy_udp_sessions_active {}\n\
         # TYPE zero_proxy_udp_drops counter\n\
         zero_proxy_udp_drops {}\n\
         # TYPE zero_proxy_udp_rate_limited_drops counter\n\
         zero_proxy_udp_rate_limited_drops {}\n\
         # TYPE zero_proxy_udp_invalid_magic_drops counter\n\
         zero_proxy_udp_invalid_magic_drops {}\n\
         # TYPE zero_proxy_udp_table_full_drops counter\n\
         zero_proxy_udp_table_full_drops {}\n\
         # TYPE zero_proxy_udp_transient_send_drops counter\n\
         zero_proxy_udp_transient_send_drops {}\n\
         # TYPE zero_proxy_udp_backend_errors counter\n\
         zero_proxy_udp_backend_errors {}\n\
         # TYPE zero_proxy_udp_bpf_filter_attached gauge\n\
         zero_proxy_udp_bpf_filter_attached {}\n\
         # TYPE zero_proxy_udp_kernel_bypass_active gauge\n\
         zero_proxy_udp_kernel_bypass_active {}\n\
         # TYPE zero_proxy_udp_reply_idle_wakeups counter\n\
         zero_proxy_udp_reply_idle_wakeups {}",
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
        s.backend_errors,
        s.bpf_filter_attached,
        s.kernel_bypass_active,
        s.reply_idle_wakeups
    );
}

struct UdpBackendSlot {
    addr: SocketAddr,
    weight: u32,
    active_sessions: AtomicU32,
    ewma_us: AtomicU64,
    total_errors: AtomicU64,
}

impl UdpBackendSlot {
    fn new(target: UpstreamTarget) -> Self {
        Self {
            addr: target.addr,
            weight: target.weight.max(1),
            active_sessions: AtomicU32::new(0),
            ewma_us: AtomicU64::new(0),
            total_errors: AtomicU64::new(0),
        }
    }

    fn update_ewma(&self, rtt_us: u64) {
        let sample = rtt_us.max(1);
        let mut prev = self.ewma_us.load(Ordering::Relaxed);
        loop {
            let next_u128 = if prev == 0 {
                u128::from(sample)
            } else if sample >= prev {
                (u128::from(prev) + u128::from(sample) * 3) / 4
            } else {
                (u128::from(prev) * 3 + u128::from(sample)) / 4
            };
            let next = (next_u128.min(u128::from(u64::MAX)) as u64).max(1);
            match self.ewma_us.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
    }
}

struct UdpPool {
    slots: Vec<UdpBackendSlot>,
    strategy: LbStrategy,
    rr_cursor: AtomicU64,
    rng_state: AtomicU64,
}

impl UdpPool {
    fn new(targets: &[UpstreamTarget], strategy: LbStrategy) -> Self {
        let slots = targets.iter().copied().map(UdpBackendSlot::new).collect();
        let seed = splitmix64(
            0x9E37_79B9_7F4A_7C15u64
                ^ (targets.len() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9),
        );
        Self {
            slots,
            strategy,
            rr_cursor: AtomicU64::new(0),
            rng_state: AtomicU64::new(seed.max(1)),
        }
    }

    fn next_rng(&self) -> u64 {
        let mut cur = self.rng_state.load(Ordering::Relaxed);
        loop {
            let next = cur.wrapping_add(0x9E37_79B9_7F4A_7C15);
            match self.rng_state.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return splitmix64(next),
                Err(actual) => cur = actual,
            }
        }
    }

    fn p2c_cost(&self, idx: usize) -> u128 {
        let slot = &self.slots[idx];
        let active = u128::from(slot.active_sessions.load(Ordering::Acquire)) + 1;
        let raw_ewma = slot.ewma_us.load(Ordering::Acquire);
        let ewma = u128::from(if raw_ewma == 0 {
            DEFAULT_EWMA_COLD_US
        } else {
            raw_ewma
        });
        let weight = u128::from(slot.weight.max(1));
        (active * ewma) / weight
    }

    fn select_backend(&self, client_ip: IpAddr, pinned_idx: Option<usize>) -> usize {
        let n = self.slots.len();
        if let Some(idx) = pinned_idx {
            if idx < n {
                return idx;
            }
        }
        if n <= 1 {
            return 0;
        }
        match self.strategy {
            LbStrategy::P2cEwma => {
                let r1 = self.next_rng();
                let r2 = splitmix64(r1 ^ 0xD6E8_FEB8_6659_FD93);
                let idx_a = (r1 as usize) % n;
                let idx_b = (idx_a + 1 + ((r2 as usize) % (n - 1))) % n;
                let cost_a = self.p2c_cost(idx_a);
                let cost_b = self.p2c_cost(idx_b);
                if cost_a < cost_b {
                    idx_a
                } else if cost_b < cost_a {
                    idx_b
                } else {
                    let s_a = self.slots[idx_a].active_sessions.load(Ordering::Acquire);
                    let s_b = self.slots[idx_b].active_sessions.load(Ordering::Acquire);
                    if s_b < s_a {
                        idx_b
                    } else {
                        idx_a
                    }
                }
            }
            LbStrategy::RoundRobin => {
                (self.rr_cursor.fetch_add(1, Ordering::Relaxed) as usize) % n
            }
            LbStrategy::IpHash => (hash_ip(client_ip) as usize) % n,
        }
    }

    fn addr(&self, idx: usize) -> SocketAddr {
        self.slots[idx].addr
    }

    fn inc_sessions(&self, idx: usize) {
        if let Some(slot) = self.slots.get(idx) {
            slot.active_sessions.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn dec_sessions(&self, idx: usize) {
        if let Some(slot) = self.slots.get(idx) {
            slot.active_sessions.fetch_sub(1, Ordering::Release);
        }
    }

    fn record_rtt_us(&self, idx: usize, rtt_us: u64) {
        if let Some(slot) = self.slots.get(idx) {
            slot.update_ewma(rtt_us);
        }
    }

    fn record_error(&self, idx: usize) {
        if let Some(slot) = self.slots.get(idx) {
            slot.total_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct NatSession {
    client_addr: SocketAddr,
    backend_idx: usize,
    upstream_sock: Arc<UdpSocket>,
    last_active_ms: Arc<AtomicU64>,
    last_tx_us: Arc<AtomicU64>,
}

struct AffinityEntry {
    backend_idx: usize,
    slot_id: u64,
}

struct NatTableInner {
    slots: HashMap<u64, NatSession>,
    by_client: HashMap<SocketAddr, u64>,
    affinity: HashMap<u64, AffinityEntry>,
    affinity_order: VecDeque<u64>,
    next_slot_id: u64,
}

impl NatTableInner {
    fn new(max_sessions: usize) -> Self {
        Self {
            slots: HashMap::with_capacity(max_sessions.min(1024)),
            by_client: HashMap::with_capacity(max_sessions.min(1024)),
            affinity: HashMap::with_capacity(max_sessions.min(1024)),
            affinity_order: VecDeque::with_capacity(max_sessions.min(1024)),
            next_slot_id: 1,
        }
    }

    fn record_affinity(&mut self, session_id: u64, backend_idx: usize, slot_id: u64, cap: usize) {
        if let Some(existing) = self.affinity.get_mut(&session_id) {
            existing.backend_idx = backend_idx;
            existing.slot_id = slot_id;
            return;
        }
        while self.affinity.len() >= cap {
            if let Some(old_sid) = self.affinity_order.pop_front() {
                self.affinity.remove(&old_sid);
            } else {
                break;
            }
        }
        self.affinity.insert(
            session_id,
            AffinityEntry {
                backend_idx,
                slot_id,
            },
        );
        self.affinity_order.push_back(session_id);
    }
}

struct PollItem {
    slot_id: u64,
    client_addr: SocketAddr,
    backend_idx: usize,
    upstream_sock: Arc<UdpSocket>,
    last_active_ms: Arc<AtomicU64>,
    last_tx_us: Arc<AtomicU64>,
}

struct NatTable {
    inner: Mutex<NatTableInner>,
    pool: UdpPool,
    counters: Arc<UdpLbCounters>,
    max_sessions: usize,
    max_affinity: usize,
    idle_timeout_ms: u64,
    socket_tuner: Option<fn(&UdpSocket)>,
    table_version: AtomicU64,
    wake_epoch: AtomicU64,
    reply_sleeping: AtomicBool,
    reply_wake: (Mutex<()>, Condvar),
}

impl NatTable {
    fn new(
        config: &UdpLbConfig,
        counters: Arc<UdpLbCounters>,
    ) -> Self {
        let max_affinity = config.max_sessions.saturating_mul(4).max(64);
        let idle_ms = config
            .idle_timeout
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        Self {
            inner: Mutex::new(NatTableInner::new(config.max_sessions)),
            pool: UdpPool::new(&config.upstreams, config.strategy),
            counters,
            max_sessions: config.max_sessions,
            max_affinity,
            idle_timeout_ms: idle_ms.max(1),
            socket_tuner: config.socket_tuner,
            table_version: AtomicU64::new(0),
            wake_epoch: AtomicU64::new(0),
            reply_sleeping: AtomicBool::new(false),
            reply_wake: (Mutex::new(()), Condvar::new()),
        }
    }

    fn notify_reply(&self) {
        self.wake_epoch.fetch_add(1, Ordering::SeqCst);
        if self.reply_sleeping.load(Ordering::SeqCst) {
            let _guard = match self.reply_wake.0.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            self.reply_wake.1.notify_one();
        }
    }

    fn lock_inner(&self) -> MutexGuard<'_, NatTableInner> {
        match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    fn resolve_or_insert(
        &self,
        client_addr: SocketAddr,
        session_id_opt: Option<u64>,
        now_ms: u64,
        now_us: u64,
    ) -> Option<(usize, Arc<UdpSocket>)> {
        let mut guard = self.lock_inner();

        if let Some(&slot_id) = guard.by_client.get(&client_addr) {
            if let Some(sess) = guard.slots.get(&slot_id) {
                sess.last_active_ms.store(now_ms, Ordering::Release);
                sess.last_tx_us.store(now_us, Ordering::Release);
                return Some((sess.backend_idx, Arc::clone(&sess.upstream_sock)));
            }
            guard.by_client.remove(&client_addr);
        }

        let mut pinned_backend = None;
        if let Some(sid) = session_id_opt {
            if let Some(aff) = guard.affinity.get(&sid) {
                let aff_backend = aff.backend_idx;
                let aff_slot_id = aff.slot_id;
                if guard.slots.contains_key(&aff_slot_id) {
                    let old_addr = guard
                        .slots
                        .get(&aff_slot_id)
                        .map(|s| s.client_addr);
                    if let Some(prev_addr) = old_addr {
                        if guard.by_client.get(&prev_addr) == Some(&aff_slot_id) {
                            guard.by_client.remove(&prev_addr);
                        }
                    }
                    if let Some(sess) = guard.slots.get_mut(&aff_slot_id) {
                        sess.client_addr = client_addr;
                        sess.last_active_ms.store(now_ms, Ordering::Release);
                        sess.last_tx_us.store(now_us, Ordering::Release);
                        let b_idx = sess.backend_idx;
                        let sock = Arc::clone(&sess.upstream_sock);
                        guard.by_client.insert(client_addr, aff_slot_id);
                        self.table_version.fetch_add(1, Ordering::Release);
                        return Some((b_idx, sock));
                    }
                }
                pinned_backend = Some(aff_backend);
            }
        }

        if guard.slots.len() >= self.max_sessions {
            self.evict_expired_locked(&mut guard, now_ms);
            if guard.slots.len() >= self.max_sessions {
                self.counters
                    .dropped_table_full
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }

        let backend_idx = self.pool.select_backend(client_addr.ip(), pinned_backend);
        let backend_addr = self.pool.addr(backend_idx);
        let bind_addr = if backend_addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let upstream_sock = match UdpSocket::bind(bind_addr) {
            Ok(sock) => sock,
            Err(_) => {
                self.counters.backend_errors.fetch_add(1, Ordering::Relaxed);
                self.pool.record_error(backend_idx);
                return None;
            }
        };
        if let Some(tuner) = self.socket_tuner {
            tuner(&upstream_sock);
        }
        if upstream_sock.connect(backend_addr).is_err()
            || upstream_sock.set_nonblocking(true).is_err()
        {
            self.counters.backend_errors.fetch_add(1, Ordering::Relaxed);
            self.pool.record_error(backend_idx);
            return None;
        }

        let upstream_arc = Arc::new(upstream_sock);
        let slot_id = guard.next_slot_id;
        guard.next_slot_id = guard.next_slot_id.wrapping_add(1).max(1);

        let last_active_ms = Arc::new(AtomicU64::new(now_ms));
        let last_tx_us = Arc::new(AtomicU64::new(now_us));
        guard.slots.insert(
            slot_id,
            NatSession {
                client_addr,
                backend_idx,
                upstream_sock: Arc::clone(&upstream_arc),
                last_active_ms,
                last_tx_us,
            },
        );
        guard.by_client.insert(client_addr, slot_id);
        if let Some(sid) = session_id_opt {
            if pinned_backend.is_some() {
                guard.record_affinity(sid, backend_idx, slot_id, self.max_affinity);
            }
        }
        self.pool.inc_sessions(backend_idx);
        self.counters
            .sessions_active
            .store(guard.slots.len() as u64, Ordering::Release);
        self.table_version.fetch_add(1, Ordering::Release);

        Some((backend_idx, upstream_arc))
    }

    fn record_handshake_session_id(&self, session_id: u64, backend_idx: usize, slot_id: u64) {
        self.lock_inner()
            .record_affinity(session_id, backend_idx, slot_id, self.max_affinity);
    }

    fn evict_expired(&self, now_ms: u64) -> usize {
        if self.counters.sessions_active.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let mut guard = self.lock_inner();
        self.evict_expired_locked(&mut guard, now_ms)
    }

    fn evict_expired_locked(&self, guard: &mut NatTableInner, now_ms: u64) -> usize {
        if guard.slots.is_empty() {
            return 0;
        }
        let idle_ms = self.idle_timeout_ms;
        let mut removed = 0usize;
        let mut expired_ids = Vec::new();
        for (&slot_id, sess) in &guard.slots {
            let last = sess.last_active_ms.load(Ordering::Acquire);
            if now_ms.saturating_sub(last) >= idle_ms {
                expired_ids.push(slot_id);
            }
        }
        for slot_id in expired_ids {
            if let Some(sess) = guard.slots.remove(&slot_id) {
                if guard.by_client.get(&sess.client_addr) == Some(&slot_id) {
                    guard.by_client.remove(&sess.client_addr);
                }
                self.pool.dec_sessions(sess.backend_idx);
                removed += 1;
            }
        }
        if removed > 0 {
            self.counters
                .sessions_active
                .store(guard.slots.len() as u64, Ordering::Release);
            self.table_version.fetch_add(1, Ordering::Release);
        }
        removed
    }

    fn sync_poll_items(&self, items: &mut Vec<PollItem>, known_version: &mut u64) {
        let guard = self.lock_inner();
        items.clear();
        for (&slot_id, sess) in &guard.slots {
            items.push(PollItem {
                slot_id,
                client_addr: sess.client_addr,
                backend_idx: sess.backend_idx,
                upstream_sock: Arc::clone(&sess.upstream_sock),
                last_active_ms: Arc::clone(&sess.last_active_ms),
                last_tx_us: Arc::clone(&sess.last_tx_us),
            });
        }
        *known_version = self.table_version.load(Ordering::Acquire);
    }

    fn lookup_client_addr(&self, slot_id: u64) -> Option<SocketAddr> {
        self.lock_inner()
            .slots
            .get(&slot_id)
            .map(|s| s.client_addr)
    }
}

/// Cloneable telemetry and shutdown handle for a bound [`UdpRelay`].
#[derive(Clone)]
pub struct UdpRelayHandle {
    local_addr: SocketAddr,
    counters: Arc<UdpLbCounters>,
    shutdown: Arc<AtomicBool>,
    table: Arc<NatTable>,
    kernel_bypass: bool,
}

impl fmt::Debug for UdpRelayHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpRelayHandle")
            .field("local_addr", &self.local_addr)
            .field("counters", &self.counters.snapshot())
            .finish()
    }
}

impl UdpRelayHandle {
    /// Returns the bound local listening socket address.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a shared reference to the atomic counters for this UDP relay.
    pub fn counters(&self) -> Arc<UdpLbCounters> {
        Arc::clone(&self.counters)
    }

    /// Returns a point-in-time counter snapshot.
    pub fn snapshot(&self) -> UdpLbSnapshot {
        self.counters.snapshot()
    }

    /// Renders Prometheus text metrics for this UDP relay.
    pub fn render_udp_metrics(&self) -> String {
        render_udp_metrics(&self.counters)
    }

    /// Signals the UDP relay loops to stop cleanly and wakes the ingress socket or bypass waiter.
    pub fn stop(&self) {
        if !self.shutdown.swap(true, Ordering::SeqCst) {
            self.table.notify_reply();
            if !self.kernel_bypass {
                wake_udp_listener(self.local_addr);
            }
        }
    }
}

fn wake_udp_listener(local_addr: SocketAddr) {
    let target = match local_addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    };
    let bind_addr = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    if let Ok(sock) = UdpSocket::bind(bind_addr) {
        // Send a 10-byte BVPN0001 wake datagram so SO_ATTACH_FILTER passes it to unblock recv_from.
        let _ = sock.send_to(&BVPN_WAKE_FRAME, target);
    }
}

/// Zero-dependency, `#![forbid(unsafe_code)]` bidirectional NAT-table UDP front-door relay.
pub struct UdpRelay {
    listen_socket: Option<UdpSocket>,
    local_addr: SocketAddr,
    table: Arc<NatTable>,
    limiter: RateLimiter,
    counters: Arc<UdpLbCounters>,
    shutdown: Arc<AtomicBool>,
    require_bvpn_magic: bool,
    kernel_bypass: bool,
    sweep_interval_ms: u64,
    epoch: Instant,
}

impl UdpRelay {
    /// Validates `config`, initializes the per-IP PPS limiter, and binds `config.listen_addr`.
    pub fn bind(config: UdpLbConfig) -> Result<Self, ProxyError> {
        Self::bind_with(
            config,
            Arc::new(AtomicBool::new(false)),
            Arc::new(UdpLbCounters::default()),
        )
    }

    /// Binds a [`UdpRelay`] sharing caller-provided `shutdown` flag and `counters`.
    pub fn bind_with(
        config: UdpLbConfig,
        shutdown: Arc<AtomicBool>,
        counters: Arc<UdpLbCounters>,
    ) -> Result<Self, ProxyError> {
        config.validate()?;
        let limiter = RateLimiter::new(
            config.rate_limit_shards,
            config.pps_limit,
            config.pps_burst,
        )?;
        let kernel_bypass = config.kernel_bypass || env_direct_kernel_udp_enabled();
        let (listen_socket, local_addr) = if kernel_bypass {
            counters.kernel_bypass_active.store(1, Ordering::Release);
            counters.bpf_filter_attached.store(0, Ordering::Release);
            (None, config.listen_addr)
        } else {
            counters.kernel_bypass_active.store(0, Ordering::Release);
            let sock = UdpSocket::bind(config.listen_addr)?;
            if let Some(tuner) = config.socket_tuner {
                tuner(&sock);
            }
            if config.require_bvpn_magic {
                if crate::ebpf_bvpn::attach_bvpn_socket_filter(&sock).is_ok() {
                    counters.bpf_filter_attached.store(1, Ordering::Release);
                } else {
                    counters.bpf_filter_attached.store(0, Ordering::Release);
                }
            } else {
                counters.bpf_filter_attached.store(0, Ordering::Release);
            }
            let addr = sock.local_addr()?;
            sock.set_read_timeout(Some(Duration::from_millis(LISTEN_READ_TIMEOUT_MS)))?;
            (Some(sock), addr)
        };
        let idle_ms = config
            .idle_timeout
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        let half_idle = (idle_ms / 4).min(500);
        let sweep_interval_ms = if half_idle < 25 { 25 } else { half_idle };
        let table = Arc::new(NatTable::new(&config, Arc::clone(&counters)));

        Ok(Self {
            listen_socket,
            local_addr,
            table,
            limiter,
            counters,
            shutdown,
            require_bvpn_magic: config.require_bvpn_magic,
            kernel_bypass,
            sweep_interval_ms,
            epoch: Instant::now(),
        })
    }

    /// Returns the actual bound listening socket address.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a cloneable control and telemetry handle for this relay.
    pub fn handle(&self) -> UdpRelayHandle {
        UdpRelayHandle {
            local_addr: self.local_addr,
            counters: Arc::clone(&self.counters),
            shutdown: Arc::clone(&self.shutdown),
            table: Arc::clone(&self.table),
            kernel_bypass: self.kernel_bypass,
        }
    }

    /// Runs the relay loops in the current thread until shutdown is signaled.
    pub fn run(self) -> Result<(), ProxyError> {
        let reply_sock = match self.listen_socket.as_ref() {
            Some(sock) => sock.try_clone()?,
            None => {
                while !self.shutdown.load(Ordering::SeqCst) {
                    self.table.reply_sleeping.store(true, Ordering::SeqCst);
                    let guard = match self.table.reply_wake.0.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    if self.shutdown.load(Ordering::SeqCst) {
                        self.table.reply_sleeping.store(false, Ordering::SeqCst);
                        break;
                    }
                    drop(self.table.reply_wake.1.wait(guard));
                    self.table.reply_sleeping.store(false, Ordering::SeqCst);
                }
                return Ok(());
            }
        };
        let reply_table = Arc::clone(&self.table);
        let reply_shutdown = Arc::clone(&self.shutdown);
        let reply_epoch = self.epoch;
        let reply_thread = thread::Builder::new()
            .name("bp-udp-reply".to_owned())
            .spawn(move || {
                run_reply_loop(reply_sock, reply_table, reply_shutdown, reply_epoch);
            })
            .map_err(|_| ProxyError::Io(ErrorKind::Other))?;

        self.run_ingress_loop();

        self.table.notify_reply();
        let _ = reply_thread.join();
        Ok(())
    }

    /// Spawns the UDP relay into a dedicated background thread and returns its handle + join handle.
    pub fn spawn(self) -> Result<(UdpRelayHandle, JoinHandle<Result<(), ProxyError>>), ProxyError> {
        let handle = self.handle();
        let join = thread::Builder::new()
            .name("bp-udp-ingress".to_owned())
            .spawn(move || self.run())
            .map_err(|_| ProxyError::Io(ErrorKind::Other))?;
        Ok((handle, join))
    }

    fn run_ingress_loop(&self) {
        let Some(listen_socket) = self.listen_socket.as_ref() else {
            return;
        };
        let mut buf = [0u8; UDP_PACKET_BUF_BYTES];
        let mut last_sweep_ms = 0u64;

        while !self.shutdown.load(Ordering::Acquire) {
            let (n, client_addr) = match listen_socket.recv_from(&mut buf) {
                Ok(pair) => pair,
                Err(err) if is_transient_udp_err(&err) => {
                    let now_ms = u128_to_u64_nz(self.epoch.elapsed().as_millis());
                    if now_ms.saturating_sub(last_sweep_ms) >= self.sweep_interval_ms {
                        let _ = self.table.evict_expired(now_ms);
                        last_sweep_ms = now_ms;
                    }
                    continue;
                }
                Err(_) => {
                    if self.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
            };

            if self.shutdown.load(Ordering::Acquire) {
                break;
            }
            if n == 0 {
                continue;
            }

            self.counters.packets_in.fetch_add(1, Ordering::Relaxed);
            self.counters
                .bytes_in
                .fetch_add(n as u64, Ordering::Relaxed);

            let rx_elapsed = self.epoch.elapsed();
            let rx_ms = u128_to_u64_nz(rx_elapsed.as_millis());
            let rx_us = u128_to_u64_nz(rx_elapsed.as_micros());
            if rx_ms.saturating_sub(last_sweep_ms) >= self.sweep_interval_ms {
                let _ = self.table.evict_expired(rx_ms);
                last_sweep_ms = rx_ms;
            }

            if !self.limiter.allow_ip_at(client_addr.ip(), rx_ms) {
                self.counters
                    .rate_limited_drops
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let pkt = &buf[..n];
            let session_id_opt = match parse_bvpn_client_packet(pkt) {
                Some(BvpnClientPacket::HandshakeInit) => None,
                Some(BvpnClientPacket::Data { session_id })
                | Some(BvpnClientPacket::Keepalive { session_id }) => Some(session_id),
                None => {
                    if self.require_bvpn_magic {
                        self.counters
                            .dropped_invalid_magic
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    None
                }
            };

            let Some((backend_idx, upstream_sock)) =
                self.table
                    .resolve_or_insert(client_addr, session_id_opt, rx_ms, rx_us)
            else {
                continue;
            };

            match send_with_transient_retry(|| upstream_sock.send(pkt)) {
                Ok(_) => {
                    self.table.notify_reply();
                }
                Err(err) if is_transient_udp_err(&err) => {
                    self.counters
                        .transient_send_drops
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    self.counters.backend_errors.fetch_add(1, Ordering::Relaxed);
                    self.table.pool.record_error(backend_idx);
                }
            }
        }
    }
}

/// Runs a blocking bidirectional NAT-table UDP route until `shutdown` is set.
pub fn serve_udp_route(
    config: UdpLbConfig,
    shutdown: Arc<AtomicBool>,
    counters: Arc<UdpLbCounters>,
) -> Result<(), ProxyError> {
    UdpRelay::bind_with(config, shutdown, counters)?.run()
}

fn run_reply_loop(
    listen_socket: UdpSocket,
    table: Arc<NatTable>,
    shutdown: Arc<AtomicBool>,
    epoch: Instant,
) {
    let mut buf = [0u8; UDP_PACKET_BUF_BYTES];
    let mut poll_items: Vec<PollItem> = Vec::with_capacity(128);
    let mut known_version = u64::MAX;
    let mut idle_rounds = 0u32;

    while !shutdown.load(Ordering::Acquire) {
        let round_wake = table.wake_epoch.load(Ordering::SeqCst);
        let cur_version = table.table_version.load(Ordering::Acquire);
        if cur_version != known_version {
            table.sync_poll_items(&mut poll_items, &mut known_version);
        }

        let mut forwarded_any = false;
        let mut need_resync = false;

        for item in &poll_items {
            for _ in 0..REPLY_DRAIN_BUDGET {
                if shutdown.load(Ordering::Acquire) {
                    return;
                }
                let n = match item.upstream_sock.recv(&mut buf) {
                    Ok(len) => len,
                    Err(err) if is_transient_udp_err(&err) => {
                        break;
                    }
                    Err(_) => {
                        table.counters.backend_errors.fetch_add(1, Ordering::Relaxed);
                        table.pool.record_error(item.backend_idx);
                        break;
                    }
                };
                if n == 0 {
                    continue;
                }

                forwarded_any = true;
                let now = epoch.elapsed();
                let now_ms = u128_to_u64_nz(now.as_millis());
                let now_us = u128_to_u64_nz(now.as_micros());

                item.last_active_ms.store(now_ms, Ordering::Release);
                let prev_tx = item.last_tx_us.swap(0, Ordering::AcqRel);
                if prev_tx > 0 {
                    let rtt_us = now_us.saturating_sub(prev_tx).max(1);
                    table.pool.record_rtt_us(item.backend_idx, rtt_us);
                }

                let pkt = &buf[..n];
                if let Some(sid) = extract_bvpn_resp_session_id(pkt) {
                    table.record_handshake_session_id(sid, item.backend_idx, item.slot_id);
                }

                let target_client = if table.table_version.load(Ordering::Acquire) != known_version
                {
                    need_resync = true;
                    match table.lookup_client_addr(item.slot_id) {
                        Some(addr) => addr,
                        None => continue,
                    }
                } else {
                    item.client_addr
                };

                match send_with_transient_retry(|| listen_socket.send_to(pkt, target_client)) {
                    Ok(sent) => {
                        table.counters.packets_out.fetch_add(1, Ordering::Relaxed);
                        table
                            .counters
                            .bytes_out
                            .fetch_add(sent as u64, Ordering::Relaxed);
                    }
                    Err(err) if is_transient_udp_err(&err) => {
                        table
                            .counters
                            .transient_send_drops
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        table.counters.backend_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        if need_resync {
            table.sync_poll_items(&mut poll_items, &mut known_version);
        }

        if forwarded_any {
            idle_rounds = 0;
            continue;
        }

        idle_rounds = idle_rounds.saturating_add(1);
        if !poll_items.is_empty() && idle_rounds < 4 {
            thread::yield_now();
            continue;
        }

        let wait_dur = if poll_items.is_empty() {
            Duration::from_millis(REPLY_IDLE_EMPTY_MS)
        } else if idle_rounds < 8 {
            Duration::from_micros(REPLY_IDLE_FAST_US)
        } else if idle_rounds < 16 {
            Duration::from_micros(REPLY_IDLE_MED_US)
        } else if idle_rounds < 32 {
            Duration::from_millis(REPLY_IDLE_SLOW_MS)
        } else {
            Duration::from_millis(REPLY_IDLE_MAX_MS)
        };
        table.reply_sleeping.store(true, Ordering::SeqCst);
        let guard = match table.reply_wake.0.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if table.wake_epoch.load(Ordering::SeqCst) == round_wake
            && !shutdown.load(Ordering::Acquire)
            && table.table_version.load(Ordering::Acquire) == known_version
        {
            let timed_out = match table.reply_wake.1.wait_timeout(guard, wait_dur) {
                Ok((_, res)) => res.timed_out(),
                Err(p) => p.into_inner().1.timed_out(),
            };
            if timed_out {
                table
                    .counters
                    .reply_idle_wakeups
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        table.reply_sleeping.store(false, Ordering::SeqCst);
        if table.wake_epoch.load(Ordering::SeqCst) != round_wake
            || table.table_version.load(Ordering::Acquire) != known_version
        {
            idle_rounds = 0;
        }
    }
}

fn u128_to_u64_nz(val: u128) -> u64 {
    if val > u128::from(u64::MAX) {
        u64::MAX
    } else {
        (val as u64).max(1)
    }
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn hash_ip(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(v4) => splitmix64(u64::from(u32::from(v4)) ^ 0xA076_1D64_78BD_642F),
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let hi = u64::from_be_bytes([
                octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                octets[7],
            ]);
            let lo = u64::from_be_bytes([
                octets[8], octets[9], octets[10], octets[11], octets[12], octets[13], octets[14],
                octets[15],
            ]);
            splitmix64(hi ^ splitmix64(lo))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_udp_err_classifies_wouldblock_enobufs_and_counterfactual_refused() {
        for kind in [
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
            ErrorKind::Interrupted,
        ] {
            let err = std::io::Error::from(kind);
            assert!(is_transient_udp_err(&err), "expected transient for {:?}", kind);
        }
        for code in [11, 35, 55, 105, 10035, 10055] {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(
                is_transient_udp_err(&err),
                "expected transient for os error {}",
                code
            );
        }
        let refused = std::io::Error::from(ErrorKind::ConnectionRefused);
        let invalid = std::io::Error::from(ErrorKind::InvalidInput);
        assert!(!is_transient_udp_err(&refused));
        assert!(!is_transient_udp_err(&invalid));
        assert_ne!(
            is_transient_udp_err(&std::io::Error::from_raw_os_error(105)),
            is_transient_udp_err(&refused)
        );
    }

    #[test]
    fn send_with_transient_retry_recovers_once_without_dropping() {
        let mut attempts = 0u32;
        let ok_res = send_with_transient_retry(|| {
            attempts += 1;
            if attempts == 1 {
                Err(std::io::Error::from_raw_os_error(105))
            } else {
                Ok(1464)
            }
        });
        assert_eq!(attempts, 2);
        assert_eq!(ok_res.expect("retry succeeds"), 1464);

        let mut fatal_attempts = 0u32;
        let err_res = send_with_transient_retry(|| {
            fatal_attempts += 1;
            Err(std::io::Error::from(ErrorKind::InvalidInput))
        });
        assert_eq!(fatal_attempts, 1);
        assert!(err_res.is_err());
    }
}
