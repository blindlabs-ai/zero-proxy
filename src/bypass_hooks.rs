#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Ben L. Titzer style compile-time static monomorphized bypass hooks for
//! zero-copy `BLIND_UMEM0` handoff inside `zero-proxy`.
//!
//! Specialized network stacks implement [`StackBypassHook`] and compose via
//! [`StaticBypassChain`] inside [`BypassDispatchTable`] at compile-link time
//! with zero `Box<dyn ...>` trait objects, zero runtime regexes, and zero heap
//! allocations on the packet/upgrade hot path.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::ebpf_bvpn::{BVPN_MAGIC, BVPN_MIN_UDP_PAYLOAD_BYTES};
use crate::umem_handoff::{
    AlignedUmemSpscRing, UmemDesc, UmemHandoffDesc, UmemSpscRing, UMEM_FLAG_PROXY_HANDOFF,
    UMEM_FLAG_TUNNEL, UMEM_HANDOFF_ACTION_KERNEL, UMEM_HANDOFF_ACTION_PROXY,
    UMEM_HANDOFF_ACTION_TAKEOVER,
};

/// Default HTTPS-masqueraded BlindVPN UDP port (`443`).
pub const BYPASS_UDP_PORT_HTTPS: u16 = 443;

/// Default secondary BlindVPN UDP port (`51820`).
pub const BYPASS_UDP_PORT_WG: u16 = 51820;

/// Canonical WebSocket relay upgrade path bypassed into `BLIND_UMEM0`.
pub const BYPASS_WSS_RELAY_PATH: &str = "/vpn/api/relay";

/// Default compile-time UMEM slot reserved for `BVPN0001` UDP datagrams.
pub const BYPASS_SLOT_BVPN_UDP: u32 = 0;

/// Default compile-time UMEM slot reserved for `/vpn/api/relay` WSS streams.
pub const BYPASS_SLOT_BVPN_WSS: u32 = 1;

/// L3/L4 protocol family tag used by [`PacketMeta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketProto {
    /// TCP (`IPPROTO_TCP = 6`).
    Tcp,
    /// UDP (`IPPROTO_UDP = 17`).
    Udp,
    /// IPv4 ICMP (`IPPROTO_ICMP = 1`).
    Icmp,
    /// IPv6 ICMPv6 (`IPPROTO_ICMPV6 = 58`).
    IcmpV6,
    /// Ethernet ARP (`ETH_P_ARP = 0x0806`).
    Arp,
    /// Any other IP protocol number.
    Other(u8),
}

impl PacketProto {
    /// Returns the numeric IP protocol code (`0` for non-IP ARP).
    #[inline(always)]
    pub const fn proto_num(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmp => 1,
            Self::IcmpV6 => 58,
            Self::Arp => 0,
            Self::Other(p) => p,
        }
    }
}

/// Compile-time bypass routing decision returned by [`StackBypassHook::classify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassAction {
    /// Claim the packet/stream directly into UMEM SPSC slot `slot` (zero-copy bypass).
    TakeOverUmem(u32),
    /// Continue normal `zero-proxy` HTTP/TLS/load-balancer processing.
    PassToProxy,
    /// Leave untouched for the Linux kernel network stack (`XDP_PASS` fast path).
    PassToKernel,
}

impl BypassAction {
    /// Encodes this verdict into the shared [`UmemHandoffDesc::action_tag`] constant.
    #[inline(always)]
    pub const fn action_tag(self) -> u16 {
        match self {
            Self::TakeOverUmem(_) => UMEM_HANDOFF_ACTION_TAKEOVER,
            Self::PassToProxy => UMEM_HANDOFF_ACTION_PROXY,
            Self::PassToKernel => UMEM_HANDOFF_ACTION_KERNEL,
        }
    }
}

/// Zero-copy stack-allocated packet and HTTP/WSS upgrade metadata inspected by
/// monomorphized [`StackBypassHook`] chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta<'a> {
    /// L3/L4 protocol classification.
    pub proto: PacketProto,
    /// Source L4 port (`0` when unknown).
    pub src_port: u16,
    /// Destination L4 port (`0` for L3/ARP control frames).
    pub dst_port: u16,
    /// Raw L4 payload slice (empty for parsed HTTP heads).
    pub payload: &'a [u8],
    /// Parsed HTTP request path (without host) when inspecting HTTP/WSS requests.
    pub http_path: Option<&'a str>,
    /// True when the request is a validated `GET` HTTP/1.1 WebSocket upgrade.
    pub is_websocket_upgrade: bool,
    /// UMEM arena frame slot index (`0` if synthetic metadata).
    pub frame_id: u32,
    /// Payload byte offset inside the UMEM frame.
    pub offset: u16,
    /// Payload byte length inside the UMEM frame.
    pub len: u16,
    /// Precomputed RSS / flow hash.
    pub flow_hash: u32,
    /// Optional `BVPN0001` session identifier (`0` if unassociated).
    pub session_id: u64,
    /// Monotonic packet timestamp in nanoseconds.
    pub ts_ns: u64,
}

impl<'a> PacketMeta<'a> {
    /// Constructs generic L4 datagram metadata for fast-path bypass classification.
    #[inline(always)]
    pub const fn l4(proto: PacketProto, dst_port: u16, payload: &'a [u8]) -> Self {
        let len = if payload.len() <= (u16::MAX as usize) {
            payload.len() as u16
        } else {
            u16::MAX
        };
        Self {
            proto,
            src_port: 0,
            dst_port,
            payload,
            http_path: None,
            is_websocket_upgrade: false,
            frame_id: 0,
            offset: 0,
            len,
            flow_hash: 0,
            session_id: 0,
            ts_ns: 0,
        }
    }

    /// Constructs control-plane metadata with empty payload (`ICMP`, `ICMPv6`, `ARP`).
    #[inline(always)]
    pub const fn control(proto: PacketProto) -> Self {
        Self::l4(proto, 0, b"")
    }

    /// Constructs UDP datagram metadata for fast-path bypass classification.
    #[inline(always)]
    pub const fn udp(dst_port: u16, payload: &'a [u8]) -> Self {
        Self::l4(PacketProto::Udp, dst_port, payload)
    }

    /// Constructs raw L4 TCP metadata (`http_path = None`).
    #[inline(always)]
    pub const fn tcp(dst_port: u16, payload: &'a [u8]) -> Self {
        Self::l4(PacketProto::Tcp, dst_port, payload)
    }

    /// Constructs HTTP/WSS request metadata for `zero-proxy` route bypass classification.
    #[inline(always)]
    pub const fn http(dst_port: u16, path: &'a str, is_websocket_upgrade: bool) -> Self {
        let mut meta = Self::l4(PacketProto::Tcp, dst_port, b"");
        meta.http_path = Some(path);
        meta.is_websocket_upgrade = is_websocket_upgrade;
        meta
    }

    /// Constructs IPv4 ICMP control-plane metadata.
    #[inline(always)]
    pub const fn icmp() -> Self {
        Self::control(PacketProto::Icmp)
    }

    /// Constructs IPv6 ICMPv6 control-plane metadata.
    #[inline(always)]
    pub const fn icmpv6() -> Self {
        Self::control(PacketProto::IcmpV6)
    }

    /// Constructs Ethernet ARP control-plane metadata.
    #[inline(always)]
    pub const fn arp() -> Self {
        Self::control(PacketProto::Arp)
    }

    /// Attaches concrete UMEM frame coordinates and session metadata (zero copy).
    #[inline(always)]
    pub const fn with_umem_frame(
        mut self,
        frame_id: u32,
        offset: u16,
        len: u16,
        flow_hash: u32,
        session_id: u64,
        ts_ns: u64,
    ) -> Self {
        self.frame_id = frame_id;
        self.offset = offset;
        self.len = len;
        self.flow_hash = flow_hash;
        self.session_id = session_id;
        self.ts_ns = ts_ns;
        self
    }
}

/// Static monomorphized bypass hook trait linked at compile time.
pub trait StackBypassHook: Send + Sync + 'static {
    /// Static ASCII name of this bypass hook.
    fn hook_name(&self) -> &'static str;

    /// Classifies `meta` without dynamic dispatch or heap allocation.
    fn classify(&self, meta: &PacketMeta<'_>) -> BypassAction;

    /// Builds a 64-byte cache-line-aligned [`UmemHandoffDesc`] for a claimed `slot`.
    #[inline(always)]
    fn make_handoff_desc(&self, meta: &PacketMeta<'_>, slot: u32) -> UmemHandoffDesc {
        let mut flags = UMEM_FLAG_TUNNEL;
        if meta.is_websocket_upgrade {
            flags |= UMEM_FLAG_PROXY_HANDOFF;
        }
        let route_slot = if slot <= u32::from(u16::MAX) {
            slot as u16
        } else {
            u16::MAX
        };
        UmemHandoffDesc {
            frame_id: meta.frame_id,
            offset: meta.offset,
            len: meta.len,
            flags,
            flow_hash: meta.flow_hash,
            ts_ns: meta.ts_ns,
            session_id: meta.session_id,
            proto_port: (u32::from(meta.proto.proto_num()) << 16) | u32::from(meta.dst_port),
            route_slot,
            action_tag: UMEM_HANDOFF_ACTION_TAKEOVER,
            _reserved: [0u8; 24],
        }
    }
}

/// Compile-time binary composition of two [`StackBypassHook`] implementations.
///
/// Hook `A` runs first; if it returns [`BypassAction::PassToProxy`], classification
/// falls through to hook `B`. Both hooks monomorphize into a single inline decision tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StaticBypassChain<A: StackBypassHook, B: StackBypassHook>(pub A, pub B);

impl<A: StackBypassHook, B: StackBypassHook> StackBypassHook for StaticBypassChain<A, B> {
    #[inline(always)]
    fn hook_name(&self) -> &'static str {
        self.0.hook_name()
    }

    #[inline(always)]
    fn classify(&self, meta: &PacketMeta<'_>) -> BypassAction {
        match self.0.classify(meta) {
            BypassAction::PassToProxy => self.1.classify(meta),
            claimed => claimed,
        }
    }
}

/// Terminal fail-safe hook preserving SSH (`tcp/22`), raw `tcp/80` ACME/HTTP,
/// `ICMP`, `ICMPv6`, and `ARP` in [`BypassAction::PassToKernel`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelSafetyBypassHook;

impl StackBypassHook for KernelSafetyBypassHook {
    #[inline(always)]
    fn hook_name(&self) -> &'static str {
        "kernel_safety_guard"
    }

    #[inline(always)]
    fn classify(&self, meta: &PacketMeta<'_>) -> BypassAction {
        match meta.proto {
            PacketProto::Icmp | PacketProto::IcmpV6 | PacketProto::Arp => {
                BypassAction::PassToKernel
            }
            PacketProto::Tcp if meta.dst_port == 22 => BypassAction::PassToKernel,
            PacketProto::Tcp if meta.dst_port == 80 && meta.http_path.is_none() => {
                BypassAction::PassToKernel
            }
            _ => BypassAction::PassToProxy,
        }
    }
}

/// Returns `true` when `payload` is at least [`BVPN_MIN_UDP_PAYLOAD_BYTES`] bytes
/// and starts with the 8-byte `"BVPN0001"` wire magic.
#[inline(always)]
pub fn is_bvpn0001_magic(payload: &[u8]) -> bool {
    payload.len() >= BVPN_MIN_UDP_PAYLOAD_BYTES
        && payload[0] == BVPN_MAGIC[0]
        && payload[1] == BVPN_MAGIC[1]
        && payload[2] == BVPN_MAGIC[2]
        && payload[3] == BVPN_MAGIC[3]
        && payload[4] == BVPN_MAGIC[4]
        && payload[5] == BVPN_MAGIC[5]
        && payload[6] == BVPN_MAGIC[6]
        && payload[7] == BVPN_MAGIC[7]
}

/// Matches an HTTP request target against `expected_prefix` (stripping `?query`)
/// without regexes or heap allocation.
#[inline(always)]
pub fn matches_relay_path(raw_path: &str, expected_prefix: &str) -> bool {
    let clean = match raw_path.split_once('?') {
        Some((p, _)) => p,
        None => raw_path,
    };
    if clean == expected_prefix {
        return true;
    }
    match clean.strip_prefix(expected_prefix) {
        Some(rest) => rest.starts_with('/'),
        None => false,
    }
}

/// Specialized compile-time bypass hook for BlindVPN's `BVPN0001` UDP data plane
/// (`udp/443`, `udp/51820`) and `/vpn/api/relay` WebSocket upgrade path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindVpnUmemStack {
    /// UDP destination ports eligible for `BVPN0001` UMEM takeover.
    pub udp_ports: [u16; 2],
    /// WebSocket upgrade path claimed into UMEM.
    pub wss_path: &'static str,
    /// UMEM slot index assigned to matched UDP datagrams.
    pub udp_slot: u32,
    /// UMEM slot index assigned to matched WSS relay upgrades.
    pub wss_slot: u32,
}

impl BlindVpnUmemStack {
    /// Constructs the default BlindVPN UMEM bypass hook (`udp/[443, 51820]` + `/vpn/api/relay`).
    pub const fn new() -> Self {
        Self {
            udp_ports: [BYPASS_UDP_PORT_HTTPS, BYPASS_UDP_PORT_WG],
            wss_path: BYPASS_WSS_RELAY_PATH,
            udp_slot: BYPASS_SLOT_BVPN_UDP,
            wss_slot: BYPASS_SLOT_BVPN_WSS,
        }
    }

    /// Constructs a custom-configured BlindVPN UMEM bypass hook.
    pub const fn with_config(
        udp_ports: [u16; 2],
        wss_path: &'static str,
        udp_slot: u32,
        wss_slot: u32,
    ) -> Self {
        Self {
            udp_ports,
            wss_path,
            udp_slot,
            wss_slot,
        }
    }
}

impl Default for BlindVpnUmemStack {
    fn default() -> Self {
        Self::new()
    }
}

impl StackBypassHook for BlindVpnUmemStack {
    #[inline(always)]
    fn hook_name(&self) -> &'static str {
        "blindvpn_umem_stack"
    }

    #[inline(always)]
    fn classify(&self, meta: &PacketMeta<'_>) -> BypassAction {
        match meta.proto {
            PacketProto::Icmp | PacketProto::IcmpV6 | PacketProto::Arp => {
                BypassAction::PassToKernel
            }
            PacketProto::Tcp => {
                if meta.dst_port == 22 {
                    return BypassAction::PassToKernel;
                }
                if meta.dst_port == 80 && meta.http_path.is_none() {
                    return BypassAction::PassToKernel;
                }
                if meta.is_websocket_upgrade {
                    if let Some(path) = meta.http_path {
                        if matches_relay_path(path, self.wss_path) {
                            return BypassAction::TakeOverUmem(self.wss_slot);
                        }
                    }
                }
                BypassAction::PassToProxy
            }
            PacketProto::Udp => {
                let port_match =
                    meta.dst_port == self.udp_ports[0] || meta.dst_port == self.udp_ports[1];
                if port_match && is_bvpn0001_magic(meta.payload) {
                    BypassAction::TakeOverUmem(self.udp_slot)
                } else {
                    BypassAction::PassToProxy
                }
            }
            PacketProto::Other(_) => BypassAction::PassToKernel,
        }
    }
}

/// Default compile-time linked bypass hook chain: kernel safety guard followed by
/// [`BlindVpnUmemStack`].
pub type BlindVpnBypassHook = StaticBypassChain<KernelSafetyBypassHook, BlindVpnUmemStack>;

/// Returns the default compile-time linked bypass chain for `zero-proxy`.
#[inline(always)]
pub const fn default_bypass_hook() -> BlindVpnBypassHook {
    StaticBypassChain(KernelSafetyBypassHook, BlindVpnUmemStack::new())
}

/// Point-in-time snapshot of [`BypassDispatchTable`] counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BypassDispatchSnapshot {
    /// Total frames/streams claimed by UMEM (`TakeOverUmem`).
    pub takeover_umem: u64,
    /// Total frames/streams routed to `zero-proxy` (`PassToProxy`).
    pub pass_to_proxy: u64,
    /// Total frames deferred untouched to the Linux kernel (`PassToKernel`).
    pub pass_to_kernel: u64,
    /// Descriptors successfully pushed into the UMEM SPSC ring.
    pub ring_enqueued: u64,
    /// Descriptors dropped because the UMEM SPSC ring was full.
    pub ring_dropped: u64,
}

/// Compile-time monomorphized bypass dispatch table pairing a static hook `H`
/// with lock-free atomic telemetry counters.
#[derive(Debug)]
pub struct BypassDispatchTable<H: StackBypassHook> {
    hook: H,
    takeover_umem: AtomicU64,
    pass_to_proxy: AtomicU64,
    pass_to_kernel: AtomicU64,
    ring_enqueued: AtomicU64,
    ring_dropped: AtomicU64,
}

impl<H: StackBypassHook> BypassDispatchTable<H> {
    /// Constructs a new static bypass dispatch table wrapping `hook`.
    pub const fn new(hook: H) -> Self {
        Self {
            hook,
            takeover_umem: AtomicU64::new(0),
            pass_to_proxy: AtomicU64::new(0),
            pass_to_kernel: AtomicU64::new(0),
            ring_enqueued: AtomicU64::new(0),
            ring_dropped: AtomicU64::new(0),
        }
    }

    /// Borrows the underlying compile-time linked hook.
    #[inline(always)]
    pub fn hook(&self) -> &H {
        &self.hook
    }

    /// Classifies `meta` through the monomorphized hook `H` and updates counters.
    #[inline(always)]
    pub fn classify(&self, meta: &PacketMeta<'_>) -> BypassAction {
        let action = self.hook.classify(meta);
        match action {
            BypassAction::TakeOverUmem(_) => {
                self.takeover_umem.fetch_add(1, Ordering::Relaxed);
            }
            BypassAction::PassToProxy => {
                self.pass_to_proxy.fetch_add(1, Ordering::Relaxed);
            }
            BypassAction::PassToKernel => {
                self.pass_to_kernel.fetch_add(1, Ordering::Relaxed);
            }
        }
        action
    }

    /// Classifies `meta` and, on [`BypassAction::TakeOverUmem`], pushes the
    /// 64-byte [`UmemHandoffDesc`] directly into `ring` with zero heap allocation.
    #[inline]
    pub fn dispatch_to_ring(
        &self,
        meta: &PacketMeta<'_>,
        ring: &AlignedUmemSpscRing,
    ) -> BypassAction {
        let action = self.classify(meta);
        if let BypassAction::TakeOverUmem(slot) = action {
            let desc = self.hook.make_handoff_desc(meta, slot);
            if ring.try_push(desc) {
                self.ring_enqueued.fetch_add(1, Ordering::Relaxed);
            } else {
                self.ring_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        action
    }

    /// Classifies `meta` and, on [`BypassAction::TakeOverUmem`], pushes the
    /// 16-byte [`UmemDesc`] into legacy [`UmemSpscRing`].
    #[inline]
    pub fn dispatch_to_spsc(&self, meta: &PacketMeta<'_>, ring: &mut UmemSpscRing) -> BypassAction {
        let action = self.classify(meta);
        if let BypassAction::TakeOverUmem(slot) = action {
            let desc: UmemDesc = self.hook.make_handoff_desc(meta, slot).to_umem_desc();
            if ring.try_push(desc) {
                self.ring_enqueued.fetch_add(1, Ordering::Relaxed);
            } else {
                self.ring_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        action
    }

    /// Returns a lock-free snapshot of bypass dispatch counters.
    pub fn snapshot(&self) -> BypassDispatchSnapshot {
        BypassDispatchSnapshot {
            takeover_umem: self.takeover_umem.load(Ordering::Relaxed),
            pass_to_proxy: self.pass_to_proxy.load(Ordering::Relaxed),
            pass_to_kernel: self.pass_to_kernel.load(Ordering::Relaxed),
            ring_enqueued: self.ring_enqueued.load(Ordering::Relaxed),
            ring_dropped: self.ring_dropped.load(Ordering::Relaxed),
        }
    }
}

impl<H: StackBypassHook + Default> Default for BypassDispatchTable<H> {
    fn default() -> Self {
        Self::new(H::default())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        default_bypass_hook, BlindVpnBypassHook, BlindVpnUmemStack, BypassAction,
        BypassDispatchTable, KernelSafetyBypassHook, PacketMeta, StackBypassHook,
        StaticBypassChain, BYPASS_SLOT_BVPN_UDP, BYPASS_SLOT_BVPN_WSS,
    };
    use crate::umem_handoff::{AlignedUmemSpscRing, UMEM_HANDOFF_ACTION_TAKEOVER};

    #[test]
    fn static_bypass_chain_routes_bvpn_and_wss_and_passes_control_plane() {
        let table: BypassDispatchTable<BlindVpnBypassHook> =
            BypassDispatchTable::new(default_bypass_hook());
        let ring = AlignedUmemSpscRing::with_capacity(8).expect("ring");

        let bvpn_udp_443 = PacketMeta::udp(443, b"BVPN0001\x01\x00payload")
            .with_umem_frame(3, 42, 17, 0xCAFE_BABE, 77, 1234);
        let bvpn_udp_51820 = PacketMeta::udp(51820, b"BVPN0001\x10\x00init");
        let https_tcp_443 = PacketMeta::http(443, "/index.html", false);
        let wss_relay = PacketMeta::http(443, "/vpn/api/relay?token=abc", true)
            .with_umem_frame(4, 0, 0, 0x1122_3344, 88, 5678);
        let ssh_tcp_22 = PacketMeta::tcp(22, b"SSH-2.0-OpenSSH");
        let acme_tcp_80 = PacketMeta::tcp(80, b"GET /.well-known/acme-challenge/x");
        let junk_udp_443 = PacketMeta::udp(443, b"QUIC_PROBE_1234");

        let act_udp = table.dispatch_to_ring(&bvpn_udp_443, &ring);
        assert_eq!(act_udp, BypassAction::TakeOverUmem(BYPASS_SLOT_BVPN_UDP));
        assert_eq!(
            table.classify(&bvpn_udp_51820),
            BypassAction::TakeOverUmem(BYPASS_SLOT_BVPN_UDP)
        );
        assert_eq!(table.classify(&https_tcp_443), BypassAction::PassToProxy);
        assert_eq!(table.classify(&junk_udp_443), BypassAction::PassToProxy);
        assert_eq!(table.classify(&ssh_tcp_22), BypassAction::PassToKernel);
        assert_eq!(table.classify(&acme_tcp_80), BypassAction::PassToKernel);
        assert_eq!(
            table.dispatch_to_ring(&wss_relay, &ring),
            BypassAction::TakeOverUmem(BYPASS_SLOT_BVPN_WSS)
        );

        // Counterfactual assertions: VPN UDP/443 differs from HTTPS TCP/443, SSH TCP/22, and junk UDP/443.
        assert_ne!(act_udp, table.classify(&https_tcp_443));
        assert_ne!(act_udp, table.classify(&ssh_tcp_22));
        assert_ne!(act_udp, table.classify(&junk_udp_443));

        let d0 = ring.try_pop().expect("udp desc");
        assert_eq!(d0.frame_id, 3);
        assert_eq!(d0.session_id, 77);
        assert_eq!(d0.action_tag, UMEM_HANDOFF_ACTION_TAKEOVER);
        let d1 = ring.try_pop().expect("wss desc");
        assert_eq!(d1.frame_id, 4);
        assert_eq!(d1.route_slot, BYPASS_SLOT_BVPN_WSS as u16);

        let snap = table.snapshot();
        assert_eq!(snap.ring_enqueued, 2);
        assert_eq!(snap.ring_dropped, 0);
    }

    #[test]
    fn custom_static_chain_short_circuits_cleanly() {
        struct CustomSlotHook;
        impl StackBypassHook for CustomSlotHook {
            fn hook_name(&self) -> &'static str {
                "custom_slot"
            }
            fn classify(&self, meta: &PacketMeta<'_>) -> BypassAction {
                if matches!(meta.proto, super::PacketProto::Udp) && meta.dst_port == 9999 {
                    BypassAction::TakeOverUmem(9)
                } else {
                    BypassAction::PassToProxy
                }
            }
        }
        let chain = StaticBypassChain(
            KernelSafetyBypassHook,
            StaticBypassChain(CustomSlotHook, BlindVpnUmemStack::new()),
        );
        assert_eq!(
            chain.classify(&PacketMeta::udp(9999, b"any")),
            BypassAction::TakeOverUmem(9)
        );
        assert_eq!(
            chain.classify(&PacketMeta::tcp(22, b"ssh")),
            BypassAction::PassToKernel
        );
    }
}
