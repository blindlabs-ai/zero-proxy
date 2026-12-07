#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! General-purpose `BLIND_UMEM0` zero-copy DMA descriptor ring and fair-share
//! CPU-cap (`10%` default leeway) handoff API for `zero-proxy`.
//!
//! Any tunnel or network engine (such as `blindvpn`, custom `AF_XDP` forwarders,
//! or isolated OS compartments) can implement [`UmemPacketHook`] to steer packets
//! in-place inside a shared fixed-frame [`UmemArena`] without `sk_buff` copies or
//! loopback TCP serialization.

/// Standard 4096-byte page-aligned `AF_XDP` UMEM frame size.
pub const UMEM_FRAME_SIZE: usize = 4096;

/// Handoff descriptor action tag: uninitialized / none.
pub const UMEM_HANDOFF_ACTION_NONE: u16 = 0;
/// Handoff descriptor action tag: claim frame directly into UMEM (`TakeOverUmem`).
pub const UMEM_HANDOFF_ACTION_TAKEOVER: u16 = 1;
/// Handoff descriptor action tag: pass frame to `zero-proxy` (`PassToProxy`).
pub const UMEM_HANDOFF_ACTION_PROXY: u16 = 2;
/// Handoff descriptor action tag: pass frame untouched to kernel stack (`PassToKernel`).
pub const UMEM_HANDOFF_ACTION_KERNEL: u16 = 3;

/// Default conservative fair-share CPU ceiling (`10%`, leaving `5%` headroom
/// under `15%` hypervisor fair-share limits such as BuyVM `SLICE 512`).
pub const DEFAULT_FAIR_SHARE_CPU_CAP_PCT: u8 = 10;

/// Bitflag indicating the frame carries an encrypted tunnel payload.
pub const UMEM_FLAG_TUNNEL: u32 = 1 << 0;
/// Bitflag indicating the frame targets `zero-proxy` HTTP/TLS/WSS termination.
pub const UMEM_FLAG_PROXY_HANDOFF: u32 = 1 << 1;
/// Bitflag indicating the frame targets local edge DNS processing.
pub const UMEM_FLAG_LOCAL_DNS: u32 = 1 << 2;
/// Bitflag indicating the frame carries a 10-byte `virtio_net_hdr` prefix.
pub const UMEM_FLAG_VNET_HDR: u32 = 1 << 3;

/// 16-byte `#[repr(C)]` zero-copy descriptor passed across the `BLIND_UMEM0`
/// SPSC handoff ring between NIC RX/TX, tunnel engines, and `zero-proxy`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UmemDesc {
    /// Index of the 4096-byte frame slot inside [`UmemArena`].
    pub frame_id: u32,
    /// Byte offset of the L2/L3/L4 payload inside the frame slot.
    pub offset: u16,
    /// Payload length in bytes (`offset + len <= UMEM_FRAME_SIZE`).
    pub len: u16,
    /// Control bitflags (`UMEM_FLAG_*`).
    pub flags: u32,
    /// Precomputed 32-bit flow hash for RSS / `fq_codel` steering.
    pub flow_hash: u32,
}

/// 64-byte cache-line-aligned `#[repr(C, align(64))]` UMEM handoff descriptor
/// shared across `zero-proxy` and `blindvpn` (`BLIND_UMEM0` SPSC ABI).
///
/// The leading 16 bytes match [`UmemDesc`] field-for-field, followed by
/// monotonic timestamp, `BVPN0001` session id, L4 protocol/port metadata,
/// compile-time route slot, and action tag padded to one 64-byte cache line.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UmemHandoffDesc {
    /// Index of the frame slot inside the UMEM arena.
    pub frame_id: u32,
    /// Byte offset of the L2/L3/L4 payload inside the frame slot.
    pub offset: u16,
    /// Payload length in bytes (`offset + len <= frame_size`).
    pub len: u16,
    /// Control bitflags (`UMEM_FLAG_*`).
    pub flags: u32,
    /// Precomputed 32-bit flow hash for RSS / `fq_codel` steering.
    pub flow_hash: u32,
    /// Monotonic RX/TX timestamp in nanoseconds.
    pub ts_ns: u64,
    /// Associated `BVPN0001` session identifier (`0` if unassociated).
    pub session_id: u64,
    /// Packed L4 protocol and destination port (`((proto as u32) << 16) | dst_port`).
    pub proto_port: u32,
    /// Compile-time bypass route slot index.
    pub route_slot: u16,
    /// Handoff action tag (`UMEM_HANDOFF_ACTION_*`).
    pub action_tag: u16,
    /// Zeroed cache-line padding to 64 bytes.
    pub _reserved: [u8; 24],
}

impl Default for UmemHandoffDesc {
    fn default() -> Self {
        Self {
            frame_id: 0,
            offset: 0,
            len: 0,
            flags: 0,
            flow_hash: 0,
            ts_ns: 0,
            session_id: 0,
            proto_port: 0,
            route_slot: 0,
            action_tag: 0,
            _reserved: [0u8; 24],
        }
    }
}

impl From<UmemDesc> for UmemHandoffDesc {
    #[inline]
    fn from(desc: UmemDesc) -> Self {
        Self {
            frame_id: desc.frame_id,
            offset: desc.offset,
            len: desc.len,
            flags: desc.flags,
            flow_hash: desc.flow_hash,
            ..Self::default()
        }
    }
}

impl UmemHandoffDesc {
    /// Converts the leading 16-byte header of this handoff descriptor into [`UmemDesc`].
    #[inline]
    pub const fn to_umem_desc(self) -> UmemDesc {
        UmemDesc {
            frame_id: self.frame_id,
            offset: self.offset,
            len: self.len,
            flags: self.flags,
            flow_hash: self.flow_hash,
        }
    }

    /// Validates that `offset + len <= frame_size`.
    #[inline]
    pub const fn fits_frame(self, frame_size: usize) -> bool {
        (self.offset as usize).saturating_add(self.len as usize) <= frame_size
    }

    #[inline]
    fn to_words(self) -> [u64; 8] {
        let w0 = u64::from(self.frame_id)
            | (u64::from(self.offset) << 32)
            | (u64::from(self.len) << 48);
        let w1 = u64::from(self.flags) | (u64::from(self.flow_hash) << 32);
        let w4 = u64::from(self.proto_port)
            | (u64::from(self.route_slot) << 32)
            | (u64::from(self.action_tag) << 48);
        let r0 = u64::from_le_bytes([
            self._reserved[0],
            self._reserved[1],
            self._reserved[2],
            self._reserved[3],
            self._reserved[4],
            self._reserved[5],
            self._reserved[6],
            self._reserved[7],
        ]);
        let r1 = u64::from_le_bytes([
            self._reserved[8],
            self._reserved[9],
            self._reserved[10],
            self._reserved[11],
            self._reserved[12],
            self._reserved[13],
            self._reserved[14],
            self._reserved[15],
        ]);
        let r2 = u64::from_le_bytes([
            self._reserved[16],
            self._reserved[17],
            self._reserved[18],
            self._reserved[19],
            self._reserved[20],
            self._reserved[21],
            self._reserved[22],
            self._reserved[23],
        ]);
        [w0, w1, self.ts_ns, self.session_id, w4, r0, r1, r2]
    }

    #[inline]
    fn from_words(w: [u64; 8]) -> Self {
        let r0 = w[5].to_le_bytes();
        let r1 = w[6].to_le_bytes();
        let r2 = w[7].to_le_bytes();
        let mut reserved = [0u8; 24];
        reserved[..8].copy_from_slice(&r0);
        reserved[8..16].copy_from_slice(&r1);
        reserved[16..24].copy_from_slice(&r2);
        Self {
            frame_id: w[0] as u32,
            offset: (w[0] >> 32) as u16,
            len: (w[0] >> 48) as u16,
            flags: w[1] as u32,
            flow_hash: (w[1] >> 32) as u32,
            ts_ns: w[2],
            session_id: w[3],
            proto_port: w[4] as u32,
            route_slot: (w[4] >> 32) as u16,
            action_tag: (w[4] >> 48) as u16,
            _reserved: reserved,
        }
    }
}

/// Cache-line-isolated (`align(64)`) SPSC ring index header preventing false
/// sharing between consumer `head` and producer `tail` across CPU cores.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct UmemRingHeader {
    /// Consumer read cursor (updated with `Ordering::Release`).
    pub head: core::sync::atomic::AtomicU32,
    _pad0: [u8; 60],
    /// Producer write cursor (updated with `Ordering::Release`).
    pub tail: core::sync::atomic::AtomicU32,
    _pad1: [u8; 60],
}

impl UmemRingHeader {
    /// Constructs a zero-initialized cache-line-isolated SPSC ring header.
    pub const fn new() -> Self {
        Self {
            head: core::sync::atomic::AtomicU32::new(0),
            _pad0: [0u8; 60],
            tail: core::sync::atomic::AtomicU32::new(0),
            _pad1: [0u8; 60],
        }
    }

    /// Current approximate occupancy (`tail.wrapping_sub(head)`).
    #[inline]
    pub fn len(&self) -> u32 {
        let tail = self.tail.load(core::sync::atomic::Ordering::Acquire);
        let head = self.head.load(core::sync::atomic::Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    /// Returns `true` when `head == tail`.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for UmemRingHeader {
    fn default() -> Self {
        Self::new()
    }
}

#[repr(C, align(64))]
struct AtomicUmemSlot([core::sync::atomic::AtomicU64; 8]);

impl AtomicUmemSlot {
    fn zeroed() -> Self {
        Self(core::array::from_fn(|_| {
            core::sync::atomic::AtomicU64::new(0)
        }))
    }

    #[inline]
    fn store(&self, words: [u64; 8]) {
        let mut idx = 0usize;
        while idx < 8 {
            self.0[idx].store(words[idx], core::sync::atomic::Ordering::Relaxed);
            idx += 1;
        }
    }

    #[inline]
    fn load(&self) -> [u64; 8] {
        [
            self.0[0].load(core::sync::atomic::Ordering::Relaxed),
            self.0[1].load(core::sync::atomic::Ordering::Relaxed),
            self.0[2].load(core::sync::atomic::Ordering::Relaxed),
            self.0[3].load(core::sync::atomic::Ordering::Relaxed),
            self.0[4].load(core::sync::atomic::Ordering::Relaxed),
            self.0[5].load(core::sync::atomic::Ordering::Relaxed),
            self.0[6].load(core::sync::atomic::Ordering::Relaxed),
            self.0[7].load(core::sync::atomic::Ordering::Relaxed),
        ]
    }
}

/// Lock-free, cache-line-aligned (`align(64)`) SPSC handoff ring carrying
/// 64-byte [`UmemHandoffDesc`] descriptors with `Acquire`/`Release` ordering
/// and zero heap allocations on the packet hot path.
pub struct AlignedUmemSpscRing {
    header: UmemRingHeader,
    slots: Vec<AtomicUmemSlot>,
    mask: usize,
    capacity: u32,
}

impl AlignedUmemSpscRing {
    /// Creates an aligned lock-free SPSC ring with `capacity` slots (`power of two >= 2`).
    pub fn with_capacity(capacity: usize) -> Option<Self> {
        if capacity < 2 || !capacity.is_power_of_two() {
            return None;
        }
        let cap_u32 = u32::try_from(capacity).ok()?;
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(AtomicUmemSlot::zeroed());
        }
        Some(Self {
            header: UmemRingHeader::new(),
            slots,
            mask: capacity - 1,
            capacity: cap_u32,
        })
    }

    /// Ring slot capacity.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Number of descriptors currently queued.
    #[inline]
    pub fn len(&self) -> usize {
        self.header.len() as usize
    }

    /// Returns `true` when the ring holds zero descriptors.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.header.is_empty()
    }

    /// Enqueues a 64-byte [`UmemHandoffDesc`] using SPSC `Acquire`/`Release` ordering.
    /// Returns `false` if the ring is full (zero heap allocation).
    #[inline]
    pub fn try_push(&self, desc: UmemHandoffDesc) -> bool {
        let tail = self.header.tail.load(core::sync::atomic::Ordering::Relaxed);
        let head = self.header.head.load(core::sync::atomic::Ordering::Acquire);
        if tail.wrapping_sub(head) >= self.capacity {
            return false;
        }
        let idx = (tail as usize) & self.mask;
        self.slots[idx].store(desc.to_words());
        self.header
            .tail
            .store(tail.wrapping_add(1), core::sync::atomic::Ordering::Release);
        true
    }

    /// Dequeues the oldest [`UmemHandoffDesc`] using SPSC `Acquire`/`Release` ordering.
    #[inline]
    pub fn try_pop(&self) -> Option<UmemHandoffDesc> {
        let head = self.header.head.load(core::sync::atomic::Ordering::Relaxed);
        let tail = self.header.tail.load(core::sync::atomic::Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = (head as usize) & self.mask;
        let desc = UmemHandoffDesc::from_words(self.slots[idx].load());
        self.header
            .head
            .store(head.wrapping_add(1), core::sync::atomic::Ordering::Release);
        Some(desc)
    }
}

const _: () = assert!(core::mem::size_of::<UmemDesc>() == 16);
const _: () = assert!(core::mem::size_of::<UmemHandoffDesc>() == 64);
const _: () = assert!(core::mem::align_of::<UmemHandoffDesc>() == 64);
const _: () = assert!(core::mem::size_of::<UmemRingHeader>() == 128);
const _: () = assert!(core::mem::align_of::<UmemRingHeader>() == 64);
const _: () = assert!(core::mem::size_of::<AtomicUmemSlot>() == 64);
const _: () = assert!(core::mem::align_of::<AtomicUmemSlot>() == 64);

/// Steering decision returned by a pluggable [`UmemPacketHook`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffVerdict {
    /// Forward the in-place mutated UMEM frame directly to NIC TX (0 copies).
    ForwardNicTx(UmemDesc),
    /// Hand off the UMEM descriptor to `zero-proxy` over the SPSC ring (0 copies).
    HandoffProxy(UmemDesc),
    /// Transmit an in-place synthesized local reply (e.g. DNS sinkhole) to NIC TX.
    LocalReply(UmemDesc),
    /// Drop the frame (rate-limited, invalid, or policy-rejected).
    DropRateLimited,
}

/// Fixed-frame zero-copy UMEM slab (`frame_count * UMEM_FRAME_SIZE` bytes).
#[derive(Debug, Clone)]
pub struct UmemArena {
    frames: Vec<u8>,
    frame_count: usize,
}

impl UmemArena {
    /// Allocates a contiguous `frame_count * 4096`-byte UMEM arena.
    /// Returns `None` if `frame_count == 0` or overflows `usize`.
    pub fn new(frame_count: usize) -> Option<Self> {
        if frame_count == 0 {
            return None;
        }
        let total = frame_count.checked_mul(UMEM_FRAME_SIZE)?;
        Some(Self {
            frames: vec![0u8; total],
            frame_count,
        })
    }

    /// Number of 4096-byte frames in this arena.
    pub fn frame_count(&self) -> usize {
        self.frame_count
    }

    /// Borrows the full 4096-byte frame for `frame_id`, or `None` if out of bounds.
    pub fn frame(&self, frame_id: u32) -> Option<&[u8]> {
        let idx = usize::try_from(frame_id).ok()?;
        if idx >= self.frame_count {
            return None;
        }
        let start = idx * UMEM_FRAME_SIZE;
        self.frames.get(start..start + UMEM_FRAME_SIZE)
    }

    /// Mutably borrows the full 4096-byte frame for `frame_id`, or `None` if out of bounds.
    pub fn frame_mut(&mut self, frame_id: u32) -> Option<&mut [u8]> {
        let idx = usize::try_from(frame_id).ok()?;
        if idx >= self.frame_count {
            return None;
        }
        let start = idx * UMEM_FRAME_SIZE;
        self.frames.get_mut(start..start + UMEM_FRAME_SIZE)
    }

    /// Borrows the exact payload slice referenced by `desc`, validating bounds.
    pub fn payload(&self, desc: UmemDesc) -> Option<&[u8]> {
        let frame = self.frame(desc.frame_id)?;
        let start = usize::from(desc.offset);
        let end = start.checked_add(usize::from(desc.len))?;
        frame.get(start..end)
    }
}

/// Power-of-two single-producer / single-consumer ring of [`UmemDesc`] entries.
#[derive(Debug, Clone)]
pub struct UmemSpscRing {
    slots: Vec<UmemDesc>,
    mask: usize,
    head: usize,
    tail: usize,
}

impl UmemSpscRing {
    /// Creates a ring with `capacity` slots (`capacity` must be a power of two >= 2).
    pub fn with_capacity(capacity: usize) -> Option<Self> {
        if capacity < 2 || !capacity.is_power_of_two() {
            return None;
        }
        Some(Self {
            slots: vec![UmemDesc::default(); capacity],
            mask: capacity - 1,
            head: 0,
            tail: 0,
        })
    }

    /// Number of descriptors currently queued.
    pub fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head)
    }

    /// Returns `true` when the ring holds zero descriptors.
    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Pushes one descriptor into the ring; returns `false` if full.
    pub fn try_push(&mut self, desc: UmemDesc) -> bool {
        if self.len() >= self.slots.len() {
            return false;
        }
        let idx = self.tail & self.mask;
        self.slots[idx] = desc;
        self.tail = self.tail.wrapping_add(1);
        true
    }

    /// Pops the oldest descriptor from the ring, or `None` if empty.
    pub fn try_pop(&mut self) -> Option<UmemDesc> {
        if self.is_empty() {
            return None;
        }
        let idx = self.head & self.mask;
        let desc = self.slots[idx];
        self.head = self.head.wrapping_add(1);
        Some(desc)
    }
}

/// Integer token-bucket throughput budget calibrated to a target CPU-cap percentage
/// (e.g. `10%` CPU leeway on a fair-share KVM slice).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FairShareBudget {
    bytes_per_sec: u64,
    burst_bytes: u64,
    tokens_bytes: u64,
    last_us: u64,
    cpu_cap_pct: u8,
}

impl FairShareBudget {
    /// Builds a budget from `cpu_cap_pct` (`0` = unbounded, `1..=100` = % of one core)
    /// and the measured single-core line capacity `single_core_mbps`.
    pub fn for_cpu_cap_pct(cpu_cap_pct: u8, single_core_mbps: u32) -> Self {
        let effective_pct = if cpu_cap_pct > 100 { 100 } else { cpu_cap_pct };
        let capped_mbps = (u64::from(single_core_mbps) * u64::from(effective_pct)) / 100u64;
        let bytes_per_sec = capped_mbps.saturating_mul(125_000);
        let burst_bytes = if bytes_per_sec == 0 {
            0
        } else {
            (bytes_per_sec / 4).max((UMEM_FRAME_SIZE as u64) * 4)
        };
        Self {
            bytes_per_sec,
            burst_bytes,
            tokens_bytes: burst_bytes,
            last_us: 0,
            cpu_cap_pct: effective_pct,
        }
    }

    /// Configured CPU-cap percentage (`0` = unbounded).
    pub fn cpu_cap_pct(&self) -> u8 {
        self.cpu_cap_pct
    }

    /// Sustained byte-per-second ceiling derived from the CPU cap (`0` = unbounded).
    pub fn bytes_per_sec(&self) -> u64 {
        self.bytes_per_sec
    }

    /// Consumes `pkt_bytes` at monotonic timestamp `now_us`.
    /// Returns `true` if admitted, `false` if the CPU-cap budget is exhausted.
    pub fn try_admit(&mut self, now_us: u64, pkt_bytes: usize) -> bool {
        if self.bytes_per_sec == 0 {
            return true;
        }
        let elapsed_us = now_us.saturating_sub(self.last_us);
        if elapsed_us > 0 {
            let added = ((u128::from(elapsed_us) * u128::from(self.bytes_per_sec)) / 1_000_000u128)
                as u64;
            if added > 0 {
                let next = self.tokens_bytes.saturating_add(added);
                self.tokens_bytes = if next > self.burst_bytes {
                    self.burst_bytes
                } else {
                    next
                };
                self.last_us = now_us;
            }
        }
        let cost = pkt_bytes as u64;
        if self.tokens_bytes >= cost {
            self.tokens_bytes -= cost;
            true
        } else {
            false
        }
    }
}

/// Pluggable zero-copy packet processor trait for wiring any tunnel or filter
/// into `zero-proxy`'s `BLIND_UMEM0` descriptor pipeline.
pub trait UmemPacketHook {
    /// Processes `desc` in-place inside `frame` (`4096` bytes) and returns the
    /// zero-copy routing verdict.
    fn on_umem_frame(&mut self, desc: UmemDesc, frame: &mut [u8]) -> HandoffVerdict;
}

/// Counters recorded by [`UmemHandoffPipeline`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HandoffStats {
    /// Frames forwarded directly to NIC TX with zero copies.
    pub forwarded_nic_tx: u64,
    /// Frames handed off to `zero-proxy` over the SPSC ring with zero copies.
    pub handed_off_proxy: u64,
    /// Local replies synthesized in-place (e.g. edge DNS).
    pub local_replies: u64,
    /// Frames shed by the fair-share CPU-cap governor or ring backpressure.
    pub dropped_rate_limited: u64,
}

/// General-purpose zero-copy `NIC RX -> Hook -> (NIC TX | zero-proxy SPSC)` pipeline.
pub struct UmemHandoffPipeline {
    /// Shared fixed-frame UMEM arena.
    pub arena: UmemArena,
    /// Outbound descriptor ring to NIC TX.
    pub nic_tx: UmemSpscRing,
    /// Outbound descriptor ring into `zero-proxy`.
    pub proxy_rx: UmemSpscRing,
    /// Fair-share CPU-cap throughput governor.
    pub budget: FairShareBudget,
    /// Monotonic pipeline counters.
    pub stats: HandoffStats,
}

impl UmemHandoffPipeline {
    /// Constructs a new zero-copy handoff pipeline with `frame_count` UMEM slots,
    /// `ring_capacity` SPSC descriptors per ring, and a `FairShareBudget`.
    pub fn new(frame_count: usize, ring_capacity: usize, budget: FairShareBudget) -> Option<Self> {
        Some(Self {
            arena: UmemArena::new(frame_count)?,
            nic_tx: UmemSpscRing::with_capacity(ring_capacity)?,
            proxy_rx: UmemSpscRing::with_capacity(ring_capacity)?,
            budget,
            stats: HandoffStats::default(),
        })
    }

    /// Processes a single received UMEM descriptor at timestamp `now_us` through `hook`.
    pub fn process_rx<H: UmemPacketHook>(
        &mut self,
        now_us: u64,
        desc: UmemDesc,
        hook: &mut H,
    ) -> HandoffVerdict {
        if !self.budget.try_admit(now_us, usize::from(desc.len)) {
            self.stats.dropped_rate_limited = self.stats.dropped_rate_limited.saturating_add(1);
            return HandoffVerdict::DropRateLimited;
        }
        let Some(frame) = self.arena.frame_mut(desc.frame_id) else {
            self.stats.dropped_rate_limited = self.stats.dropped_rate_limited.saturating_add(1);
            return HandoffVerdict::DropRateLimited;
        };
        let verdict = hook.on_umem_frame(desc, frame);
        match verdict {
            HandoffVerdict::ForwardNicTx(out) => {
                if self.nic_tx.try_push(out) {
                    self.stats.forwarded_nic_tx = self.stats.forwarded_nic_tx.saturating_add(1);
                    HandoffVerdict::ForwardNicTx(out)
                } else {
                    self.stats.dropped_rate_limited =
                        self.stats.dropped_rate_limited.saturating_add(1);
                    HandoffVerdict::DropRateLimited
                }
            }
            HandoffVerdict::HandoffProxy(out) => {
                if self.proxy_rx.try_push(out) {
                    self.stats.handed_off_proxy = self.stats.handed_off_proxy.saturating_add(1);
                    HandoffVerdict::HandoffProxy(out)
                } else {
                    self.stats.dropped_rate_limited =
                        self.stats.dropped_rate_limited.saturating_add(1);
                    HandoffVerdict::DropRateLimited
                }
            }
            HandoffVerdict::LocalReply(out) => {
                if self.nic_tx.try_push(out) {
                    self.stats.local_replies = self.stats.local_replies.saturating_add(1);
                    HandoffVerdict::LocalReply(out)
                } else {
                    self.stats.dropped_rate_limited =
                        self.stats.dropped_rate_limited.saturating_add(1);
                    HandoffVerdict::DropRateLimited
                }
            }
            HandoffVerdict::DropRateLimited => {
                self.stats.dropped_rate_limited = self.stats.dropped_rate_limited.saturating_add(1);
                HandoffVerdict::DropRateLimited
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FairShareBudget, HandoffVerdict, UmemDesc, UmemHandoffPipeline, UmemPacketHook,
        DEFAULT_FAIR_SHARE_CPU_CAP_PCT, UMEM_FLAG_PROXY_HANDOFF, UMEM_FLAG_TUNNEL,
    };

    struct XorSteerHook {
        mask: u8,
    }

    impl UmemPacketHook for XorSteerHook {
        fn on_umem_frame(&mut self, desc: UmemDesc, frame: &mut [u8]) -> HandoffVerdict {
            let start = usize::from(desc.offset);
            let end = start.saturating_add(usize::from(desc.len));
            if let Some(slice) = frame.get_mut(start..end) {
                for b in slice.iter_mut() {
                    *b ^= self.mask;
                }
            }
            if (desc.flags & UMEM_FLAG_PROXY_HANDOFF) != 0 {
                HandoffVerdict::HandoffProxy(desc)
            } else {
                HandoffVerdict::ForwardNicTx(desc)
            }
        }
    }

    #[test]
    fn umem_zero_copy_handoff_and_10pct_cpu_cap_counterfactual() {
        let budget_10pct = FairShareBudget::for_cpu_cap_pct(DEFAULT_FAIR_SHARE_CPU_CAP_PCT, 1800);
        assert_eq!(budget_10pct.cpu_cap_pct(), 10);
        assert_eq!(budget_10pct.bytes_per_sec(), 180 * 125_000);

        let mut pipe = UmemHandoffPipeline::new(16, 16, budget_10pct).expect("pipeline");
        let mut hook = XorSteerHook { mask: 0x5A };

        // Write payload directly into UMEM frame 0, steer to zero-proxy with zero copies.
        pipe.arena.frame_mut(0).expect("f0")[..4].copy_from_slice(&[0x10, 0x20, 0x30, 0x40]);
        let d_proxy = UmemDesc {
            frame_id: 0,
            offset: 0,
            len: 4,
            flags: UMEM_FLAG_TUNNEL | UMEM_FLAG_PROXY_HANDOFF,
            flow_hash: 0x1234_5678,
        };
        assert_eq!(
            pipe.process_rx(0, d_proxy, &mut hook),
            HandoffVerdict::HandoffProxy(d_proxy)
        );
        let popped = pipe.proxy_rx.try_pop().expect("proxy desc");
        assert_eq!(
            pipe.arena.payload(popped),
            Some(&[0x10 ^ 0x5A, 0x20 ^ 0x5A, 0x30 ^ 0x5A, 0x40 ^ 0x5A][..])
        );
        assert_eq!(pipe.stats.handed_off_proxy, 1);

        // Counterfactual: 10% CPU cap sheds flood once 250ms burst is exhausted vs unbounded 0%.
        let mut capped = FairShareBudget::for_cpu_cap_pct(10, 100); // 10 Mbps
        let mut unbounded = FairShareBudget::for_cpu_cap_pct(0, 100);
        let (mut ok_capped, mut ok_unbounded) = (0usize, 0usize);
        for _ in 0..400 {
            if capped.try_admit(0, 1400) {
                ok_capped += 1;
            }
            if unbounded.try_admit(0, 1400) {
                ok_unbounded += 1;
            }
        }
        assert_eq!(ok_unbounded, 400);
        assert!(ok_capped > 0 && ok_capped < 400);
        assert_ne!(ok_capped, ok_unbounded);
        assert!(capped.try_admit(100_000, 1400));
    }

    #[test]
    fn aligned_umem_handoff_desc_and_spsc_ring_laws() {
        use super::{
            AlignedUmemSpscRing, UmemHandoffDesc, UmemRingHeader, UMEM_FRAME_SIZE,
            UMEM_HANDOFF_ACTION_TAKEOVER, UMEM_FLAG_TUNNEL,
        };
        assert_eq!(core::mem::size_of::<UmemHandoffDesc>(), 64);
        assert_eq!(core::mem::align_of::<UmemHandoffDesc>(), 64);
        assert_eq!(core::mem::size_of::<UmemRingHeader>(), 128);
        assert_eq!(core::mem::align_of::<UmemRingHeader>(), 64);

        let ring = AlignedUmemSpscRing::with_capacity(4).expect("power-of-two capacity");
        assert!(AlignedUmemSpscRing::with_capacity(3).is_none());
        assert!(ring.is_empty());

        let d0 = UmemHandoffDesc {
            frame_id: 7,
            offset: 42,
            len: 128,
            flags: UMEM_FLAG_TUNNEL,
            flow_hash: 0xDEAD_BEEF,
            ts_ns: 9_876_543,
            session_id: 0x0123_4567_89AB_CDEF,
            proto_port: (17u32 << 16) | 443,
            route_slot: 1,
            action_tag: UMEM_HANDOFF_ACTION_TAKEOVER,
            _reserved: [0u8; 24],
        };
        assert!(d0.fits_frame(UMEM_FRAME_SIZE));
        assert!(ring.try_push(d0));
        assert_eq!(ring.len(), 1);

        let mut d1 = d0;
        d1.frame_id = 8;
        d1.session_id ^= 1;
        assert!(ring.try_push(d1));
        assert!(ring.try_push(d1));
        assert!(ring.try_push(d1));
        assert!(!ring.try_push(d1), "full ring must fail closed");

        let p0 = ring.try_pop().expect("pop d0");
        assert_eq!(p0, d0);
        let p1 = ring.try_pop().expect("pop d1");
        assert_eq!(p1, d1);
        assert_ne!(p0.session_id, p1.session_id);
        assert!(ring.try_push(d0), "freed slot accepts push on wraparound");
    }
}
