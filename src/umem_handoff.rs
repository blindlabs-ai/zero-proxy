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

/// Default conservative fair-share CPU ceiling (`10%`, leaving `5%` headroom
/// under `15%` hypervisor fair-share limits such as BuyVM `SLICE 512`).
pub const DEFAULT_FAIR_SHARE_CPU_CAP_PCT: u8 = 10;

/// Bitflag indicating the frame carries an encrypted tunnel payload.
pub const UMEM_FLAG_TUNNEL: u32 = 1 << 0;
/// Bitflag indicating the frame targets `zero-proxy` HTTP/TLS/WSS termination.
pub const UMEM_FLAG_PROXY_HANDOFF: u32 = 1 << 1;
/// Bitflag indicating the frame targets local edge DNS processing.
pub const UMEM_FLAG_LOCAL_DNS: u32 = 1 << 2;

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
}
