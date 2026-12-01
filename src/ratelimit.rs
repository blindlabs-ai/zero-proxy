use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::error::ProxyError;

const SET_WAYS: usize = 4;

const TOKEN_SCALE: u64 = 1_000;
const TOKEN_BITS: u32 = 26;
const TOKEN_MASK: u64 = (1u64 << TOKEN_BITS) - 1;

const TS_BITS: u32 = 35;
const TS_SHIFT: u32 = TOKEN_BITS;
const TS_MASK: u64 = ((1u64 << TS_BITS) - 1) << TS_SHIFT;
const TS_MAX: u64 = (1u64 << TS_BITS) - 2;

const GEN_TAG_SHIFT: u32 = TS_SHIFT + TS_BITS;
const GEN_TAG_MASK: u64 = 0x3;
const RATE_LOCK_BIT: u64 = 1u64 << 63;

const CONN_ACTIVE_MASK: u64 = 0xFFFF_FFFF;
const CONN_IS_V6_BIT: u64 = 1u64 << 32;
const CONN_GEN_SHIFT: u32 = 33;
const CONN_GEN_MASK: u64 = (1u64 << 30) - 1;
const CONN_BUSY_BIT: u64 = 1u64 << 63;

const V6_HASH_SALT: u64 = 0x9e37_79b9_7f4a_7c15;

const PROXY_V2_SIG: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];

/// Maximum burst tokens representable in the packed 26-bit milli-token field.
pub const MAX_BURST_TOKENS: u64 = TOKEN_MASK / TOKEN_SCALE;

#[derive(Clone, Copy, PartialEq, Eq)]
struct CanonicalIp {
    key: u64,
    is_v6: bool,
}

struct ClaimGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> ClaimGuard<'a> {
    fn acquire(flag: &'a AtomicBool) -> Self {
        while flag
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            std::hint::spin_loop();
        }
        Self { flag }
    }
}

impl Drop for ClaimGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

struct RateSlot {
    key: AtomicU64,
    meta: AtomicU64,
    state: AtomicU64,
    last_touch: AtomicU64,
}

impl RateSlot {
    fn new() -> Self {
        Self {
            key: AtomicU64::new(0),
            meta: AtomicU64::new(0),
            state: AtomicU64::new(0),
            last_touch: AtomicU64::new(0),
        }
    }
}

struct RateSet {
    ways: [RateSlot; SET_WAYS],
    claiming: AtomicBool,
}

impl RateSet {
    fn new() -> Self {
        Self {
            ways: [
                RateSlot::new(),
                RateSlot::new(),
                RateSlot::new(),
                RateSlot::new(),
            ],
            claiming: AtomicBool::new(false),
        }
    }
}

/// Lock-free, fixed-memory, 4-way set-associative exact-key atomic token-bucket rate limiter.
///
/// Each slot tracks a full canonical 64-bit IPv4 or IPv6 `/64` key alongside a generation-tagged
/// `(last_refill_ms + 1, tokens_milli)` atomic state word and LRU touch counter, eliminating
/// hash-collision poisoning between unrelated tenants with zero per-request allocations.
pub struct RateLimiter {
    sets: Box<[RateSet]>,
    set_mask: usize,
    requested_shards: usize,
    rate_per_sec: u64,
    capacity_milli: u64,
    seed: u64,
    epoch: Instant,
    touch_seq: AtomicU64,
}

impl RateLimiter {
    /// Creates a new 4-way set-associative rate limiter with a randomized per-instance hash seed.
    ///
    /// Setting `rate_per_sec == 0` disables rate limiting cleanly.
    pub fn new(shards: usize, rate_per_sec: u64, burst: u64) -> Result<Self, ProxyError> {
        Self::with_seed(shards, rate_per_sec, burst, random_seed())
    }

    /// Creates a new 4-way set-associative rate limiter with an explicit seed (useful for deterministic tests).
    pub fn with_seed(
        shards: usize,
        rate_per_sec: u64,
        burst: u64,
        seed: u64,
    ) -> Result<Self, ProxyError> {
        let num_sets = set_count_for_shards(shards, "rate limit shards must be a power of 2")?;
        if rate_per_sec > 0 {
            if burst == 0 {
                return Err(ProxyError::Config("rate limit burst must be > 0 when rps > 0"));
            }
            if burst > MAX_BURST_TOKENS {
                return Err(ProxyError::Config("rate limit burst exceeds 67108 token limit"));
            }
        }
        let mut sets = Vec::with_capacity(num_sets);
        for _ in 0..num_sets {
            sets.push(RateSet::new());
        }
        Ok(Self {
            sets: sets.into_boxed_slice(),
            set_mask: num_sets - 1,
            requested_shards: shards,
            rate_per_sec,
            capacity_milli: burst.saturating_mul(TOKEN_SCALE),
            seed,
            epoch: Instant::now(),
            touch_seq: AtomicU64::new(0),
        })
    }

    /// Returns the number of logical bucket slots configured.
    pub fn shard_count(&self) -> usize {
        self.requested_shards
    }

    /// Attempts to consume 1 request token for `ip` using the limiter's monotonic clock.
    pub fn allow_ip(&self, ip: IpAddr) -> bool {
        if self.rate_per_sec == 0 {
            return true;
        }
        self.allow_ip_at(ip, self.current_ms())
    }

    /// Attempts to consume 1 request token for `ip` at an explicit monotonic millisecond timestamp.
    pub fn allow_ip_at(&self, ip: IpAddr, now_ms: u64) -> bool {
        if self.rate_per_sec == 0 {
            return true;
        }
        let bounded_now = now_ms.min(TS_MAX);
        let canon = canonical_ip(ip);
        let set_idx = set_index(canon, self.seed, self.set_mask);
        let Some(set) = self.sets.get(set_idx) else {
            return true;
        };

        loop {
            let mut saw_busy = false;
            for slot in &set.ways {
                let s1 = slot.state.load(Ordering::Acquire);
                if (s1 & RATE_LOCK_BIT) != 0 {
                    saw_busy = true;
                    continue;
                }
                let m1 = slot.meta.load(Ordering::Acquire);
                let gen1 = m1 >> 1;
                if gen1 == 0 {
                    continue;
                }
                let is_v6 = (m1 & 1) != 0;
                let k_read = slot.key.load(Ordering::Acquire);
                let m2 = slot.meta.load(Ordering::Acquire);
                let s2 = slot.state.load(Ordering::Acquire);
                if m2 != m1
                    || (s2 & RATE_LOCK_BIT) != 0
                    || ((s2 >> GEN_TAG_SHIFT) & GEN_TAG_MASK) != (gen1 & GEN_TAG_MASK)
                {
                    saw_busy = true;
                    continue;
                }
                if k_read == canon.key && is_v6 == canon.is_v6 {
                    if let Some(allowed) =
                        self.try_consume_existing(slot, m1, gen1, s2, bounded_now)
                    {
                        return allowed;
                    }
                    saw_busy = true;
                    break;
                }
            }

            if saw_busy {
                std::hint::spin_loop();
                continue;
            }

            let claim = ClaimGuard::acquire(&set.claiming);
            let mut empty_idx = None;
            let mut lru_idx = 0usize;
            let mut lru_touch = u64::MAX;
            let mut found_hit = false;

            for (idx, slot) in set.ways.iter().enumerate() {
                let m = slot.meta.load(Ordering::Acquire);
                let g = m >> 1;
                if g == 0 {
                    if empty_idx.is_none() {
                        empty_idx = Some(idx);
                    }
                    continue;
                }
                let is_v6 = (m & 1) != 0;
                if slot.key.load(Ordering::Acquire) == canon.key && is_v6 == canon.is_v6 {
                    found_hit = true;
                    break;
                }
                let touch = slot.last_touch.load(Ordering::Acquire);
                if touch < lru_touch {
                    lru_touch = touch;
                    lru_idx = idx;
                }
            }

            if found_hit {
                drop(claim);
                continue;
            }

            let victim_idx = empty_idx.unwrap_or(lru_idx);
            let victim = &set.ways[victim_idx];
            victim.state.fetch_or(RATE_LOCK_BIT, Ordering::AcqRel);
            let old_gen = victim.meta.load(Ordering::Acquire) >> 1;
            let new_gen = next_nonzero_gen(old_gen, (1u64 << 63) - 1);
            let new_meta = (new_gen << 1) | u64::from(canon.is_v6);
            let next_tokens = self.capacity_milli.saturating_sub(TOKEN_SCALE);
            let new_state = pack_rate_state(new_gen, bounded_now, next_tokens);

            victim.key.store(canon.key, Ordering::Release);
            victim.meta.store(new_meta, Ordering::Release);
            victim.last_touch.store(self.next_touch(), Ordering::Release);
            victim.state.store(new_state, Ordering::Release);
            drop(claim);
            return true;
        }
    }

    /// Returns whole seconds (>= 1) until `ip` refills at least 1 request token.
    pub fn retry_after_secs(&self, ip: IpAddr) -> u64 {
        if self.rate_per_sec == 0 {
            return 1;
        }
        self.retry_after_secs_at(ip, self.current_ms())
    }

    /// Returns whole seconds (>= 1) until `ip` refills at least 1 token at `now_ms`.
    pub fn retry_after_secs_at(&self, ip: IpAddr, now_ms: u64) -> u64 {
        if self.rate_per_sec == 0 {
            return 1;
        }
        let bounded_now = now_ms.min(TS_MAX);
        let canon = canonical_ip(ip);
        let set_idx = set_index(canon, self.seed, self.set_mask);
        let Some(set) = self.sets.get(set_idx) else {
            return 1;
        };

        for _ in 0..8 {
            let mut saw_busy = false;
            for slot in &set.ways {
                let s1 = slot.state.load(Ordering::Acquire);
                if (s1 & RATE_LOCK_BIT) != 0 {
                    saw_busy = true;
                    continue;
                }
                let m1 = slot.meta.load(Ordering::Acquire);
                let gen1 = m1 >> 1;
                if gen1 == 0 {
                    continue;
                }
                let is_v6 = (m1 & 1) != 0;
                let k_read = slot.key.load(Ordering::Acquire);
                let m2 = slot.meta.load(Ordering::Acquire);
                let s2 = slot.state.load(Ordering::Acquire);
                if m2 != m1
                    || (s2 & RATE_LOCK_BIT) != 0
                    || ((s2 >> GEN_TAG_SHIFT) & GEN_TAG_MASK) != (gen1 & GEN_TAG_MASK)
                {
                    saw_busy = true;
                    continue;
                }
                if k_read == canon.key && is_v6 == canon.is_v6 {
                    let (last_ms, tokens) = unpack_rate_state(s2);
                    let elapsed_ms = bounded_now.saturating_sub(last_ms);
                    let refill = elapsed_ms.saturating_mul(self.rate_per_sec);
                    let available = tokens.saturating_add(refill).min(self.capacity_milli);
                    if available >= TOKEN_SCALE {
                        return 1;
                    }
                    let deficit_milli = TOKEN_SCALE - available;
                    let wait_ms = deficit_milli.div_ceil(self.rate_per_sec);
                    return wait_ms.div_ceil(1_000).max(1);
                }
            }
            if !saw_busy {
                break;
            }
            std::hint::spin_loop();
        }
        1
    }

    fn try_consume_existing(
        &self,
        slot: &RateSlot,
        expected_meta: u64,
        expected_gen: u64,
        initial_state: u64,
        bounded_now: u64,
    ) -> Option<bool> {
        let mut current = initial_state;
        loop {
            if (current & RATE_LOCK_BIT) != 0
                || ((current >> GEN_TAG_SHIFT) & GEN_TAG_MASK) != (expected_gen & GEN_TAG_MASK)
                || slot.meta.load(Ordering::Acquire) != expected_meta
            {
                return None;
            }

            let (last_ms, tokens) = unpack_rate_state(current);
            let elapsed_ms = bounded_now.saturating_sub(last_ms);
            // Since 1 token == 1000 milli-tokens, rate_per_sec tokens/sec == rate_per_sec milli-tokens/ms.
            let refill = elapsed_ms.saturating_mul(self.rate_per_sec);
            let available = tokens.saturating_add(refill).min(self.capacity_milli);

            slot.last_touch.store(self.next_touch(), Ordering::Relaxed);
            if available < TOKEN_SCALE {
                return Some(false);
            }

            let next_tokens = available - TOKEN_SCALE;
            let next_ms = bounded_now.max(last_ms);
            let next_packed = pack_rate_state(expected_gen, next_ms, next_tokens);

            match slot.state.compare_exchange_weak(
                current,
                next_packed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(true),
                Err(observed) => current = observed,
            }
        }
    }

    fn current_ms(&self) -> u64 {
        let elapsed = self.epoch.elapsed().as_millis();
        if elapsed > u128::from(TS_MAX) {
            TS_MAX
        } else {
            elapsed as u64
        }
    }

    fn next_touch(&self) -> u64 {
        self.touch_seq.fetch_add(1, Ordering::Relaxed) + 1
    }
}

struct ConnSlot {
    key: AtomicU64,
    ctrl: AtomicU64,
    last_touch: AtomicU64,
}

impl ConnSlot {
    fn new() -> Self {
        Self {
            key: AtomicU64::new(0),
            ctrl: AtomicU64::new(0),
            last_touch: AtomicU64::new(0),
        }
    }
}

/// Lock-free, fixed-memory, 4-way set-associative exact-key per-IP active-connection tracker.
///
/// Active slots (`active > 0`) are pinned until every `ConnGuard` drops; only idle slots
/// (`active == 0`) are eligible for LRU eviction within the 4-way set.
pub struct IpConnLimiter {
    slots: Box<[ConnSlot]>,
    set_claims: Box<[AtomicBool]>,
    set_mask: usize,
    requested_shards: usize,
    max_conns_per_ip: u32,
    seed: u64,
    touch_seq: AtomicU64,
}

/// RAII guard for an active per-IP connection slot.
///
/// Atomically decrements the pinned slot's active counter on `Drop` with zero heap
/// allocations and zero mutexes.
pub struct ConnGuard {
    limiter: Arc<IpConnLimiter>,
    slot_idx: usize,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.limiter.slots.get(self.slot_idx) {
            slot.ctrl.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl IpConnLimiter {
    /// Creates a new 4-way set-associative per-IP connection limiter with a randomized hash seed.
    pub fn new(shards: usize, max_conns_per_ip: u32) -> Result<Self, ProxyError> {
        Self::with_seed(shards, max_conns_per_ip, random_seed())
    }

    /// Creates a new 4-way set-associative per-IP connection limiter with an explicit seed.
    pub fn with_seed(
        shards: usize,
        max_conns_per_ip: u32,
        seed: u64,
    ) -> Result<Self, ProxyError> {
        if max_conns_per_ip == 0 {
            return Err(ProxyError::Config("max_conns_per_ip must be > 0"));
        }
        let num_sets =
            set_count_for_shards(shards, "per-ip conn shards must be a power of 2")?;
        let total_slots = num_sets * SET_WAYS;
        let mut slots = Vec::with_capacity(total_slots);
        for _ in 0..total_slots {
            slots.push(ConnSlot::new());
        }
        let mut set_claims = Vec::with_capacity(num_sets);
        for _ in 0..num_sets {
            set_claims.push(AtomicBool::new(false));
        }
        Ok(Self {
            slots: slots.into_boxed_slice(),
            set_claims: set_claims.into_boxed_slice(),
            set_mask: num_sets - 1,
            requested_shards: shards,
            max_conns_per_ip,
            seed,
            touch_seq: AtomicU64::new(0),
        })
    }

    /// Returns the number of logical bucket slots configured.
    pub fn shard_count(&self) -> usize {
        self.requested_shards
    }

    /// Returns the maximum concurrent connections permitted per canonical IP key.
    pub fn max_conns_per_ip(&self) -> u32 {
        self.max_conns_per_ip
    }

    /// Returns the current active connection count for `ip`.
    pub fn active_for_ip(&self, ip: IpAddr) -> u32 {
        let canon = canonical_ip(ip);
        let set_idx = set_index(canon, self.seed, self.set_mask);
        let base = set_idx * SET_WAYS;
        let Some(ways) = self.slots.get(base..base + SET_WAYS) else {
            return 0;
        };

        loop {
            let mut saw_busy = false;
            for slot in ways {
                let c1 = slot.ctrl.load(Ordering::Acquire);
                if (c1 & CONN_BUSY_BIT) != 0 {
                    saw_busy = true;
                    continue;
                }
                let gen1 = (c1 >> CONN_GEN_SHIFT) & CONN_GEN_MASK;
                if gen1 == 0 {
                    continue;
                }
                let is_v6 = (c1 & CONN_IS_V6_BIT) != 0;
                let k_read = slot.key.load(Ordering::Acquire);
                let c2 = slot.ctrl.load(Ordering::Acquire);
                if (c2 & CONN_BUSY_BIT) != 0 || ((c2 >> CONN_GEN_SHIFT) & CONN_GEN_MASK) != gen1 {
                    saw_busy = true;
                    continue;
                }
                if k_read == canon.key && is_v6 == canon.is_v6 {
                    return (c2 & CONN_ACTIVE_MASK) as u32;
                }
            }
            if !saw_busy {
                return 0;
            }
            std::hint::spin_loop();
        }
    }

    /// Attempts to acquire one active connection slot for `ip` using a lock-free CAS loop.
    ///
    /// Returns an RAII `ConnGuard` that decrements the pinned slot atomically on `Drop`, or `None`
    /// if the IP is already at `max_conns_per_ip` (or all 4 ways in the set are actively pinned).
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let canon = canonical_ip(ip);
        let set_idx = set_index(canon, self.seed, self.set_mask);
        let base = set_idx * SET_WAYS;
        let ways = self.slots.get(base..base + SET_WAYS)?;
        let claim_flag = self.set_claims.get(set_idx)?;

        loop {
            let mut saw_busy = false;
            for (way_idx, slot) in ways.iter().enumerate() {
                let c1 = slot.ctrl.load(Ordering::Acquire);
                if (c1 & CONN_BUSY_BIT) != 0 {
                    saw_busy = true;
                    continue;
                }
                let gen1 = (c1 >> CONN_GEN_SHIFT) & CONN_GEN_MASK;
                if gen1 == 0 {
                    continue;
                }
                let is_v6 = (c1 & CONN_IS_V6_BIT) != 0;
                let k_read = slot.key.load(Ordering::Acquire);
                let c2 = slot.ctrl.load(Ordering::Acquire);
                if (c2 & CONN_BUSY_BIT) != 0 || ((c2 >> CONN_GEN_SHIFT) & CONN_GEN_MASK) != gen1 {
                    saw_busy = true;
                    continue;
                }
                if k_read == canon.key && is_v6 == canon.is_v6 {
                    match self.try_increment_existing(slot, gen1, c2) {
                        ExistingConnOutcome::Acquired => {
                            return Some(ConnGuard {
                                limiter: Arc::clone(self),
                                slot_idx: base + way_idx,
                            });
                        }
                        ExistingConnOutcome::AtLimit => return None,
                        ExistingConnOutcome::Evicted => {
                            saw_busy = true;
                            break;
                        }
                    }
                }
            }

            if saw_busy {
                std::hint::spin_loop();
                continue;
            }

            let claim = ClaimGuard::acquire(claim_flag);
            let mut empty_idx = None;
            let mut lru_idx = None;
            let mut lru_touch = u64::MAX;
            let mut found_hit = false;

            for (idx, slot) in ways.iter().enumerate() {
                let c = slot.ctrl.load(Ordering::Acquire);
                let g = (c >> CONN_GEN_SHIFT) & CONN_GEN_MASK;
                if g == 0 {
                    if empty_idx.is_none() {
                        empty_idx = Some(idx);
                    }
                    continue;
                }
                let is_v6 = (c & CONN_IS_V6_BIT) != 0;
                if slot.key.load(Ordering::Acquire) == canon.key && is_v6 == canon.is_v6 {
                    found_hit = true;
                    break;
                }
                if (c & CONN_ACTIVE_MASK) == 0 {
                    let touch = slot.last_touch.load(Ordering::Acquire);
                    if touch <= lru_touch {
                        lru_touch = touch;
                        lru_idx = Some(idx);
                    }
                }
            }

            if found_hit {
                drop(claim);
                continue;
            }

            let Some(victim_idx) = empty_idx.or(lru_idx) else {
                drop(claim);
                return None;
            };
            let victim = &ways[victim_idx];
            if self.try_claim_idle_conn_slot(victim, canon) {
                drop(claim);
                return Some(ConnGuard {
                    limiter: Arc::clone(self),
                    slot_idx: base + victim_idx,
                });
            }
            drop(claim);
        }
    }

    fn try_increment_existing(
        &self,
        slot: &ConnSlot,
        expected_gen: u64,
        initial_ctrl: u64,
    ) -> ExistingConnOutcome {
        let mut current = initial_ctrl;
        loop {
            if (current & CONN_BUSY_BIT) != 0
                || ((current >> CONN_GEN_SHIFT) & CONN_GEN_MASK) != expected_gen
            {
                return ExistingConnOutcome::Evicted;
            }
            let active = (current & CONN_ACTIVE_MASK) as u32;
            if active >= self.max_conns_per_ip {
                return ExistingConnOutcome::AtLimit;
            }
            match slot.ctrl.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    slot.last_touch.store(self.next_touch(), Ordering::Relaxed);
                    return ExistingConnOutcome::Acquired;
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn try_claim_idle_conn_slot(&self, slot: &ConnSlot, canon: CanonicalIp) -> bool {
        let mut current = slot.ctrl.load(Ordering::Acquire);
        loop {
            if (current & CONN_BUSY_BIT) != 0 || (current & CONN_ACTIVE_MASK) != 0 {
                return false;
            }
            let old_gen = (current >> CONN_GEN_SHIFT) & CONN_GEN_MASK;
            let new_gen = next_nonzero_gen(old_gen, CONN_GEN_MASK);
            let v6_bit = if canon.is_v6 { CONN_IS_V6_BIT } else { 0 };
            let busy_ctrl = CONN_BUSY_BIT | (new_gen << CONN_GEN_SHIFT) | v6_bit | 1;

            match slot.ctrl.compare_exchange_weak(
                current,
                busy_ctrl,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    slot.key.store(canon.key, Ordering::Release);
                    slot.last_touch.store(self.next_touch(), Ordering::Release);
                    slot.ctrl.fetch_and(!CONN_BUSY_BIT, Ordering::Release);
                    return true;
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn next_touch(&self) -> u64 {
        self.touch_seq.fetch_add(1, Ordering::Relaxed) + 1
    }
}

enum ExistingConnOutcome {
    Acquired,
    AtLimit,
    Evicted,
}

/// Parsed CIDR network prefix used to authenticate downstream reverse proxies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedProxyNet {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl TrustedProxyNet {
    /// Returns `true` if `ip` belongs to this CIDR range (normalizing IPv4-mapped IPv6 for IPv4 rules).
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V4 { net, mask }, IpAddr::V6(v6)) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    (u32::from(v4) & mask) == net
                } else {
                    false
                }
            }
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

/// Parses an IPv4 or IPv6 CIDR specification (or bare host IP as `/32` or `/128`).
pub fn parse_cidr(spec: &str) -> Result<TrustedProxyNet, ProxyError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::Config("trusted proxy cidr cannot be empty"));
    }

    if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
        if prefix_str.contains('/') || prefix_str.is_empty() {
            return Err(ProxyError::Config("invalid trusted proxy cidr syntax"));
        }
        let ip: IpAddr = addr_str
            .trim()
            .parse()
            .map_err(|_| ProxyError::Config("invalid ip in trusted proxy cidr"))?;
        let prefix: u32 = prefix_str
            .trim()
            .parse()
            .map_err(|_| ProxyError::Config("invalid prefix length in trusted proxy cidr"))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(ProxyError::Config("ipv4 cidr prefix exceeds 32"));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                Ok(TrustedProxyNet::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(ProxyError::Config("ipv6 cidr prefix exceeds 128"));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(TrustedProxyNet::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|_| ProxyError::Config("invalid trusted proxy ip"))?;
        Ok(match ip {
            IpAddr::V4(v4) => TrustedProxyNet::V4 {
                net: u32::from(v4),
                mask: u32::MAX,
            },
            IpAddr::V6(v6) => TrustedProxyNet::V6 {
                net: u128::from(v6),
                mask: u128::MAX,
            },
        })
    }
}

/// Fail-closed client IP extraction across `X-Forwarded-For` and `X-Real-IP`.
///
/// Ignores forwarding headers completely unless `peer_ip` matches at least one `TrustedProxyNet`.
/// When `peer_ip` is trusted, walks `X-Forwarded-For` right-to-left skipping trusted hops and
/// returns the rightmost untrusted hop (or fails closed to `peer_ip` on malformed entries).
pub fn extract_client_ip(
    peer_ip: IpAddr,
    trusted: &[TrustedProxyNet],
    xff: Option<&str>,
    x_real_ip: Option<&str>,
) -> IpAddr {
    if !is_trusted_ip(peer_ip, trusted) {
        return peer_ip;
    }

    if let Some(xff_val) = xff {
        let trimmed_xff = xff_val.trim();
        if !trimmed_xff.is_empty() {
            let mut last_trusted_hop = None;
            for raw_hop in trimmed_xff.split(',').rev() {
                let hop_str = raw_hop.trim();
                if hop_str.is_empty() {
                    return peer_ip;
                }
                let Ok(hop_ip) = hop_str.parse::<IpAddr>() else {
                    return peer_ip;
                };
                if is_trusted_ip(hop_ip, trusted) {
                    last_trusted_hop = Some(hop_ip);
                    continue;
                }
                return hop_ip;
            }
            if let Some(earliest_trusted) = last_trusted_hop {
                return earliest_trusted;
            }
            return peer_ip;
        }
    }

    if let Some(real_val) = x_real_ip {
        let trimmed_real = real_val.trim();
        if let Ok(real_ip) = trimmed_real.parse::<IpAddr>() {
            return real_ip;
        }
    }

    peer_ip
}

/// Parses an HAProxy PROXY protocol v2 binary header from `buf`.
///
/// Returns:
/// - `Ok(None)` if `buf` does not begin with a PROXY v2 signature (normal HTTP/TLS traffic),
///   or for valid `LOCAL` / `AF_UNSPEC` frames with no client IP override.
/// - `Ok(Some((src_ip, header_len)))` for valid `PROXY` IPv4 or IPv6 headers (including TLVs).
/// - `Err(ProxyError::BadRequest(_))` if a PROXY v2 signature is present but malformed/truncated.
pub fn parse_proxy_v2_header(buf: &[u8]) -> Result<Option<(IpAddr, usize)>, ProxyError> {
    if buf.len() < PROXY_V2_SIG.len() {
        if !buf.is_empty() && PROXY_V2_SIG.starts_with(buf) {
            return Err(ProxyError::BadRequest("truncated proxy v2 header"));
        }
        return Ok(None);
    }
    if buf[..PROXY_V2_SIG.len()] != PROXY_V2_SIG {
        return Ok(None);
    }
    if buf.len() < 16 {
        return Err(ProxyError::BadRequest("truncated proxy v2 header"));
    }

    let ver_cmd = buf[12];
    let version = ver_cmd >> 4;
    if version != 2 {
        return Err(ProxyError::BadRequest("invalid proxy v2 version"));
    }
    let cmd = ver_cmd & 0x0f;
    let fam_proto = buf[13];
    let addr_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let total_len = 16usize
        .checked_add(addr_len)
        .ok_or(ProxyError::BadRequest("proxy v2 length overflow"))?;
    if buf.len() < total_len {
        return Err(ProxyError::BadRequest("truncated proxy v2 payload"));
    }

    match cmd {
        0x00 => Ok(None),
        0x01 => {
            let fam = fam_proto >> 4;
            let proto = fam_proto & 0x0f;
            if proto > 0x02 {
                return Err(ProxyError::BadRequest("invalid proxy v2 transport protocol"));
            }
            match fam {
                0x00 => Ok(None),
                0x01 => {
                    if addr_len < 12 {
                        return Err(ProxyError::BadRequest("invalid proxy v2 ipv4 address length"));
                    }
                    let src = IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));
                    Ok(Some((src, total_len)))
                }
                0x02 => {
                    if addr_len < 36 {
                        return Err(ProxyError::BadRequest("invalid proxy v2 ipv6 address length"));
                    }
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&buf[16..32]);
                    let src = IpAddr::V6(Ipv6Addr::from(octets));
                    Ok(Some((src, total_len)))
                }
                _ => Err(ProxyError::BadRequest("unsupported proxy v2 address family")),
            }
        }
        _ => Err(ProxyError::BadRequest("invalid proxy v2 command")),
    }
}

fn is_trusted_ip(ip: IpAddr, trusted: &[TrustedProxyNet]) -> bool {
    trusted.iter().any(|net| net.contains(ip))
}

fn set_count_for_shards(shards: usize, err_msg: &'static str) -> Result<usize, ProxyError> {
    if shards == 0 || !shards.is_power_of_two() {
        return Err(ProxyError::Config(err_msg));
    }
    Ok(if shards >= SET_WAYS {
        shards / SET_WAYS
    } else {
        1
    })
}

fn next_nonzero_gen(old_gen: u64, mask: u64) -> u64 {
    let next = (old_gen.wrapping_add(1)) & mask;
    if next == 0 {
        1
    } else {
        next
    }
}

fn pack_rate_state(gen: u64, last_ms: u64, tokens_milli: u64) -> u64 {
    ((gen & GEN_TAG_MASK) << GEN_TAG_SHIFT)
        | (((last_ms + 1) << TS_SHIFT) & TS_MASK)
        | (tokens_milli & TOKEN_MASK)
}

fn unpack_rate_state(packed: u64) -> (u64, u64) {
    let stored_ts = (packed & TS_MASK) >> TS_SHIFT;
    let last_ms = stored_ts.saturating_sub(1);
    let tokens = packed & TOKEN_MASK;
    (last_ms, tokens)
}

fn random_seed() -> u64 {
    let state = RandomState::new();
    let mut hasher = state.build_hasher();
    hasher.write_u64(V6_HASH_SALT);
    hasher.finish()
}

fn canonical_ip(ip: IpAddr) -> CanonicalIp {
    match ip {
        IpAddr::V4(v4) => CanonicalIp {
            key: u64::from(u32::from(v4)) | (1u64 << 32),
            is_v6: false,
        },
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                CanonicalIp {
                    key: u64::from(u32::from(v4)) | (1u64 << 32),
                    is_v6: false,
                }
            } else {
                let octets = v6.octets();
                let prefix64 = u64::from_be_bytes([
                    octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                    octets[7],
                ]);
                CanonicalIp {
                    key: prefix64,
                    is_v6: true,
                }
            }
        }
    }
}

fn set_index(canon: CanonicalIp, seed: u64, set_mask: usize) -> usize {
    let salt = if canon.is_v6 { V6_HASH_SALT } else { 0 };
    (fmix64(canon.key ^ seed ^ salt) as usize) & set_mask
}

#[inline]
const fn fmix64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^ (x >> 33)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::AtomicU32;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn burst_and_refill_exactness() {
        let limiter = RateLimiter::with_seed(64, 10, 5, 42).expect("valid limiter");
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

        for _ in 0..5 {
            assert!(limiter.allow_ip_at(ip, 1_000));
        }
        assert!(!limiter.allow_ip_at(ip, 1_000));
        assert!(!limiter.allow_ip_at(ip, 1_099));
        assert!(limiter.retry_after_secs_at(ip, 1_000) >= 1);

        // At 10 rps, 100 ms accrues exactly 1 token.
        assert!(limiter.allow_ip_at(ip, 1_100));
        assert!(!limiter.allow_ip_at(ip, 1_100));

        // After 1 second, bucket caps at burst = 5 (never exceeds capacity).
        for _ in 0..5 {
            assert!(limiter.allow_ip_at(ip, 2_100));
        }
        assert!(!limiter.allow_ip_at(ip, 2_100));
    }

    fn aliased_ip_pairs() -> [(IpAddr, IpAddr); 2] {
        [
            (
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped()),
            ),
            (
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0xffff, 0, 0, 99)),
            ),
        ]
    }

    #[test]
    fn ipv4_mapped_and_v6_prefix_normalization() {
        let limiter = RateLimiter::with_seed(1024, 1, 2, 99).expect("valid limiter");
        for (a, b) in aliased_ip_pairs() {
            assert!(limiter.allow_ip_at(a, 100));
            assert!(limiter.allow_ip_at(b, 100));
            assert!(!limiter.allow_ip_at(a, 100));
        }
    }

    #[test]
    fn validation_and_disabled_mode() {
        assert!(RateLimiter::with_seed(0, 10, 10, 1).is_err());
        assert!(RateLimiter::with_seed(3, 10, 10, 1).is_err());
        assert!(RateLimiter::with_seed(16, 10, 0, 1).is_err());
        assert!(RateLimiter::with_seed(16, 10, MAX_BURST_TOKENS + 1, 1).is_err());

        let disabled = RateLimiter::with_seed(16, 0, 0, 1).expect("disabled limiter");
        assert_eq!(disabled.shard_count(), 16);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for _ in 0..32 {
            assert!(disabled.allow_ip_at(ip, 0));
        }
        assert_eq!(disabled.retry_after_secs(ip), 1);
    }

    #[test]
    fn concurrent_cas_grants_exact_burst() {
        let limiter = Arc::new(RateLimiter::with_seed(64, 5, 20, 777).expect("limiter"));
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let lim = Arc::clone(&limiter);
            handles.push(thread::spawn(move || {
                let mut granted = 0usize;
                for _ in 0..16 {
                    if lim.allow_ip_at(ip, 500) {
                        granted += 1;
                    }
                }
                granted
            }));
        }
        let mut total_granted = 0usize;
        for h in handles {
            total_granted += h.join().expect("worker joined");
        }
        assert_eq!(total_granted, 20);
    }

    #[test]
    fn four_way_exact_key_collision_immunity() {
        // 4 shards == exactly 1 set of 4 ways, forcing all 4 distinct IPs into the exact same set.
        let limiter = RateLimiter::with_seed(4, 1, 2, 123).expect("single-set 4-way limiter");
        let ips = [
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)),
            IpAddr::V6(Ipv6Addr::new(0x0000, 0x0001, 0xc633, 0x6401, 0, 0, 0, 1)),
        ];

        // Noisy tenant 0 exhausts its full burst and is denied.
        assert!(limiter.allow_ip_at(ips[0], 1_000));
        assert!(limiter.allow_ip_at(ips[0], 1_000));
        let noisy_denied = limiter.allow_ip_at(ips[0], 1_000);
        assert!(!noisy_denied);

        // Counterfactual knockout: all 3 colliding set neighbors remain 100% unthrottled.
        for neighbor in &ips[1..] {
            let neighbor_allowed = limiter.allow_ip_at(*neighbor, 1_000);
            assert_ne!(neighbor_allowed, noisy_denied);
            assert!(limiter.allow_ip_at(*neighbor, 1_000));
            assert!(!limiter.allow_ip_at(*neighbor, 1_000));
        }

        // Same collision immunity check for IpConnLimiter inside a single 4-way set.
        let conn_lim =
            Arc::new(IpConnLimiter::with_seed(4, 1, 123).expect("single-set 4-way conn limiter"));
        let g0 = conn_lim.try_acquire(ips[0]).expect("ip0 slot");
        let ip0_second = conn_lim.try_acquire(ips[0]);
        assert!(ip0_second.is_none());

        let g1 = conn_lim.try_acquire(ips[1]);
        assert_ne!(g1.is_some(), ip0_second.is_some());
        let g2 = conn_lim.try_acquire(ips[2]);
        let g3 = conn_lim.try_acquire(ips[3]);
        assert!(g1.is_some() && g2.is_some() && g3.is_some());

        // 5th distinct IP cannot evict while all 4 ways are actively pinned.
        let ip4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
        assert!(conn_lim.try_acquire(ip4).is_none());

        // Dropping g0 makes way 0 idle and evictable by ip4 without disturbing g1..g3.
        drop(g0);
        let g4 = conn_lim.try_acquire(ip4);
        assert!(g4.is_some());
        assert_eq!(conn_lim.active_for_ip(ips[1]), 1);
        assert_eq!(conn_lim.active_for_ip(ip4), 1);
        drop((g1, g2, g3, g4));
    }

    #[test]
    fn rate_limiter_lru_eviction_within_four_way_set() {
        let limiter = RateLimiter::with_seed(4, 1, 1, 7).expect("single-set limiter");
        let ip_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let ip_c = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
        let ip_d = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4));
        let ip_e = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5));

        assert!(limiter.allow_ip_at(ip_a, 100));
        assert!(limiter.allow_ip_at(ip_b, 100));
        assert!(limiter.allow_ip_at(ip_c, 100));
        assert!(limiter.allow_ip_at(ip_d, 100));
        // Touch ip_a again so ip_b becomes LRU.
        assert!(!limiter.allow_ip_at(ip_a, 100));

        // 5th IP evicts LRU (ip_b), leaving ip_a, ip_c, ip_d intact and still throttled at t=100.
        assert!(limiter.allow_ip_at(ip_e, 100));
        assert!(!limiter.allow_ip_at(ip_a, 100));
        assert!(!limiter.allow_ip_at(ip_c, 100));
        assert!(!limiter.allow_ip_at(ip_d, 100));
        assert!(!limiter.allow_ip_at(ip_e, 100));
    }

    #[test]
    fn ip_conn_limiter_cap_and_raii_drop() {
        let limiter = Arc::new(IpConnLimiter::with_seed(1024, 2, 12345).expect("valid limiter"));
        assert_eq!(limiter.shard_count(), 1024);
        assert_eq!(limiter.max_conns_per_ip(), 2);

        let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));

        assert_eq!(limiter.active_for_ip(ip_a), 0);
        let g1 = limiter.try_acquire(ip_a).expect("1st slot");
        assert_eq!(limiter.active_for_ip(ip_a), 1);
        let g2 = limiter.try_acquire(ip_a).expect("2nd slot");
        assert_eq!(limiter.active_for_ip(ip_a), 2);

        // Counterfactual: 3rd concurrent slot for ip_a MUST be rejected.
        assert!(limiter.try_acquire(ip_a).is_none());
        assert_eq!(limiter.active_for_ip(ip_a), 2);

        // Independent IP still succeeds cleanly.
        let gb = limiter.try_acquire(ip_b).expect("ip_b slot");
        assert_eq!(limiter.active_for_ip(ip_b), 1);

        // Dropping g1 immediately frees 1 slot for ip_a.
        drop(g1);
        assert_eq!(limiter.active_for_ip(ip_a), 1);
        let g3 = limiter.try_acquire(ip_a).expect("re-acquired slot after drop");
        assert_eq!(limiter.active_for_ip(ip_a), 2);
        assert!(limiter.try_acquire(ip_a).is_none());

        drop(g2);
        drop(g3);
        drop(gb);
        assert_eq!(limiter.active_for_ip(ip_a), 0);
        assert_eq!(limiter.active_for_ip(ip_b), 0);
    }

    #[test]
    fn ip_conn_limiter_ipv4_mapped_and_v6_prefix() {
        let limiter = Arc::new(IpConnLimiter::with_seed(1024, 2, 99).expect("valid limiter"));
        for (a, b) in aliased_ip_pairs() {
            let g1 = limiter.try_acquire(a).expect("first slot");
            let g2 = limiter.try_acquire(b).expect("aliased second slot");
            assert!(limiter.try_acquire(a).is_none());
            drop((g1, g2));
            assert_eq!(limiter.active_for_ip(a), 0);
        }
    }

    #[test]
    fn ip_conn_limiter_validation_and_concurrent_cas() {
        assert!(IpConnLimiter::with_seed(0, 2, 1).is_err());
        assert!(IpConnLimiter::with_seed(3, 2, 1).is_err());
        assert!(IpConnLimiter::with_seed(16, 0, 1).is_err());

        let limiter = Arc::new(IpConnLimiter::with_seed(64, 2, 777).expect("limiter"));
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let peak = Arc::new(AtomicU32::new(0));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let lim = Arc::clone(&limiter);
            let pk = Arc::clone(&peak);
            handles.push(thread::spawn(move || {
                let mut acquired = 0usize;
                for _ in 0..16 {
                    if let Some(guard) = lim.try_acquire(ip) {
                        let cur = lim.active_for_ip(ip);
                        pk.fetch_max(cur, Ordering::AcqRel);
                        assert!(cur <= 2);
                        acquired += 1;
                        thread::yield_now();
                        drop(guard);
                    }
                }
                acquired
            }));
        }
        let mut total = 0usize;
        for h in handles {
            total += h.join().expect("worker joined");
        }
        assert!(total > 0);
        assert!(peak.load(Ordering::Acquire) <= 2);
        assert_eq!(limiter.active_for_ip(ip), 0);
    }

    #[test]
    fn cidr_and_fail_closed_client_ip_extraction() {
        let trusted = [
            parse_cidr("10.0.0.0/8").expect("v4 cidr"),
            parse_cidr("127.0.0.1").expect("bare host v4"),
            parse_cidr("fd00::/8").expect("v6 cidr"),
        ];
        assert!(parse_cidr("").is_err());
        assert!(parse_cidr("10.0.0.0/33").is_err());
        assert!(parse_cidr("fd00::/129").is_err());
        assert!(parse_cidr("not-an-ip/24").is_err());

        let spoofed_xff = Some("1.1.1.1, 203.0.113.42, 10.2.3.4");
        let untrusted_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let trusted_peer = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));

        // Counterfactual knockout: untrusted peer CANNOT spoof XFF/X-Real-IP, while trusted proxy extracts rightmost untrusted hop.
        let from_untrusted =
            extract_client_ip(untrusted_peer, &trusted, spoofed_xff, Some("8.8.8.8"));
        let from_trusted =
            extract_client_ip(trusted_peer, &trusted, spoofed_xff, Some("8.8.8.8"));
        assert_eq!(from_untrusted, untrusted_peer);
        assert_eq!(from_trusted, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)));
        assert_ne!(from_untrusted, from_trusted);

        // Malformed XFF fails closed back to peer_ip even when peer is trusted.
        let malformed = extract_client_ip(
            trusted_peer,
            &trusted,
            Some("1.1.1.1, bad-hop, 10.0.0.9"),
            Some("8.8.8.8"),
        );
        assert_eq!(malformed, trusted_peer);

        // Empty XFF falls back to X-Real-IP only when peer is trusted.
        let real_ip_res = extract_client_ip(trusted_peer, &trusted, None, Some("198.51.100.25"));
        assert_eq!(real_ip_res, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 25)));
    }

    #[test]
    fn proxy_v2_valid_and_malformed_headers() {
        // Non-PROXY HTTP traffic passes through as Ok(None).
        assert_eq!(parse_proxy_v2_header(b"GET / HTTP/1.1\r\n").expect("http"), None);
        assert_eq!(parse_proxy_v2_header(b"").expect("empty"), None);

        // Valid PROXY v2 IPv4 with a 4-byte TLV extension (total = 16 + 12 + 4 = 32 bytes).
        let mut v4_pkt = Vec::new();
        v4_pkt.extend_from_slice(&PROXY_V2_SIG);
        v4_pkt.push(0x21); // version 2, PROXY command
        v4_pkt.push(0x11); // AF_INET, STREAM
        v4_pkt.extend_from_slice(&16u16.to_be_bytes());
        v4_pkt.extend_from_slice(&[203, 0, 113, 55]); // src
        v4_pkt.extend_from_slice(&[10, 0, 0, 1]); // dst
        v4_pkt.extend_from_slice(&44444u16.to_be_bytes());
        v4_pkt.extend_from_slice(&443u16.to_be_bytes());
        v4_pkt.extend_from_slice(&[0x01, 0x00, 0x01, 0xaa]); // 4-byte TLV
        v4_pkt.extend_from_slice(b"GET /");
        let v4_parsed = parse_proxy_v2_header(&v4_pkt).expect("valid v4");
        assert_eq!(
            v4_parsed,
            Some((IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)), 32))
        );

        // Valid PROXY v2 IPv6 (total = 16 + 36 = 52 bytes).
        let v6_src = Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 1, 0, 0, 0, 42);
        let mut v6_pkt = Vec::new();
        v6_pkt.extend_from_slice(&PROXY_V2_SIG);
        v6_pkt.push(0x21);
        v6_pkt.push(0x21); // AF_INET6, STREAM
        v6_pkt.extend_from_slice(&36u16.to_be_bytes());
        v6_pkt.extend_from_slice(&v6_src.octets());
        v6_pkt.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6_pkt.extend_from_slice(&12345u16.to_be_bytes());
        v6_pkt.extend_from_slice(&443u16.to_be_bytes());
        let v6_parsed = parse_proxy_v2_header(&v6_pkt).expect("valid v6");
        assert_eq!(v6_parsed, Some((IpAddr::V6(v6_src), 52)));
        assert_ne!(v4_parsed, v6_parsed);

        // Valid LOCAL healthcheck header returns Ok(None).
        let mut local_pkt = Vec::new();
        local_pkt.extend_from_slice(&PROXY_V2_SIG);
        local_pkt.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        assert_eq!(parse_proxy_v2_header(&local_pkt).expect("local"), None);

        // Malformed headers: truncated, bad version, bad cmd, short IPv4/IPv6 len, unsupported family.
        assert!(parse_proxy_v2_header(&PROXY_V2_SIG[..6]).is_err());
        assert!(parse_proxy_v2_header(&PROXY_V2_SIG).is_err());
        let mut bad_ver = v4_pkt.clone();
        bad_ver[12] = 0x11;
        assert!(parse_proxy_v2_header(&bad_ver).is_err());
        let mut bad_cmd = v4_pkt.clone();
        bad_cmd[12] = 0x22;
        assert!(parse_proxy_v2_header(&bad_cmd).is_err());
        let mut bad_fam = v4_pkt.clone();
        bad_fam[13] = 0x31; // AF_UNIX
        assert!(parse_proxy_v2_header(&bad_fam).is_err());
        assert!(parse_proxy_v2_header(&v4_pkt[..20]).is_err());
        let mut short_v6 = v6_pkt.clone();
        short_v6[14..16].copy_from_slice(&12u16.to_be_bytes());
        assert!(parse_proxy_v2_header(&short_v6).is_err());
    }

    #[test]
    fn zero_prefix_ipv6_unspecified_not_confused_with_empty() {
        let limiter = RateLimiter::with_seed(4, 1, 1, 55).expect("limiter");
        let v6_zero = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        assert!(limiter.allow_ip_at(v6_zero, 100));
        assert!(!limiter.allow_ip_at(v6_zero, 100));

        let conn_lim = Arc::new(IpConnLimiter::with_seed(4, 1, 55).expect("conn limiter"));
        let g = conn_lim.try_acquire(v6_zero).expect("zero prefix slot");
        assert_eq!(conn_lim.active_for_ip(v6_zero), 1);
        assert!(conn_lim.try_acquire(v6_zero).is_none());
        drop(g);
        assert_eq!(conn_lim.active_for_ip(v6_zero), 0);
    }

    #[test]
    fn cidr_zero_prefix_and_v4_mapped_and_all_trusted_xff() {
        let any_v4 = parse_cidr("0.0.0.0/0").expect("0/0 v4");
        let any_v6 = parse_cidr("::/0").expect("::/0 v6");
        let net_10 = parse_cidr("10.0.0.0/8").expect("10/8");

        assert!(any_v4.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(!any_v6.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(net_10.contains(IpAddr::V6(Ipv4Addr::new(10, 9, 8, 7).to_ipv6_mapped())));
        assert!(!net_10.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        let trusted = [net_10];
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(
            extract_client_ip(peer, &trusted, Some("10.0.0.2, 10.0.0.3"), None),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
        assert_eq!(
            extract_client_ip(peer, &trusted, Some("198.51.100.1, "), Some("8.8.8.8")),
            peer
        );
    }

    #[test]
    fn retry_after_secs_calculation() {
        let limiter = RateLimiter::with_seed(16, 1, 1, 11).expect("limiter");
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));
        assert_eq!(limiter.retry_after_secs_at(ip, 1_000), 1);
        assert!(limiter.allow_ip_at(ip, 1_000));
        assert!(!limiter.allow_ip_at(ip, 1_000));
        assert_eq!(limiter.retry_after_secs_at(ip, 1_000), 1);
        assert_eq!(limiter.retry_after_secs_at(ip, 1_500), 1);
        assert!(limiter.retry_after_secs(ip) >= 1);
    }

    #[test]
    fn concurrent_four_way_eviction_preserves_pinned_guards() {
        let conn_lim = Arc::new(IpConnLimiter::with_seed(4, 2, 999).expect("single-set limiter"));
        let pinned_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 101));
        let pinned_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 102));
        let ga = conn_lim.try_acquire(pinned_a).expect("pinned a");
        let gb = conn_lim.try_acquire(pinned_b).expect("pinned b");

        let mut handles = Vec::new();
        for tid in 0..4u8 {
            let lim = Arc::clone(&conn_lim);
            handles.push(thread::spawn(move || {
                for iter in 0..64u8 {
                    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, tid * 16 + (iter % 6)));
                    if let Some(guard) = lim.try_acquire(ip) {
                        assert!(lim.active_for_ip(ip) >= 1);
                        thread::yield_now();
                        drop(guard);
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("worker joined");
        }

        // Pinned guards must still have exact active count 1 and drop cleanly to 0.
        assert_eq!(conn_lim.active_for_ip(pinned_a), 1);
        assert_eq!(conn_lim.active_for_ip(pinned_b), 1);
        drop((ga, gb));
        assert_eq!(conn_lim.active_for_ip(pinned_a), 0);
        assert_eq!(conn_lim.active_for_ip(pinned_b), 0);
    }
}
