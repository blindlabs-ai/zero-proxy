#![forbid(unsafe_code)]

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const DEFAULT_EWMA_COLD_US: u64 = 100;
const DEFAULT_HEALTH_INTERVAL_MS: u64 = 2_000;
const DEFAULT_HEALTH_TIMEOUT_MS: u64 = 1_000;
const DEFAULT_UNHEALTHY_THRESHOLD: u32 = 3;
const DEFAULT_HEALTHY_THRESHOLD: u32 = 2;
const DEFAULT_EJECT_BASE_MS: u64 = 5_000;
const DEFAULT_EJECT_MAX_MS: u64 = 60_000;
const MAX_STACK_CANDIDATES: usize = 64;
const MAX_BACKOFF_EXPONENT: u32 = 30;
const PROBE_TICK_SLICE_MS: u64 = 25;

/// Load-balancing algorithm for an [`UpstreamPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LbStrategy {
    /// Power-of-Two-Choices scored by `(inflight + 1) * ewma_us / weight`.
    #[default]
    P2cEwma,
    /// Weighted-agnostic atomic round-robin across healthy backends.
    RoundRobin,
    /// Deterministic FNV/SplitMix64 client-IP affinity with healthy fallback.
    IpHash,
}

impl LbStrategy {
    /// Parses a strategy name from config/CLI (case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("p2c_ewma")
            || trimmed.eq_ignore_ascii_case("p2c-ewma")
            || trimmed.eq_ignore_ascii_case("p2c")
            || trimmed.eq_ignore_ascii_case("ewma")
        {
            Some(Self::P2cEwma)
        } else if trimmed.eq_ignore_ascii_case("round_robin")
            || trimmed.eq_ignore_ascii_case("round-robin")
            || trimmed.eq_ignore_ascii_case("roundrobin")
            || trimmed.eq_ignore_ascii_case("rr")
        {
            Some(Self::RoundRobin)
        } else if trimmed.eq_ignore_ascii_case("ip_hash")
            || trimmed.eq_ignore_ascii_case("ip-hash")
            || trimmed.eq_ignore_ascii_case("iphash")
            || trimmed.eq_ignore_ascii_case("hash")
        {
            Some(Self::IpHash)
        } else {
            None
        }
    }

    /// Returns the canonical lowercase config string for this strategy.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P2cEwma => "p2c_ewma",
            Self::RoundRobin => "round_robin",
            Self::IpHash => "ip_hash",
        }
    }
}

/// Single weighted upstream backend endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamTarget {
    pub addr: SocketAddr,
    pub weight: u32,
}

impl UpstreamTarget {
    /// Creates an upstream target with the given socket address and relative weight.
    pub const fn new(addr: SocketAddr, weight: u32) -> Self {
        Self { addr, weight }
    }
}

/// Active health-probe and passive outlier-ejection parameters for an [`UpstreamPool`].
#[derive(Clone, PartialEq, Eq)]
pub struct HealthCheckConfig {
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub path: Option<String>,
    pub health_header: Option<(String, String)>,
    pub unhealthy_threshold: u32,
    pub healthy_threshold: u32,
    pub eject_base_ms: u64,
    pub eject_max_ms: u64,
}

impl fmt::Debug for HealthCheckConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_header = self
            .health_header
            .as_ref()
            .map(|(name, _)| (name.as_str(), "<redacted>"));
        f.debug_struct("HealthCheckConfig")
            .field("interval_ms", &self.interval_ms)
            .field("timeout_ms", &self.timeout_ms)
            .field("path", &self.path)
            .field("health_header", &redacted_header)
            .field("unhealthy_threshold", &self.unhealthy_threshold)
            .field("healthy_threshold", &self.healthy_threshold)
            .field("eject_base_ms", &self.eject_base_ms)
            .field("eject_max_ms", &self.eject_max_ms)
            .finish()
    }
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            interval_ms: DEFAULT_HEALTH_INTERVAL_MS,
            timeout_ms: DEFAULT_HEALTH_TIMEOUT_MS,
            path: None,
            health_header: None,
            unhealthy_threshold: DEFAULT_UNHEALTHY_THRESHOLD,
            healthy_threshold: DEFAULT_HEALTHY_THRESHOLD,
            eject_base_ms: DEFAULT_EJECT_BASE_MS,
            eject_max_ms: DEFAULT_EJECT_MAX_MS,
        }
    }
}

/// Validates an active health-check HTTP header `(name, value)` pair against CRLF/NUL
/// injection and malformed header tokens.
///
/// Rejects empty `name` or `value`, any whitespace/colon/CR/LF/NUL/control/non-ASCII in
/// `name`, and any CR/LF/NUL/non-printable-ASCII in `value`. Leading/trailing ASCII spaces
/// are trimmed from `value` only after verifying no control or non-ASCII bytes are present.
pub fn validate_health_header(name: &str, value: &str) -> Result<(String, String), &'static str> {
    if name.is_empty() {
        return Err("health_check_header name must not be empty");
    }
    if name
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b':')
    {
        return Err("health_check_header name contains invalid byte");
    }
    if value.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err("health_check_header value contains invalid or non-printable byte");
    }
    let trimmed_val = value.trim_matches(' ');
    if trimmed_val.is_empty() {
        return Err("health_check_header value must not be empty");
    }
    Ok((String::from(name), String::from(trimmed_val)))
}

/// Configuration for constructing an [`UpstreamPool`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpstreamPoolConfig {
    pub name: String,
    pub targets: Vec<UpstreamTarget>,
    pub strategy: LbStrategy,
    pub health_check: HealthCheckConfig,
}

/// Point-in-time telemetry snapshot for one upstream backend (used by `/metrics` and `/readyz`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendStats {
    pub idx: usize,
    pub addr: SocketAddr,
    pub weight: u32,
    pub healthy: bool,
    pub ejected: bool,
    pub half_open: bool,
    pub inflight: u32,
    pub ewma_us: u64,
    pub consec_failures: u32,
    pub consec_successes: u32,
    pub eject_until_ms: u64,
    pub eject_exponent: u32,
    pub total_requests: u64,
    pub total_errors: u64,
}

struct BackendSlot {
    addr: SocketAddr,
    weight: u32,
    inflight: AtomicU32,
    ewma_us: AtomicU64,
    consec_failures: AtomicU32,
    consec_successes: AtomicU32,
    eject_until_ms: AtomicU64,
    eject_exponent: AtomicU32,
    healthy: AtomicBool,
    probe_inflight: AtomicBool,
    total_requests: AtomicU64,
    total_errors: AtomicU64,
}

impl BackendSlot {
    fn new(target: UpstreamTarget) -> Self {
        Self {
            addr: target.addr,
            weight: target.weight.max(1),
            inflight: AtomicU32::new(0),
            ewma_us: AtomicU64::new(0),
            consec_failures: AtomicU32::new(0),
            consec_successes: AtomicU32::new(0),
            eject_until_ms: AtomicU64::new(0),
            eject_exponent: AtomicU32::new(0),
            healthy: AtomicBool::new(true),
            probe_inflight: AtomicBool::new(false),
            total_requests: AtomicU64::new(0),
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

    fn is_eligible(&self, now_ms: u64) -> bool {
        if self.healthy.load(Ordering::Acquire) {
            return true;
        }
        let eject_until = self.eject_until_ms.load(Ordering::Acquire);
        eject_until > 0 && now_ms >= eject_until && !self.probe_inflight.load(Ordering::Acquire)
    }

    fn trip_open(&self, cfg: &HealthCheckConfig, now_ms: u64) {
        if self
            .healthy
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let exp = self
                .eject_exponent
                .fetch_add(1, Ordering::AcqRel)
                .min(MAX_BACKOFF_EXPONENT);
            let backoff = compute_backoff_ms(cfg.eject_base_ms, cfg.eject_max_ms, exp);
            self.eject_until_ms
                .store(now_ms.saturating_add(backoff), Ordering::Release);
        }
    }

    fn extend_ejection(&self, cfg: &HealthCheckConfig, now_ms: u64) {
        self.healthy.store(false, Ordering::Release);
        let exp = self
            .eject_exponent
            .fetch_add(1, Ordering::AcqRel)
            .min(MAX_BACKOFF_EXPONENT);
        let backoff = compute_backoff_ms(cfg.eject_base_ms, cfg.eject_max_ms, exp);
        self.eject_until_ms
            .store(now_ms.saturating_add(backoff), Ordering::Release);
    }

    fn mark_recovered(&self) {
        self.consec_failures.store(0, Ordering::Release);
        self.eject_until_ms.store(0, Ordering::Release);
        self.eject_exponent.store(0, Ordering::Release);
        self.healthy.store(true, Ordering::Release);
    }
}

/// Lock-free multi-backend upstream pool with P2C Peak-EWMA selection, passive 3-strike
/// outlier ejection, single-token half-open recovery, and optional active health probes.
pub struct UpstreamPool {
    config: UpstreamPoolConfig,
    slots: Vec<BackendSlot>,
    rr_cursor: AtomicU64,
    rng_state: AtomicU64,
    epoch: Instant,
}

impl fmt::Debug for UpstreamPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamPool")
            .field("name", &self.config.name)
            .field("strategy", &self.config.strategy)
            .field("targets", &self.slots.len())
            .field("healthy", &self.healthy_count())
            .finish()
    }
}

impl UpstreamPool {
    /// Creates a new [`UpstreamPool`] from `config`.
    pub fn new(config: UpstreamPoolConfig) -> Self {
        let slots = config.targets.iter().copied().map(BackendSlot::new).collect();
        let seed = splitmix64(
            0x9E37_79B9_7F4A_7C15u64
                ^ (config.targets.len() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9),
        );
        Self {
            config,
            slots,
            rr_cursor: AtomicU64::new(0),
            rng_state: AtomicU64::new(seed.max(1)),
            epoch: Instant::now(),
        }
    }

    /// Convenience constructor for a single-backend pool using `P2cEwma` and default health checks.
    pub fn single(addr: SocketAddr) -> Self {
        Self::new(UpstreamPoolConfig {
            name: String::new(),
            targets: vec![UpstreamTarget::new(addr, 1)],
            strategy: LbStrategy::P2cEwma,
            health_check: HealthCheckConfig::default(),
        })
    }

    /// Returns the number of configured backends in this pool.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Returns true if the pool has zero configured backends.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Returns the configured pool name.
    pub fn name(&self) -> &str {
        &self.config.name
    }

    /// Returns the active [`LbStrategy`].
    pub fn strategy(&self) -> LbStrategy {
        self.config.strategy
    }

    /// Returns the number of backends currently marked healthy.
    pub fn healthy_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.healthy.load(Ordering::Acquire))
            .count()
    }

    /// Returns true if at least one backend is healthy or eligible for a half-open probe.
    pub fn is_ready(&self) -> bool {
        let now_ms = self.clock_ms();
        self.slots.iter().any(|slot| slot.is_eligible(now_ms))
    }

    /// Returns all configured backend socket addresses in index order.
    pub fn target_addrs(&self) -> Vec<SocketAddr> {
        self.slots.iter().map(|slot| slot.addr).collect()
    }

    /// Selects an eligible backend using the pool's configured strategy and monotonic clock.
    pub fn select(&self, client_ip: IpAddr, exclude_idx: Option<usize>) -> Option<BackendLease<'_>> {
        self.select_inner(client_ip, exclude_idx, self.clock_ms(), None)
    }

    /// Deterministic time-injected variant of [`Self::select`] for unit and chaos tests.
    pub fn select_at(
        &self,
        client_ip: IpAddr,
        exclude_idx: Option<usize>,
        now_ms: u64,
    ) -> Option<BackendLease<'_>> {
        self.select_inner(client_ip, exclude_idx, now_ms, Some(now_ms))
    }

    fn select_inner(
        &self,
        client_ip: IpAddr,
        exclude_idx: Option<usize>,
        now_ms: u64,
        now_ms_override: Option<u64>,
    ) -> Option<BackendLease<'_>> {
        let n = self.slots.len();
        if n == 0 {
            return None;
        }
        let mut stack_buf = [0usize; MAX_STACK_CANDIDATES];
        let mut heap_buf = Vec::new();
        let candidates: &[usize] = if n <= MAX_STACK_CANDIDATES {
            let mut count = 0usize;
            for (idx, slot) in self.slots.iter().enumerate() {
                if Some(idx) != exclude_idx && slot.is_eligible(now_ms) {
                    stack_buf[count] = idx;
                    count += 1;
                }
            }
            &stack_buf[..count]
        } else {
            for (idx, slot) in self.slots.iter().enumerate() {
                if Some(idx) != exclude_idx && slot.is_eligible(now_ms) {
                    heap_buf.push(idx);
                }
            }
            &heap_buf[..]
        };

        if candidates.is_empty() {
            return None;
        }

        let chosen = match self.config.strategy {
            LbStrategy::P2cEwma => self.pick_p2c(candidates),
            LbStrategy::RoundRobin => self.pick_round_robin(candidates),
            LbStrategy::IpHash => self.pick_ip_hash(client_ip, candidates),
        };

        if let Some(lease) = self.try_acquire_slot(chosen, now_ms, now_ms_override) {
            return Some(lease);
        }

        // If a raced half-open probe token prevented acquiring `chosen`, scan remaining candidates.
        for &idx in candidates {
            if idx != chosen {
                if let Some(lease) = self.try_acquire_slot(idx, now_ms, now_ms_override) {
                    return Some(lease);
                }
            }
        }
        None
    }

    /// Captures a lock-free telemetry snapshot of all backends in the pool.
    pub fn snapshot(&self) -> Vec<BackendStats> {
        self.snapshot_at(self.clock_ms())
    }

    /// Deterministic time-injected variant of [`Self::snapshot`].
    pub fn snapshot_at(&self, now_ms: u64) -> Vec<BackendStats> {
        self.slots
            .iter()
            .enumerate()
            .map(|(idx, slot)| {
                let healthy = slot.healthy.load(Ordering::Acquire);
                let eject_until_ms = slot.eject_until_ms.load(Ordering::Acquire);
                let half_open = !healthy && eject_until_ms > 0 && now_ms >= eject_until_ms;
                BackendStats {
                    idx,
                    addr: slot.addr,
                    weight: slot.weight,
                    healthy,
                    ejected: !healthy,
                    half_open,
                    inflight: slot.inflight.load(Ordering::Acquire),
                    ewma_us: slot.ewma_us.load(Ordering::Acquire),
                    consec_failures: slot.consec_failures.load(Ordering::Acquire),
                    consec_successes: slot.consec_successes.load(Ordering::Acquire),
                    eject_until_ms,
                    eject_exponent: slot.eject_exponent.load(Ordering::Acquire),
                    total_requests: slot.total_requests.load(Ordering::Acquire),
                    total_errors: slot.total_errors.load(Ordering::Acquire),
                }
            })
            .collect()
    }

    fn clock_ms(&self) -> u64 {
        let elapsed = self.epoch.elapsed().as_millis();
        let ms = if elapsed > u128::from(u64::MAX) {
            u64::MAX
        } else {
            elapsed as u64
        };
        ms.max(1)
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
        let inflight = u128::from(slot.inflight.load(Ordering::Acquire)) + 1;
        let raw_ewma = slot.ewma_us.load(Ordering::Acquire);
        let ewma = u128::from(if raw_ewma == 0 {
            DEFAULT_EWMA_COLD_US
        } else {
            raw_ewma
        });
        let weight = u128::from(slot.weight.max(1));
        (inflight * ewma) / weight
    }

    fn pick_p2c(&self, candidates: &[usize]) -> usize {
        if candidates.len() == 1 {
            return candidates[0];
        }
        let r1 = self.next_rng();
        let r2 = splitmix64(r1 ^ 0xD6E8_FEB8_6659_FD93);
        let k = candidates.len();
        let pos_a = (r1 as usize) % k;
        let pos_b = (pos_a + 1 + ((r2 as usize) % (k - 1))) % k;
        let idx_a = candidates[pos_a];
        let idx_b = candidates[pos_b];
        let cost_a = self.p2c_cost(idx_a);
        let cost_b = self.p2c_cost(idx_b);
        if cost_a < cost_b {
            idx_a
        } else if cost_b < cost_a {
            idx_b
        } else {
            let inf_a = self.slots[idx_a].inflight.load(Ordering::Acquire);
            let inf_b = self.slots[idx_b].inflight.load(Ordering::Acquire);
            if inf_b < inf_a {
                idx_b
            } else {
                idx_a
            }
        }
    }

    fn pick_round_robin(&self, candidates: &[usize]) -> usize {
        let ticket = self.rr_cursor.fetch_add(1, Ordering::Relaxed) as usize;
        candidates[ticket % candidates.len()]
    }

    fn pick_ip_hash(&self, client_ip: IpAddr, candidates: &[usize]) -> usize {
        let n = self.slots.len();
        let preferred = (hash_ip(client_ip) as usize) % n;
        let mut best = candidates[0];
        let mut best_dist = usize::MAX;
        for &idx in candidates {
            let dist = if idx >= preferred {
                idx - preferred
            } else {
                n - preferred + idx
            };
            if dist < best_dist {
                best_dist = dist;
                best = idx;
                if dist == 0 {
                    break;
                }
            }
        }
        best
    }

    fn try_acquire_slot(
        &self,
        idx: usize,
        now_ms: u64,
        now_ms_override: Option<u64>,
    ) -> Option<BackendLease<'_>> {
        let slot = &self.slots[idx];
        let mut is_half_open_probe = false;
        if !slot.healthy.load(Ordering::Acquire) {
            let eject_until = slot.eject_until_ms.load(Ordering::Acquire);
            if eject_until == 0 || now_ms < eject_until {
                return None;
            }
            if slot
                .probe_inflight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return None;
            }
            is_half_open_probe = true;
        }
        slot.inflight.fetch_add(1, Ordering::AcqRel);
        slot.total_requests.fetch_add(1, Ordering::Relaxed);
        Some(BackendLease {
            pool: self,
            idx,
            addr: slot.addr,
            is_half_open_probe,
            outcome_recorded: AtomicBool::new(false),
            probe_token_held: AtomicBool::new(is_half_open_probe),
            now_ms_override,
        })
    }

    fn record_active_probe(&self, idx: usize, result: Result<u64, ()>) {
        let Some(slot) = self.slots.get(idx) else {
            return;
        };
        let now_ms = self.clock_ms();
        match result {
            Ok(rtt_us) => {
                slot.update_ewma(rtt_us);
                slot.consec_failures.store(0, Ordering::Release);
                let succ = slot
                    .consec_successes
                    .fetch_add(1, Ordering::AcqRel)
                    .saturating_add(1);
                let heal_threshold = self.config.health_check.healthy_threshold.max(1);
                if !slot.healthy.load(Ordering::Acquire) && succ >= heal_threshold {
                    slot.mark_recovered();
                }
            }
            Err(()) => {
                slot.consec_successes.store(0, Ordering::Release);
                let fails = slot
                    .consec_failures
                    .fetch_add(1, Ordering::AcqRel)
                    .saturating_add(1);
                let unhealthy_threshold = self.config.health_check.unhealthy_threshold.max(1);
                if fails >= unhealthy_threshold {
                    if slot.healthy.load(Ordering::Acquire) {
                        slot.trip_open(&self.config.health_check, now_ms);
                    } else {
                        let until = slot.eject_until_ms.load(Ordering::Acquire);
                        if until == 0 || now_ms >= until {
                            slot.extend_ejection(&self.config.health_check, now_ms);
                        }
                    }
                }
            }
        }
    }
}

/// RAII lease returned by [`UpstreamPool::select`].
///
/// Automatically decrements the backend's `inflight` counter (and releases any unconsumed
/// half-open probe token) when dropped.
pub struct BackendLease<'a> {
    pool: &'a UpstreamPool,
    idx: usize,
    addr: SocketAddr,
    is_half_open_probe: bool,
    outcome_recorded: AtomicBool,
    probe_token_held: AtomicBool,
    now_ms_override: Option<u64>,
}

impl<'a> BackendLease<'a> {
    /// Returns the backend index inside the owning [`UpstreamPool`].
    pub const fn idx(&self) -> usize {
        self.idx
    }

    /// Returns the socket address of the leased backend.
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns true if this lease holds the exclusive half-open recovery probe token.
    pub const fn is_half_open_probe(&self) -> bool {
        self.is_half_open_probe
    }

    /// Records a successful backend response with observed latency in microseconds.
    pub fn record_success(&self, rtt_us: u64) {
        if self
            .outcome_recorded
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let slot = &self.pool.slots[self.idx];
        slot.update_ewma(rtt_us);
        slot.consec_failures.store(0, Ordering::Release);
        if self.is_half_open_probe {
            slot.consec_successes.store(1, Ordering::Release);
            slot.mark_recovered();
            if self
                .probe_token_held
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                slot.probe_inflight.store(false, Ordering::Release);
            }
        } else {
            slot.consec_successes.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a backend failure and triggers 3-strike / half-open circuit ejection.
    pub fn record_failure(&self) {
        self.record_failure_at(self.now_ms_override.unwrap_or_else(|| self.pool.clock_ms()));
    }

    /// Deterministic time-injected variant of [`Self::record_failure`] for unit tests.
    pub fn record_failure_at(&self, now_ms: u64) {
        if self
            .outcome_recorded
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let slot = &self.pool.slots[self.idx];
        slot.total_errors.fetch_add(1, Ordering::Relaxed);
        slot.consec_successes.store(0, Ordering::Release);
        if self.is_half_open_probe {
            slot.extend_ejection(&self.pool.config.health_check, now_ms);
            if self
                .probe_token_held
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                slot.probe_inflight.store(false, Ordering::Release);
            }
        } else {
            let fails = slot
                .consec_failures
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1);
            let threshold = self.pool.config.health_check.unhealthy_threshold.max(1);
            if fails >= threshold {
                slot.trip_open(&self.pool.config.health_check, now_ms);
            }
        }
    }
}

impl fmt::Debug for BackendLease<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendLease")
            .field("idx", &self.idx)
            .field("addr", &self.addr)
            .field("is_half_open_probe", &self.is_half_open_probe)
            .finish()
    }
}

impl Drop for BackendLease<'_> {
    fn drop(&mut self) {
        let slot = &self.pool.slots[self.idx];
        if self.probe_token_held.load(Ordering::Acquire) {
            slot.probe_inflight.store(false, Ordering::Release);
        }
        slot.inflight.fetch_sub(1, Ordering::Release);
    }
}

/// Spawns a background active health-check thread probing each pool on its configured
/// `interval_ms` using TCP connect plus optional HTTP `GET <path>` (accepting 2xx/3xx).
///
/// Returns `None` if `pools` is empty or no pool has backends with `interval_ms > 0`.
pub fn spawn_health_probes(
    pools: Vec<Arc<UpstreamPool>>,
    shutdown: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    let active_pools: Vec<Arc<UpstreamPool>> = pools
        .into_iter()
        .filter(|p| !p.is_empty() && p.config.health_check.interval_ms > 0)
        .collect();
    if active_pools.is_empty() {
        return None;
    }
    let handle = thread::Builder::new()
        .name(String::from("zero-proxy-hc"))
        .spawn(move || {
            let mut last_checked: Vec<Option<Instant>> = vec![None; active_pools.len()];
            while !shutdown.load(Ordering::Acquire) {
                let now = Instant::now();
                for (pool_idx, pool) in active_pools.iter().enumerate() {
                    if shutdown.load(Ordering::Acquire) {
                        return;
                    }
                    let interval = Duration::from_millis(pool.config.health_check.interval_ms);
                    let due = match last_checked[pool_idx] {
                        None => true,
                        Some(prev) => now.saturating_duration_since(prev) >= interval,
                    };
                    if !due {
                        continue;
                    }
                    last_checked[pool_idx] = Some(Instant::now());
                    for target_idx in 0..pool.slots.len() {
                        if shutdown.load(Ordering::Acquire) {
                            return;
                        }
                        let addr = pool.slots[target_idx].addr;
                        let res = probe_backend(addr, &pool.config.health_check);
                        pool.record_active_probe(target_idx, res);
                    }
                }
                thread::sleep(Duration::from_millis(PROBE_TICK_SLICE_MS));
            }
        })
        .ok()?;
    Some(handle)
}

fn probe_backend(addr: SocketAddr, cfg: &HealthCheckConfig) -> Result<u64, ()> {
    let timeout = Duration::from_millis(cfg.timeout_ms.max(1));
    let started = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|_| ())?;
    if let Some(ref raw_path) = cfg.path {
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let path = normalize_probe_path(raw_path);
        let mut req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: zero-proxy-hc/1.0\r\n",
            path, addr
        );
        if let Some((ref hdr_name, ref hdr_val)) = cfg.health_header {
            let (clean_name, clean_val) = validate_health_header(hdr_name, hdr_val).map_err(|_| ())?;
            req.push_str(&clean_name);
            req.push_str(": ");
            req.push_str(&clean_val);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).map_err(|_| ())?;
        stream.flush().map_err(|_| ())?;
        let mut buf = [0u8; 512];
        let mut used = 0usize;
        loop {
            match stream.read(&mut buf[used..]) {
                Ok(0) => break,
                Ok(n) => {
                    used += n;
                    if buf[..used].contains(&b'\n') || used == buf.len() {
                        break;
                    }
                }
                Err(ref err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err(()),
            }
        }
        let status = parse_http_status_code(&buf[..used]).ok_or(())?;
        if !(200..400).contains(&status) {
            return Err(());
        }
    }
    let elapsed_us = started.elapsed().as_micros();
    let rtt_us = if elapsed_us > u128::from(u64::MAX) {
        u64::MAX
    } else {
        (elapsed_us as u64).max(1)
    };
    Ok(rtt_us)
}

fn normalize_probe_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        String::from("/")
    } else if trimmed.starts_with('/') {
        String::from(trimmed)
    } else {
        format!("/{}", trimmed)
    }
}

fn parse_http_status_code(head: &[u8]) -> Option<u16> {
    let line_end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
    let mut line = &head[..line_end];
    if line.ends_with(b"\r") {
        line = &line[..line.len() - 1];
    }
    // Expect "HTTP/1.x <code>..."
    if line.len() < 12 || !line.starts_with(b"HTTP/1.") {
        return None;
    }
    if (line[7] != b'0' && line[7] != b'1') || line[8] != b' ' {
        return None;
    }
    let code_bytes = &line[9..12];
    if !code_bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if line.len() > 12 && line[12] != b' ' {
        return None;
    }
    let d0 = u16::from(code_bytes[0] - b'0');
    let d1 = u16::from(code_bytes[1] - b'0');
    let d2 = u16::from(code_bytes[2] - b'0');
    Some(d0 * 100 + d1 * 10 + d2)
}

/// Lock-free per-route concurrency bulkhead enforcing Little's Law (`L = lambda * W`).
///
/// Setting `max_inflight == 0` disables enforcement while still tracking live `inflight()`.
#[derive(Debug)]
pub struct RouteBulkhead {
    max_inflight: usize,
    inflight: AtomicUsize,
    rejected_total: AtomicU64,
}

impl RouteBulkhead {
    /// Creates a new per-route concurrency bulkhead (`0` = unlimited).
    pub const fn new(max_inflight: usize) -> Self {
        Self {
            max_inflight,
            inflight: AtomicUsize::new(0),
            rejected_total: AtomicU64::new(0),
        }
    }

    /// Returns the configured maximum concurrent requests (`0` = unlimited).
    pub const fn max_inflight(&self) -> usize {
        self.max_inflight
    }

    /// Returns the current number of active in-flight guards on this route.
    pub fn inflight(&self) -> usize {
        self.inflight.load(Ordering::Acquire)
    }

    /// Returns the cumulative count of requests rejected due to bulkhead saturation.
    pub fn rejected_total(&self) -> u64 {
        self.rejected_total.load(Ordering::Relaxed)
    }

    /// Attempts to acquire a concurrency slot on this route without blocking.
    pub fn try_acquire(&self) -> Option<BulkheadGuard<'_>> {
        if self.max_inflight == 0 {
            self.inflight.fetch_add(1, Ordering::AcqRel);
            return Some(BulkheadGuard { bulkhead: self });
        }
        let mut cur = self.inflight.load(Ordering::Acquire);
        loop {
            if cur >= self.max_inflight {
                self.rejected_total.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match self.inflight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(BulkheadGuard { bulkhead: self }),
                Err(actual) => cur = actual,
            }
        }
    }
}

/// RAII concurrency slot guard returned by [`RouteBulkhead::try_acquire`].
#[derive(Debug)]
pub struct BulkheadGuard<'a> {
    bulkhead: &'a RouteBulkhead,
}

impl Drop for BulkheadGuard<'_> {
    fn drop(&mut self) {
        self.bulkhead.inflight.fetch_sub(1, Ordering::Release);
    }
}

/// Enforces Tarreau's retry law: retries are permitted ONLY before any request byte has
/// touched the upstream socket (`req_bytes_sent == 0`), OR for strictly safe/idempotent
/// methods (`GET`, `HEAD`, `OPTIONS`) when zero response bytes have been committed to the
/// client (`resp_bytes_sent == 0`). Mutating methods (`POST`, `PATCH`, `PUT`, `DELETE`) are
/// never retried after a single request byte has been sent upstream.
pub fn is_retry_safe(method: &str, req_bytes_sent: u64, resp_bytes_sent: u64) -> bool {
    if req_bytes_sent == 0 {
        return true;
    }
    if resp_bytes_sent > 0 {
        return false;
    }
    method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
}

fn compute_backoff_ms(base_ms: u64, max_ms: u64, exponent: u32) -> u64 {
    let base = base_ms.max(1);
    let ceiling = max_ms.max(base);
    let shift = exponent.min(MAX_BACKOFF_EXPONENT);
    let mult = 1u64 << shift;
    base.saturating_mul(mult).min(ceiling)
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
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    fn client_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))
    }

    #[test]
    fn strategy_parse_and_roundtrip() {
        assert_eq!(LbStrategy::parse("p2c_ewma"), Some(LbStrategy::P2cEwma));
        assert_eq!(LbStrategy::parse("P2C"), Some(LbStrategy::P2cEwma));
        assert_eq!(LbStrategy::parse("rr"), Some(LbStrategy::RoundRobin));
        assert_eq!(LbStrategy::parse("ip-hash"), Some(LbStrategy::IpHash));
        assert_eq!(LbStrategy::parse("unknown"), None);
        assert_eq!(LbStrategy::P2cEwma.as_str(), "p2c_ewma");
    }

    #[test]
    fn counterfactual_p2c_ewma_routes_to_fast_backend_over_slow_backend() {
        let fast_cfg = UpstreamPoolConfig {
            name: String::from("p2c"),
            targets: vec![
                UpstreamTarget::new(addr(9001), 1),
                UpstreamTarget::new(addr(9002), 1),
            ],
            strategy: LbStrategy::P2cEwma,
            health_check: HealthCheckConfig::default(),
        };
        let rr_cfg = UpstreamPoolConfig {
            strategy: LbStrategy::RoundRobin,
            ..fast_cfg.clone()
        };

        let p2c_pool = UpstreamPool::new(fast_cfg);
        let rr_pool = UpstreamPool::new(rr_cfg);

        // Prime backend 0 = 200 us (fast), backend 1 = 80_000 us (slow) in both pools.
        for _ in 0..8 {
            p2c_pool.slots[0].update_ewma(200);
            p2c_pool.slots[1].update_ewma(80_000);
            rr_pool.slots[0].update_ewma(200);
            rr_pool.slots[1].update_ewma(80_000);
        }

        let mut p2c_fast_hits = 0usize;
        let mut rr_fast_hits = 0usize;
        let rounds = 100usize;
        for _ in 0..rounds {
            let l_p2c = p2c_pool.select_at(client_ip(), None, 10).unwrap();
            if l_p2c.idx() == 0 {
                p2c_fast_hits += 1;
                l_p2c.record_success(200);
            } else {
                l_p2c.record_success(80_000);
            }

            let l_rr = rr_pool.select_at(client_ip(), None, 10).unwrap();
            if l_rr.idx() == 0 {
                rr_fast_hits += 1;
                l_rr.record_success(200);
            } else {
                l_rr.record_success(80_000);
            }
        }

        assert_eq!(p2c_fast_hits, rounds);
        assert_eq!(rr_fast_hits, rounds / 2);
        assert_ne!(p2c_fast_hits, rr_fast_hits);
    }

    #[test]
    fn weighted_p2c_prefers_higher_weight_on_equal_latency() {
        let pool = UpstreamPool::new(UpstreamPoolConfig {
            name: String::from("weighted"),
            targets: vec![
                UpstreamTarget::new(addr(9011), 1),
                UpstreamTarget::new(addr(9012), 10),
            ],
            strategy: LbStrategy::P2cEwma,
            health_check: HealthCheckConfig::default(),
        });
        pool.slots[0].update_ewma(1_000);
        pool.slots[1].update_ewma(1_000);

        let lease = pool.select_at(client_ip(), None, 10).unwrap();
        assert_eq!(lease.idx(), 1);
    }

    #[test]
    fn ip_hash_sticky_and_fails_over_on_exclude() {
        let pool = UpstreamPool::new(UpstreamPoolConfig {
            name: String::from("hash"),
            targets: vec![
                UpstreamTarget::new(addr(9021), 1),
                UpstreamTarget::new(addr(9022), 1),
                UpstreamTarget::new(addr(9023), 1),
            ],
            strategy: LbStrategy::IpHash,
            health_check: HealthCheckConfig::default(),
        });
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let first = pool.select_at(v6, None, 10).unwrap().idx();
        for _ in 0..10 {
            assert_eq!(pool.select_at(v6, None, 10).unwrap().idx(), first);
        }
        let failover = pool.select_at(v6, Some(first), 10).unwrap().idx();
        assert_ne!(failover, first);
    }

    #[test]
    fn three_strike_circuit_breaker_backoff_and_single_half_open_probe_recovery() {
        let pool = UpstreamPool::new(UpstreamPoolConfig {
            name: String::from("cb"),
            targets: vec![UpstreamTarget::new(addr(9031), 1)],
            strategy: LbStrategy::P2cEwma,
            health_check: HealthCheckConfig {
                interval_ms: 0,
                timeout_ms: 500,
                path: None,
                health_header: None,
                unhealthy_threshold: 3,
                healthy_threshold: 1,
                eject_base_ms: 1_000,
                eject_max_ms: 8_000,
            },
        });

        // 2 strikes stay Closed.
        for t in [100u64, 110] {
            let l = pool.select_at(client_ip(), None, t).unwrap();
            l.record_failure_at(t);
            assert!(pool.snapshot_at(t)[0].healthy);
        }

        // 3rd strike trips Open until 120 + 1_000 = 1_120 ms.
        let l3 = pool.select_at(client_ip(), None, 120).unwrap();
        l3.record_failure_at(120);
        drop(l3);

        let snap_open = pool.snapshot_at(500);
        assert!(!snap_open[0].healthy);
        assert!(snap_open[0].ejected);
        assert!(!snap_open[0].half_open);
        assert_eq!(snap_open[0].eject_until_ms, 1_120);
        assert_eq!(snap_open[0].eject_exponent, 1);
        assert!(pool.select_at(client_ip(), None, 1_119).is_none());

        // At 1_120 ms -> Half-Open admits strictly ONE concurrent probe token!
        let snap_ho = pool.snapshot_at(1_120);
        assert!(snap_ho[0].half_open);
        let probe1 = pool.select_at(client_ip(), None, 1_120).unwrap();
        assert!(probe1.is_half_open_probe());
        // Counterfactual: second concurrent caller must NOT stampede the recovering backend.
        let probe2 = pool.select_at(client_ip(), None, 1_120);
        assert!(probe2.is_none());
        assert_ne!(probe1.is_half_open_probe(), probe2.is_some());

        // Failed half-open probe doubles backoff: 1_120 + 2_000 = 3_120 ms.
        probe1.record_failure_at(1_120);
        drop(probe1);
        let snap_reopen = pool.snapshot_at(1_200);
        assert!(!snap_reopen[0].healthy);
        assert_eq!(snap_reopen[0].eject_until_ms, 3_120);
        assert_eq!(snap_reopen[0].eject_exponent, 2);
        assert!(pool.select_at(client_ip(), None, 3_119).is_none());

        // Next half-open probe succeeds -> transitions back to Closed.
        let probe_ok = pool.select_at(client_ip(), None, 3_120).unwrap();
        assert!(probe_ok.is_half_open_probe());
        probe_ok.record_success(450);
        drop(probe_ok);

        let snap_closed = pool.snapshot_at(3_125);
        assert!(snap_closed[0].healthy);
        assert!(!snap_closed[0].ejected);
        assert_eq!(snap_closed[0].eject_exponent, 0);
        assert_eq!(snap_closed[0].inflight, 0);
        assert!(pool.select_at(client_ip(), None, 3_130).is_some());
    }

    #[test]
    fn dropped_half_open_probe_releases_token_and_inflight() {
        let pool = UpstreamPool::new(UpstreamPoolConfig {
            name: String::from("drop_probe"),
            targets: vec![UpstreamTarget::new(addr(9041), 1)],
            strategy: LbStrategy::RoundRobin,
            health_check: HealthCheckConfig {
                unhealthy_threshold: 1,
                eject_base_ms: 100,
                eject_max_ms: 1_000,
                ..HealthCheckConfig::default()
            },
        });
        let l = pool.select_at(client_ip(), None, 10).unwrap();
        l.record_failure_at(10);
        drop(l);

        // Acquire half-open probe and drop without calling record_*.
        let p = pool.select_at(client_ip(), None, 110).unwrap();
        assert!(p.is_half_open_probe());
        drop(p);

        assert_eq!(pool.snapshot_at(111)[0].inflight, 0);
        assert!(pool.select_at(client_ip(), None, 111).is_some());
    }

    #[test]
    fn counterfactual_route_bulkhead_anti_starvation() {
        let slow_route = RouteBulkhead::new(2);
        let fast_route = RouteBulkhead::new(4);
        let unlimited_route = RouteBulkhead::new(0);

        let s1 = slow_route.try_acquire().unwrap();
        let s2 = slow_route.try_acquire().unwrap();
        // Saturated slow route rejects 3rd request immediately instead of queuing forever.
        assert!(slow_route.try_acquire().is_none());
        assert_eq!(slow_route.inflight(), 2);
        assert_eq!(slow_route.rejected_total(), 1);

        // Counterfactual anti-starvation: fast route stays completely unblocked!
        let f1 = fast_route.try_acquire();
        assert!(f1.is_some());
        assert_ne!(f1.is_some(), slow_route.try_acquire().is_some());
        assert_eq!(fast_route.inflight(), 1);

        // Unlimited bulkhead tracks inflight without capping.
        let u1 = unlimited_route.try_acquire().unwrap();
        let u2 = unlimited_route.try_acquire().unwrap();
        assert_eq!(unlimited_route.inflight(), 2);

        drop(s1);
        assert_eq!(slow_route.inflight(), 1);
        let s3 = slow_route.try_acquire();
        assert!(s3.is_some());
        drop((s2, s3, f1, u1, u2));
        assert_eq!(slow_route.inflight(), 0);
        assert_eq!(fast_route.inflight(), 0);
        assert_eq!(unlimited_route.inflight(), 0);
    }

    #[test]
    fn tarreau_retry_law_knockout() {
        // Connect failure / 0 request bytes sent -> always safe to retry.
        assert!(is_retry_safe("POST", 0, 0));
        assert!(is_retry_safe("PATCH", 0, 0));

        // Once 1 byte is written upstream: idempotent GET/HEAD/OPTIONS safe iff 0 resp bytes sent.
        assert!(is_retry_safe("GET", 1, 0));
        assert!(is_retry_safe("HEAD", 64, 0));
        assert!(is_retry_safe("OPTIONS", 64, 0));
        assert!(!is_retry_safe("GET", 64, 1));

        // Mutating methods NEVER retried after any request byte was sent upstream.
        assert!(!is_retry_safe("POST", 1, 0));
        assert!(!is_retry_safe("PATCH", 1, 0));
        assert!(!is_retry_safe("PUT", 1, 0));
        assert!(!is_retry_safe("DELETE", 1, 0));
        assert_ne!(is_retry_safe("GET", 1, 0), is_retry_safe("POST", 1, 0));
    }

    #[test]
    fn active_health_probes_detect_http_503_and_200_recovery() {
        let healthy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let healthy_addr = healthy_listener.local_addr().unwrap();

        let sick_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sick_addr = sick_listener.local_addr().unwrap();

        let sick_should_fail = Arc::new(AtomicBool::new(true));
        let sick_flag = Arc::clone(&sick_should_fail);
        let stop_servers = Arc::new(AtomicBool::new(false));

        let stop_h = Arc::clone(&stop_servers);
        let _ = healthy_listener.set_nonblocking(true);
        let h_thread = thread::spawn(move || {
            while !stop_h.load(Ordering::Acquire) {
                match healthy_listener.accept() {
                    Ok((mut s, _)) => {
                        let mut buf = [0u8; 256];
                        let _ = s.read(&mut buf);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let stop_s = Arc::clone(&stop_servers);
        let _ = sick_listener.set_nonblocking(true);
        let s_thread = thread::spawn(move || {
            while !stop_s.load(Ordering::Acquire) {
                match sick_listener.accept() {
                    Ok((mut s, _)) => {
                        let mut buf = [0u8; 256];
                        let _ = s.read(&mut buf);
                        if sick_flag.load(Ordering::Acquire) {
                            let _ = s.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                            );
                        } else {
                            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        }
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let pool = Arc::new(UpstreamPool::new(UpstreamPoolConfig {
            name: String::from("active_hc"),
            targets: vec![
                UpstreamTarget::new(healthy_addr, 1),
                UpstreamTarget::new(sick_addr, 1),
            ],
            strategy: LbStrategy::RoundRobin,
            health_check: HealthCheckConfig {
                interval_ms: 40,
                timeout_ms: 300,
                path: Some(String::from("/healthz")),
                health_header: None,
                unhealthy_threshold: 2,
                healthy_threshold: 2,
                eject_base_ms: 5_000,
                eject_max_ms: 10_000,
            },
        }));

        let shutdown = Arc::new(AtomicBool::new(false));
        let hc_handle = spawn_health_probes(vec![Arc::clone(&pool)], Arc::clone(&shutdown))
            .expect("health probe thread should spawn");

        // Wait until sick_addr trips unhealthy (2 probes * 40ms).
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let snap = pool.snapshot();
            if snap[0].healthy && !snap[1].healthy {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let snap_ejected = pool.snapshot();
        assert!(snap_ejected[0].healthy);
        assert!(!snap_ejected[1].healthy);
        assert_ne!(snap_ejected[0].healthy, snap_ejected[1].healthy);

        // Flip sick_addr back to 200 OK and wait for healthy_threshold=2 recovery.
        sick_should_fail.store(false, Ordering::Release);
        let heal_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < heal_deadline {
            let snap = pool.snapshot();
            if snap[0].healthy && snap[1].healthy {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let snap_healed = pool.snapshot();
        assert!(snap_healed[0].healthy);
        assert!(snap_healed[1].healthy);

        shutdown.store(true, Ordering::Release);
        let join_start = Instant::now();
        hc_handle.join().unwrap();
        assert!(join_start.elapsed() < Duration::from_millis(250));
        stop_servers.store(true, Ordering::Release);
        h_thread.join().unwrap();
        s_thread.join().unwrap();
    }

    #[test]
    fn edge_cases_empty_single_zero_weight_and_exclude_sole_peer() {
        let empty = UpstreamPool::new(UpstreamPoolConfig::default());
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(!empty.is_ready());
        assert_eq!(empty.healthy_count(), 0);
        assert!(empty.select(client_ip(), None).is_none());

        let shutdown = Arc::new(AtomicBool::new(false));
        assert!(spawn_health_probes(vec![Arc::new(empty)], Arc::clone(&shutdown)).is_none());

        let single = UpstreamPool::new(UpstreamPoolConfig {
            name: String::from("zero_w"),
            targets: vec![UpstreamTarget::new(addr(9091), 0)],
            strategy: LbStrategy::P2cEwma,
            health_check: HealthCheckConfig {
                interval_ms: 0,
                ..HealthCheckConfig::default()
            },
        });
        assert_eq!(single.len(), 1);
        assert_eq!(single.name(), "zero_w");
        assert_eq!(single.strategy(), LbStrategy::P2cEwma);
        assert!(single.is_ready());
        assert_eq!(single.target_addrs(), vec![addr(9091)]);
        assert_eq!(single.snapshot()[0].weight, 1);
        assert!(single.select(client_ip(), Some(0)).is_none());
        let l = single.select(client_ip(), None).unwrap();
        assert_eq!(l.addr(), addr(9091));
        l.record_success(150);
        l.record_failure(); // Idempotent after record_success.
        drop(l);
        assert_eq!(single.snapshot()[0].total_errors, 0);
        assert_eq!(single.snapshot()[0].inflight, 0);
    }

    #[test]
    fn multithreaded_p2c_and_bulkhead_stress_maintains_zero_inflight_invariant() {
        let pool = Arc::new(UpstreamPool::new(UpstreamPoolConfig {
            name: String::from("stress"),
            targets: vec![
                UpstreamTarget::new(addr(9101), 2),
                UpstreamTarget::new(addr(9102), 1),
                UpstreamTarget::new(addr(9103), 1),
            ],
            strategy: LbStrategy::P2cEwma,
            health_check: HealthCheckConfig {
                unhealthy_threshold: 3,
                eject_base_ms: 5,
                eject_max_ms: 20,
                ..HealthCheckConfig::default()
            },
        }));
        let bulkhead = Arc::new(RouteBulkhead::new(4));
        let mut handles = Vec::new();
        for tid in 0..8usize {
            let p = Arc::clone(&pool);
            let b = Arc::clone(&bulkhead);
            handles.push(thread::spawn(move || {
                for iter in 0..150usize {
                    let _bg = b.try_acquire();
                    if let Some(lease) = p.select(client_ip(), None) {
                        if lease.idx() == 2 && (tid + iter) % 2 == 0 {
                            lease.record_failure();
                        } else {
                            lease.record_success(250 + ((tid * 17 + iter) as u64 % 500));
                        }
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(bulkhead.inflight(), 0);
        assert_eq!(bulkhead.max_inflight(), 4);
        for st in pool.snapshot() {
            assert_eq!(st.inflight, 0);
        }
    }

    #[test]
    fn validate_health_header_rejects_injection_and_redacts_debug() {
        assert_eq!(
            validate_health_header("X-Health-Token", "probe-ok"),
            Ok((String::from("X-Health-Token"), String::from("probe-ok")))
        );
        assert_eq!(
            validate_health_header("Authorization", "Bearer tok 123"),
            Ok((String::from("Authorization"), String::from("Bearer tok 123")))
        );
        assert_eq!(
            validate_health_header("X-Probe", " secret "),
            Ok((String::from("X-Probe"), String::from("secret")))
        );

        // Empty name or value.
        assert!(validate_health_header("", "ok").is_err());
        assert!(validate_health_header("X-Health-Token", "").is_err());
        assert!(validate_health_header("X-Health-Token", "   ").is_err());

        // Name rejects whitespace, colon, CR, LF, NUL, non-ASCII.
        assert!(validate_health_header("X Bad", "ok").is_err());
        assert!(validate_health_header(" X-Bad", "ok").is_err());
        assert!(validate_health_header("X-Bad:Colon", "ok").is_err());
        assert!(validate_health_header("X-Bad\r\n", "ok").is_err());
        assert!(validate_health_header("X-Bad\0", "ok").is_err());
        assert!(validate_health_header("X-Bad-\u{00e9}", "ok").is_err());

        // Value rejects CR, LF, NUL, control, DEL, non-ASCII (before any trimming!).
        assert!(validate_health_header("X-Health-Token", "probe-ok\r\nX-Injected: 1").is_err());
        assert!(validate_health_header("X-Health-Token", "probe-ok\r\n").is_err());
        assert!(validate_health_header("X-Health-Token", "probe-ok\n").is_err());
        assert!(validate_health_header("X-Health-Token", "probe-ok\r").is_err());
        assert!(validate_health_header("X-Health-Token", "probe-ok\0").is_err());
        assert!(validate_health_header("X-Health-Token", "probe-\tok").is_err());
        assert!(validate_health_header("X-Health-Token", "probe-\x7fok").is_err());
        assert!(validate_health_header("X-Health-Token", "probe-\u{00e9}").is_err());

        // Debug representation must never leak secret value.
        let cfg = HealthCheckConfig {
            health_header: Some((String::from("X-Health-Token"), String::from("super-secret-probe"))),
            ..HealthCheckConfig::default()
        };
        let dbg = format!("{:?}", cfg);
        assert!(dbg.contains("X-Health-Token"));
        assert!(!dbg.contains("super-secret-probe"));
    }

    #[test]
    fn counterfactual_authenticated_health_probe_knockout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let _ = listener.set_nonblocking(true);

        let srv_thread = thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
                        let mut buf = [0u8; 1024];
                        let mut used = 0usize;
                        while used < buf.len() {
                            match s.read(&mut buf[used..]) {
                                Ok(0) => break,
                                Ok(n) => {
                                    used += n;
                                    if buf[..used].windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                                Err(_) => break,
                            }
                        }
                        let req_text = String::from_utf8_lossy(&buf[..used]);
                        let authed = req_text.lines().any(|line| {
                            line.split_once(':').is_some_and(|(k, v)| {
                                k.trim().eq_ignore_ascii_case("X-Health-Token")
                                    && v.trim() == "probe-ok"
                            })
                        });
                        if authed {
                            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        } else {
                            let _ = s.write_all(
                                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
                            );
                        }
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let no_hdr_cfg = HealthCheckConfig {
            timeout_ms: 500,
            path: Some(String::from("/healthz")),
            health_header: None,
            ..HealthCheckConfig::default()
        };
        let with_hdr_cfg = HealthCheckConfig {
            timeout_ms: 500,
            path: Some(String::from("/healthz")),
            health_header: Some(
                validate_health_header("X-Health-Token", "probe-ok").unwrap(),
            ),
            ..HealthCheckConfig::default()
        };
        let injected_hdr_cfg = HealthCheckConfig {
            timeout_ms: 500,
            path: Some(String::from("/healthz")),
            health_header: Some((
                String::from("X-Health-Token"),
                String::from("probe-ok\r\nX-Injected: evil"),
            )),
            ..HealthCheckConfig::default()
        };

        let res_no_hdr = probe_backend(target_addr, &no_hdr_cfg);
        let res_with_hdr = probe_backend(target_addr, &with_hdr_cfg);
        let res_injected = probe_backend(target_addr, &injected_hdr_cfg);

        assert!(res_no_hdr.is_err());
        assert!(res_with_hdr.is_ok());
        assert!(res_injected.is_err());
        assert_ne!(res_no_hdr.is_ok(), res_with_hdr.is_ok());

        let pool_no_hdr = Arc::new(UpstreamPool::new(UpstreamPoolConfig {
            name: String::from("no_hdr_pool"),
            targets: vec![UpstreamTarget::new(target_addr, 1)],
            strategy: LbStrategy::RoundRobin,
            health_check: HealthCheckConfig {
                interval_ms: 30,
                timeout_ms: 300,
                path: Some(String::from("/healthz")),
                health_header: None,
                unhealthy_threshold: 2,
                healthy_threshold: 1,
                eject_base_ms: 5_000,
                eject_max_ms: 10_000,
            },
        }));
        let pool_with_hdr = Arc::new(UpstreamPool::new(UpstreamPoolConfig {
            name: String::from("with_hdr_pool"),
            targets: vec![UpstreamTarget::new(target_addr, 1)],
            strategy: LbStrategy::RoundRobin,
            health_check: HealthCheckConfig {
                interval_ms: 30,
                timeout_ms: 300,
                path: Some(String::from("/healthz")),
                health_header: Some((String::from("X-Health-Token"), String::from("probe-ok"))),
                unhealthy_threshold: 2,
                healthy_threshold: 1,
                eject_base_ms: 5_000,
                eject_max_ms: 10_000,
            },
        }));

        let shutdown = Arc::new(AtomicBool::new(false));
        let hc_handle = spawn_health_probes(
            vec![Arc::clone(&pool_no_hdr), Arc::clone(&pool_with_hdr)],
            Arc::clone(&shutdown),
        )
        .expect("health probe thread should spawn");

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !pool_no_hdr.snapshot()[0].healthy && pool_with_hdr.snapshot()[0].healthy {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        let snap_no = pool_no_hdr.snapshot();
        let snap_yes = pool_with_hdr.snapshot();
        assert!(!snap_no[0].healthy);
        assert!(snap_yes[0].healthy);
        assert_ne!(snap_no[0].healthy, snap_yes[0].healthy);
        assert!(!format!("{:?}", pool_with_hdr).contains("probe-ok"));

        shutdown.store(true, Ordering::Release);
        hc_handle.join().unwrap();
        stop.store(true, Ordering::Release);
        srv_thread.join().unwrap();
    }
}
