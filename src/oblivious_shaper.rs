use std::collections::VecDeque;
use std::fmt::Write as FmtWrite;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::{RouteMatch, STREAM_BUFFER_BYTES};
use crate::error::ProxyError;
use crate::http::{parse_response_head, scan_header_terminator};
use crate::lb::{is_retry_safe, BackendLease, UpstreamPool};

/// Default tick rate (`0.0` = oblivious edge shaper disabled).
pub const DEFAULT_OBLIVIOUS_SHAPER_HZ: f64 = 0.0;

/// Hard upper bound on shaper tick rate (`200.0 Hz`) to prevent CPU exhaustion.
pub const MAX_OBLIVIOUS_SHAPER_HZ: f64 = 200.0;

/// Default padded wire frame size (`4096 B`).
pub const DEFAULT_OBLIVIOUS_FRAME_BYTES: usize = 4096;

/// Minimum allowed padded wire frame size (`256 B`).
pub const MIN_OBLIVIOUS_FRAME_BYTES: usize = 256;

/// Maximum allowed padded wire frame size (`16 MiB`).
pub const MAX_OBLIVIOUS_FRAME_BYTES: usize = 16_777_216;

/// Default maximum cover-to-real bandwidth amplification ratio (`4.0`).
pub const DEFAULT_OBLIVIOUS_COVER_CAP: f64 = 4.0;

/// Hard fail-closed upper bound on cover-to-real bandwidth amplification (`MAX_COVER_BW_RATIO`).
pub const MAX_COVER_BW_RATIO: f64 = 100.0;

/// Default bounded FIFO queue capacity before fail-closed HTTP 429 backpressure.
pub const DEFAULT_OBLIVIOUS_QUEUE_CAP: usize = 64;

/// Hard upper bound on FIFO queue capacity.
pub const MAX_OBLIVIOUS_QUEUE_CAP: usize = 65_536;

/// Default oblivious endpoint path protected by the shaper.
pub const DEFAULT_OBLIVIOUS_SHAPER_PATH: &str = "/api/v1/oblivious";

/// Default HTTP header recording the number of appended padding bytes.
pub const DEFAULT_OBLIVIOUS_PAD_HEADER: &str = "X-Oblivious-Pad";

/// Default HTTP header marking synthetic cover frames.
pub const DEFAULT_OBLIVIOUS_COVER_HEADER: &str = "X-Oblivious-Cover";

const MIN_TICK_SECS: f64 = 0.000_05;
const MAX_EXP_FACTOR: f64 = 12.0;
const MAX_COVER_DRAIN_BYTES: usize = 8192;

fn is_http_header_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn validate_shaper_header_name(name: &str, err: &'static str) -> Result<(), ProxyError> {
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(is_http_header_token_byte)
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("host")
    {
        return Err(ProxyError::Config(err));
    }
    Ok(())
}

/// Validated runtime settings for the L4 oblivious edge traffic shaper.
#[derive(Debug, Clone, PartialEq)]
pub struct ShaperSettings {
    pub hz: f64,
    pub frame_bytes: usize,
    pub cover_cap: f64,
    pub queue_cap: usize,
    pub path: String,
    pub pad_header: String,
    pub cover_header: String,
    pub poisson_jitter: bool,
}

impl Default for ShaperSettings {
    fn default() -> Self {
        Self {
            hz: DEFAULT_OBLIVIOUS_SHAPER_HZ,
            frame_bytes: DEFAULT_OBLIVIOUS_FRAME_BYTES,
            cover_cap: DEFAULT_OBLIVIOUS_COVER_CAP,
            queue_cap: DEFAULT_OBLIVIOUS_QUEUE_CAP,
            path: DEFAULT_OBLIVIOUS_SHAPER_PATH.to_owned(),
            pad_header: DEFAULT_OBLIVIOUS_PAD_HEADER.to_owned(),
            cover_header: DEFAULT_OBLIVIOUS_COVER_HEADER.to_owned(),
            poisson_jitter: true,
        }
    }
}

impl ShaperSettings {
    /// Returns true when the shaper is active (`hz > 0.0`).
    pub fn enabled(&self) -> bool {
        self.hz > 0.0
    }

    /// Validates all shaper parameters fail-closed.
    pub fn validate(&self) -> Result<(), ProxyError> {
        if !self.hz.is_finite() || self.hz < 0.0 || self.hz > MAX_OBLIVIOUS_SHAPER_HZ {
            return Err(ProxyError::Config(
                "oblivious_shaper_hz must be 0.0 or in (0.0, 200.0]",
            ));
        }
        if !self.cover_cap.is_finite()
            || self.cover_cap <= 0.0
            || self.cover_cap > MAX_COVER_BW_RATIO
        {
            return Err(ProxyError::Config(
                "oblivious_cover_cap must be finite and in (0.0, 100.0]",
            ));
        }
        if self.queue_cap == 0 || self.queue_cap > MAX_OBLIVIOUS_QUEUE_CAP {
            return Err(ProxyError::Config(
                "oblivious_queue_cap must be in 1..=65536",
            ));
        }
        if !self.path.starts_with('/')
            || self
                .path
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || b == b'?' || b == b'#' || b == b'\\')
        {
            return Err(ProxyError::Config(
                "oblivious_shaper_path must be a clean '/' path",
            ));
        }
        if self.frame_bytes < MIN_OBLIVIOUS_FRAME_BYTES
            || self.frame_bytes > MAX_OBLIVIOUS_FRAME_BYTES
        {
            return Err(ProxyError::Config(
                "oblivious_shaper_frame_bytes must be in 256..=16777216",
            ));
        }
        validate_shaper_header_name(
            &self.pad_header,
            "oblivious_pad_header must be a valid non-framing HTTP header token",
        )?;
        validate_shaper_header_name(
            &self.cover_header,
            "oblivious_cover_header must be a valid non-framing HTTP header token",
        )?;
        if self.pad_header.eq_ignore_ascii_case(&self.cover_header) {
            return Err(ProxyError::Config(
                "oblivious_pad_header and oblivious_cover_header must be distinct",
            ));
        }
        Ok(())
    }
}

/// Upstream timeout and header limits used by the background shaper dispatcher.
#[derive(Debug, Clone, Copy)]
pub struct ShaperUpstreamTimeouts {
    pub connect_timeout: Duration,
    pub ttfb_timeout: Duration,
    pub stream_idle_timeout: Duration,
    pub max_request_duration: Duration,
    pub max_header_bytes: usize,
    pub max_response_bytes: usize,
}

impl Default for ShaperUpstreamTimeouts {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_millis(1_000),
            ttfb_timeout: Duration::from_millis(10_000),
            stream_idle_timeout: Duration::from_millis(60_000),
            max_request_duration: Duration::from_millis(60_000),
            max_header_bytes: 16 * 1024,
            max_response_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Resolved default route target used for cover frames.
#[derive(Debug, Clone)]
pub struct CoverRouteTarget {
    pub route_idx: usize,
    pub upstream_path: String,
    pub host_header: Option<String>,
}

/// Lock-free telemetry counters for the L4 oblivious edge shaper.
#[derive(Default)]
pub struct ObliviousShaperStats {
    pub enabled: AtomicBool,
    pub hz_bits: AtomicU64,
    pub real_frames_total: AtomicU64,
    pub cover_frames_total: AtomicU64,
    pub backpressure_total: AtomicU64,
}

/// Point-in-time snapshot of oblivious shaper telemetry.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ObliviousShaperSnapshot {
    pub enabled: bool,
    pub hz: f64,
    pub real_frames_total: u64,
    pub cover_frames_total: u64,
    pub backpressure_total: u64,
}

impl ObliviousShaperStats {
    pub fn snapshot(&self) -> ObliviousShaperSnapshot {
        ObliviousShaperSnapshot {
            enabled: self.enabled.load(Ordering::Acquire),
            hz: f64::from_bits(self.hz_bits.load(Ordering::Acquire)),
            real_frames_total: self.real_frames_total.load(Ordering::Relaxed),
            cover_frames_total: self.cover_frames_total.load(Ordering::Relaxed),
            backpressure_total: self.backpressure_total.load(Ordering::Relaxed),
        }
    }
}

/// Appends Prometheus text-format oblivious shaper metrics to `out`.
pub fn append_oblivious_shaper_prometheus(out: &mut String, snap: ObliviousShaperSnapshot) {
    let enabled_num = if snap.enabled { 1 } else { 0 };
    let _ = writeln!(
        out,
        "# HELP zero_proxy_oblivious_shaper_enabled Whether L4 oblivious edge shaping is active (1 or 0).\n\
         # TYPE zero_proxy_oblivious_shaper_enabled gauge\n\
         zero_proxy_oblivious_shaper_enabled {}\n\
         # HELP zero_proxy_oblivious_shaper_hz Configured oblivious shaper tick rate in Hz.\n\
         # TYPE zero_proxy_oblivious_shaper_hz gauge\n\
         zero_proxy_oblivious_shaper_hz {}\n\
         # HELP zero_proxy_oblivious_real_frames_total Total real requests dispatched through the oblivious shaper.\n\
         # TYPE zero_proxy_oblivious_real_frames_total counter\n\
         zero_proxy_oblivious_real_frames_total {}\n\
         # HELP zero_proxy_oblivious_cover_frames_total Total fixed-size cover frames emitted by the oblivious shaper.\n\
         # TYPE zero_proxy_oblivious_cover_frames_total counter\n\
         zero_proxy_oblivious_cover_frames_total {}\n\
         # HELP zero_proxy_oblivious_backpressure_total Total requests rejected fail-closed with HTTP 429 on full shaper queue.\n\
         # TYPE zero_proxy_oblivious_backpressure_total counter\n\
         zero_proxy_oblivious_backpressure_total {}",
        enabled_num,
        snap.hz,
        snap.real_frames_total,
        snap.cover_frames_total,
        snap.backpressure_total
    );
}

/// Deterministic SplitMix64 PRNG seeded from `/dev/urandom` and monotonic clock entropy.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn from_os_entropy() -> Self {
        let mut seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        seed ^= u64::from(std::process::id()).rotate_left(21);
        let addr_entropy = (&seed as *const u64 as usize) as u64;
        seed ^= addr_entropy.rotate_left(13);

        let mut os_bytes = [0u8; 8];
        if let Ok(mut f) = File::open("/dev/urandom") {
            if f.read_exact(&mut os_bytes).is_ok() {
                seed ^= u64::from_le_bytes(os_bytes);
            }
        }
        let mut rng = Self { state: seed | 1 };
        let _ = rng.next_u64();
        let _ = rng.next_u64();
        rng
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_unit_open_closed(&mut self) -> f64 {
        let mantissa = self.next_u64() >> 11;
        ((mantissa as f64) + 1.0) / ((1u64 << 53) as f64)
    }
}

/// Samples the next inter-tick duration for constant-rate or Poisson jitter pacing.
pub fn sample_tick_interval(hz: f64, poisson_jitter: bool, rng_state: &mut u64) -> Duration {
    let mut rng = SplitMix64 { state: *rng_state };
    let dur = if !poisson_jitter {
        Duration::from_secs_f64((1.0 / hz).max(MIN_TICK_SECS))
    } else {
        let u = rng.next_unit_open_closed();
        let exp_draw = (-u.ln()).min(MAX_EXP_FACTOR);
        // Shifted exponential preserves exact mean 1/hz while guaranteeing >= 0.5/hz spacing.
        let secs = ((0.5 + 0.5 * exp_draw) / hz).max(MIN_TICK_SECS);
        Duration::from_secs_f64(secs)
    };
    *rng_state = rng.state;
    dur
}

/// Computes the cumulative cover-frame budget under `oblivious_cover_cap`.
/// Grants a small bounded bootstrap allowance at cold start while capping sustained
/// cover-to-real amplification to `cover_cap`.
pub fn allowed_cover_frames(real_frames: u64, cover_cap: f64) -> u64 {
    let bootstrap = if cover_cap >= 4.0 {
        4
    } else {
        cover_cap.ceil().max(1.0) as u64
    };
    let scaled = ((real_frames as f64) * cover_cap).floor();
    let scaled_u64 = if scaled.is_finite() && scaled >= 0.0 {
        scaled as u64
    } else {
        0
    };
    scaled_u64.saturating_add(bootstrap)
}

/// Pads `body` rightwards with ASCII spaces (`0x20`) to `frame_bytes` (or the next exact
/// multiple of `frame_bytes` when `body.len() > frame_bytes`), preserving RFC 8259 JSON.
/// Returns the number of padding bytes appended.
pub fn pad_frame_body(body: &mut Vec<u8>, frame_bytes: usize) -> usize {
    let target_len = if body.len() <= frame_bytes {
        frame_bytes
    } else {
        let rem = body.len() % frame_bytes;
        if rem == 0 {
            body.len()
        } else {
            body.len().saturating_add(frame_bytes - rem)
        }
    };
    let pad_bytes = target_len.saturating_sub(body.len());
    body.resize(target_len, b' ');
    pad_bytes
}

/// Builds an indistinguishable fixed-size JSON cover payload of exact `frame_bytes` bytes.
pub fn build_cover_body(frame_bytes: usize) -> Vec<u8> {
    let mut body = Vec::with_capacity(frame_bytes);
    body.extend_from_slice(b"{\"cover\":true}");
    let _ = pad_frame_body(&mut body, frame_bytes);
    body
}

/// Rewrites a forwarded HTTP/1.1 request head using the default generic shaper headers
/// (`X-Oblivious-Pad` / `X-Oblivious-Cover`).
pub fn rewrite_forwarded_head_for_frame(
    forwarded_head: &[u8],
    content_len: usize,
    pad_bytes: usize,
) -> Result<Vec<u8>, ProxyError> {
    rewrite_forwarded_head_for_frame_with_headers(
        forwarded_head,
        content_len,
        pad_bytes,
        DEFAULT_OBLIVIOUS_PAD_HEADER,
        DEFAULT_OBLIVIOUS_COVER_HEADER,
    )
}

/// Rewrites a forwarded HTTP/1.1 request head so `Content-Length`, `pad_header`,
/// and `Connection: close` reflect the exact padded frame size while stripping any
/// client-spoofed `pad_header` or `cover_header`.
pub fn rewrite_forwarded_head_for_frame_with_headers(
    forwarded_head: &[u8],
    content_len: usize,
    pad_bytes: usize,
    pad_header: &str,
    cover_header: &str,
) -> Result<Vec<u8>, ProxyError> {
    let head_no_term = forwarded_head
        .strip_suffix(b"\r\n\r\n")
        .ok_or(ProxyError::BadRequest("malformed forwarded head\n"))?;
    let head_str = std::str::from_utf8(head_no_term)
        .map_err(|_| ProxyError::BadRequest("non-utf8 forwarded head\n"))?;

    let mut out = Vec::with_capacity(forwarded_head.len() + 96);
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(ProxyError::BadRequest("missing request line\n"))?;
    out.extend_from_slice(req_line.as_bytes());
    out.extend_from_slice(b"\r\n");

    for line in lines {
        if let Some((name, _)) = line.split_once(':') {
            let trimmed = name.trim();
            if trimmed.eq_ignore_ascii_case("content-length")
                || trimmed.eq_ignore_ascii_case("transfer-encoding")
                || trimmed.eq_ignore_ascii_case("connection")
                || trimmed.eq_ignore_ascii_case(pad_header)
                || trimmed.eq_ignore_ascii_case(cover_header)
            {
                continue;
            }
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    let _ = write!(
        out,
        "Content-Length: {}\r\n{}: {}\r\nConnection: close\r\n\r\n",
        content_len, pad_header, pad_bytes
    );
    Ok(out)
}

/// Builds the HTTP/1.1 request head for an indistinguishable cover frame using
/// [`DEFAULT_OBLIVIOUS_COVER_HEADER`].
pub fn build_cover_request_head(
    upstream_path: &str,
    host: Option<&str>,
    frame_bytes: usize,
) -> Vec<u8> {
    build_cover_request_head_with_header(
        upstream_path,
        host,
        frame_bytes,
        DEFAULT_OBLIVIOUS_COVER_HEADER,
    )
}

/// Builds the HTTP/1.1 request head for an indistinguishable cover frame tagged with
/// `cover_header: 1`.
pub fn build_cover_request_head_with_header(
    upstream_path: &str,
    host: Option<&str>,
    frame_bytes: usize,
    cover_header: &str,
) -> Vec<u8> {
    let host_val = host.unwrap_or("127.0.0.1");
    let head = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         {}: 1\r\n\
         Connection: close\r\n\r\n",
        upstream_path, host_val, frame_bytes, cover_header
    );
    head.into_bytes()
}

/// Real client request queued for dispatch on the next shaper tick.
pub struct ShapedUpstreamRequest {
    pub route_idx: usize,
    pub client_ip: IpAddr,
    pub method: String,
    pub forwarded_head: Vec<u8>,
    pub body: Vec<u8>,
}

/// Raw HTTP/1.1 upstream response returned by the shaper to the waiting client thread.
pub struct ShapedUpstreamResponse {
    pub raw_head: Vec<u8>,
    pub body: Vec<u8>,
}

struct PendingJob {
    req: Mutex<Option<ShapedUpstreamRequest>>,
    cancelled: AtomicBool,
    result: Mutex<Option<Result<ShapedUpstreamResponse, ProxyError>>>,
    done_cv: Condvar,
}

impl PendingJob {
    fn new(req: ShapedUpstreamRequest) -> Self {
        Self {
            req: Mutex::new(Some(req)),
            cancelled: AtomicBool::new(false),
            result: Mutex::new(None),
            done_cv: Condvar::new(),
        }
    }

    fn complete(&self, outcome: Result<ShapedUpstreamResponse, ProxyError>) {
        if let Ok(mut guard) = self.result.lock() {
            *guard = Some(outcome);
            self.done_cv.notify_all();
        }
    }
}

/// RAII reservation ensuring `queue_cap` is enforced before reading large request bodies.
pub struct QueueSlotGuard {
    inner: Arc<ShaperInner>,
    committed: bool,
}

impl Drop for QueueSlotGuard {
    fn drop(&mut self) {
        if !self.committed {
            if let Ok(mut guard) = self.inner.mu.lock() {
                guard.reserved_slots = guard.reserved_slots.saturating_sub(1);
            }
        }
    }
}

struct ShaperQueueState {
    settings: ShaperSettings,
    timeouts: ShaperUpstreamTimeouts,
    route_pools: Arc<Vec<Arc<UpstreamPool>>>,
    cover_target: Option<CoverRouteTarget>,
    queue: VecDeque<Arc<PendingJob>>,
    reserved_slots: usize,
    shutdown: bool,
    generation: u64,
}

struct ShaperInner {
    mu: Mutex<ShaperQueueState>,
    cv: Condvar,
    stats: Arc<ObliviousShaperStats>,
}

/// Background L4 constant-rate / Poisson edge traffic shaper and cover multiplexer.
pub struct ObliviousShaper {
    inner: Arc<ShaperInner>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl ObliviousShaper {
    /// Creates a new shaper with initial settings, route pools, and cover route resolution.
    pub fn new(
        settings: ShaperSettings,
        timeouts: ShaperUpstreamTimeouts,
        route_pools: Arc<Vec<Arc<UpstreamPool>>>,
        cover_target: Option<CoverRouteTarget>,
    ) -> Self {
        let stats = Arc::new(ObliviousShaperStats::default());
        stats.enabled.store(settings.enabled(), Ordering::Release);
        stats
            .hz_bits
            .store(settings.hz.to_bits(), Ordering::Release);

        let inner = Arc::new(ShaperInner {
            mu: Mutex::new(ShaperQueueState {
                settings,
                timeouts,
                route_pools,
                cover_target,
                queue: VecDeque::new(),
                reserved_slots: 0,
                shutdown: false,
                generation: 0,
            }),
            cv: Condvar::new(),
            stats,
        });
        Self {
            inner,
            worker: Mutex::new(None),
        }
    }

    /// Starts the background pacing thread if not already running and shaping is enabled.
    pub fn start_if_enabled(&self) -> Result<(), ProxyError> {
        let enabled = self
            .inner
            .mu
            .lock()
            .map(|g| g.settings.enabled() && !g.shutdown)
            .unwrap_or(false);
        if !enabled {
            return Ok(());
        }
        let mut slot = match self.worker.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if slot.is_some() {
            return Ok(());
        }
        let inner = Arc::clone(&self.inner);
        let handle = thread::Builder::new()
            .name("bp-oblivious-shaper".to_owned())
            .spawn(move || run_shaper_loop(inner))
            .map_err(|_| ProxyError::Io(io::ErrorKind::Other))?;
        *slot = Some(handle);
        Ok(())
    }

    /// Reconfigures shaper settings, timeouts, and route pools atomically (e.g. on SIGHUP).
    pub fn reconfigure(
        &self,
        settings: ShaperSettings,
        timeouts: ShaperUpstreamTimeouts,
        route_pools: Arc<Vec<Arc<UpstreamPool>>>,
        cover_target: Option<CoverRouteTarget>,
    ) -> Result<(), ProxyError> {
        self.inner
            .stats
            .enabled
            .store(settings.enabled(), Ordering::Release);
        self.inner
            .stats
            .hz_bits
            .store(settings.hz.to_bits(), Ordering::Release);

        let need_start = {
            let mut guard = match self.inner.mu.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.settings = settings;
            guard.timeouts = timeouts;
            guard.route_pools = route_pools;
            guard.cover_target = cover_target;
            guard.generation = guard.generation.wrapping_add(1);
            let active = guard.settings.enabled() && !guard.shutdown;
            if !active {
                while let Some(job) = guard.queue.pop_front() {
                    job.complete(Err(ProxyError::ServiceUnavailable));
                }
            }
            self.inner.cv.notify_all();
            active
        };

        if need_start {
            self.start_if_enabled()?;
        }
        Ok(())
    }

    /// Signals the background scheduler to stop and wakes queued callers immediately.
    pub fn signal_stop(&self) {
        if let Ok(mut guard) = self.inner.mu.lock() {
            guard.shutdown = true;
            while let Some(job) = guard.queue.pop_front() {
                job.complete(Err(ProxyError::ServiceUnavailable));
            }
            self.inner.cv.notify_all();
        }
    }

    /// Stops the background scheduler, fails queued requests cleanly, and joins the worker thread.
    pub fn stop_and_join(&self) {
        self.signal_stop();
        if let Ok(mut slot) = self.worker.lock() {
            if let Some(join) = slot.take() {
                let _ = join.join();
            }
        }
    }

    /// Returns a point-in-time snapshot of shaper telemetry.
    pub fn snapshot(&self) -> ObliviousShaperSnapshot {
        self.inner.stats.snapshot()
    }

    /// Returns true when the request path targets the configured oblivious shaper path
    /// and the shaper is active (`hz > 0.0`).
    pub fn matches_request(&self, req_path: &str) -> bool {
        match self.inner.mu.lock() {
            Ok(g) => g.settings.enabled() && !g.shutdown && req_path == g.settings.path,
            Err(_) => false,
        }
    }

    /// Atomically reserves a slot in the bounded FIFO queue or fails closed with `HTTP 429`.
    pub fn try_reserve_slot(&self) -> Result<QueueSlotGuard, ProxyError> {
        let mut guard = match self.inner.mu.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if guard.shutdown || !guard.settings.enabled() {
            return Err(ProxyError::ServiceUnavailable);
        }
        let used = guard.queue.len().saturating_add(guard.reserved_slots);
        if used >= guard.settings.queue_cap {
            self.inner
                .stats
                .backpressure_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(ProxyError::RateLimited);
        }
        guard.reserved_slots += 1;
        Ok(QueueSlotGuard {
            inner: Arc::clone(&self.inner),
            committed: false,
        })
    }

    /// Enqueues a reserved request and blocks until the next scheduled tick delivers its response.
    pub fn submit_and_wait(
        &self,
        mut slot: QueueSlotGuard,
        req: ShapedUpstreamRequest,
        timeout: Duration,
    ) -> Result<ShapedUpstreamResponse, ProxyError> {
        let job = Arc::new(PendingJob::new(req));
        {
            let mut guard = match self.inner.mu.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.reserved_slots = guard.reserved_slots.saturating_sub(1);
            slot.committed = true;
            if guard.shutdown || !guard.settings.enabled() {
                return Err(ProxyError::ServiceUnavailable);
            }
            guard.queue.push_back(Arc::clone(&job));
        }

        let deadline = Instant::now() + timeout;
        let mut res_guard = match job.result.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        loop {
            if let Some(outcome) = res_guard.take() {
                return outcome;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                job.cancelled.store(true, Ordering::Release);
                return Err(ProxyError::UpstreamTimeout);
            }
            let (next_guard, _) = match job.done_cv.wait_timeout(res_guard, remaining) {
                Ok(pair) => pair,
                Err(p) => p.into_inner(),
            };
            res_guard = next_guard;
        }
    }
}

/// Computes the cover target `(route_idx, upstream_path, host_header)` for `shaper_path`.
pub fn resolve_cover_target(
    routes: &[crate::config::Route],
    match_wildcard: Option<(usize, RouteMatch<'_>)>,
    shaper_path: &str,
) -> Option<CoverRouteTarget> {
    if let Some((route_idx, rm)) = match_wildcard {
        let upstream_path = if rm.prepend_slash {
            format!("/{}", rm.tail)
        } else {
            rm.tail.to_owned()
        };
        return Some(CoverRouteTarget {
            route_idx,
            upstream_path,
            host_header: None,
        });
    }
    for (route_idx, route) in routes.iter().enumerate() {
        if route.prefix == "/" {
            return Some(CoverRouteTarget {
                route_idx,
                upstream_path: shaper_path.to_owned(),
                host_header: route.host.clone(),
            });
        }
        if let Some(rest) = shaper_path.strip_prefix(&route.prefix) {
            if rest.is_empty() || rest.starts_with('/') {
                let upstream_path = if route.strip_prefix {
                    if rest.is_empty() {
                        "/".to_owned()
                    } else {
                        rest.to_owned()
                    }
                } else {
                    shaper_path.to_owned()
                };
                return Some(CoverRouteTarget {
                    route_idx,
                    upstream_path,
                    host_header: route.host.clone(),
                });
            }
        }
    }
    None
}

fn run_shaper_loop(inner: Arc<ShaperInner>) {
    let mut rng = SplitMix64::from_os_entropy();
    let mut next_tick = {
        let Ok(guard) = inner.mu.lock() else {
            return;
        };
        if !guard.settings.enabled() || guard.shutdown {
            Instant::now()
        } else {
            Instant::now()
                + sample_tick_interval(
                    guard.settings.hz,
                    guard.settings.poisson_jitter,
                    &mut rng.state,
                )
        }
    };

    loop {
        let (job_opt, settings, timeouts, pools, cover_target) = {
            let mut guard = match inner.mu.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let mut last_gen = guard.generation;
            loop {
                if guard.shutdown {
                    return;
                }
                let wait = if !guard.settings.enabled() {
                    Duration::from_millis(250)
                } else {
                    let now = Instant::now();
                    if now >= next_tick {
                        break;
                    }
                    next_tick.saturating_duration_since(now)
                };
                guard = match inner.cv.wait_timeout(guard, wait) {
                    Ok((g, _)) => g,
                    Err(p) => p.into_inner().0,
                };
                if guard.generation != last_gen {
                    last_gen = guard.generation;
                    if guard.settings.enabled() {
                        next_tick = Instant::now()
                            + sample_tick_interval(
                                guard.settings.hz,
                                guard.settings.poisson_jitter,
                                &mut rng.state,
                            );
                    }
                }
            }

            let mut popped = None;
            while let Some(candidate) = guard.queue.pop_front() {
                if !candidate.cancelled.load(Ordering::Acquire) {
                    popped = Some(candidate);
                    break;
                }
            }

            (
                popped,
                guard.settings.clone(),
                guard.timeouts,
                Arc::clone(&guard.route_pools),
                guard.cover_target.clone(),
            )
        };

        // Schedule next tick from current instant so slow upstreams never trigger burst catch-up.
        let interval = sample_tick_interval(settings.hz, settings.poisson_jitter, &mut rng.state);
        next_tick = Instant::now() + interval;

        if let Some(job) = job_opt {
            let req = job.req.lock().ok().and_then(|mut g| g.take());
            match req {
                Some(r) => {
                    let res = dispatch_real_frame(
                        r,
                        settings.frame_bytes,
                        &settings.pad_header,
                        &settings.cover_header,
                        timeouts,
                        &pools,
                        &inner.stats,
                    );
                    job.complete(res);
                }
                None => job.complete(Err(ProxyError::ServiceUnavailable)),
            }
        } else {
            let real_cnt = inner.stats.real_frames_total.load(Ordering::Relaxed);
            let cover_cnt = inner.stats.cover_frames_total.load(Ordering::Relaxed);
            if cover_cnt < allowed_cover_frames(real_cnt, settings.cover_cap) {
                if let Some(target) = cover_target {
                    dispatch_cover_frame(
                        &target,
                        settings.frame_bytes,
                        &settings.cover_header,
                        timeouts,
                        &pools,
                        &inner.stats,
                    );
                }
            }
        }
    }
}

fn dispatch_real_frame(
    mut req: ShapedUpstreamRequest,
    frame_bytes: usize,
    pad_header: &str,
    cover_header: &str,
    timeouts: ShaperUpstreamTimeouts,
    pools: &[Arc<UpstreamPool>],
    stats: &ObliviousShaperStats,
) -> Result<ShapedUpstreamResponse, ProxyError> {
    let pool = pools
        .get(req.route_idx)
        .ok_or(ProxyError::UpstreamUnavailable)?;
    let pad_bytes = pad_frame_body(&mut req.body, frame_bytes);
    let head_bytes = rewrite_forwarded_head_for_frame_with_headers(
        &req.forwarded_head,
        req.body.len(),
        pad_bytes,
        pad_header,
        cover_header,
    )?;

    let max_attempts = if pool.len() > 1 { 2 } else { 1 };
    let can_retry_after_send =
        pad_bytes == 0 && req.body.is_empty() && is_retry_safe(&req.method, 1, 0);
    let req_deadline = Instant::now() + timeouts.max_request_duration;

    let mut exclude_idx: Option<usize> = None;
    let mut last_err = ProxyError::UpstreamUnavailable;

    for attempt in 0..max_attempts {
        let Some(lease): Option<BackendLease<'_>> = pool.select(req.client_ip, exclude_idx) else {
            return Err(last_err);
        };
        let attempt_start = Instant::now();
        let mut stream = match TcpStream::connect_timeout(&lease.addr(), timeouts.connect_timeout) {
            Ok(s) => s,
            Err(e) => {
                lease.record_failure();
                let err = if is_timeout_err(&e) {
                    ProxyError::UpstreamTimeout
                } else {
                    ProxyError::UpstreamUnavailable
                };
                if attempt + 1 < max_attempts && is_retry_safe(&req.method, 0, 0) {
                    exclude_idx = Some(lease.idx());
                    last_err = err;
                    continue;
                }
                return Err(err);
            }
        };

        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(timeouts.ttfb_timeout));
        let _ = stream.set_read_timeout(Some(timeouts.ttfb_timeout));

        if let Err(e) = write_frame(&mut stream, &head_bytes, &req.body) {
            lease.record_failure();
            let err = map_upstream_io(e);
            if attempt + 1 < max_attempts && can_retry_after_send {
                exclude_idx = Some(lease.idx());
                last_err = err;
                continue;
            }
            return Err(err);
        }
        stats.real_frames_total.fetch_add(1, Ordering::Relaxed);

        let is_head = req.method.eq_ignore_ascii_case("HEAD");
        match read_upstream_response(&mut stream, timeouts, req_deadline, is_head) {
            Ok(resp) => {
                lease.record_success(elapsed_us_nonzero(attempt_start));
                return Ok(resp);
            }
            Err(err) => {
                lease.record_failure();
                if attempt + 1 < max_attempts && can_retry_after_send {
                    exclude_idx = Some(lease.idx());
                    last_err = err;
                    continue;
                }
                return Err(err);
            }
        }
    }

    Err(last_err)
}

fn dispatch_cover_frame(
    target: &CoverRouteTarget,
    frame_bytes: usize,
    cover_header: &str,
    timeouts: ShaperUpstreamTimeouts,
    pools: &[Arc<UpstreamPool>],
    stats: &ObliviousShaperStats,
) {
    let Some(pool) = pools.get(target.route_idx) else {
        return;
    };
    let cover_ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let Some(lease) = pool.select(cover_ip, None) else {
        return;
    };
    let attempt_start = Instant::now();
    let Ok(mut stream) = TcpStream::connect_timeout(&lease.addr(), timeouts.connect_timeout) else {
        lease.record_failure();
        return;
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(timeouts.ttfb_timeout));
    let _ = stream.set_read_timeout(Some(timeouts.ttfb_timeout));

    let head = build_cover_request_head_with_header(
        &target.upstream_path,
        target.host_header.as_deref(),
        frame_bytes,
        cover_header,
    );
    let body = build_cover_body(frame_bytes);
    if write_frame(&mut stream, &head, &body).is_err() {
        lease.record_failure();
        return;
    }
    stats.cover_frames_total.fetch_add(1, Ordering::Relaxed);

    // Drain up to MAX_COVER_DRAIN_BYTES cleanly so upstream finishes logging/handling before close.
    let mut drain = [0u8; 1024];
    let mut drained = 0usize;
    while drained < MAX_COVER_DRAIN_BYTES {
        match stream.read(&mut drain) {
            Ok(0) => break,
            Ok(n) => drained += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    lease.record_success(elapsed_us_nonzero(attempt_start));
}

fn write_frame(stream: &mut TcpStream, head: &[u8], body: &[u8]) -> io::Result<()> {
    stream.write_all(head)?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

enum BodyFraming {
    Exact(usize),
    Chunked,
    Eof,
}

fn read_body_loop(
    stream: &mut TcpStream,
    prefix: &[u8],
    framing: BodyFraming,
    timeouts: ShaperUpstreamTimeouts,
    req_deadline: Instant,
) -> Result<Vec<u8>, ProxyError> {
    let mut body = Vec::new();
    match framing {
        BodyFraming::Exact(total) => {
            if total > timeouts.max_response_bytes {
                return Err(ProxyError::PayloadTooLarge);
            }
            body.reserve(total);
            body.extend_from_slice(&prefix[..prefix.len().min(total)]);
        }
        BodyFraming::Chunked | BodyFraming::Eof => body.extend_from_slice(prefix),
    }
    let mut tmp = [0u8; 8192];
    loop {
        let done = match framing {
            BodyFraming::Exact(total) => body.len() >= total,
            BodyFraming::Chunked => body.ends_with(b"0\r\n\r\n"),
            BodyFraming::Eof => false,
        };
        if done {
            return Ok(body);
        }
        if body.len() > timeouts.max_response_bytes {
            return Err(ProxyError::PayloadTooLarge);
        }
        let rem = deadline_remaining(req_deadline, timeouts.stream_idle_timeout)?;
        let _ = stream.set_read_timeout(Some(rem));
        let want = match framing {
            BodyFraming::Exact(total) => tmp.len().min(total - body.len()),
            BodyFraming::Chunked | BodyFraming::Eof => tmp.len(),
        };
        match stream.read(&mut tmp[..want]) {
            Ok(0) => {
                return match framing {
                    BodyFraming::Eof => Ok(body),
                    _ => Err(ProxyError::UpstreamUnavailable),
                };
            }
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(e) if is_timeout_err(&e) => return Err(ProxyError::UpstreamTimeout),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ProxyError::UpstreamUnavailable),
        }
    }
}

fn read_upstream_response(
    stream: &mut TcpStream,
    timeouts: ShaperUpstreamTimeouts,
    req_deadline: Instant,
    is_head: bool,
) -> Result<ShapedUpstreamResponse, ProxyError> {
    let hdr_cap = timeouts.max_header_bytes.min(STREAM_BUFFER_BYTES);
    let resp_deadline = (Instant::now() + timeouts.ttfb_timeout).min(req_deadline);
    let mut buf = vec![0u8; hdr_cap];
    let mut filled = 0usize;
    let header_end = loop {
        if let Some(end) = scan_header_terminator(&buf[..filled])? {
            break end;
        }
        if filled >= hdr_cap {
            return Err(ProxyError::UpstreamUnavailable);
        }
        let rem = resp_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ProxyError::UpstreamTimeout);
        }
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(ProxyError::UpstreamUnavailable),
            Ok(n) => filled += n,
            Err(e) if is_timeout_err(&e) => return Err(ProxyError::UpstreamTimeout),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ProxyError::UpstreamUnavailable),
        }
    };

    let parsed = parse_response_head(&buf[..filled], 64)?;
    let raw_head = buf[..header_end].to_vec();
    let prefix = &buf[header_end..filled];
    let body = if parsed.has_no_body(is_head) || parsed.is_switching_protocols() {
        Vec::new()
    } else if let Some(cl) = parsed.content_length {
        let total = usize::try_from(cl).map_err(|_| ProxyError::PayloadTooLarge)?;
        read_body_loop(stream, prefix, BodyFraming::Exact(total), timeouts, req_deadline)?
    } else if parsed.is_chunked {
        read_body_loop(stream, prefix, BodyFraming::Chunked, timeouts, req_deadline)?
    } else {
        read_body_loop(stream, prefix, BodyFraming::Eof, timeouts, req_deadline)?
    };

    Ok(ShapedUpstreamResponse { raw_head, body })
}

fn deadline_remaining(req_deadline: Instant, idle: Duration) -> Result<Duration, ProxyError> {
    let rem = req_deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(ProxyError::UpstreamTimeout);
    }
    Ok(rem.min(idle))
}

fn is_timeout_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn map_upstream_io(err: io::Error) -> ProxyError {
    if is_timeout_err(&err) {
        ProxyError::UpstreamTimeout
    } else {
        ProxyError::UpstreamUnavailable
    }
}

fn elapsed_us_nonzero(start: Instant) -> u64 {
    let us = start.elapsed().as_micros();
    if us > u128::from(u64::MAX) {
        u64::MAX
    } else {
        (us as u64).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_preserves_json_and_exact_frame_size() {
        let mut body = br#"{"q":"secret","n":42}"#.to_vec();
        let pad = pad_frame_body(&mut body, 256);
        assert_eq!(body.len(), 256);
        assert_eq!(pad, 256 - 21);
        let parsed = crate::acme::parse_json(std::str::from_utf8(&body).expect("utf8"))
            .expect("padded real JSON parses cleanly");
        assert_eq!(parsed.get_str("q"), Some("secret"));

        let cover = build_cover_body(256);
        assert_eq!(cover.len(), 256);
        let cover_parsed = crate::acme::parse_json(std::str::from_utf8(&cover).expect("utf8"))
            .expect("cover JSON parses cleanly");
        assert!(matches!(
            cover_parsed.get("cover"),
            Some(crate::acme::JsonValue::Bool(true))
        ));

        let mut larger = vec![b'a'; 300];
        let pad2 = pad_frame_body(&mut larger, 256);
        assert_eq!(larger.len(), 512);
        assert_eq!(pad2, 212);
    }

    #[test]
    fn poisson_and_constant_intervals_respect_bounds() {
        let mut seed = 0x1234_5678_9abc_def1u64;
        let const_dur = sample_tick_interval(25.0, false, &mut seed);
        assert_eq!(const_dur, Duration::from_millis(40));

        let mut samples = Vec::new();
        for _ in 0..64 {
            let d = sample_tick_interval(25.0, true, &mut seed);
            assert!(d >= Duration::from_millis(20));
            assert!(d <= Duration::from_secs(1));
            samples.push(d.as_secs_f64());
        }
        let min = samples.iter().copied().fold(f64::INFINITY, f64::min);
        let max = samples.iter().copied().fold(0.0_f64, f64::max);
        assert!(max > min);
    }

    #[test]
    fn rewrite_head_replaces_length_and_strips_spoofed_headers() {
        let raw = b"POST /api/v1/oblivious HTTP/1.1\r\n\
            Host: localhost\r\n\
            Content-Length: 10\r\n\
            X-Oblivious-Cover: 1\r\n\
            X-Oblivious-Pad: 999\r\n\
            Connection: keep-alive\r\n\r\n";
        let out = rewrite_forwarded_head_for_frame(raw, 2048, 2038).expect("rewrite");
        let text = std::str::from_utf8(&out).expect("utf8");
        assert!(text.contains("Content-Length: 2048\r\n"));
        assert!(text.contains("X-Oblivious-Pad: 2038\r\n"));
        assert!(!text.contains("X-Oblivious-Cover"));
        assert!(!text.contains("X-Oblivious-Pad: 999"));
        assert!(!text.contains("Content-Length: 10"));

        // Counterfactual: custom application headers replace generic defaults.
        let custom = rewrite_forwarded_head_for_frame_with_headers(
            raw,
            2048,
            2038,
            "X-App-Pad",
            "X-App-Cover",
        )
        .expect("custom rewrite");
        assert_ne!(custom, out);
        let custom_text = std::str::from_utf8(&custom).expect("utf8");
        assert!(custom_text.contains("X-App-Pad: 2038\r\n"));
    }

    #[test]
    fn cover_cap_allows_bootstrap_and_bounds_amplification() {
        assert_eq!(allowed_cover_frames(0, 4.0), 4);
        assert_eq!(allowed_cover_frames(4, 4.0), 20);
        assert_eq!(allowed_cover_frames(0, 0.5), 1);
        assert_eq!(allowed_cover_frames(10, 0.5), 6);
    }
}
