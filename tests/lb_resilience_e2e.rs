#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zero_proxy::acme::parse_json;
use zero_proxy::{
    HealthCheckConfig, LbStrategy, ProxyConfig, ProxyHandle, ProxyServer, TlsClientStream,
    TlsMinVersion, UpstreamPool, UpstreamPoolConfig, UpstreamTarget,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "zero_proxy_lb_{}_{}_{}_{}",
            label,
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct RunningProxy {
    handle: ProxyHandle,
    join: Option<thread::JoinHandle<()>>,
}

impl RunningProxy {
    fn start(cfg: ProxyConfig) -> Self {
        let server = ProxyServer::bind(cfg).expect("bind proxy");
        let handle = server.handle();
        let join = thread::spawn(move || {
            server.run().expect("proxy run");
        });
        Self {
            handle,
            join: Some(join),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.handle.local_addr()
    }

    fn admin_addr(&self) -> SocketAddr {
        self.handle.admin_local_addr().expect("admin_listen bound")
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        self.handle.stop();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct BackendControl {
    hits: AtomicUsize,
    healthz_healthy: AtomicBool,
    drop_without_response: AtomicBool,
    send_truncated_header: AtomicBool,
    hold_slow_route: AtomicBool,
    delay_ms: AtomicU64,
    last_xff: std::sync::Mutex<String>,
}

impl BackendControl {
    fn new(delay_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            hits: AtomicUsize::new(0),
            healthz_healthy: AtomicBool::new(true),
            drop_without_response: AtomicBool::new(false),
            send_truncated_header: AtomicBool::new(false),
            hold_slow_route: AtomicBool::new(false),
            delay_ms: AtomicU64::new(delay_ms),
            last_xff: std::sync::Mutex::new(String::new()),
        })
    }
}

struct MockBackend {
    addr: SocketAddr,
    ctrl: Arc<BackendControl>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockBackend {
    fn start(tag: &'static str, ctrl: Arc<BackendControl>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock backend");
        let addr = listener.local_addr().expect("mock backend addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let ctrl_c = Arc::clone(&ctrl);

        let join = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_c.load(Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = incoming else {
                    continue;
                };
                if stop_c.load(Ordering::Acquire) {
                    break;
                }
                let c = Arc::clone(&ctrl_c);
                let s = Arc::clone(&stop_c);
                thread::spawn(move || handle_mock_conn(stream, tag, c, s));
            }
        });

        Self {
            addr,
            ctrl,
            stop,
            join: Some(join),
        }
    }

    fn hits(&self) -> usize {
        self.ctrl.hits.load(Ordering::Acquire)
    }
}

impl Drop for MockBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.ctrl.hold_slow_route.store(false, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn handle_mock_conn(
    mut stream: TcpStream,
    tag: &str,
    ctrl: Arc<BackendControl>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > 65_536 {
            return;
        }
    }

    let head = String::from_utf8_lossy(&raw[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("").to_owned();
    let mut path = "/".to_owned();
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() >= 2 {
        path = parts[1].to_owned();
    }

    let mut content_length = 0usize;
    let mut xff = String::new();
    let mut upgrade_ws = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse().unwrap_or(0);
            } else if kl == "x-forwarded-for" {
                xff = val.to_owned();
            } else if kl == "upgrade" && val.eq_ignore_ascii_case("websocket") {
                upgrade_ws = true;
            }
        }
    }

    let mut body = raw[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(content_length);

    if path == "/healthz" {
        let healthy = ctrl.healthz_healthy.load(Ordering::Acquire);
        let (status, payload) = if healthy {
            ("200 OK", "ok\n")
        } else {
            ("503 Service Unavailable", "unhealthy\n")
        };
        let resp = format!(
            "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status,
            payload.len(),
            payload
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    ctrl.hits.fetch_add(1, Ordering::AcqRel);
    if !xff.is_empty() {
        if let Ok(mut g) = ctrl.last_xff.lock() {
            *g = xff;
        }
    }

    if upgrade_ws && path == "/ws" {
        let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        if stream.write_all(resp.as_bytes()).is_err() {
            return;
        }
        let _ = stream.flush();
        if raw.len() > header_end {
            let _ = stream.write_all(&raw[header_end..]);
            let _ = stream.flush();
        }
        loop {
            if stop.load(Ordering::Acquire) {
                break;
            }
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all(&tmp[..n]).is_err() || stream.flush().is_err() {
                        break;
                    }
                }
            }
        }
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    if ctrl.drop_without_response.load(Ordering::Acquire) {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    if ctrl.send_truncated_header.load(Ordering::Acquire) {
        let poison = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 64\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(poison.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    while ctrl.hold_slow_route.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(5));
    }

    let delay = ctrl.delay_ms.load(Ordering::Acquire);
    if delay > 0 {
        thread::sleep(Duration::from_millis(delay));
    }

    let resp_body = format!("tag={}|path={}|body_len={}\n", tag, path, body.len());
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nX-Backend: {}\r\nConnection: close\r\n\r\n{}",
        resp_body.len(),
        tag,
        resp_body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.shutdown(Shutdown::Both);
}

fn dead_unused_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("ephemeral addr");
    drop(listener);
    addr
}

fn parse_status_code(head: &str) -> u16 {
    let first_line = head.split("\r\n").next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let _proto = parts.next();
    parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

fn send_exchange_raw(addr: SocketAddr, req: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect proxy");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    stream.write_all(req).expect("write req");
    stream.flush().expect("flush req");
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    let pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http response header terminator");
    let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
    let body = raw[pos + 4..].to_vec();
    (parse_status_code(&head), head, body)
}

fn read_keepalive_response(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    is_head: bool,
) -> (u16, String, Vec<u8>) {
    let mut tmp = [0u8; 4096];
    let head_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
        let n = stream.read(&mut tmp).expect("read ka head");
        assert!(n > 0, "unexpected EOF reading keepalive headers");
        buf.extend_from_slice(&tmp[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..head_end - 4]).into_owned();
    let status = parse_status_code(&head);
    let mut content_length = 0usize;
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let expected_body = if status == 304 || status == 204 || is_head {
        0
    } else {
        content_length
    };
    while buf.len() < head_end + expected_body {
        let n = stream.read(&mut tmp).expect("read ka body");
        assert!(n > 0, "unexpected EOF reading keepalive body");
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[head_end..head_end + expected_body].to_vec();
    buf.drain(..head_end + expected_body);
    (status, head, body)
}

fn extract_header_value(head: &str, name: &str) -> Option<String> {
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

fn generate_self_signed_cert(dir: &Path, name: &str, cn: &str) -> (PathBuf, PathBuf) {
    let cert_path = dir.join(format!("{}.crt", name));
    let key_path = dir.join(format!("{}.key", name));
    let san = format!("subjectAltName=DNS:{}", cn);
    let subj = format!("/CN={}", cn);
    let out = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key_path.to_str().expect("key path"),
            "-out",
            cert_path.to_str().expect("cert path"),
            "-days",
            "30",
            "-subj",
            &subj,
            "-addext",
            &san,
        ])
        .output()
        .expect("spawn openssl req");
    assert!(
        out.status.success(),
        "openssl req failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (cert_path, key_path)
}

fn send_tls_exchange(stream: &mut TlsClientStream, req: &str) -> (u16, String, String) {
    stream.write_all(req.as_bytes()).expect("write tls req");
    stream.flush().expect("flush tls req");
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    let pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("tls http response header terminator");
    let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
    let body = String::from_utf8_lossy(&raw[pos + 4..]).into_owned();
    (parse_status_code(&head), head, body)
}

#[test]
fn scenario_01_dead_primary_instant_connect_failover() {
    let dead_addr = dead_unused_addr();
    let healthy = MockBackend::start("healthy-secondary", BackendControl::new(0));

    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        lb_strategy: LbStrategy::RoundRobin,
        rate_limit_rps: 0,
        upstream_connect_timeout_ms: 200,
        ..Default::default()
    };
    cfg.add_route_spec(&format!("/={},{ }", dead_addr, healthy.addr).replace(' ', ""))
        .expect("route");
    let proxy = RunningProxy::start(cfg);

    let (status, head, body) = send_exchange_raw(
        proxy.addr(),
        b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200, "expected failover 200 OK, head={}", head);
    assert!(
        String::from_utf8_lossy(&body).contains("tag=healthy-secondary"),
        "body={}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(healthy.hits(), 1);
    let stats = proxy.handle.stats();
    assert!(stats.retries >= 1, "expected retry >= 1, got {}", stats.retries);

    // Counterfactual knockout: single-backend pool pointing solely to dead_addr returns 502 with 0 retries.
    let mut single_cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        lb_strategy: LbStrategy::RoundRobin,
        rate_limit_rps: 0,
        upstream_connect_timeout_ms: 200,
        ..Default::default()
    };
    single_cfg
        .add_route_spec(&format!("/={}", dead_addr))
        .expect("single route");
    let single_proxy = RunningProxy::start(single_cfg);
    let (single_status, _, _) = send_exchange_raw(
        single_proxy.addr(),
        b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(single_status, 502);
    assert_eq!(single_proxy.handle.stats().retries, 0);
    assert_ne!(status, single_status);
    assert_ne!(stats.retries, single_proxy.handle.stats().retries);
}

#[test]
fn scenario_02_p2c_ewma_shifts_traffic_from_slow_to_fast_backend() {
    let slow = MockBackend::start("slow-60ms", BackendControl::new(60));
    let fast = MockBackend::start("fast-0ms", BackendControl::new(0));

    let mut p2c_cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        lb_strategy: LbStrategy::P2cEwma,
        rate_limit_rps: 0,
        ..Default::default()
    };
    p2c_cfg
        .add_route_spec(&format!("/={},{ }", slow.addr, fast.addr).replace(' ', ""))
        .expect("route");
    let p2c_proxy = RunningProxy::start(p2c_cfg);

    for _ in 0..24 {
        let (status, _, _) = send_exchange_raw(
            p2c_proxy.addr(),
            b"GET /work HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200);
    }
    let p2c_fast = fast.hits();
    let p2c_slow = slow.hits();
    assert!(
        p2c_fast > p2c_slow * 3,
        "P2cEwma must heavily prefer 0ms fast ({}) over 60ms slow ({})",
        p2c_fast,
        p2c_slow
    );

    // Counterfactual knockout: RoundRobin splits traffic 50/50 regardless of 60ms latency gap.
    let slow_rr = MockBackend::start("slow-rr", BackendControl::new(60));
    let fast_rr = MockBackend::start("fast-rr", BackendControl::new(0));
    let mut rr_cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        lb_strategy: LbStrategy::RoundRobin,
        rate_limit_rps: 0,
        ..Default::default()
    };
    rr_cfg
        .add_route_spec(&format!("/={},{ }", slow_rr.addr, fast_rr.addr).replace(' ', ""))
        .expect("rr route");
    let rr_proxy = RunningProxy::start(rr_cfg);

    for _ in 0..10 {
        let (status, _, _) = send_exchange_raw(
            rr_proxy.addr(),
            b"GET /work HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200);
    }
    assert_eq!(slow_rr.hits(), 5);
    assert_eq!(fast_rr.hits(), 5);
    let p2c_fast_pct = (p2c_fast * 100) / (p2c_fast + p2c_slow);
    let rr_fast_pct = (fast_rr.hits() * 100) / (fast_rr.hits() + slow_rr.hits());
    assert_ne!(p2c_fast_pct, rr_fast_pct);
    assert!(p2c_fast_pct > rr_fast_pct);
}

#[test]
fn scenario_03_circuit_breaker_ejection_backoff_half_open_and_active_probes() {
    // Part A: Live passive 3-strike ejection over RoundRobin proxy.
    let flaky_ctrl = BackendControl::new(0);
    flaky_ctrl.drop_without_response.store(true, Ordering::Release);
    let flaky = MockBackend::start("flaky", Arc::clone(&flaky_ctrl));
    let steady = MockBackend::start("steady", BackendControl::new(0));

    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        lb_strategy: LbStrategy::RoundRobin,
        rate_limit_rps: 0,
        ..Default::default()
    };
    cfg.add_route_spec(&format!("/={},{ }", flaky.addr, steady.addr).replace(' ', ""))
        .expect("route");
    let proxy = RunningProxy::start(cfg);

    for _ in 0..3 {
        let (status, _, _) = send_exchange_raw(
            proxy.addr(),
            b"GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200);
    }
    let retries_after_3 = proxy.handle.stats().retries;
    assert_eq!(retries_after_3, 3);
    assert_eq!(flaky.hits(), 3);

    let pools = proxy.handle.pool_snapshots();
    assert!(pools[0].1[0].ejected, "flaky must be passively ejected after 3 strikes");
    assert!(!pools[0].1[0].healthy);
    assert_eq!(pools[0].1[0].eject_exponent, 1);

    for _ in 0..8 {
        let (status, _, _) = send_exchange_raw(
            proxy.addr(),
            b"GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200);
    }
    assert_eq!(flaky.hits(), 3, "ejected backend must receive 0 requests");
    let retries_during_ejection = proxy.handle.stats().retries - retries_after_3;
    assert_eq!(retries_during_ejection, 0);
    assert_ne!(retries_after_3, retries_during_ejection);

    // Part B: Live active /healthz probes eject 503 backend and heal it when /healthz turns 200.
    let probe_ctrl = BackendControl::new(0);
    probe_ctrl.healthz_healthy.store(false, Ordering::Release);
    let probe_target = MockBackend::start("probe-target", Arc::clone(&probe_ctrl));
    let backup = MockBackend::start("backup", BackendControl::new(0));

    let mut hc_cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        lb_strategy: LbStrategy::RoundRobin,
        health_check_path: Some("/healthz".to_owned()),
        health_check_interval_ms: 30,
        upstream_connect_timeout_ms: 200,
        rate_limit_rps: 0,
        ..Default::default()
    };
    hc_cfg
        .add_route_spec(&format!("/={},{ }", probe_target.addr, backup.addr).replace(' ', ""))
        .expect("hc route");
    let hc_proxy = RunningProxy::start(hc_cfg);

    let eject_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < eject_deadline {
        let snap = hc_proxy.handle.pool_snapshots();
        if snap[0].1[0].ejected {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        hc_proxy.handle.pool_snapshots()[0].1[0].ejected,
        "active /healthz 503 probes must eject backend"
    );

    for _ in 0..4 {
        let (status, _, _) = send_exchange_raw(
            hc_proxy.addr(),
            b"GET /work HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200);
    }
    let hits_while_ejected = probe_target.hits();
    assert_eq!(hits_while_ejected, 0);

    probe_ctrl.healthz_healthy.store(true, Ordering::Release);
    let heal_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < heal_deadline {
        let snap = hc_proxy.handle.pool_snapshots();
        if snap[0].1[0].healthy && !snap[0].1[0].ejected {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        hc_proxy.handle.pool_snapshots()[0].1[0].healthy,
        "active /healthz 200 probes must heal backend"
    );

    for _ in 0..4 {
        let (status, _, _) = send_exchange_raw(
            hc_proxy.addr(),
            b"GET /work HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 200);
    }
    let hits_after_heal = probe_target.hits();
    assert!(hits_after_heal > 0);
    assert_ne!(hits_while_ejected, hits_after_heal);

    // Part C: Exponential backoff (20ms -> 40ms) + single-flight half-open recovery.
    let pool = UpstreamPool::new(UpstreamPoolConfig {
        name: "backoff".to_owned(),
        targets: vec![
            UpstreamTarget::new(probe_target.addr, 1),
            UpstreamTarget::new(backup.addr, 1),
        ],
        strategy: LbStrategy::RoundRobin,
        health_check: HealthCheckConfig {
            unhealthy_threshold: 3,
            healthy_threshold: 1,
            eject_base_ms: 20,
            eject_max_ms: 160,
            ..HealthCheckConfig::default()
        },
    });
    let client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    for _ in 0..3 {
        let l = pool.select_at(client, None, 100).expect("lease");
        if l.idx() == 0 {
            l.record_failure();
        } else {
            l.record_success(100);
            let l0 = pool.select_at(client, Some(1), 100).expect("lease 0");
            l0.record_failure();
        }
    }
    let s1 = pool.snapshot_at(105);
    assert!(s1[0].ejected);
    assert_eq!(s1[0].eject_until_ms, 120);
    assert_eq!(s1[0].eject_exponent, 1);

    // Half-open probe fails -> backoff doubles from 20ms to 40ms (125 + 40 = 165).
    let half_open_fail = pool.select_at(client, Some(1), 125).expect("half open 1");
    assert!(half_open_fail.is_half_open_probe());
    assert!(pool.select_at(client, Some(1), 125).is_none());
    half_open_fail.record_failure();
    let s2 = pool.snapshot_at(130);
    assert_eq!(s2[0].eject_exponent, 2);
    assert_eq!(s2[0].eject_until_ms, 165);
    assert_ne!(s1[0].eject_until_ms - 100, s2[0].eject_until_ms - 125);

    // Next half-open probe succeeds -> recovers cleanly.
    let half_open_ok = pool.select_at(client, Some(1), 170).expect("half open 2");
    assert!(half_open_ok.is_half_open_probe());
    half_open_ok.record_success(50);
    let s3 = pool.snapshot_at(170);
    assert!(s3[0].healthy);
    assert!(!s3[0].ejected);
    assert_eq!(s3[0].eject_exponent, 0);
}

#[test]
fn scenario_04_per_route_bulkhead_503_anti_starvation() {
    let slow_ctrl = BackendControl::new(0);
    slow_ctrl.hold_slow_route.store(true, Ordering::Release);
    let slow_be = MockBackend::start("slow-be", Arc::clone(&slow_ctrl));
    let fast_be = MockBackend::start("fast-be", BackendControl::new(0));

    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        rate_limit_rps: 0,
        ..Default::default()
    };
    cfg.add_route_spec(&format!("/hold={}", slow_be.addr))
        .expect("hold route");
    cfg.add_route_spec(&format!("/fast={}", fast_be.addr))
        .expect("fast route");
    cfg.add_route_max_inflight_spec("/hold=2")
        .expect("bulkhead cap");
    let proxy = RunningProxy::start(cfg);
    let p_addr = proxy.addr();

    let t1 = thread::spawn(move || {
        send_exchange_raw(
            p_addr,
            b"GET /hold/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
    });
    let t2 = thread::spawn(move || {
        send_exchange_raw(
            p_addr,
            b"GET /hold/2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
    });

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < wait_deadline {
        if slow_be.hits() >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(slow_be.hits(), 2);

    // 3rd /hold request is shed immediately with 503 + Retry-After: 1 while /fast stays 100% 200 OK.
    let (shed_status, shed_head, _) = send_exchange_raw(
        p_addr,
        b"GET /hold/3 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(shed_status, 503, "head={}", shed_head);
    assert!(
        shed_head.contains("Retry-After: 1\r\n"),
        "expected Retry-After: 1, head={}",
        shed_head
    );

    for _ in 0..5 {
        let (fast_status, _, _) = send_exchange_raw(
            p_addr,
            b"GET /fast/ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(fast_status, 200);
        assert_ne!(shed_status, fast_status);
    }

    slow_ctrl.hold_slow_route.store(false, Ordering::Release);
    assert_eq!(t1.join().expect("t1").0, 200);
    assert_eq!(t2.join().expect("t2").0, 200);
    assert_eq!(proxy.handle.stats().service_unavailable, 1);

    // After drain, /hold succeeds again (counterfactual against saturated 503).
    let (recovered_status, _, _) = send_exchange_raw(
        p_addr,
        b"GET /hold/4 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(recovered_status, 200);
    assert_ne!(shed_status, recovered_status);
}

#[test]
fn scenario_05_defer_first_byte_shield_vs_truncated_200() {
    let poison_ctrl = BackendControl::new(0);
    poison_ctrl
        .send_truncated_header
        .store(true, Ordering::Release);
    let poison = MockBackend::start("poison", Arc::clone(&poison_ctrl));

    // Default config: route_defer_first_byte defaults to true -> 502 Bad Gateway.
    let mut shielded_cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        rate_limit_rps: 0,
        ..Default::default()
    };
    shielded_cfg
        .add_route_spec(&format!("/={}", poison.addr))
        .expect("route");
    let shielded_proxy = RunningProxy::start(shielded_cfg);
    let (shield_status, shield_head, _) = send_exchange_raw(
        shielded_proxy.addr(),
        b"GET /crash HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(shield_status, 502, "default shield must return 502, head={}", shield_head);

    // Counterfactual knockout: disabling route_defer_first_byte leaks truncated 200 OK (0 body bytes).
    let mut unshielded_cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        rate_limit_rps: 0,
        ..Default::default()
    };
    unshielded_cfg
        .add_route_spec(&format!("/={}", poison.addr))
        .expect("route");
    unshielded_cfg
        .add_route_defer_first_byte_spec("/=false")
        .expect("disable defer");
    let unshielded_proxy = RunningProxy::start(unshielded_cfg);
    let (unshield_status, unshield_head, unshield_body) = send_exchange_raw(
        unshielded_proxy.addr(),
        b"GET /crash HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(unshield_status, 200, "head={}", unshield_head);
    assert!(unshield_head.contains("Content-Length: 64\r\n"));
    assert!(unshield_body.is_empty());
    assert_ne!(shield_status, unshield_status);
}

#[test]
fn scenario_06_post_never_retried_after_upstream_bytes_sent() {
    let primary_ctrl = BackendControl::new(0);
    primary_ctrl
        .drop_without_response
        .store(true, Ordering::Release);
    let primary = MockBackend::start("drop-primary", Arc::clone(&primary_ctrl));
    let secondary = MockBackend::start("healthy-secondary", BackendControl::new(0));

    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        lb_strategy: LbStrategy::RoundRobin,
        rate_limit_rps: 0,
        ..Default::default()
    };
    cfg.add_route_spec(&format!("/={},{ }", primary.addr, secondary.addr).replace(' ', ""))
        .expect("route");
    let proxy = RunningProxy::start(cfg);

    let (post_status, _, _) = send_exchange_raw(
        proxy.addr(),
        b"POST /submit HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world",
    );
    assert_eq!(post_status, 502);
    assert_eq!(primary.hits(), 1);
    assert_eq!(secondary.hits(), 0, "POST must NEVER be retried onto secondary");
    assert_eq!(proxy.handle.stats().retries, 0);

    // Counterfactual knockout: safe GET without body on next RR cycle hits primary -> fails -> retries onto secondary.
    // First reset RR to primary by creating a fresh pool or observing next GET when RR wraps to primary.
    let mut get_cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        lb_strategy: LbStrategy::RoundRobin,
        rate_limit_rps: 0,
        ..Default::default()
    };
    get_cfg
        .add_route_spec(&format!("/={},{ }", primary.addr, secondary.addr).replace(' ', ""))
        .expect("route");
    let get_proxy = RunningProxy::start(get_cfg);
    let (get_status, _, get_body) = send_exchange_raw(
        get_proxy.addr(),
        b"GET /submit HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(get_status, 200);
    assert!(String::from_utf8_lossy(&get_body).contains("tag=healthy-secondary"));
    assert_eq!(get_proxy.handle.stats().retries, 1);
    assert_ne!(post_status, get_status);
}

#[test]
fn scenario_07_websocket_101_bidirectional_echo() {
    let ws_backend = MockBackend::start("ws-echo", BackendControl::new(0));
    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        rate_limit_rps: 0,
        ..Default::default()
    };
    cfg.add_route_spec(&format!("/={}", ws_backend.addr))
        .expect("route");
    let proxy = RunningProxy::start(cfg);

    let mut stream = TcpStream::connect(proxy.addr()).expect("connect ws");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let handshake = b"GET /ws HTTP/1.1\r\n\
        Host: localhost\r\n\
        Upgrade: websocket\r\n\
        Connection: Upgrade\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
        Sec-WebSocket-Version: 13\r\n\r\n";
    stream.write_all(handshake).expect("write ws handshake");
    stream.flush().expect("flush ws handshake");

    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end;
    loop {
        let n = stream.read(&mut tmp).expect("read 101");
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf[..head_end - 4]).into_owned();
    let ws_status = parse_status_code(&head);
    assert_eq!(ws_status, 101, "expected 101 Switching Protocols, head={}", head);
    assert_eq!(
        extract_header_value(&head, "upgrade").as_deref(),
        Some("websocket")
    );
    assert_eq!(
        extract_header_value(&head, "connection").as_deref(),
        Some("Upgrade")
    );

    let frames = [
        b"\x81\x85\x11\x22\x33\x44hello".as_slice(),
        b"\x81\x85\x55\x66\x77\x88world".as_slice(),
    ];
    for frame in frames {
        stream.write_all(frame).expect("write ws frame");
        stream.flush().expect("flush ws frame");
        let mut echoed = vec![0u8; frame.len()];
        stream.read_exact(&mut echoed).expect("read echoed ws frame");
        assert_eq!(echoed.as_slice(), frame);
    }
    let _ = stream.shutdown(Shutdown::Both);

    let wait_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < wait_deadline {
        if proxy.handle.stats().websocket_upgrades >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(proxy.handle.stats().websocket_upgrades >= 1);

    // Counterfactual knockout: non-upgrade GET /ws returns 200 OK instead of 101.
    let (plain_status, _, _) = send_exchange_raw(
        proxy.addr(),
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(plain_status, 200);
    assert_ne!(ws_status, plain_status);
}

#[test]
fn scenario_08_keepalive_socket_reuse_and_static_digest_304() {
    let dir = TempDir::new("static_ka");
    let file_path = dir.path().join("asset.txt");
    let payload = b"zero-proxy-static-cache-payload-v1\n";
    fs::write(&file_path, payload).expect("write static asset");

    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        rate_limit_rps: 0,
        ..Default::default()
    };
    cfg.add_static_spec(&format!("/asset.txt={}", file_path.display()))
        .expect("static route");
    let proxy = RunningProxy::start(cfg);

    let mut stream = TcpStream::connect(proxy.addr()).expect("connect ka");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut rx_buf = Vec::new();

    // Request 1: cold cache -> 200 OK + ETag + Connection: keep-alive.
    stream
        .write_all(b"GET /asset.txt HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .expect("ka req 1");
    stream.flush().expect("flush 1");
    let (st1, head1, body1) = read_keepalive_response(&mut stream, &mut rx_buf, false);
    assert_eq!(st1, 200);
    assert_eq!(body1, payload);
    assert_eq!(
        extract_header_value(&head1, "connection").as_deref(),
        Some("keep-alive")
    );
    let etag = extract_header_value(&head1, "etag").expect("ETag header present");

    // Request 2 on SAME TCP socket: If-None-Match matches -> 304 Not Modified + cache hit.
    let req2 = format!(
        "GET /asset.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {}\r\nConnection: keep-alive\r\n\r\n",
        etag
    );
    stream.write_all(req2.as_bytes()).expect("ka req 2");
    stream.flush().expect("flush 2");
    let (st2, head2, body2) = read_keepalive_response(&mut stream, &mut rx_buf, false);
    assert_eq!(st2, 304, "head2={}", head2);
    assert!(body2.is_empty());

    // Request 3 on SAME TCP socket with mismatched ETag (counterfactual): 200 OK + full body.
    stream
        .write_all(
            b"GET /asset.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"wrong\"\r\nConnection: close\r\n\r\n",
        )
        .expect("ka req 3");
    stream.flush().expect("flush 3");
    let (st3, _, body3) = read_keepalive_response(&mut stream, &mut rx_buf, false);
    assert_eq!(st3, 200);
    assert_eq!(body3, payload);
    assert_ne!(st2, st3);

    let stats = proxy.handle.stats();
    assert!(
        stats.static_cache_hits >= 2,
        "expected static_cache_hits >= 2, got {}",
        stats.static_cache_hits
    );
    assert!(
        stats.static_not_modified >= 1,
        "expected static_not_modified >= 1, got {}",
        stats.static_not_modified
    );
}

#[test]
fn scenario_09_post_tls_429_retry_after_hsts_and_trusted_xff() {
    let dir = TempDir::new("tls_429");
    let (cert, key) = generate_self_signed_cert(dir.path(), "srv", "edge.test");
    let backend_ctrl = BackendControl::new(0);
    let backend = MockBackend::start("tls-backend", Arc::clone(&backend_ctrl));

    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        tls_cert: Some(cert.clone()),
        tls_key: Some(key),
        tls_min_version: TlsMinVersion::Tls13,
        trusted_proxies: vec!["127.0.0.1/32".to_owned()],
        rate_limit_rps: 1,
        rate_limit_burst: 1,
        ..Default::default()
    };
    cfg.add_route_spec(&format!("/api={}", backend.addr))
        .expect("route");
    let proxy = RunningProxy::start(cfg);

    let open_tls = || -> TlsClientStream {
        let tcp = TcpStream::connect(proxy.addr()).expect("tcp tls");
        tcp.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("rd timeout");
        tcp.set_write_timeout(Some(Duration::from_secs(3)))
            .expect("wr timeout");
        TlsClientStream::connect(tcp, "edge.test", true, Some(&cert)).expect("tls handshake")
    };

    // Request 1 from XFF 198.51.100.42: succeeds with HSTS and preserves real client IP.
    let mut tls1 = open_tls();
    let (st1, head1, _) = send_tls_exchange(
        &mut tls1,
        "GET /api/ping HTTP/1.1\r\nHost: edge.test\r\nX-Forwarded-For: 198.51.100.42\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st1, 200, "head1={}", head1);
    assert!(
        head1.contains("Strict-Transport-Security:"),
        "expected HSTS on TLS 200, head1={}",
        head1
    );
    {
        let observed = backend_ctrl.last_xff.lock().expect("xff lock").clone();
        assert!(
            observed.contains("198.51.100.42"),
            "backend must receive trusted XFF real IP, got '{}'",
            observed
        );
    }

    // Request 2 from same XFF 198.51.100.42: post-TLS 429 + Retry-After + HSTS.
    let mut tls2 = open_tls();
    let (st2, head2, _) = send_tls_exchange(
        &mut tls2,
        "GET /api/ping HTTP/1.1\r\nHost: edge.test\r\nX-Forwarded-For: 198.51.100.42\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st2, 429, "expected post-TLS 429, head2={}", head2);
    assert!(
        head2.contains("Retry-After:"),
        "expected Retry-After on 429, head2={}",
        head2
    );
    assert!(
        head2.contains("Strict-Transport-Security:"),
        "expected HSTS on TLS 429, head2={}",
        head2
    );

    // Counterfactual knockout: request 3 from distinct XFF 203.0.113.77 uses its own bucket -> 200 OK.
    let mut tls3 = open_tls();
    let (st3, head3, _) = send_tls_exchange(
        &mut tls3,
        "GET /api/ping HTTP/1.1\r\nHost: edge.test\r\nX-Forwarded-For: 203.0.113.77\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st3, 200, "distinct XFF IP must pass, head3={}", head3);
    assert_ne!(st2, st3);
}

#[test]
fn scenario_10_admin_listen_healthz_readyz_and_metrics_json() {
    let ctrl = BackendControl::new(0);
    let backend = MockBackend::start("admin-be", Arc::clone(&ctrl));

    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        admin_listen: Some("127.0.0.1:0".parse().expect("admin addr")),
        health_check_path: Some("/healthz".to_owned()),
        health_check_interval_ms: 25,
        upstream_connect_timeout_ms: 150,
        rate_limit_rps: 0,
        ..Default::default()
    };
    cfg.add_route_spec(&format!("/={}", backend.addr))
        .expect("route");
    let proxy = RunningProxy::start(cfg);
    let admin = proxy.admin_addr();

    let (hz_status, _, hz_body) = send_exchange_raw(
        admin,
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(hz_status, 200);
    assert!(String::from_utf8_lossy(&hz_body).contains("\"status\":\"ok\""));

    let (rz_ok_status, _, rz_ok_body) = send_exchange_raw(
        admin,
        b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(rz_ok_status, 200);
    assert!(String::from_utf8_lossy(&rz_ok_body).contains("\"ready\":true"));

    let (m_status, _, m_body) = send_exchange_raw(
        admin,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(m_status, 200);
    let metrics_text = String::from_utf8(m_body).expect("utf8 metrics");
    let metrics_json = parse_json(&metrics_text).expect("valid /metrics JSON");
    assert!(metrics_json.get("stats").is_some());
    assert!(metrics_json.get("pools").is_some());
    assert!(metrics_json.get("bulkheads").is_some());

    // Counterfactual knockout: failing backend /healthz causes active probes to eject sole backend -> /readyz 503.
    ctrl.healthz_healthy.store(false, Ordering::Release);
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    let mut rz_down_status = 200;
    let mut rz_down_body = Vec::new();
    while Instant::now() < wait_deadline {
        let (st, _, body) = send_exchange_raw(
            admin,
            b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        rz_down_status = st;
        rz_down_body = body;
        if st == 503 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(rz_down_status, 503);
    assert!(String::from_utf8_lossy(&rz_down_body).contains("\"ready\":false"));
    assert_ne!(rz_ok_status, rz_down_status);
}

#[test]
fn scenario_11_route_require_signed_slab_knockouts() {
    let backend = MockBackend::start("slab-be", BackendControl::new(0));
    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        rate_limit_rps: 0,
        ..Default::default()
    };
    cfg.add_route_preserve_spec(&format!("/live/={}", backend.addr))
        .expect("route");
    cfg.add_route_require_signed_slab_spec("/live/api/v1/slabs")
        .expect("signed slab rule");
    let proxy = RunningProxy::start(cfg);
    let addr = proxy.addr();

    // 1. Missing signed-slab headers on PUT -> 401 Unauthorized (never hits backend).
    let slab_payload = vec![b'S'; 65_536];
    let mut missing_req = Vec::from(
        b"PUT /live/api/v1/slabs/st1/0/0 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"
            .as_slice(),
    );
    missing_req.extend_from_slice(&slab_payload);
    let (st_missing, _, _) = send_exchange_raw(addr, &missing_req);
    assert_eq!(st_missing, 401);
    assert_eq!(backend.hits(), 0);

    // 2. Partial X-Mailbox-* header quad -> 401 Unauthorized.
    let mut partial_req = Vec::from(
        b"PUT /live/api/v1/slabs/st1/0/0 HTTP/1.1\r\nHost: localhost\r\nX-Mailbox-Pub: pk1\r\nX-Mailbox-Ts: 1700000000\r\nX-Mailbox-Nonce: n1\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"
            .as_slice(),
    );
    partial_req.extend_from_slice(&slab_payload);
    let (st_partial, _, _) = send_exchange_raw(addr, &partial_req);
    assert_eq!(st_partial, 401);
    assert_eq!(backend.hits(), 0);

    // 3. Valid X-Blind-* headers but wrong Content-Length (65535 B) -> 400 Bad Request.
    let mut wrong_len_req = Vec::from(
        b"PUT /live/api/v1/slabs/st1/0/0 HTTP/1.1\r\nHost: localhost\r\nX-Blind-Pubkey: pk1\r\nX-Blind-Ts: 1700000000\r\nX-Blind-Nonce: n1\r\nX-Blind-Sig: sig1\r\nContent-Length: 65535\r\nConnection: close\r\n\r\n"
            .as_slice(),
    );
    wrong_len_req.extend_from_slice(&slab_payload[..65_535]);
    let (st_bad_len, _, _) = send_exchange_raw(addr, &wrong_len_req);
    assert_eq!(st_bad_len, 400);
    assert_eq!(backend.hits(), 0);

    // 4. Valid X-Mailbox-* headers + exact 65536 B PUT -> 200 OK (counterfactual against 401/400).
    let mut ok_mailbox_req = Vec::from(
        b"PUT /live/api/v1/slabs/st1/0/0 HTTP/1.1\r\nHost: localhost\r\nX-Mailbox-Pub: pk1\r\nX-Mailbox-Ts: 1700000000\r\nX-Mailbox-Nonce: n1\r\nX-Mailbox-Sig: sig1\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"
            .as_slice(),
    );
    ok_mailbox_req.extend_from_slice(&slab_payload);
    let (st_ok_mailbox, _, _) = send_exchange_raw(addr, &ok_mailbox_req);
    assert_eq!(st_ok_mailbox, 200);
    assert_ne!(st_missing, st_ok_mailbox);
    assert_ne!(st_bad_len, st_ok_mailbox);

    // 5. Valid X-Blind-* headers + exact 65536 B PUT -> 200 OK; GET on same prefix stays 200 OK.
    let mut ok_blind_req = Vec::from(
        b"PUT /live/api/v1/slabs/st1/0/1 HTTP/1.1\r\nHost: localhost\r\nX-Blind-Pubkey: pk1\r\nX-Blind-Ts: 1700000000\r\nX-Blind-Nonce: n2\r\nX-Blind-Sig: sig2\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"
            .as_slice(),
    );
    ok_blind_req.extend_from_slice(&slab_payload);
    let (st_ok_blind, _, _) = send_exchange_raw(addr, &ok_blind_req);
    assert_eq!(st_ok_blind, 200);

    let (st_get, _, _) = send_exchange_raw(
        addr,
        b"GET /live/api/v1/slabs/st1/0/0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_get, 200);
    assert_eq!(backend.hits(), 3);
}
