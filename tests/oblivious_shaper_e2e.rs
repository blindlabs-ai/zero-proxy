#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zero_proxy::acme::{parse_json, JsonValue};
use zero_proxy::{CliAction, ProxyConfig, ProxyServer};

fn json_u64(v: &JsonValue) -> Option<u64> {
    match v {
        JsonValue::Number(s) => s.parse().ok(),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct CapturedArrival {
    timestamp_ns: u128,
    path: String,
    content_length: usize,
    body: Vec<u8>,
    pad_bytes: Option<usize>,
    is_cover: bool,
}

struct CaptureUpstream {
    addr: SocketAddr,
    arrivals: Arc<Mutex<Vec<CapturedArrival>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl CaptureUpstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind capture upstream");
        let addr = listener.local_addr().expect("capture upstream addr");
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let arrivals_c = Arc::clone(&arrivals);
        let stop_c = Arc::clone(&stop);
        let join = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_c.load(Ordering::Acquire) {
                    break;
                }
                let mut stream = match incoming {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                if stop_c.load(Ordering::Acquire) {
                    break;
                }
                let arr_ref = Arc::clone(&arrivals_c);
                thread::spawn(move || {
                    handle_capture_conn(&mut stream, &arr_ref);
                });
            }
        });

        Self {
            addr,
            arrivals,
            stop,
            join: Some(join),
        }
    }

    fn snapshot(&self) -> Vec<CapturedArrival> {
        self.arrivals
            .lock()
            .expect("arrivals mutex")
            .clone()
    }
}

impl Drop for CaptureUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn handle_capture_conn(stream: &mut TcpStream, arrivals: &Mutex<Vec<CapturedArrival>>) {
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
    let req_line = lines.next().unwrap_or("");
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_owned();

    let mut content_length = 0usize;
    let mut pad_bytes: Option<usize> = None;
    let mut is_cover = false;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse().unwrap_or(0);
            } else if kl == "x-oblivious-pad" {
                pad_bytes = val.parse().ok();
            } else if kl == "x-oblivious-cover" && val == "1" {
                is_cover = true;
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

    let ts = now_ns();
    // Prove every real AND cover frame is valid RFC 8259 JSON.
    let body_str = std::str::from_utf8(&body).expect("utf8 request body");
    let _ = parse_json(body_str).expect("upstream JSON parser accepts padded/cover frame");

    arrivals.lock().expect("lock arrivals").push(CapturedArrival {
        timestamp_ns: ts,
        path,
        content_length,
        body: body.clone(),
        pad_bytes,
        is_cover,
    });

    let unpadded = match pad_bytes {
        Some(p) if p <= body.len() => &body[..body.len() - p],
        _ => &body[..],
    };

    let (resp_ct, resp_body): (&str, Vec<u8>) = if is_cover {
        ("application/json", b"{\"cover_ack\":true}".to_vec())
    } else {
        ("application/octet-stream", unpadded.to_vec())
    };

    let resp_head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        resp_ct,
        resp_body.len()
    );
    let _ = stream.write_all(resp_head.as_bytes());
    let _ = stream.write_all(&resp_body);
    let _ = stream.shutdown(Shutdown::Both);
}

fn spawn_proxy(mut cfg: ProxyConfig) -> (SocketAddr, SocketAddr, zero_proxy::ProxyHandle, thread::JoinHandle<()>) {
    cfg.listen = "127.0.0.1:0".parse().expect("listen addr");
    cfg.admin_listen = Some("127.0.0.1:0".parse().expect("admin addr"));
    let server = ProxyServer::bind(cfg).expect("bind proxy");
    let addr = server.local_addr();
    let admin_addr = server.admin_local_addr().expect("admin addr");
    let handle = server.handle();
    let join = thread::spawn(move || {
        server.run().expect("run proxy");
    });
    (addr, admin_addr, handle, join)
}

fn http_post(addr: SocketAddr, path: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect proxy");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let head = format!(
        "POST {} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        path,
        body.len()
    );
    stream.write_all(head.as_bytes()).expect("write head");
    stream.write_all(body).expect("write body");
    let _ = stream.flush();
    read_http_response(&mut stream)
}

fn http_get(addr: SocketAddr, path: &str) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect admin");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let head = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        path
    );
    stream.write_all(head.as_bytes()).expect("write get");
    let _ = stream.flush();
    read_http_response(&mut stream)
}

fn read_http_response(stream: &mut TcpStream) -> (u16, String, Vec<u8>) {
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read http response");
    let pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header separator");
    let head_str = String::from_utf8_lossy(&raw[..pos]).into_owned();
    let status: u16 = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("http status");
    (status, head_str, raw[pos + 4..].to_vec())
}

fn make_json_payload(tag: &str, total_len: usize) -> Vec<u8> {
    let prefix = format!("{{\"tag\":\"{}\",\"pad\":\"", tag);
    let suffix = "\"}";
    assert!(total_len > prefix.len() + suffix.len());
    let fill = total_len - prefix.len() - suffix.len();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(prefix.as_bytes());
    out.resize(prefix.len() + fill, b'x');
    out.extend_from_slice(suffix.as_bytes());
    assert_eq!(out.len(), total_len);
    out
}

#[test]
fn config_validation_fails_closed_on_invalid_shaper_bounds() {
    let base = ["--route", "/=127.0.0.1:9000"];

    for bad_hz in ["-1.0", "200.01", "NaN", "inf", "-inf"] {
        let res = ProxyConfig::from_args([base[0], base[1], "--oblivious-shaper-hz", bad_hz]);
        assert!(res.is_err(), "expected fail-closed error for hz={}", bad_hz);
    }

    for bad_frame in ["0", "255", "16777217"] {
        let res = ProxyConfig::from_args([
            base[0],
            base[1],
            "--oblivious-shaper-hz",
            "25.0",
            "--oblivious-shaper-frame-bytes",
            bad_frame,
        ]);
        assert!(res.is_err(), "expected fail-closed error for frame={}", bad_frame);
    }

    for bad_cap in ["0.0", "-0.5", "100.1", "NaN"] {
        let res = ProxyConfig::from_args([
            base[0],
            base[1],
            "--oblivious-shaper-hz",
            "25.0",
            "--oblivious-cover-cap",
            bad_cap,
        ]);
        assert!(res.is_err(), "expected fail-closed error for cap={}", bad_cap);
    }

    for bad_q in ["0", "65537"] {
        let res = ProxyConfig::from_args([
            base[0],
            base[1],
            "--oblivious-shaper-hz",
            "25.0",
            "--oblivious-queue-cap",
            bad_q,
        ]);
        assert!(res.is_err(), "expected fail-closed error for q={}", bad_q);
    }

    for bad_path in ["api/query", "/bad?x=1", "/bad#frag"] {
        let res = ProxyConfig::from_args([
            base[0],
            base[1],
            "--oblivious-shaper-path",
            bad_path,
        ]);
        assert!(res.is_err(), "expected fail-closed error for path={}", bad_path);
    }

    let CliAction::Run(ok_cfg) = ProxyConfig::from_args([
        "--route",
        "/=127.0.0.1:9000",
        "--oblivious-shaper-hz",
        "25.0",
        "--oblivious-shaper-frame-bytes",
        "2048",
        "--oblivious-cover-cap",
        "4.0",
        "--oblivious-queue-cap",
        "12",
        "--oblivious-shaper-path",
        "/api/v1/oblivious",
        "--oblivious-pad-header",
        "X-Custom-Pad",
        "--oblivious-cover-header",
        "X-Custom-Cover",
        "--oblivious-poisson-jitter",
        "false",
    ])
    .expect("valid shaper CLI config") else {
        panic!("expected Run");
    };
    assert_eq!(ok_cfg.oblivious_shaper_hz, 25.0);
    assert_eq!(ok_cfg.oblivious_shaper_frame_bytes, 2048);
    assert_eq!(ok_cfg.oblivious_cover_cap, 4.0);
    assert_eq!(ok_cfg.oblivious_queue_cap, 12);
    assert_eq!(ok_cfg.oblivious_shaper_path, "/api/v1/oblivious");
    assert_eq!(ok_cfg.oblivious_pad_header, "X-Custom-Pad");
    assert_eq!(ok_cfg.oblivious_cover_header, "X-Custom-Cover");
    assert_ne!(ok_cfg.oblivious_pad_header, ok_cfg.oblivious_cover_header);
    assert!(!ok_cfg.oblivious_poisson_jitter);
}

#[test]
fn live_e2e_uniform_frame_burst_smoothing_and_counterfactual() {
    let path = "/api/v1/oblivious";
    let shaped_upstream = CaptureUpstream::start();

    let CliAction::Run(shaped_cfg) = ProxyConfig::from_args([
        "--route",
        &format!("/={}", shaped_upstream.addr),
        "--oblivious-shaper-hz",
        "25.0",
        "--oblivious-shaper-frame-bytes",
        "2048",
        "--oblivious-cover-cap",
        "4.0",
        "--oblivious-queue-cap",
        "16",
        "--oblivious-shaper-path",
        path,
    ])
    .expect("shaped cli config") else {
        panic!("expected Run");
    };

    let (shaped_addr, shaped_admin, shaped_handle, shaped_join) = spawn_proxy(*shaped_cfg);
    thread::sleep(Duration::from_millis(120));

    // 1. Bit-exact real forwarding across varied payload sizes (40 B, 310 B, 1400 B).
    for (label, size) in [("p40", 40usize), ("p310", 310usize), ("p1400", 1400usize)] {
        let payload = make_json_payload(label, size);
        let (status, _head, resp_body) = http_post(shaped_addr, path, &payload);
        assert_eq!(status, 200, "shaped real request {} status", label);
        assert_eq!(resp_body, payload, "bit-exact response mismatch for {}", label);
    }

    // 3. Burst of 4 concurrent requests fired within < 2 ms behind a Barrier.
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for idx in 0..4usize {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let payload = make_json_payload(&format!("b{}", idx), 64 + idx * 50);
            b.wait();
            let (status, _, resp_body) = http_post(shaped_addr, path, &payload);
            assert_eq!(status, 200);
            assert_eq!(resp_body, payload);
        }));
    }
    for h in handles {
        h.join().expect("burst client thread");
    }

    // Wait briefly for post-burst cover frames so >= 10 total real + cover frames arrive.
    thread::sleep(Duration::from_millis(320));

    let shaped_arrivals = shaped_upstream.snapshot();
    assert!(
        shaped_arrivals.len() >= 10,
        "expected >= 10 shaped arrivals (real + cover), got {}",
        shaped_arrivals.len()
    );

    // 2. Uniform wire frame size (std_dev == 0.0) across all real + cover frames.
    let shaped_lens: Vec<usize> = shaped_arrivals.iter().map(|a| a.content_length).collect();
    let mean = shaped_lens.iter().sum::<usize>() as f64 / shaped_lens.len() as f64;
    let var = shaped_lens
        .iter()
        .map(|&l| {
            let d = l as f64 - mean;
            d * d
        })
        .sum::<f64>()
        / shaped_lens.len() as f64;
    let std_dev = var.sqrt();
    assert_eq!(std_dev, 0.0, "wire frame std_dev must be 0.0");
    assert_eq!(mean, 2048.0, "every frame must equal 2048 bytes");
    let shaped_lens_set: BTreeSet<usize> = shaped_lens.iter().copied().collect();
    assert_eq!(shaped_lens_set.len(), 1);
    assert!(shaped_arrivals.iter().all(|a| a.path == path && a.body.len() == 2048));
    assert!(shaped_arrivals
        .iter()
        .all(|a| if a.is_cover { a.pad_bytes.is_none() } else { a.pad_bytes.is_some() }));

    let shaped_real: Vec<&CapturedArrival> = shaped_arrivals.iter().filter(|a| !a.is_cover).collect();
    let shaped_cover_count = shaped_arrivals.iter().filter(|a| a.is_cover).count();
    assert_eq!(shaped_real.len(), 7, "expected 3 + 4 = 7 real arrivals");
    assert!(shaped_cover_count > 0, "expected cover frames in idle gaps");

    let burst_ts: Vec<u128> = shaped_real[3..7].iter().map(|a| a.timestamp_ns).collect();
    let shaped_burst_span_ms = (burst_ts[3].saturating_sub(burst_ts[0])) as f64 / 1_000_000.0;
    let min_expected_span_ms = 3.0 * (0.5 / 25.0) * 1000.0;
    assert!(
        shaped_burst_span_ms >= min_expected_span_ms,
        "shaped burst span {:.2}ms < {:.2}ms",
        shaped_burst_span_ms,
        min_expected_span_ms
    );

    // 5. Verify /metrics JSON + Prometheus text accuracy.
    let (m_status, _, m_body) = http_get(shaped_admin, "/metrics");
    assert_eq!(m_status, 200);
    let m_json = parse_json(std::str::from_utf8(&m_body).expect("utf8 metrics")).expect("json");
    let sh_obj = m_json
        .get("oblivious_shaper")
        .expect("/metrics contains oblivious_shaper");
    assert_eq!(
        sh_obj.get("zero_proxy_oblivious_shaper_enabled").and_then(json_u64),
        Some(1)
    );
    assert_eq!(
        sh_obj.get("zero_proxy_oblivious_real_frames_total").and_then(json_u64),
        Some(7)
    );
    let metric_cover = sh_obj
        .get("zero_proxy_oblivious_cover_frames_total")
        .and_then(json_u64)
        .expect("cover metric");
    assert!(metric_cover >= 1 && metric_cover <= shaped_cover_count as u64 + 1);
    assert_eq!(
        sh_obj.get("zero_proxy_oblivious_backpressure_total").and_then(json_u64),
        Some(0)
    );

    let (p_status, _, p_body) = http_get(shaped_admin, "/metrics?format=prometheus");
    assert_eq!(p_status, 200);
    let p_text = String::from_utf8_lossy(&p_body);
    assert!(p_text.contains("zero_proxy_oblivious_shaper_enabled 1\n"));
    assert!(p_text.contains("zero_proxy_oblivious_shaper_hz 25\n"));
    assert!(p_text.contains("zero_proxy_oblivious_real_frames_total 7\n"));
    assert!(p_text.contains("zero_proxy_oblivious_cover_frames_total "));
    assert!(p_text.contains("zero_proxy_oblivious_backpressure_total 0\n"));

    shaped_handle.stop();
    shaped_join.join().expect("join shaped proxy");

    // Counterfactual control: unshaped proxy (hz = 0.0).
    let unshaped_upstream = CaptureUpstream::start();
    let CliAction::Run(unshaped_cfg) = ProxyConfig::from_args([
        "--route",
        &format!("/={}", unshaped_upstream.addr),
        "--oblivious-shaper-hz",
        "0.0",
        "--oblivious-shaper-path",
        path,
    ])
    .expect("unshaped cli config") else {
        panic!("expected Run");
    };
    let (unshaped_addr, unshaped_admin, unshaped_handle, unshaped_join) =
        spawn_proxy(*unshaped_cfg);

    for (label, size) in [("p40", 40usize), ("p310", 310usize), ("p1400", 1400usize)] {
        let payload = make_json_payload(label, size);
        let (status, _, resp_body) = http_post(unshaped_addr, path, &payload);
        assert_eq!(status, 200);
        assert_eq!(resp_body, payload);
    }

    let u_barrier = Arc::new(Barrier::new(4));
    let mut u_handles = Vec::new();
    for idx in 0..4usize {
        let b = Arc::clone(&u_barrier);
        u_handles.push(thread::spawn(move || {
            let payload = make_json_payload(&format!("ub{}", idx), 64 + idx * 50);
            b.wait();
            let (status, _, resp_body) = http_post(unshaped_addr, path, &payload);
            assert_eq!(status, 200);
            assert_eq!(resp_body, payload);
        }));
    }
    for h in u_handles {
        h.join().expect("unshaped burst client");
    }

    let unshaped_arrivals = unshaped_upstream.snapshot();
    let unshaped_cover_count = unshaped_arrivals.iter().filter(|a| a.is_cover).count();
    assert_eq!(unshaped_cover_count, 0);
    assert_ne!(shaped_cover_count, unshaped_cover_count);

    let unshaped_lens_set: BTreeSet<usize> = unshaped_arrivals.iter().map(|a| a.content_length).collect();
    assert!(unshaped_lens_set.len() >= 3);
    assert_ne!(shaped_lens_set.len(), unshaped_lens_set.len());

    let u_burst_ts: Vec<u128> = unshaped_arrivals[3..7].iter().map(|a| a.timestamp_ns).collect();
    let unshaped_burst_span_ms = (u_burst_ts[3].saturating_sub(u_burst_ts[0])) as f64 / 1_000_000.0;
    assert!(
        unshaped_burst_span_ms < 25.0,
        "unshaped burst span {:.2}ms unexpectedly slow",
        unshaped_burst_span_ms
    );
    assert!(shaped_burst_span_ms > unshaped_burst_span_ms);

    let (_, _, um_body) = http_get(unshaped_admin, "/metrics?format=prometheus");
    let um_text = String::from_utf8_lossy(&um_body);
    assert!(um_text.contains("zero_proxy_oblivious_shaper_enabled 0\n"));
    assert!(um_text.contains("zero_proxy_oblivious_cover_frames_total 0\n"));

    unshaped_handle.stop();
    unshaped_join.join().expect("join unshaped proxy");
}

#[test]
fn live_e2e_fail_closed_backpressure_429_never_bypasses() {
    let path = "/api/v1/oblivious";
    let upstream = CaptureUpstream::start();

    let CliAction::Run(cfg) = ProxyConfig::from_args([
        "--route",
        &format!("/={}", upstream.addr),
        "--rps",
        "1000",
        "--burst",
        "1000",
        "--oblivious-shaper-hz",
        "10.0",
        "--oblivious-shaper-frame-bytes",
        "2048",
        "--oblivious-queue-cap",
        "4",
        "--oblivious-shaper-path",
        path,
        "--oblivious-poisson-jitter",
        "false",
    ])
    .expect("backpressure cli config") else {
        panic!("expected Run");
    };
    let (addr, admin_addr, handle, join) = spawn_proxy(*cfg);
    // Give listener a brief moment and align inside a tick interval.
    thread::sleep(Duration::from_millis(20));

    let total_clients = 12usize;
    let barrier = Arc::new(Barrier::new(total_clients));
    let mut workers = Vec::new();
    for i in 0..total_clients {
        let b = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            let payload = make_json_payload(&format!("bp{}", i), 80);
            b.wait();
            let (status, head, body) = http_post(addr, path, &payload);
            (status, head, body, payload)
        }));
    }

    let mut ok_count = 0usize;
    let mut rejected_429 = 0usize;
    for w in workers {
        let (status, head, body, payload) = w.join().expect("client worker");
        match status {
            200 => {
                assert_eq!(body, payload, "accepted request must stay bit-exact");
                ok_count += 1;
            }
            429 => {
                assert!(head.contains("Retry-After:"), "429 must include Retry-After");
                rejected_429 += 1;
            }
            other => panic!("unexpected HTTP status {}", other),
        }
    }

    assert!(
        rejected_429 >= 6,
        "expected >= 6 HTTP 429 rejections for queue_cap=4 across 12 concurrent callers, got {}",
        rejected_429
    );
    assert!(ok_count <= 5, "at most 5 requests can drain in < 100ms, got {}", ok_count);

    let arrivals = upstream.snapshot();
    let real_arrivals = arrivals.iter().filter(|a| !a.is_cover).count();
    assert_eq!(
        real_arrivals, ok_count,
        "rejected 429 requests must NEVER bypass shaper to upstream"
    );

    let (_, _, prom_body) = http_get(admin_addr, "/metrics?format=prometheus");
    let prom_text = String::from_utf8_lossy(&prom_body);
    assert!(prom_text.contains(&format!("zero_proxy_oblivious_backpressure_total {}\n", rejected_429)));
    assert!(prom_text.contains(&format!("zero_proxy_oblivious_real_frames_total {}\n", ok_count)));

    handle.stop();
    join.join().expect("join proxy");
}

#[test]
fn live_e2e_constant_rate_and_bounded_cover_cap() {
    let path = "/api/v1/oblivious";
    let upstream = CaptureUpstream::start();

    let CliAction::Run(cfg) = ProxyConfig::from_args([
        "--route",
        &format!("/={}", upstream.addr),
        "--oblivious-shaper-hz",
        "25.0",
        "--oblivious-shaper-frame-bytes",
        "1024",
        "--oblivious-cover-cap",
        "1.0",
        "--oblivious-queue-cap",
        "8",
        "--oblivious-shaper-path",
        path,
        "--oblivious-poisson-jitter",
        "false",
    ])
    .expect("const rate cli config") else {
        panic!("expected Run");
    };
    let (addr, admin_addr, handle, join) = spawn_proxy(*cfg);

    // Stay idle for 300ms: cover_cap=1.0 allows only bounded cold-start cover (<= 1), no CPU storm.
    thread::sleep(Duration::from_millis(300));
    let idle_snap = upstream.snapshot();
    let idle_covers = idle_snap.iter().filter(|a| a.is_cover).count();
    assert!(
        idle_covers <= 1,
        "idle cover frames ({}) exceeded bounded cover_cap=1.0 bootstrap allowance",
        idle_covers
    );

    let t0 = Instant::now();
    let barrier = Arc::new(Barrier::new(4));
    let mut workers = Vec::new();
    for i in 0..4usize {
        let b = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            let payload = make_json_payload(&format!("c{}", i), 48 + i * 20);
            b.wait();
            let (status, _, body) = http_post(addr, path, &payload);
            assert_eq!(status, 200);
            assert_eq!(body, payload);
        }));
    }
    for w in workers {
        w.join().expect("const rate worker");
    }
    assert!(t0.elapsed() >= Duration::from_millis(90));

    let snap = upstream.snapshot();
    assert!(snap.iter().all(|a| a.content_length == 1024));
    let real_arrivals: Vec<&CapturedArrival> = snap.iter().filter(|a| !a.is_cover).collect();
    assert_eq!(real_arrivals.len(), 4);
    let span_ms =
        (real_arrivals[3].timestamp_ns.saturating_sub(real_arrivals[0].timestamp_ns)) as f64
            / 1_000_000.0;
    assert!(
        span_ms >= 95.0,
        "constant-rate 25Hz 4-frame span {:.2}ms < 95ms",
        span_ms
    );

    let (_, _, json_body) = http_get(admin_addr, "/metrics");
    let parsed = parse_json(std::str::from_utf8(&json_body).expect("utf8")).expect("json");
    assert_eq!(
        parsed
            .get("oblivious_shaper")
            .and_then(|o| o.get("zero_proxy_oblivious_real_frames_total"))
            .and_then(json_u64),
        Some(4)
    );

    handle.stop();
    join.join().expect("join const rate proxy");
}
