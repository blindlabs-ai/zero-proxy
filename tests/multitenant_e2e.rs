#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zero_proxy::{CliAction, ProxyConfig, ProxyHandle, ProxyServer};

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
            "zero_proxy_mt_{}_{}_{}_{}",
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

struct MockBackend {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockBackend {
    fn start(tag: &'static str, required_probe_header: Option<(&'static str, &'static str)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock backend");
        let addr = listener.local_addr().expect("mock backend addr");
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_c = Arc::clone(&stop);
        let hits_c = Arc::clone(&hits);
        let observed_probe_headers = Arc::new(Mutex::new(Vec::<String>::new()));
        let probe_hdrs_c = Arc::clone(&observed_probe_headers);

        let join = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_c.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                if stop_c.load(Ordering::Acquire) {
                    break;
                }
                let h_cnt = Arc::clone(&hits_c);
                let p_hdrs = Arc::clone(&probe_hdrs_c);
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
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
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let headers: Vec<String> = lines.map(str::to_owned).collect();

                    if path == "/healthz" {
                        if let Ok(mut g) = p_hdrs.lock() {
                            *g = headers.clone();
                        }
                        let authorized = match required_probe_header {
                            None => true,
                            Some((req_name, req_val)) => headers.iter().any(|line| {
                                if let Some((k, v)) = line.split_once(':') {
                                    k.trim().eq_ignore_ascii_case(req_name) && v.trim() == req_val
                                } else {
                                    false
                                }
                            }),
                        };
                        let (status, payload) = if authorized {
                            ("200 OK", "ok\n")
                        } else {
                            ("401 Unauthorized", "missing probe header\n")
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

                    h_cnt.fetch_add(1, Ordering::AcqRel);
                    let body = format!("tag={}|path={}\n", tag, path);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.shutdown(Shutdown::Both);
                });
            }
        });

        Self {
            addr,
            hits,
            stop,
            join: Some(join),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Acquire)
    }
}

impl Drop for MockBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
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

fn send_http(addr: SocketAddr, req: &[u8]) -> (u16, String, String) {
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
    let body = String::from_utf8_lossy(&raw[pos + 4..]).into_owned();
    (parse_status_code(&head), head, body)
}

fn get_host(addr: SocketAddr, host: &str, path: &str) -> (u16, String, String) {
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, host
    );
    send_http(addr, req.as_bytes())
}

fn get_host_with_xff(addr: SocketAddr, host: &str, path: &str, xff: &str) -> (u16, String, String) {
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nX-Forwarded-For: {}\r\nConnection: close\r\n\r\n",
        path, host, xff
    );
    send_http(addr, req.as_bytes())
}

#[test]
fn e2e_include_dir_dynamic_reload_and_atomic_rollback() {
    let up_a = MockBackend::start("tenant-a", None);
    let up_b = MockBackend::start("tenant-b", None);
    let up_c = MockBackend::start("tenant-c", None);

    let tmp = TempDir::new("include_dir");
    let tenants_dir = tmp.path().join("tenants.d");
    fs::create_dir_all(&tenants_dir).expect("create tenants.d");

    let main_conf = tmp.path().join("zero-proxy.conf");
    fs::write(
        &main_conf,
        format!(
            "listen = 127.0.0.1:0\nrps = 0\ninclude_dir = {}\n",
            tenants_dir.display()
        ),
    )
    .expect("write main.conf");

    fs::write(
        tenants_dir.join("01-tenant-a.conf"),
        format!("route = tenant-a.local /={}\n", up_a.addr),
    )
    .expect("write tenant-a.conf");
    fs::write(
        tenants_dir.join("02-tenant-b.conf"),
        format!("route = tenant-b.local /={}\n", up_b.addr),
    )
    .expect("write tenant-b.conf");
    // Hidden dotfiles and non-.conf files must be ignored cleanly.
    fs::write(tenants_dir.join(".hidden.conf"), "totally invalid!\n").expect("write dotfile");
    fs::write(tenants_dir.join("README.txt"), "not a config\n").expect("write txt");

    let action = ProxyConfig::from_args(["--config", main_conf.to_str().expect("utf8 path")])
        .expect("parse main.conf with include_dir");
    let CliAction::Run(cfg) = action else {
        panic!("expected Run");
    };
    let proxy = RunningProxy::start(*cfg);
    let addr = proxy.addr();

    let (sa, _, ba) = get_host(addr, "tenant-a.local", "/ping");
    let (sb, _, bb) = get_host(addr, "tenant-b.local", "/ping");
    let (sc_before, _, _) = get_host(addr, "tenant-c.local", "/ping");
    assert_eq!(sa, 200);
    assert!(ba.contains("tag=tenant-a"));
    assert_eq!(sb, 200);
    assert!(bb.contains("tag=tenant-b"));
    assert_eq!(sc_before, 404);

    // Add tenant-c.conf and hot-reload -> tenant-c.local starts serving 200.
    fs::write(
        tenants_dir.join("03-tenant-c.conf"),
        format!("route = tenant-c.local /={}\n", up_c.addr),
    )
    .expect("write tenant-c.conf");
    proxy.handle.reload().expect("reload with tenant-c.conf");
    let reload_gen_after_c = proxy.handle.reload_count();
    let (sc_after, _, bc) = get_host(addr, "tenant-c.local", "/ping");
    assert_eq!(sc_after, 200);
    assert!(bc.contains("tag=tenant-c"));
    assert_ne!(sc_before, sc_after);

    // Drop a malformed bad.conf and reload -> must return Err and keep A/B/C serving 200!
    let bad_path = tenants_dir.join("bad.conf");
    fs::write(&bad_path, "this_is_not_valid_syntax\n").expect("write bad.conf");
    let bad_reload = proxy.handle.reload();
    assert!(bad_reload.is_err(), "malformed bad.conf must fail reload");
    assert_ne!(proxy.handle.reload_count(), reload_gen_after_c + 1);

    let (sa2, _, ba2) = get_host(addr, "tenant-a.local", "/after-bad");
    let (sb2, _, bb2) = get_host(addr, "tenant-b.local", "/after-bad");
    let (sc2, _, bc2) = get_host(addr, "tenant-c.local", "/after-bad");
    assert_eq!((sa2, sb2, sc2), (200, 200, 200));
    assert_ne!(sa2, 502);
    assert!(ba2.contains("tag=tenant-a"));
    assert!(bb2.contains("tag=tenant-b"));
    assert!(bc2.contains("tag=tenant-c"));
    let _ = fs::remove_file(&bad_path);

    // Nested include_dir inside an included file must fail closed with atomic rollback.
    let nested_path = tenants_dir.join("04-nested.conf");
    fs::write(
        &nested_path,
        format!("include_dir = {}\n", tenants_dir.display()),
    )
    .expect("write nested.conf");
    assert!(proxy.handle.reload().is_err());
    let _ = fs::remove_file(&nested_path);

    // Duplicate route across included files must fail closed with atomic rollback.
    let dup_path = tenants_dir.join("05-dup.conf");
    fs::write(
        &dup_path,
        format!("route = tenant-a.local /={}\n", up_b.addr),
    )
    .expect("write dup.conf");
    assert!(proxy.handle.reload().is_err());
    let _ = fs::remove_file(&dup_path);

    // Symlink in include_dir must fail closed with atomic rollback.
    #[cfg(unix)]
    {
        let sym_path = tenants_dir.join("06-sym.conf");
        std::os::unix::fs::symlink(tenants_dir.join("01-tenant-a.conf"), &sym_path)
            .expect("create symlink");
        assert!(proxy.handle.reload().is_err());
        let _ = fs::remove_file(&sym_path);
    }

    let (sa3, _, _) = get_host(addr, "tenant-a.local", "/final");
    let (sb3, _, _) = get_host(addr, "tenant-b.local", "/final");
    let (sc3, _, _) = get_host(addr, "tenant-c.local", "/final");
    assert_eq!((sa3, sb3, sc3), (200, 200, 200));
    assert_eq!(up_a.hits(), 3);
    assert_eq!(up_b.hits(), 3);
    assert_eq!(up_c.hits(), 3);
}

#[test]
fn e2e_per_host_rate_limit_isolation_and_trusted_xff_reload() {
    let up_a = MockBackend::start("tenant-a", None);
    let up_b = MockBackend::start("tenant-b", None);

    let tmp = TempDir::new("host_rps");
    let tenants_dir = tmp.path().join("tenants.d");
    fs::create_dir_all(&tenants_dir).expect("create tenants.d");

    let main_conf = tmp.path().join("zero-proxy.conf");
    fs::write(
        &main_conf,
        format!(
            "listen = 127.0.0.1:0\nrps = 1000\nburst = 1000\ntrusted_proxies = 127.0.0.1/32\ninclude_dir = {}\n",
            tenants_dir.display()
        ),
    )
    .expect("write main.conf");

    fs::write(
        tenants_dir.join("tenant-a.conf"),
        format!(
            "route = tenant-a.local /={}\nhost_rps = tenant-a.local=2:2\n",
            up_a.addr
        ),
    )
    .expect("write tenant-a.conf");
    fs::write(
        tenants_dir.join("tenant-b.conf"),
        format!(
            "route = tenant-b.local /={}\nhost_rps = tenant-b.local=50:50\n",
            up_b.addr
        ),
    )
    .expect("write tenant-b.conf");

    let action = ProxyConfig::from_args(["--config", main_conf.to_str().expect("utf8 path")])
        .expect("parse host_rps config");
    let CliAction::Run(cfg) = action else {
        panic!("expected Run");
    };
    let proxy = RunningProxy::start(*cfg);
    let addr = proxy.addr();

    // Exhaust tenant-a.local for client 203.0.113.10 (burst=2).
    let (sa1, _, _) = get_host_with_xff(addr, "tenant-a.local:8080", "/a1", "203.0.113.10");
    let (sa2, _, _) = get_host_with_xff(addr, "tenant-a.local:8080", "/a2", "203.0.113.10");
    let (sa3, head_a3, _) = get_host_with_xff(addr, "TENANT-A.LOCAL", "/a3", "203.0.113.10");
    assert_eq!((sa1, sa2, sa3), (200, 200, 429));
    assert!(
        head_a3.to_ascii_lowercase().contains("retry-after:"),
        "429 response must include Retry-After header: {}",
        head_a3
    );

    // Tenant B remains completely untouched for the same client IP!
    let (sb1, _, bb1) = get_host_with_xff(addr, "tenant-b.local", "/b1", "203.0.113.10");
    assert_eq!(sb1, 200);
    assert!(bb1.contains("tag=tenant-b"));
    assert_ne!(sa3, sb1);

    // Another client IP on Tenant A is also completely isolated from 203.0.113.10.
    let (sa_other_ip, _, ba_other) =
        get_host_with_xff(addr, "tenant-a.local", "/other", "203.0.113.20");
    assert_eq!(sa_other_ip, 200);
    assert!(ba_other.contains("tag=tenant-a"));
    assert_ne!(sa3, sa_other_ip);

    // Hot-reload tighter host_rps on tenant-b.local (1:1) and verify it takes effect immediately.
    fs::write(
        tenants_dir.join("tenant-b.conf"),
        format!(
            "route = tenant-b.local /={}\nhost_rps = tenant-b.local=1:1\n",
            up_b.addr
        ),
    )
    .expect("update tenant-b.conf");
    proxy.handle.reload().expect("reload updated host_rps");

    let (sb_post_1, _, _) = get_host_with_xff(addr, "tenant-b.local", "/b2", "203.0.113.99");
    let (sb_post_2, head_b2, _) =
        get_host_with_xff(addr, "tenant-b.local", "/b3", "203.0.113.99");
    assert_eq!(sb_post_1, 200);
    assert_eq!(sb_post_2, 429);
    assert!(head_b2.to_ascii_lowercase().contains("retry-after:"));
    assert_ne!(sb_post_1, sb_post_2);
}

#[test]
fn e2e_authenticated_health_check_header_readyz_and_secret_redaction() {
    let secret_token = "secret-probe-val-99182";
    let protected = MockBackend::start("secure-api", Some(("X-Probe-Key", secret_token)));

    // 1. Without health_check_header: /healthz returns 401 -> /readyz drops to 503.
    let mut cfg_no_hdr = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("listen"),
        admin_listen: Some("127.0.0.1:0".parse().expect("admin")),
        health_check_path: Some("/healthz".to_owned()),
        health_check_interval_ms: 20,
        upstream_connect_timeout_ms: 500,
        rate_limit_rps: 0,
        ..ProxyConfig::default()
    };
    cfg_no_hdr
        .add_route_spec(&format!("/={}", protected.addr))
        .expect("route");
    let proxy_no_hdr = RunningProxy::start(cfg_no_hdr);

    let mut ready_without_hdr = 200;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let (st, _, _) = send_http(
            proxy_no_hdr.admin_addr(),
            b"GET /readyz HTTP/1.1\r\nHost: admin.local\r\nConnection: close\r\n\r\n",
        );
        ready_without_hdr = st;
        if st == 503 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(
        ready_without_hdr, 503,
        "missing probe header must trip /readyz to 503"
    );
    drop(proxy_no_hdr);

    // 2. With health_check_header = X-Probe-Key: <secret>: /readyz passes 200 and Debug/metrics redact secret.
    let route_flag = format!("/={}", protected.addr);
    let hdr_flag = format!("X-Probe-Key: {}", secret_token);
    let action = ProxyConfig::from_args([
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--route",
        &route_flag,
        "--health-check-path",
        "/healthz",
        "--health-check-header",
        &hdr_flag,
        "--health-check-interval-ms",
        "20",
        "--rps",
        "0",
    ])
    .expect("parse health_check_header config");
    let CliAction::Run(cfg_with_hdr) = action else {
        panic!("expected Run");
    };
    let debug_cfg = format!("{:?}", cfg_with_hdr);
    assert!(
        !debug_cfg.contains(secret_token),
        "ProxyConfig Debug output leaked health_check_header secret"
    );

    let proxy_with_hdr = RunningProxy::start(*cfg_with_hdr);
    // Allow several active probe cycles to run and confirm readiness stays 200.
    thread::sleep(Duration::from_millis(120));
    let (ready_with_hdr, _, ready_body) = send_http(
        proxy_with_hdr.admin_addr(),
        b"GET /readyz HTTP/1.1\r\nHost: admin.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(ready_with_hdr, 200, "readyz body: {}", ready_body);
    assert!(ready_body.contains("\"ready\":true"));
    assert_ne!(ready_without_hdr, ready_with_hdr);

    let (metrics_status, _, metrics_body) = send_http(
        proxy_with_hdr.admin_addr(),
        b"GET /metrics HTTP/1.1\r\nHost: admin.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(metrics_status, 200);
    assert!(
        !metrics_body.contains(secret_token),
        "/metrics leaked health_check_header secret"
    );
    assert!(
        !ready_body.contains(secret_token),
        "/readyz leaked health_check_header secret"
    );

    // 3. Injection attempt in CLI or config must fail closed.
    assert!(ProxyConfig::from_args([
        "--route",
        &route_flag,
        "--health-check-header",
        "X-Probe-Key: secret\r\nX-Evil: 1",
    ])
    .is_err());
}
