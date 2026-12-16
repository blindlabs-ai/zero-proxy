#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zero_proxy::static_dir::resolve_static_dir_file;
use zero_proxy::{ProxyConfig, ProxyError, ProxyHandle, ProxyServer, StaticDirMount};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "zp_static_dir_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).expect("create tempdir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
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
            let _ = server.run();
        });
        Self {
            handle,
            join: Some(join),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.handle.local_addr()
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

struct MockUpstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockUpstream {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
        let addr = listener.local_addr().expect("mock addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_c = Arc::clone(&hits);
        let stop_c = Arc::clone(&stop);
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
                hits_c.fetch_add(1, Ordering::AcqRel);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let body = "upstream-ok\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
        Self {
            addr,
            hits,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn send_http(addr: SocketAddr, method: &str, host: &str, target: &str, extra_hdr: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n{}Connection: close\r\n\r\n",
        method, target, host, extra_hdr
    );
    stream.write_all(req.as_bytes()).expect("write request");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).expect("read response");
    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP framing");
    let head = std::str::from_utf8(&buf[..sep]).expect("ascii head").to_owned();
    let body = std::str::from_utf8(&buf[sep + 4..]).expect("utf8 body").to_owned();
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric code");
    (status, head, body)
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

#[test]
fn dynamic_asset_drop_headers_cache_304_and_counterfactual_byte_mutation() {
    let tmp = TempDirGuard::new("dynamic_mut");
    let mount_dir = tmp.path().join("mesh_v1");
    fs::create_dir_all(&mount_dir).expect("mkdir mount");

    let mut cfg = ProxyConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        rate_limit_rps: 0,
        static_csp: Some("default-src 'none'; script-src 'self'".to_owned()),
        static_cors_prefix: Some("/shared".to_owned()),
        ..ProxyConfig::default()
    };
    cfg.add_static_dir_spec(&format!(
        "example.com /shared/mesh/v1={}",
        mount_dir.display()
    ))
    .expect("valid static_dir");

    let proxy = RunningProxy::start(cfg);

    // Zero config edits: drop a brand-new asset after server bind and serve immediately.
    let asset = mount_dir.join("new_asset.js");
    fs::write(&asset, "console.log(1);\n").expect("write asset v1");

    let (st1, head1, body1) = send_http(
        proxy.addr(),
        "GET",
        "example.com",
        "/shared/mesh/v1/new_asset.js?v=1",
        "",
    );
    assert_eq!(st1, 200);
    assert_eq!(body1, "console.log(1);\n");
    assert_eq!(
        header_value(&head1, "Content-Type"),
        Some("application/javascript; charset=utf-8")
    );
    assert_eq!(
        header_value(&head1, "Content-Security-Policy"),
        Some("default-src 'none'; script-src 'self'")
    );
    assert_eq!(
        header_value(&head1, "X-Content-Type-Options"),
        Some("nosniff")
    );
    assert_eq!(
        header_value(&head1, "Referrer-Policy"),
        Some("no-referrer")
    );
    assert_eq!(
        header_value(&head1, "Access-Control-Allow-Origin"),
        Some("*")
    );
    let etag1 = header_value(&head1, "ETag").expect("ETag 1").to_owned();
    let digest1 = header_value(&head1, "Content-Digest")
        .expect("Content-Digest 1")
        .to_owned();
    assert!(digest1.starts_with("sha-256=:"));

    // Second request hits StaticDigestCache and increments static_cache_hits.
    let hits_before = proxy.handle.stats().static_cache_hits;
    let (st_hit, head_hit, _) = send_http(
        proxy.addr(),
        "GET",
        "example.com",
        "/shared/mesh/v1/new_asset.js",
        "",
    );
    assert_eq!(st_hit, 200);
    assert_eq!(header_value(&head_hit, "ETag"), Some(etag1.as_str()));
    assert_eq!(proxy.handle.stats().static_cache_hits, hits_before + 1);

    // If-None-Match -> 304 Not Modified.
    let inm_hdr = format!("If-None-Match: {}\r\n", etag1);
    let (st_304, head_304, body_304) = send_http(
        proxy.addr(),
        "GET",
        "example.com",
        "/shared/mesh/v1/new_asset.js",
        &inm_hdr,
    );
    assert_eq!(st_304, 304);
    assert!(body_304.is_empty());
    assert_eq!(header_value(&head_304, "ETag"), Some(etag1.as_str()));

    // Counterfactual mutation: change 1 byte (same length!) -> ETag & Content-Digest MUST change.
    thread::sleep(Duration::from_millis(20));
    fs::write(&asset, "console.log(2);\n").expect("write asset v2");

    let (st2, head2, body2) = send_http(
        proxy.addr(),
        "GET",
        "example.com",
        "/shared/mesh/v1/new_asset.js",
        "",
    );
    assert_eq!(st2, 200);
    assert_eq!(body2, "console.log(2);\n");
    let etag2 = header_value(&head2, "ETag").expect("ETag 2").to_owned();
    let digest2 = header_value(&head2, "Content-Digest")
        .expect("Content-Digest 2")
        .to_owned();
    assert_ne!(etag1, etag2);
    assert_ne!(digest1, digest2);
}

#[test]
fn fail_closed_traversal_encoded_symlinks_dotfiles_backups_and_dir_listings() {
    let tmp = TempDirGuard::new("security");
    let outside = tmp.path().join("outside");
    let root = tmp.path().join("webroot");
    fs::create_dir_all(&outside).expect("mkdir outside");
    fs::create_dir_all(root.join(".git")).expect("mkdir .git");
    fs::create_dir_all(root.join(".well-known")).expect("mkdir .well-known");
    fs::create_dir_all(root.join("no_index")).expect("mkdir no_index");
    fs::create_dir_all(root.join("with_index")).expect("mkdir with_index");
    fs::create_dir_all(root.join("escaped_index_dir")).expect("mkdir escaped_index_dir");

    let outside_secret = outside.join("secret.txt");
    fs::write(&outside_secret, "TOP_SECRET_OUTSIDE\n").expect("write outside secret");
    let outside_index = outside.join("index.html");
    fs::write(&outside_index, "<h1>OUTSIDE</h1>").expect("write outside index");

    // Populate sensitive files inside root that MUST remain inaccessible via static_dir.
    fs::write(root.join(".env"), "API_KEY=leaked\n").expect("write .env");
    fs::write(root.join(".git/config"), "[core]\n").expect("write .git/config");
    fs::write(root.join(".well-known/internal.json"), "{}\n").expect("write .well-known");
    fs::write(root.join("index.html.bak_pre_maat25"), "OLD_BAK\n").expect("write bak_pre");
    fs::write(root.join("foo_pre_v2"), "OLD_PRE\n").expect("write pre");
    fs::write(root.join("app.js.bak"), "OLD\n").expect("write .bak");
    fs::write(root.join("app.js.tmp"), "TMP\n").expect("write .tmp");
    fs::write(root.join("app.js.swp"), "SWP\n").expect("write .swp");
    fs::write(root.join("app.js~"), "TILDE\n").expect("write ~");
    fs::write(root.join("no_index/data.json"), "{\"ok\":true}\n").expect("write data.json");
    fs::write(root.join("with_index/index.html"), "<h1>OK</h1>").expect("write index");
    fs::write(root.join("ok.txt"), "safe\n").expect("write ok.txt");

    // Symlink escaping canon_root + internal symlink pointing at .env + symlinked index escaping root.
    symlink(&outside_secret, root.join("escape_link.txt")).expect("symlink escape");
    symlink(root.join(".env"), root.join("sneaky_env.txt")).expect("symlink internal .env");
    symlink(&outside_index, root.join("escaped_index_dir/index.html")).expect("symlink escape index");

    let mut cfg = ProxyConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        rate_limit_rps: 0,
        ..ProxyConfig::default()
    };
    cfg.add_static_dir_spec(&format!("example.com /={}", root.display()))
        .expect("valid root mount");
    // Explicit `static` route for .well-known/security.txt MUST still be allowed.
    let security_txt = root.join("ok.txt");
    cfg.add_static_spec(&format!(
        "example.com /.well-known/security.txt={}",
        security_txt.display()
    ))
    .expect("valid explicit static");

    let proxy = RunningProxy::start(cfg);

    let blocked_targets = [
        "/../outside/secret.txt",
        "/%2e%2e/outside/secret.txt",
        "/%2E%2E/outside/secret.txt",
        "/%2e/ok.txt",
        "/no_index%2fdata.json",
        "/ok%00.txt",
        "/escape_link.txt",
        "/sneaky_env.txt",
        "/.env",
        "/.git/config",
        "/.well-known/internal.json",
        "/index.html.bak_pre_maat25",
        "/foo_pre_v2",
        "/app.js.bak",
        "/app.js.tmp",
        "/app.js.swp",
        "/app.js~",
        "/no_index/",
        "/no_index",
        "/escaped_index_dir/",
        "/ok.txt/",
        "/missing.js",
    ];
    for target in blocked_targets {
        let (st, _, body) = send_http(proxy.addr(), "GET", "example.com", target, "");
        assert!(
            st == 403 || st == 404,
            "target {} unexpectedly returned {} (body={:?})",
            target,
            st,
            body
        );
        assert!(
            !body.contains("TOP_SECRET_OUTSIDE")
                && !body.contains("API_KEY=leaked")
                && !body.contains("OLD_BAK")
                && !body.contains("OLD_PRE"),
            "target {} leaked protected content",
            target
        );
    }

    // Backslash is rejected fail-closed at HTTP parser layer (400) AND inside resolve_static_dir_file (403).
    let (st_bs, _, body_bs) =
        send_http(proxy.addr(), "GET", "example.com", "/no_index\\data.json", "");
    assert!(st_bs == 400 || st_bs == 403 || st_bs == 404);
    assert!(!body_bs.contains("true"));

    let direct_mount = StaticDirMount {
        host: Some("example.com".to_owned()),
        url_prefix: "/".to_owned(),
        fs_dir: root.clone(),
        canon_root: Some(fs::canonicalize(&root).expect("canon root")),
    };
    for direct_bad in [
        "/no_index\\data.json",
        "/../outside/secret.txt",
        "/%2e%2e/outside/secret.txt",
        "/ok\0.txt",
        "/index.html.bak_pre_maat25",
        "/foo_pre_v2",
        "/escape_link.txt",
    ] {
        assert_eq!(
            resolve_static_dir_file(&direct_mount, direct_bad),
            Err(ProxyError::Forbidden),
            "direct resolver should forbid {}",
            direct_bad
        );
    }

    // Valid directory index and explicit .well-known static override succeed.
    let (st_idx, head_idx, body_idx) =
        send_http(proxy.addr(), "GET", "example.com", "/with_index/", "");
    assert_eq!(st_idx, 200);
    assert_eq!(body_idx, "<h1>OK</h1>");
    assert_eq!(
        header_value(&head_idx, "Content-Type"),
        Some("text/html; charset=utf-8")
    );

    let (st_wk, _, body_wk) = send_http(
        proxy.addr(),
        "GET",
        "example.com",
        "/.well-known/security.txt",
        "",
    );
    assert_eq!(st_wk, 200);
    assert_eq!(body_wk, "safe\n");

    // Non-GET/HEAD method on static_dir returns 405 Method Not Allowed.
    let (st_post, _, _) = send_http(proxy.addr(), "POST", "example.com", "/ok.txt", "");
    assert_eq!(st_post, 405);
}

#[test]
fn precedence_and_sighup_reload_laws() {
    let tmp = TempDirGuard::new("precedence_reload");
    let dir_root = tmp.path().join("root");
    let dir_v1 = tmp.path().join("v1");
    let dir_v2 = tmp.path().join("v2");
    let dir_host = tmp.path().join("host_app");
    fs::create_dir_all(&dir_root).expect("mkdir root");
    fs::create_dir_all(&dir_v1).expect("mkdir v1");
    fs::create_dir_all(&dir_v2).expect("mkdir v2");
    fs::create_dir_all(&dir_host).expect("mkdir host_app");

    fs::write(dir_root.join("index.html"), "wildcard-root").expect("write wildcard");
    fs::write(dir_root.join("item.txt"), "from-root").expect("write root item");
    fs::write(dir_v1.join("item.txt"), "from-v1").expect("write v1 item");
    fs::write(dir_v1.join("override.txt"), "from-v1-mount").expect("write v1 override");
    let explicit_override = tmp.path().join("explicit_override.txt");
    fs::write(&explicit_override, "from-exact-static").expect("write explicit");
    fs::write(dir_host.join("index.html"), "host-app-root").expect("write host root");
    fs::write(dir_v2.join("fresh.txt"), "after-sighup-reload").expect("write v2 fresh");

    let upstream = MockUpstream::start();
    let conf_path = tmp.path().join("proxy.conf");
    let initial_conf = format!(
        "listen = 127.0.0.1:0\n\
         rps = 0\n\
         static app.example.com /shared/v1/override.txt={}\n\
         static_dir app.example.com /shared/v1={}\n\
         static_dir app.example.com /={}\n\
         static_dir /shared={}\n\
         static_dir /={}\n\
         route_preserve app.example.com /api/={}\n",
        explicit_override.display(),
        dir_v1.display(),
        dir_host.display(),
        dir_root.display(),
        dir_root.display(),
        upstream.addr
    );
    fs::write(&conf_path, &initial_conf).expect("write initial conf");

    let zero_proxy::CliAction::Run(cfg) =
        ProxyConfig::from_args(["--config".to_owned(), conf_path.display().to_string()])
            .expect("parse initial conf")
    else {
        panic!("expected Run");
    };
    let proxy = RunningProxy::start(*cfg);

    // 1. Exact `static` beats `static_dir`.
    let (st, _, body) = send_http(
        proxy.addr(),
        "GET",
        "app.example.com",
        "/shared/v1/override.txt",
        "",
    );
    assert_eq!(st, 200);
    assert_eq!(body, "from-exact-static");

    // 2. Longest-prefix `static_dir` (/shared/v1) beats /shared and /.
    let (st, _, body) = send_http(
        proxy.addr(),
        "GET",
        "app.example.com",
        "/shared/v1/item.txt",
        "",
    );
    assert_eq!(st, 200);
    assert_eq!(body, "from-v1");

    // 3. Host-scoped `static_dir app.example.com /` beats wildcard `static_dir /`.
    let (st, _, body) = send_http(proxy.addr(), "GET", "app.example.com", "/", "");
    assert_eq!(st, 200);
    assert_eq!(body, "host-app-root");
    let (st, _, body) = send_http(proxy.addr(), "GET", "other.example.com", "/", "");
    assert_eq!(st, 200);
    assert_eq!(body, "wildcard-root");

    // 4. Longer upstream `route_preserve /api/` beats catch-all `static_dir /`.
    let (st, _, body) = send_http(proxy.addr(), "GET", "app.example.com", "/api/ping", "");
    assert_eq!(st, 200);
    assert_eq!(body, "upstream-ok\n");
    assert_eq!(upstream.hits.load(Ordering::Acquire), 1);

    // 5. Reload adds a new `static_dir /v2` mount and serves freshly dropped files immediately.
    let updated_conf = format!(
        "{}static_dir app.example.com /v2={}\n",
        initial_conf,
        dir_v2.display()
    );
    fs::write(&conf_path, &updated_conf).expect("write updated conf");
    proxy.handle.reload().expect("reload with /v2 mount");
    assert_eq!(proxy.handle.reload_count(), 1);

    let (st, _, body) = send_http(proxy.addr(), "GET", "app.example.com", "/v2/fresh.txt", "");
    assert_eq!(st, 200);
    assert_eq!(body, "after-sighup-reload");

    // Drop a second file inside /v2 AFTER reload with zero further config changes.
    fs::write(dir_v2.join("late_drop.css"), "body{margin:0}\n").expect("write late drop");
    let (st, head, body) = send_http(
        proxy.addr(),
        "GET",
        "app.example.com",
        "/v2/late_drop.css",
        "",
    );
    assert_eq!(st, 200);
    assert_eq!(body, "body{margin:0}\n");
    assert_eq!(
        header_value(&head, "Content-Type"),
        Some("text/css; charset=utf-8")
    );

    // 6. Fail-closed atomic rollback if reloaded config points to nonexistent static_dir.
    let bad_conf = format!(
        "{}static_dir /broken={}\n",
        updated_conf,
        tmp.path().join("does_not_exist").display()
    );
    fs::write(&conf_path, &bad_conf).expect("write bad conf");
    assert!(proxy.handle.reload().is_err());
    let (st, _, body) = send_http(proxy.addr(), "GET", "app.example.com", "/v2/fresh.txt", "");
    assert_eq!(st, 200);
    assert_eq!(body, "after-sighup-reload");
}

#[test]
fn multi_mount_static_dir_snippet_parses_under_fifteen_lines() {
    let raw = "\
# Generic O(1) static_dir + explicit .well-known static mount example
static example.com /.well-known/security.txt=/var/www/security.txt
static example.com /.well-known/assetlinks.json=/var/www/assetlinks.json
static_dir example.com /=/var/www/site
static_dir example.com /shared=/var/www/shared
static_dir example.com /assets=/var/www/assets
static_dir docs.example.com /=/var/www/docs
";
    let directive_lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert!(
        !directive_lines.is_empty() && directive_lines.len() <= 15,
        "expected 1..=15 directive lines, got {}",
        directive_lines.len()
    );

    let mut cfg = ProxyConfig::default();
    let mut burst_explicit = false;
    cfg.apply_config_str(raw, &mut burst_explicit)
        .expect("snippet parses cleanly");
    cfg.finalize().expect("snippet finalizes cleanly");
    assert_eq!(cfg.static_routes.len(), 2);
    assert_eq!(cfg.static_dirs.len(), 4);

    // Also verify --static-dir CLI flag parses cleanly.
    let tmp = TempDirGuard::new("cli_flag");
    let zero_proxy::CliAction::Run(cli_cfg) = ProxyConfig::from_args([
        "--static-dir".to_owned(),
        format!("example.com /shared={}", tmp.path().display()),
    ])
    .expect("cli --static-dir") else {
        panic!("expected Run");
    };
    assert_eq!(cli_cfg.static_dirs.len(), 1);
    assert_eq!(cli_cfg.static_dirs[0].url_prefix, "/shared");
    assert_ne!(cli_cfg.static_dirs.len(), cfg.static_dirs.len());
}
