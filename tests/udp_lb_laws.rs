#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zero_proxy::{
    read_udp_socket_buffers, render_udp_metrics, tune_udp_socket_buffers, CliAction,
    FramedMagicUdpClassifier, LbStrategy, PassThroughBypassHook, ProxyConfig, ProxyHandle,
    ProxyServer, UdpLbConfig, UdpLbCounters, UdpRelay, UpstreamTarget, DEFAULT_UDP_IDLE_SECS,
};

const DEMO_MAGIC: [u8; 8] = *b"DEMO0001";
const MSG_DATA: u8 = 0x01;
const MSG_KEEPALIVE: u8 = 0x02;
const MSG_HANDSHAKE_INIT: u8 = 0x10;
const MSG_HANDSHAKE_RESP: u8 = 0x11;

const fn demo_classifier() -> FramedMagicUdpClassifier {
    FramedMagicUdpClassifier {
        magic: DEMO_MAGIC,
        header_min_len: 28,
        msg_type_offset: 8,
        msg_handshake_init: MSG_HANDSHAKE_INIT,
        handshake_init_len: 130,
        msg_handshake_resp: MSG_HANDSHAKE_RESP,
        handshake_resp_len: 76,
        resp_session_id_offset: 42,
        session_msg_types: [MSG_DATA, MSG_KEEPALIVE],
        session_min_len: 44,
        session_id_offset: 12,
        require_magic: true,
    }
}

fn make_handshake_init(tag: u8) -> [u8; 130] {
    let mut pkt = [tag; 130];
    pkt[..8].copy_from_slice(&DEMO_MAGIC);
    pkt[8] = MSG_HANDSHAKE_INIT;
    pkt[9] = 0;
    pkt
}

fn make_handshake_resp(session_id: u64) -> [u8; 76] {
    let mut pkt = [0xAA; 76];
    pkt[..8].copy_from_slice(&DEMO_MAGIC);
    pkt[8] = MSG_HANDSHAKE_RESP;
    pkt[9] = 0;
    pkt[42..50].copy_from_slice(&session_id.to_le_bytes());
    pkt[66..70].copy_from_slice(&[10, 66, 0, 2]);
    pkt[70..74].copy_from_slice(&[10, 66, 0, 1]);
    pkt[74..76].copy_from_slice(&1420u16.to_le_bytes());
    pkt
}

fn make_data_packet(session_id: u64, counter: u64, payload: &[u8]) -> Vec<u8> {
    let total_len = 28 + payload.len() + 16;
    let mut pkt = vec![0u8; total_len];
    pkt[..8].copy_from_slice(&DEMO_MAGIC);
    pkt[8] = MSG_DATA;
    pkt[9] = 0;
    pkt[10..12].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    pkt[12..20].copy_from_slice(&session_id.to_le_bytes());
    pkt[20..28].copy_from_slice(&counter.to_le_bytes());
    pkt[28..28 + payload.len()].copy_from_slice(payload);
    pkt[28 + payload.len()..].fill(0x5A);
    pkt
}

struct MockUdpBackend {
    addr: SocketAddr,
    rx_count: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl MockUdpBackend {
    fn start(session_id_to_assign: u64) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock udp backend");
        let addr = sock.local_addr().expect("backend local_addr");
        sock.set_read_timeout(Some(Duration::from_millis(20)))
            .expect("set_read_timeout");
        let rx_count = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let rx_clone = Arc::clone(&rx_count);
        let stop_clone = Arc::clone(&stop);

        let join = thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop_clone.load(Ordering::Acquire) {
                let (n, peer) = match sock.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if e.kind() == ErrorKind::WouldBlock
                            || e.kind() == ErrorKind::TimedOut
                            || e.kind() == ErrorKind::Interrupted =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                rx_clone.fetch_add(1, Ordering::AcqRel);
                if n == 130 && buf[..8] == DEMO_MAGIC && buf[8] == MSG_HANDSHAKE_INIT {
                    let resp = make_handshake_resp(session_id_to_assign);
                    let _ = sock.send_to(&resp, peer);
                } else {
                    let _ = sock.send_to(&buf[..n], peer);
                }
            }
        });

        Self {
            addr,
            rx_count,
            stop,
            join: Some(join),
        }
    }

    fn rx(&self) -> u64 {
        self.rx_count.load(Ordering::Acquire)
    }
}

impl Drop for MockUdpBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn http_get(addr: SocketAddr, path: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        path
    );
    stream.write_all(req.as_bytes()).expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("http separator");
    let status_line = head.lines().next().expect("status line");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("parse status");
    (code, head.to_owned(), body.to_owned())
}

struct RunningProxyGuard {
    handle: ProxyHandle,
    join: Option<JoinHandle<()>>,
}

impl RunningProxyGuard {
    fn start(cfg: ProxyConfig) -> Self {
        let server =
            ProxyServer::bind_with_safe_layers(cfg, PassThroughBypassHook, demo_classifier())
                .expect("bind ProxyServer with demo classifier");
        let handle = server.handle();
        let join = thread::spawn(move || {
            server.run().expect("run ProxyServer");
        });
        Self {
            handle,
            join: Some(join),
        }
    }
}

impl Drop for RunningProxyGuard {
    fn drop(&mut self) {
        self.handle.stop();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[test]
fn real_framed_multiclient_handshake_data_roundtrip_and_metrics() {
    let be_a = MockUdpBackend::start(0xCAFE_BABE_0000_0001);
    let be_b = MockUdpBackend::start(0xCAFE_BABE_0000_0002);

    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("listen"),
        admin_listen: Some("127.0.0.1:0".parse().expect("admin")),
        lb_strategy: LbStrategy::RoundRobin,
        ..Default::default()
    };
    cfg.add_udp_route_spec(&format!("127.0.0.1:0 -> {},{}", be_a.addr, be_b.addr))
        .expect("udp_route");

    let proxy = RunningProxyGuard::start(cfg);
    let udp_listen = proxy.handle.udp_local_addrs()[0];
    let admin_addr = proxy.handle.admin_local_addr().expect("admin_addr");

    let mut workers = Vec::new();
    for cid in 0..4u64 {
        workers.push(thread::spawn(move || {
            let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("timeout");
            client.connect(udp_listen).expect("connect");

            let init = make_handshake_init((cid + 1) as u8);
            client.send(&init).expect("send init");
            let mut resp = [0u8; 2048];
            let rlen = client.recv(&mut resp).expect("recv resp");
            assert_eq!(rlen, 76);
            assert_eq!(&resp[..8], &DEMO_MAGIC);
            assert_eq!(resp[8], MSG_HANDSHAKE_RESP);
            let assigned_sid = u64::from_le_bytes(resp[42..50].try_into().expect("sid slice"));
            assert!(
                assigned_sid == 0xCAFE_BABE_0000_0001
                    || assigned_sid == 0xCAFE_BABE_0000_0002
            );

            for seq in 0..5u64 {
                let payload = format!("framed-client-{}-pkt-{}", cid, seq);
                let data = make_data_packet(assigned_sid, seq, payload.as_bytes());
                client.send(&data).expect("send data");
                let mut rx = [0u8; 2048];
                let n = client.recv(&mut rx).expect("recv data");
                assert_eq!(&rx[..n], data.as_slice());
            }
        }));
    }
    for w in workers {
        w.join().expect("client worker join");
    }

    let snaps = proxy.handle.udp_snapshots();
    assert_eq!(snaps.len(), 1);
    let snap = snaps[0].1;
    assert_eq!(snap.packets_in, 24);
    assert_eq!(snap.packets_out, 24);
    assert_eq!(snap.sessions_active, 4);
    assert_eq!(snap.total_drops(), 0);
    assert!(be_a.rx() > 0);
    assert!(be_b.rx() > 0);

    let (json_status, _, json_body) = http_get(admin_addr, "/metrics");
    assert_eq!(json_status, 200);
    assert!(json_body.contains("\"zero_proxy_udp_packets_in\":24"));
    assert!(json_body.contains("\"zero_proxy_udp_packets_out\":24"));
    assert!(json_body.contains("\"zero_proxy_udp_sessions_active\":4"));
    assert!(json_body.contains("\"zero_proxy_udp_drops\":0"));

    let (prom_status, prom_head, prom_body) = http_get(admin_addr, "/metrics?format=prometheus");
    assert_eq!(prom_status, 200);
    assert!(prom_head.contains("text/plain"));
    assert!(prom_body.contains("zero_proxy_udp_packets_in 24"));
    assert!(prom_body.contains("zero_proxy_udp_packets_out 24"));
    assert!(prom_body.contains("zero_proxy_udp_sessions_active 4"));
    assert!(prom_body.contains("zero_proxy_udp_drops 0"));
}

#[test]
fn prealloc_magic_filter_drops_junk_without_nat_or_backend_touch() {
    let backend = MockUdpBackend::start(0xDEAD_BEEF);
    let relay_cfg = UdpLbConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![UpstreamTarget::new(backend.addr, 1)],
    );
    let relay = UdpRelay::bind_classifier(relay_cfg, demo_classifier()).expect("bind relay");
    let listen = relay.local_addr();
    let handle = relay.handle();
    let (_h, join) = relay.spawn().expect("spawn relay");

    let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
    client
        .set_read_timeout(Some(Duration::from_millis(60)))
        .expect("timeout");

    // Send 50 malformed / non-DEMO0001 packets before any session exists.
    for i in 0..50u8 {
        let junk: Vec<u8> = match i % 5 {
            0 => vec![0x42; 12],
            1 => {
                let mut b = vec![0u8; 64];
                b[..8].copy_from_slice(b"NOTDEMO!");
                b[8] = MSG_DATA;
                b
            }
            2 => {
                // Truncated HANDSHAKE_INIT (129B instead of 130B)
                let b = make_handshake_init(i);
                b[..129].to_vec()
            }
            3 => {
                // Truncated MSG_DATA (43B instead of >= 44B)
                let mut b = vec![0u8; 43];
                b[..8].copy_from_slice(&DEMO_MAGIC);
                b[8] = MSG_DATA;
                b
            }
            _ => {
                // Client spoofing MSG_HANDSHAKE_RESP (0x11)
                make_handshake_resp(0x1234).to_vec()
            }
        };
        client.send_to(&junk, listen).expect("send junk");
    }

    let expected_userspace_junk = if handle.snapshot().bpf_filter_attached == 1 {
        // Cases i % 5 == 0 and 1 lack DEMO0001 magic and drop in-kernel via SO_ATTACH_FILTER.
        30
    } else {
        50
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        if handle.snapshot().dropped_invalid_magic == expected_userspace_junk {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let junk_snap = handle.snapshot();
    assert_eq!(junk_snap.packets_in, expected_userspace_junk);
    assert_eq!(junk_snap.dropped_invalid_magic, expected_userspace_junk);
    assert_eq!(junk_snap.sessions_active, 0);
    assert_eq!(junk_snap.packets_out, 0);
    assert_eq!(backend.rx(), 0);

    // Counterfactual: valid 130B DEMO0001 handshake allocates 1 slot and gets 1 reply.
    let valid_init = make_handshake_init(7);
    client.send_to(&valid_init, listen).expect("send valid");
    let mut resp = [0u8; 2048];
    let n = client.recv(&mut resp).expect("recv valid resp");
    assert_eq!(n, 76);

    let ok_snap = handle.snapshot();
    assert_eq!(ok_snap.sessions_active, 1);
    assert_eq!(ok_snap.packets_out, 1);
    assert_ne!(junk_snap.sessions_active, ok_snap.sessions_active);
    assert_eq!(backend.rx(), 1);

    handle.stop();
    join.join().expect("join").expect("relay exit");
}

#[test]
fn roaming_client_preserves_backend_affinity_via_session_id() {
    let be_a = MockUdpBackend::start(0xCAFE_BABE);
    let be_b = MockUdpBackend::start(0xCAFE_BABE);

    let mut relay_cfg = UdpLbConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![
            UpstreamTarget::new(be_a.addr, 1),
            UpstreamTarget::new(be_b.addr, 1),
        ],
    );
    relay_cfg.strategy = LbStrategy::RoundRobin;
    let relay = UdpRelay::bind_classifier(relay_cfg, demo_classifier()).expect("bind");
    let listen = relay.local_addr();
    let handle = relay.handle();
    let (_h, join) = relay.spawn().expect("spawn");

    let client_wifi = UdpSocket::bind("127.0.0.1:0").expect("wifi sock");
    client_wifi
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    client_wifi
        .send_to(&make_handshake_init(1), listen)
        .expect("send init");

    let mut resp = [0u8; 2048];
    let rlen = client_wifi.recv(&mut resp).expect("recv resp");
    assert_eq!(rlen, 76);
    assert_eq!(
        u64::from_le_bytes(resp[42..50].try_into().expect("sid")),
        0xCAFE_BABE
    );

    let chosen_is_a = be_a.rx() == 1 && be_b.rx() == 0;
    let chosen_is_b = be_b.rx() == 1 && be_a.rx() == 0;
    assert!(chosen_is_a || chosen_is_b);

    // Simulate Wi-Fi -> LTE roam: brand-new local UDP socket/port sends MSG_DATA with session_id=0xCAFE_BABE.
    let client_lte = UdpSocket::bind("127.0.0.1:0").expect("lte sock");
    client_lte
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let roamed_pkt = make_data_packet(0xCAFE_BABE, 1, b"roamed-lte-payload");
    client_lte
        .send_to(&roamed_pkt, listen)
        .expect("send roamed data");

    let mut echo = [0u8; 2048];
    let elen = client_lte.recv(&mut echo).expect("recv roamed echo");
    assert_eq!(&echo[..elen], roamed_pkt.as_slice());

    // Keepalive with same session_id also stays pinned.
    let mut keepalive = vec![0u8; 44];
    keepalive[..8].copy_from_slice(&DEMO_MAGIC);
    keepalive[8] = MSG_KEEPALIVE;
    keepalive[12..20].copy_from_slice(&0xCAFE_BABEu64.to_le_bytes());
    client_lte
        .send_to(&keepalive, listen)
        .expect("send keepalive");
    let klen = client_lte.recv(&mut echo).expect("recv keepalive");
    assert_eq!(&echo[..klen], keepalive.as_slice());

    if chosen_is_a {
        assert_eq!(be_a.rx(), 3);
        assert_eq!(be_b.rx(), 0);
    } else {
        assert_eq!(be_b.rx(), 3);
        assert_eq!(be_a.rx(), 0);
    }
    assert_eq!(handle.snapshot().sessions_active, 1);

    handle.stop();
    join.join().expect("join").expect("relay exit");
}

#[test]
fn bounded_nat_table_overflow_fails_closed_and_idle_eviction_reclaims_slot() {
    let backend = MockUdpBackend::start(0x1111_2222);
    let mut cfg = UdpLbConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![UpstreamTarget::new(backend.addr, 1)],
    );
    cfg.max_sessions = 4;
    cfg.idle_timeout = Duration::from_millis(120);

    let relay = UdpRelay::bind(cfg).expect("bind");
    let listen = relay.local_addr();
    let handle = relay.handle();
    let (_h, join) = relay.spawn().expect("spawn");

    let mut clients = Vec::new();
    for i in 0..4u8 {
        let c = UdpSocket::bind("127.0.0.1:0").expect("bind c");
        c.set_read_timeout(Some(Duration::from_secs(1)))
            .expect("timeout");
        c.send_to(&make_handshake_init(i), listen).expect("send");
        let mut buf = [0u8; 2048];
        let n = c.recv(&mut buf).expect("recv");
        assert_eq!(n, 76);
        clients.push(c);
    }
    assert_eq!(handle.snapshot().sessions_active, 4);
    assert_eq!(handle.snapshot().dropped_table_full, 0);

    // 5th distinct client exceeds max_sessions=4 -> must fail closed and NOT evict active slots.
    let overflow = UdpSocket::bind("127.0.0.1:0").expect("bind overflow");
    overflow
        .set_read_timeout(Some(Duration::from_millis(80)))
        .expect("timeout");
    overflow
        .send_to(&make_handshake_init(99), listen)
        .expect("send overflow");
    let mut tmp = [0u8; 2048];
    assert!(overflow.recv(&mut tmp).is_err());

    let full_snap = handle.snapshot();
    assert_eq!(full_snap.sessions_active, 4);
    assert_eq!(full_snap.dropped_table_full, 1);
    assert_ne!(0, full_snap.dropped_table_full);

    // Wait past idle_timeout so eviction reclaims slots, then 5th client succeeds.
    thread::sleep(Duration::from_millis(200));
    overflow
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("timeout");
    overflow
        .send_to(&make_handshake_init(100), listen)
        .expect("send post-evict");
    let n = overflow.recv(&mut tmp).expect("recv post-evict");
    assert_eq!(n, 76);
    assert!(handle.snapshot().sessions_active <= 4);
    assert_ne!(full_snap.packets_out, handle.snapshot().packets_out);

    handle.stop();
    join.join().expect("join").expect("relay exit");
}

#[test]
fn per_ip_pps_token_bucket_drops_flood_counterfactual() {
    let backend = MockUdpBackend::start(0x5555_6666);
    let mut cfg = UdpLbConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![UpstreamTarget::new(backend.addr, 1)],
    );
    cfg.pps_limit = 4;
    cfg.pps_burst = 4;

    let relay = UdpRelay::bind(cfg).expect("bind");
    let listen = relay.local_addr();
    let handle = relay.handle();
    let (_h, join) = relay.spawn().expect("spawn");

    let client = UdpSocket::bind("127.0.0.1:0").expect("client");
    client
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");

    // Normal traffic within burst=4: zero drops.
    let mut buf = [0u8; 2048];
    for seq in 0..4u64 {
        let pkt = make_data_packet(0x5555_6666, seq, b"normal-pkt");
        client.send_to(&pkt, listen).expect("send normal");
        let n = client.recv(&mut buf).expect("recv normal");
        assert_eq!(&buf[..n], pkt.as_slice());
    }
    let normal_drops = handle.snapshot().rate_limited_drops;
    assert_eq!(normal_drops, 0);

    // Flood beyond burst/rate from the same IP: drops strictly increase.
    for seq in 4..44u64 {
        let pkt = make_data_packet(0x5555_6666, seq, b"flood-pkt");
        client.send_to(&pkt, listen).expect("send flood");
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        if handle.snapshot().packets_in >= 44 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let flood_snap = handle.snapshot();
    assert_eq!(flood_snap.packets_in, 44);
    assert!(flood_snap.rate_limited_drops >= 30);
    assert_ne!(normal_drops, flood_snap.rate_limited_drops);

    let prom = render_udp_metrics(&handle.counters());
    assert!(prom.contains("zero_proxy_udp_drops "));
    assert!(prom.contains(&format!(
        "zero_proxy_udp_rate_limited_drops {}",
        flood_snap.rate_limited_drops
    )));

    handle.stop();
    join.join().expect("join").expect("relay exit");
}

#[test]
fn config_udp_route_parsing_backward_compat_and_fail_closed() {
    // Existing HTTP-only config (0 udp_route lines): zero behavior change.
    let mut legacy = ProxyConfig::default();
    let mut burst_explicit = false;
    legacy
        .apply_config_str("listen = 127.0.0.1:0\nroute / = 127.0.0.1:9000\n", &mut burst_explicit)
        .expect("legacy config");
    legacy.finalize().expect("legacy finalize");
    assert!(legacy.udp_routes.is_empty());

    // Directive + key=value + CLI --udp-route + UDP-only config without HTTP routes.
    let mut cfg = ProxyConfig::default();
    cfg.apply_config_str(
        "listen = 127.0.0.1:0\n\
         udp_route 0.0.0.0:51820 -> 127.0.0.1:51821,127.0.0.1:51822@2\n\
         udp_route = 127.0.0.1:51830 -> 127.0.0.1:51831\n",
        &mut burst_explicit,
    )
    .expect("udp config");
    cfg.finalize().expect("udp finalize");
    assert_eq!(cfg.udp_routes.len(), 2);
    assert_eq!(cfg.udp_routes[0].listen, "0.0.0.0:51820".parse().unwrap());
    assert_eq!(
        cfg.udp_routes[0].upstreams,
        vec![
            ("127.0.0.1:51821".parse().unwrap(), 1),
            ("127.0.0.1:51822".parse().unwrap(), 2),
        ]
    );

    let cli = ProxyConfig::from_args([
        "--listen",
        "127.0.0.1:0",
        "--udp-route",
        "0.0.0.0:51820->127.0.0.1:51821",
    ])
    .expect("cli udp_route");
    let CliAction::Run(cli_cfg) = cli else {
        panic!("expected Run");
    };
    assert_eq!(cli_cfg.udp_routes.len(), 1);

    // Invalid udp_route configs must fail closed.
    for bad in [
        "udp_route 0.0.0.0:51820 127.0.0.1:51821\n",
        "udp_route not-an-ip:51820 -> 127.0.0.1:51821\n",
        "udp_route 0.0.0.0:51820 -> \n",
        "udp_route 0.0.0.0:51820 -> 127.0.0.1:51821@0\n",
        "udp_route 127.0.0.1:51820 -> 127.0.0.1:51820\n",
        "udp_route 0.0.0.0:51820 -> 127.0.0.1:51821\nudp_route 0.0.0.0:51820 -> 127.0.0.1:51822\n",
    ] {
        let mut bad_cfg = ProxyConfig::default();
        let res = bad_cfg
            .apply_config_str(bad, &mut burst_explicit)
            .and_then(|_| bad_cfg.finalize());
        assert!(res.is_err(), "expected invalid config to fail closed: {}", bad);
    }

    // Metrics helper works cleanly even on empty/zeroed counters.
    let empty_counters = UdpLbCounters::default();
    let rendered = render_udp_metrics(&empty_counters);
    assert!(rendered.contains("zero_proxy_udp_packets_in 0"));
    assert!(rendered.contains("zero_proxy_udp_sessions_active 0"));
    assert!(rendered.contains("zero_proxy_udp_drops 0"));
}

#[test]
fn sustained_framed_1464b_burst_roundtrip_and_invalid_magic_counterfactual() {
    const _: () = assert!(DEFAULT_UDP_IDLE_SECS >= 180);

    let backend = MockUdpBackend::start(0xB11D_2500_0000_0001);
    let cfg = UdpLbConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![UpstreamTarget::new(backend.addr, 1)],
    );
    assert!(cfg.idle_timeout >= Duration::from_secs(180));
    assert!(cfg.pps_limit >= 100_000);
    assert!(cfg.pps_burst >= 65_536);

    let relay = UdpRelay::bind_classifier(cfg, demo_classifier()).expect("bind");
    let listen = relay.local_addr();
    let handle = relay.handle();
    let (_h, join) = relay.spawn().expect("spawn");

    let client = UdpSocket::bind("127.0.0.1:0").expect("client");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    client.connect(listen).expect("connect");

    let init = make_handshake_init(0x2A);
    client.send(&init).expect("send handshake init");
    let mut rx_buf = [0u8; 2048];
    let resp_len = client.recv(&mut rx_buf).expect("recv handshake resp");
    assert_eq!(resp_len, 76);
    let session_id = u64::from_le_bytes(rx_buf[42..50].try_into().expect("sid"));
    assert_eq!(session_id, 0xB11D_2500_0000_0001);

    const BURST_PKTS: u64 = 2_500;
    const WINDOW: u64 = 64;
    let payload = [0xABu8; 1420];
    let mut pkt = make_data_packet(session_id, 0, &payload);
    assert_eq!(pkt.len(), 1464);

    let mut sent = 0u64;
    let mut recvd = 0u64;
    client.set_nonblocking(true).expect("set_nonblocking");
    let burst_start = Instant::now();
    let deadline = burst_start + Duration::from_secs(5);
    while recvd < BURST_PKTS && Instant::now() < deadline {
        while sent < BURST_PKTS && (sent - recvd) < WINDOW {
            pkt[20..28].copy_from_slice(&sent.to_le_bytes());
            match client.send(&pkt) {
                Ok(n) => {
                    assert_eq!(n, 1464);
                    sent += 1;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected send error: {}", e),
            }
        }
        let mut drained_any = false;
        while let Ok(n) = client.recv(&mut rx_buf) {
            assert_eq!(n, 1464);
            assert_eq!(&rx_buf[..8], &DEMO_MAGIC);
            recvd += 1;
            drained_any = true;
        }
        if !drained_any && recvd < BURST_PKTS {
            thread::sleep(Duration::from_micros(50));
        }
    }

    assert_eq!(sent, BURST_PKTS);
    assert!(
        recvd >= (BURST_PKTS * 99) / 100,
        "expected >= 99% delivery of 2,500 1464B packets, got {}/{}",
        recvd,
        BURST_PKTS
    );

    let valid_snap = handle.snapshot();
    assert_eq!(valid_snap.backend_errors, 0);
    assert_eq!(valid_snap.dropped_invalid_magic, 0);
    assert_eq!(valid_snap.rate_limited_drops, 0);
    assert_eq!(valid_snap.transient_send_drops, 0);
    assert!(valid_snap.packets_in > BURST_PKTS);
    assert!(valid_snap.packets_out > recvd);
    let backend_rx_before_junk = backend.rx();
    assert!(backend_rx_before_junk > BURST_PKTS);

    // Counterfactual: invalid-magic junk (dropped in kernel when cBPF attached) and
    // malformed DEMO0001-prefixed datagrams (dropped in userspace) never reach backend.
    let raw_junk = [0xDEu8; 64];
    let mut short_framed = [0u8; 43];
    short_framed[..8].copy_from_slice(&DEMO_MAGIC);
    short_framed[8] = MSG_DATA;
    for _ in 0..25 {
        let _ = client.send(&raw_junk);
        let _ = client.send(&short_framed);
    }
    let expected_userspace_drops = if valid_snap.bpf_filter_attached == 1 {
        25
    } else {
        50
    };
    let junk_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < junk_deadline {
        if handle.snapshot().dropped_invalid_magic >= expected_userspace_drops {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    let junk_snap = handle.snapshot();
    assert!(junk_snap.dropped_invalid_magic >= expected_userspace_drops);
    if valid_snap.bpf_filter_attached == 1 {
        assert!(
            junk_snap.dropped_invalid_magic < 50,
            "kernel cBPF filter must drop raw non-DEMO0001 junk before userspace counter"
        );
    }
    assert_ne!(
        valid_snap.dropped_invalid_magic,
        junk_snap.dropped_invalid_magic
    );
    assert_eq!(backend.rx(), backend_rx_before_junk);

    handle.stop();
    join.join().expect("join").expect("relay exit");
}

#[test]
fn socket_tuner_invoked_for_listener_and_upstream_session_counterfactual() {
    static TUNER_CALLS: AtomicUsize = AtomicUsize::new(0);
    static MIN_TUNED_RCVBUF: AtomicUsize = AtomicUsize::new(usize::MAX);
    static MIN_TUNED_SNDBUF: AtomicUsize = AtomicUsize::new(usize::MAX);

    fn recording_tuner(sock: &UdpSocket) {
        TUNER_CALLS.fetch_add(1, Ordering::SeqCst);
        tune_udp_socket_buffers(sock);
        if let Some((rcv, snd)) = read_udp_socket_buffers(sock) {
            MIN_TUNED_RCVBUF.fetch_min(rcv, Ordering::SeqCst);
            MIN_TUNED_SNDBUF.fetch_min(snd, Ordering::SeqCst);
        }
    }

    let backend = MockUdpBackend::start(0xB11D_3500_0000_0001);

    // 1. Untuned baseline (`socket_tuner == None` by default in `UdpLbConfig::new`).
    TUNER_CALLS.store(0, Ordering::SeqCst);
    let untuned_cfg = UdpLbConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![UpstreamTarget::new(backend.addr, 1)],
    );
    assert!(untuned_cfg.socket_tuner.is_none());
    let untuned_relay = UdpRelay::bind(untuned_cfg).expect("bind untuned");
    let untuned_addr = untuned_relay.local_addr();
    let (untuned_handle, untuned_join) = untuned_relay.spawn().expect("spawn untuned");

    let client0 = UdpSocket::bind("127.0.0.1:0").expect("client0");
    client0
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    client0.connect(untuned_addr).expect("connect untuned");
    let untuned_baseline = read_udp_socket_buffers(&client0);
    client0.send(&make_handshake_init(0x11)).expect("send init");
    let mut rx = [0u8; 256];
    let n0 = client0.recv(&mut rx).expect("recv resp");
    assert_eq!(n0, 76);
    let calls_without_tuner = TUNER_CALLS.load(Ordering::SeqCst);
    assert_eq!(calls_without_tuner, 0);
    untuned_handle.stop();
    untuned_join
        .join()
        .expect("join untuned")
        .expect("exit untuned");

    // 2. Tuned path: invokes tuner on listener bind AND on each per-session upstream bind.
    TUNER_CALLS.store(0, Ordering::SeqCst);
    MIN_TUNED_RCVBUF.store(usize::MAX, Ordering::SeqCst);
    MIN_TUNED_SNDBUF.store(usize::MAX, Ordering::SeqCst);
    let mut tuned_cfg = UdpLbConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![UpstreamTarget::new(backend.addr, 1)],
    );
    tuned_cfg.socket_tuner = Some(recording_tuner);
    let tuned_relay = UdpRelay::bind(tuned_cfg).expect("bind tuned");
    assert_eq!(
        TUNER_CALLS.load(Ordering::SeqCst),
        1,
        "listener socket must be tuned during bind"
    );
    let tuned_addr = tuned_relay.local_addr();
    let (tuned_handle, tuned_join) = tuned_relay.spawn().expect("spawn tuned");

    let client1 = UdpSocket::bind("127.0.0.1:0").expect("client1");
    client1
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    client1.connect(tuned_addr).expect("connect tuned");
    client1.send(&make_handshake_init(0x22)).expect("send init 1");
    assert_eq!(client1.recv(&mut rx).expect("recv resp 1"), 76);

    let calls_with_tuner = TUNER_CALLS.load(Ordering::SeqCst);
    assert!(
        calls_with_tuner >= 2,
        "expected tuner called for listener + upstream session socket, got {}",
        calls_with_tuner
    );
    assert_ne!(calls_with_tuner, calls_without_tuner);

    if let Some((base_rcv, base_snd)) = untuned_baseline {
        let tuned_rcv = MIN_TUNED_RCVBUF.load(Ordering::SeqCst);
        let tuned_snd = MIN_TUNED_SNDBUF.load(Ordering::SeqCst);
        assert!(
            tuned_rcv >= base_rcv && tuned_snd >= base_snd,
            "tuned buffers ({}, {}) must be >= baseline ({}, {})",
            tuned_rcv,
            tuned_snd,
            base_rcv,
            base_snd
        );
        #[cfg(target_os = "linux")]
        assert!(
            tuned_rcv >= 1024 * 1024 || tuned_rcv > base_rcv,
            "expected Linux tuned SO_RCVBUF >= 1 MiB or > baseline ({} vs {})",
            tuned_rcv,
            base_rcv
        );
    }

    // Second distinct client opens a second NAT upstream socket -> tuner called again (>= 3).
    let client2 = UdpSocket::bind("127.0.0.1:0").expect("client2");
    client2
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    client2.connect(tuned_addr).expect("connect tuned 2");
    client2.send(&make_handshake_init(0x33)).expect("send init 2");
    assert_eq!(client2.recv(&mut rx).expect("recv resp 2"), 76);
    assert!(
        TUNER_CALLS.load(Ordering::SeqCst) >= 3,
        "expected tuner called for second upstream session socket"
    );

    tuned_handle.stop();
    tuned_join.join().expect("join tuned").expect("exit tuned");
}

#[test]
fn kernel_cbpf_magic_filter_drops_non_magic_pre_userspace_and_unblocks_stop_fast() {
    let backend = MockUdpBackend::start(0xB11D_4500_0000_0001);

    // 1. Composing FramedMagicUdpClassifier attaches kernel SO_ATTACH_FILTER on Linux.
    let cfg_on = UdpLbConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![UpstreamTarget::new(backend.addr, 1)],
    );
    assert!(cfg_on.kernel_magic_filter.is_none());
    assert!(!cfg_on.kernel_bypass);
    let relay_on = UdpRelay::bind_classifier(cfg_on, demo_classifier()).expect("bind relay on");
    let addr_on = relay_on.local_addr();
    let (handle_on, join_on) = relay_on.spawn().expect("spawn relay on");

    let snap_init = handle_on.snapshot();
    #[cfg(target_os = "linux")]
    assert_eq!(
        snap_init.bpf_filter_attached, 1,
        "Linux must attach SO_ATTACH_FILTER cBPF magic gate unprivileged"
    );
    assert_eq!(snap_init.kernel_bypass_active, 0);

    let client = UdpSocket::bind("127.0.0.1:0").expect("client");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    for _ in 0..40 {
        let _ = client.send_to(b"NOT_DEMO_NOISE_PACKET_1234567890", addr_on);
        let _ = client.send_to(b"SHORT", addr_on);
    }
    thread::sleep(Duration::from_millis(40));

    let valid_init = make_handshake_init(0x51);
    client.send_to(&valid_init, addr_on).expect("send valid");
    let mut resp = [0u8; 256];
    let n = client.recv(&mut resp).expect("recv valid resp");
    assert_eq!(n, 76);

    let snap_on = handle_on.snapshot();
    assert_eq!(snap_on.sessions_active, 1);
    assert_eq!(backend.rx(), 1);
    if snap_on.bpf_filter_attached == 1 {
        assert_eq!(
            snap_on.packets_in, 1,
            "non-DEMO0001 packets must be dropped in kernel before userspace recv_from"
        );
        assert_eq!(snap_on.dropped_invalid_magic, 0);
    }

    let stop_start = Instant::now();
    handle_on.stop();
    join_on.join().expect("join on").expect("exit on");
    let stop_elapsed = stop_start.elapsed();
    assert!(
        stop_elapsed < Duration::from_millis(35),
        "10B DEMO0001 wake frame must unblock recv_from immediately without 50ms timeout, took {:?}",
        stop_elapsed
    );

    // 2. Counterfactual: default PassThroughUdpClassifier leaves bpf_filter_attached == 0 and passes arbitrary UDP.
    let cfg_off = UdpLbConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![UpstreamTarget::new(backend.addr, 1)],
    );
    let relay_off = UdpRelay::bind(cfg_off).expect("bind relay off");
    let addr_off = relay_off.local_addr();
    let (handle_off, join_off) = relay_off.spawn().expect("spawn relay off");

    assert_eq!(handle_off.snapshot().bpf_filter_attached, 0);
    assert_ne!(
        snap_on.bpf_filter_attached,
        handle_off.snapshot().bpf_filter_attached
    );

    let raw_payload = b"PLAIN_PASS_THROUGH_UDP_DATAGRAM";
    client
        .send_to(raw_payload, addr_off)
        .expect("send plain udp");
    let n_off = client.recv(&mut resp).expect("recv plain udp echo");
    assert_eq!(&resp[..n_off], raw_payload);
    assert_eq!(handle_off.snapshot().packets_in, 1);
    assert_eq!(backend.rx(), 2);

    handle_off.stop();
    join_off.join().expect("join off").expect("exit off");
}

#[test]
fn udp_reply_progressive_backoff_and_instant_uplink_wakeup() {
    let backend = MockUdpBackend::start(0xB11D_5500_0000_0001);
    let cfg = UdpLbConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![UpstreamTarget::new(backend.addr, 1)],
    );
    let relay = UdpRelay::bind(cfg).expect("bind");
    let listen = relay.local_addr();
    let (handle, join) = relay.spawn().expect("spawn");

    let client = UdpSocket::bind("127.0.0.1:0").expect("client");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    client.connect(listen).expect("connect");

    client.send(&make_handshake_init(0x61)).expect("send init");
    let mut rx = [0u8; 2048];
    assert_eq!(client.recv(&mut rx).expect("recv resp"), 76);

    // Let backoff settle into the 10 ms steady-state tier (~100 Hz vs 2,000 Hz legacy).
    thread::sleep(Duration::from_millis(200));
    let w0 = handle.snapshot().reply_idle_wakeups;
    thread::sleep(Duration::from_millis(500));
    let w1 = handle.snapshot().reply_idle_wakeups;
    let steady_wakeups = w1.saturating_sub(w0);
    assert!(
        steady_wakeups <= 90,
        "expected <= 90 idle wakeups over 500ms at 10ms backoff (legacy 500us was ~1000), got {}",
        steady_wakeups
    );
    assert!(
        steady_wakeups >= 20,
        "expected >= 20 idle wakeups over 500ms so unsolicited downlink caps <= 10ms, got {}",
        steady_wakeups
    );

    // While bp-udp-reply is parked in 10ms idle sleep, uplink TX must wake it immediately via notify_reply.
    let pkt = make_data_packet(0xB11D_5500_0000_0001, 1, b"instant-wake-probe");
    let mut fast_rtts = 0u32;
    for seq in 1..=5u64 {
        let probe = make_data_packet(0xB11D_5500_0000_0001, seq, b"instant-wake-probe");
        thread::sleep(Duration::from_millis(30));
        let t0 = Instant::now();
        client.send(&probe).expect("send probe");
        let n = client.recv(&mut rx).expect("recv probe");
        let rtt = t0.elapsed();
        assert_eq!(n, pkt.len());
        if rtt < Duration::from_millis(5) {
            fast_rtts += 1;
        }
    }
    assert!(
        fast_rtts >= 4,
        "expected >= 4/5 instant notify_reply wakeups < 5ms RTT, got {}/5",
        fast_rtts
    );

    handle.stop();
    join.join().expect("join").expect("exit");
}

#[test]
fn kernel_bypass_mode_skips_port_bind_and_stops_cleanly() {
    let backend = MockUdpBackend::start(0xB11D_6500_0000_0001);
    let occupied = UdpSocket::bind("127.0.0.1:0").expect("bind occupied socket");
    let occupied_addr = occupied.local_addr().expect("occupied addr");

    let mut cfg = UdpLbConfig::new(occupied_addr, vec![UpstreamTarget::new(backend.addr, 1)]);
    cfg.kernel_bypass = true;

    let relay = UdpRelay::bind(cfg).expect("kernel_bypass must coexist without AddrInUse");
    assert_eq!(relay.local_addr(), occupied_addr);
    let (handle, join) = relay.spawn().expect("spawn kernel_bypass");

    let snap = handle.snapshot();
    assert_eq!(snap.kernel_bypass_active, 1);
    assert_eq!(snap.bpf_filter_attached, 0);
    let prom = handle.render_udp_metrics();
    assert!(prom.contains("zero_proxy_udp_kernel_bypass_active 1"));

    thread::sleep(Duration::from_millis(20));
    let stop_start = Instant::now();
    handle.stop();
    join.join().expect("join bypass").expect("exit bypass");
    assert!(
        stop_start.elapsed() < Duration::from_millis(25),
        "kernel_bypass stop must exit immediately via Condvar"
    );
    drop(occupied);
}
