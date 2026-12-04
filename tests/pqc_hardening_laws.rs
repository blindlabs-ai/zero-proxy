#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zero_proxy::acme::{hex_encode, parse_json, sha256, JsonValue};
use zero_proxy::blindbind::mldsa87;
use zero_proxy::blindbind::Error as BlindBindError;
use zero_proxy::tls::{
    pqc_tls_groups_supported, TlsCertStore, TlsClientStream, TLS_CLASSICAL_FALLBACK_GROUPS,
    TLS_COMPAT_PQC_GROUPS, TLS_STRICT_PQC_GROUPS,
};
use zero_proxy::{CliAction, ProxyConfig, ProxyError, ProxyServer};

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
            "zero_proxy_pqc_laws_{}_{}_{}_{}",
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

fn generate_self_signed_cert(dir: &Path, name: &str, cn: &str, serial: &str) -> (PathBuf, PathBuf) {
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
            "-set_serial",
            serial,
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

fn http_get_admin(addr: SocketAddr, path: &str) -> String {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect admin");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        path
    );
    stream.write_all(req.as_bytes()).expect("write admin req");
    let _ = stream.flush();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read admin resp");
    let text = String::from_utf8_lossy(&raw);
    let (_, body) = text.split_once("\r\n\r\n").expect("http header separator");
    body.to_owned()
}

#[test]
fn p1_2_tls_require_pqc_config_and_cli_parsing_laws() {
    assert!(!ProxyConfig::default().tls_require_pqc);

    let mut cfg = ProxyConfig::default();
    let mut burst_explicit = false;
    cfg.apply_config_str(
        "route = /=127.0.0.1:9000\ntls_require_pqc = true\n",
        &mut burst_explicit,
    )
    .expect("parse tls_require_pqc = true");
    cfg.finalize().expect("finalize");
    assert!(cfg.tls_require_pqc);

    let mut cfg_false = ProxyConfig::default();
    cfg_false
        .apply_config_str(
            "route = /=127.0.0.1:9000\ntls_require_pqc = false\n",
            &mut burst_explicit,
        )
        .expect("parse tls_require_pqc = false");
    assert!(!cfg_false.tls_require_pqc);

    let mut cfg_bad = ProxyConfig::default();
    assert!(cfg_bad
        .apply_config_str("tls_require_pqc = maybe\n", &mut burst_explicit)
        .is_err());

    let CliAction::Run(cli_bare) =
        ProxyConfig::from_args(["--route", "/=127.0.0.1:9000", "--tls-require-pqc"])
            .expect("bare --tls-require-pqc")
    else {
        panic!("expected Run");
    };
    assert!(cli_bare.tls_require_pqc);

    let CliAction::Run(cli_end) = ProxyConfig::from_args([
        "--tls-require-pqc",
        "--route",
        "/=127.0.0.1:9000",
    ])
    .expect("leading --tls-require-pqc") else {
        panic!("expected Run");
    };
    assert!(cli_end.tls_require_pqc);

    let CliAction::Run(cli_explicit_false) = ProxyConfig::from_args([
        "--route",
        "/=127.0.0.1:9000",
        "--tls-require-pqc",
        "false",
    ])
    .expect("--tls-require-pqc false") else {
        panic!("expected Run");
    };
    assert!(!cli_explicit_false.tls_require_pqc);

    assert!(ProxyConfig::from_args([
        "--route",
        "/=127.0.0.1:9000",
        "--tls-require-pqc",
        "invalid_bool",
    ])
    .is_err());
}

#[test]
fn p1_2_fail_closed_pqc_tls_server_sni_client_and_metrics_laws() {
    let dir = TempDir::new("tls_pqc");
    let (cert_path, key_path) =
        generate_self_signed_cert(dir.path(), "leaf", "pqc.local", "0x101");

    // Also stage an SNI cert_dir host to verify per-SNI context enforcement.
    let cert_dir = dir.path().join("certs");
    let sni_host_dir = cert_dir.join("sni.pqc.local");
    fs::create_dir_all(&sni_host_dir).expect("create sni host dir");
    let (sni_cert, sni_key) =
        generate_self_signed_cert(dir.path(), "sni_leaf", "sni.pqc.local", "0x102");
    fs::copy(&sni_cert, sni_host_dir.join("fullchain.pem")).expect("copy sni cert");
    fs::copy(&sni_key, sni_host_dir.join("privkey.pem")).expect("copy sni key");

    let pqc_supported = pqc_tls_groups_supported();

    // 1. Default tls_require_pqc = false binds cleanly with honest pqc_groups_active telemetry.
    let mut compat_cfg = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("listen"),
        admin_listen: Some("127.0.0.1:0".parse().expect("admin")),
        tls_cert: Some(cert_path.clone()),
        tls_key: Some(key_path.clone()),
        cert_dir: Some(cert_dir.clone()),
        tls_require_pqc: false,
        ..ProxyConfig::default()
    };
    compat_cfg.add_route_spec("/=127.0.0.1:9").expect("route");

    let store = TlsCertStore::new();
    let loaded = store
        .reload_from_config(&compat_cfg)
        .expect("compat reload_from_config");
    assert_eq!(loaded, 2);
    assert!(!store.require_pqc());
    assert_eq!(store.pqc_groups_active(), pqc_supported);

    let server = ProxyServer::bind(compat_cfg.clone()).expect("compat bind");
    assert_eq!(server.pqc_groups_active(), pqc_supported);
    let admin_addr = server.admin_local_addr().expect("admin addr");
    let proxy_addr = server.local_addr();
    let handle = server.handle();
    assert_eq!(handle.pqc_groups_active(), pqc_supported);
    let join = thread::spawn(move || {
        let _ = server.run();
    });

    let metrics_body = http_get_admin(admin_addr, "/metrics");
    let parsed = parse_json(&metrics_body).expect("valid /metrics JSON");
    let tls_obj = parsed.get("tls").expect("/metrics has tls object");
    assert_eq!(tls_obj.get("enabled"), Some(&JsonValue::Bool(true)));
    assert_eq!(
        tls_obj.get("tls_require_pqc"),
        Some(&JsonValue::Bool(false))
    );
    assert_eq!(
        tls_obj.get("pqc_groups_active"),
        Some(&JsonValue::Bool(pqc_supported))
    );

    // Client strict PQC check against live listener.
    let tcp_client = TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(2))
        .expect("tcp connect proxy");
    let client_strict = TlsClientStream::connect_require_pqc(
        tcp_client,
        "pqc.local",
        false,
        None,
    );
    if pqc_supported {
        let tls_stream = client_strict.expect("strict PQC client connects on OpenSSL 3.5+");
        drop(tls_stream);
    } else {
        assert!(
            matches!(client_strict, Err(ProxyError::Tls(_))),
            "strict PQC client must fail closed on OpenSSL < 3.5"
        );
    }

    handle.stop();
    let _ = join.join();

    // 2. Strict tls_require_pqc = true must fail closed when PQC groups are unavailable
    //    (and succeed strictly without fallback when OpenSSL 3.5+ supports X25519MLKEM768:MLKEM1024).
    let mut strict_cfg = compat_cfg.clone();
    strict_cfg.tls_require_pqc = true;

    let strict_sni_only = ProxyConfig {
        cert_dir: Some(cert_dir),
        tls_require_pqc: true,
        ..ProxyConfig::default()
    };

    let strict_acme_empty = ProxyConfig {
        cert_dir: Some(dir.path().join("empty_acme")),
        acme_domains: vec!["acme.pqc.local".to_owned()],
        tls_require_pqc: true,
        ..ProxyConfig::default()
    };

    if pqc_supported {
        let strict_store = TlsCertStore::new();
        assert!(strict_store.set_require_pqc(true).expect("enable strict"));
        assert_eq!(
            strict_store.reload_from_config(&strict_cfg).expect("strict reload"),
            2
        );
        assert!(strict_store.require_pqc());
        assert!(strict_store.pqc_groups_active());

        let strict_server = ProxyServer::bind(strict_cfg).expect("strict bind on OpenSSL 3.5+");
        assert!(strict_server.pqc_groups_active());
    } else {
        let strict_store = TlsCertStore::new();
        assert!(matches!(
            strict_store.set_require_pqc(true),
            Err(ProxyError::Tls(_))
        ));
        assert!(!strict_store.require_pqc());

        assert!(matches!(
            strict_store.reload_from_config(&strict_cfg),
            Err(ProxyError::Tls(_))
        ));
        assert!(matches!(
            strict_store.reload_from_config(&strict_sni_only),
            Err(ProxyError::Tls(_))
        ));
        assert!(matches!(
            strict_store.reload_from_config(&strict_acme_empty),
            Err(ProxyError::Tls(_))
        ));
        assert!(matches!(
            ProxyServer::bind(strict_cfg),
            Err(ProxyError::Tls(_))
        ));

        // 3. Live zero-proxy binary CLI --tls-require-pqc must exit non-zero fail-closed on OpenSSL < 3.5.
        let out = Command::new(env!("CARGO_BIN_EXE_zero-proxy"))
            .args([
                "--listen",
                "127.0.0.1:0",
                "--route",
                "/=127.0.0.1:9",
                "--tls-cert",
                cert_path.to_str().expect("cert str"),
                "--tls-key",
                key_path.to_str().expect("key str"),
                "--tls-require-pqc",
            ])
            .output()
            .expect("spawn zero-proxy binary");
        assert!(
            !out.status.success(),
            "zero-proxy --tls-require-pqc must fail closed on OpenSSL < 3.5"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("strict PQC TLS required"),
            "unexpected stderr: {stderr}"
        );
    }
}

#[test]
fn p1_3_mldsa87_fips204_sizes_ct_parity_and_tamper_knockout_laws() {
    // Exact FIPS 204 ML-DSA-87 wire sizes.
    assert_eq!(mldsa87::PUBLIC_KEY_LEN, 2592);
    assert_eq!(mldsa87::SECRET_KEY_LEN, 4896);
    assert_eq!(mldsa87::SIGNATURE_LEN, 4627);

    // Pre-refactor SHA-256 deterministic KAT vectors prove bit-exact CT refactor parity.
    const EXPECTED_PK1_SHA256: &str =
        "45a9a541defc3959ee916f5fa0a692dd5fb2141256e8ae59d700cf1fea16aafa";
    const EXPECTED_SK1_SHA256: &str =
        "dcf3ede5c2bd9154949d6af3f5d48d29f6b26117d0c4e21b19bcadbc023ef241";
    const EXPECTED_SIG1_SHA256: &str =
        "1462ccf1a8098404361c29f4bb6bcd5d372e45343840171097c96bc50bde3a82";
    const EXPECTED_SIG1H_SHA256: &str =
        "ea86beb2362c324fe0a433bab92bfcbcdd2d4d98be8693c5af5ecd02490459d7";
    const EXPECTED_PK2_SHA256: &str =
        "21f681199f56d604e39e9d2fa47bc9cf6b008bc95fbfe4971916f3c56dde3f7e";
    const EXPECTED_SIG2_SHA256: &str =
        "bcb1a4fcf1b372d12b3f2f4a0a1bedf1dd4f1da41bf3d1eb952c30c6484c8469";

    let kp1 = mldsa87::KeyPair::from_seed([0x42u8; 32]);
    let pk1 = kp1.public_key();
    let sk1 = kp1.secret_key();
    assert_eq!(pk1.as_bytes().len(), 2592);
    assert_eq!(sk1.as_bytes().len(), 4896);

    let msg = b"coinbase-pqc-audit-v1";
    let ctx = b"zero-proxy-ctx";
    let sig1_a = kp1.sign(msg, ctx).expect("sign1_a");
    let sig1_b = kp1.sign(msg, ctx).expect("sign1_b");
    assert_eq!(sig1_a.as_bytes().len(), 4627);
    assert_eq!(sig1_a.as_bytes(), sig1_b.as_bytes());

    let sig1_hedged = kp1
        .sign_hedged(msg, ctx, &[0x5Au8; 32])
        .expect("sign1_hedged");
    assert_ne!(sig1_a.as_bytes(), sig1_hedged.as_bytes());

    let kp2 = mldsa87::KeyPair::from_seed([0x99u8; 32]);
    let sig2 = kp2.sign(b"second-vector", b"").expect("sign2");

    assert_eq!(hex_encode(&sha256(pk1.as_bytes())), EXPECTED_PK1_SHA256);
    assert_eq!(hex_encode(&sha256(sk1.as_bytes())), EXPECTED_SK1_SHA256);
    assert_eq!(hex_encode(&sha256(sig1_a.as_bytes())), EXPECTED_SIG1_SHA256);
    assert_eq!(
        hex_encode(&sha256(sig1_hedged.as_bytes())),
        EXPECTED_SIG1H_SHA256
    );
    assert_eq!(
        hex_encode(&sha256(kp2.public_key().as_bytes())),
        EXPECTED_PK2_SHA256
    );
    assert_eq!(hex_encode(&sha256(sig2.as_bytes())), EXPECTED_SIG2_SHA256);

    // Roundtrip wire parsing + internal/external_mu interfaces.
    let pk1_rt = mldsa87::PublicKey::from_bytes(pk1.as_bytes()).expect("pk rt");
    let sk1_rt = mldsa87::SecretKey::from_bytes(sk1.as_bytes()).expect("sk rt");
    let sig1_rt = mldsa87::Signature::from_bytes(sig1_a.as_bytes()).expect("sig rt");
    mldsa87::verify(&pk1_rt, msg, ctx, &sig1_rt).expect("verify deterministic");
    mldsa87::verify(&pk1_rt, msg, ctx, &sig1_hedged).expect("verify hedged");
    let sig_int = mldsa87::sign_internal(&sk1_rt, msg, &[0u8; 32]).expect("sign_internal");
    mldsa87::verify_internal(&pk1_rt, msg, &sig_int).expect("verify_internal");
    let mu = [0x3Cu8; 64];
    let sig_mu = mldsa87::sign_external_mu(&sk1_rt, &mu, &[0u8; 32]).expect("sign_external_mu");
    mldsa87::verify_external_mu(&pk1_rt, &mu, &sig_mu).expect("verify_external_mu");

    // Cross-context replay rejection & oversized context rejection.
    assert_eq!(
        mldsa87::verify(&pk1_rt, msg, b"wrong-ctx", &sig1_rt),
        Err(BlindBindError::MlDsa87VerificationFailed)
    );
    assert_eq!(
        mldsa87::verify(&pk1_rt, msg, b"", &sig1_rt),
        Err(BlindBindError::MlDsa87VerificationFailed)
    );
    assert_eq!(
        kp1.sign(msg, &[0x11u8; mldsa87::MAX_CONTEXT_LEN + 1]),
        Err(BlindBindError::ContextTooLong)
    );

    // Every 1-bit flip in message must fail verification.
    let mut bad_msg = msg.to_vec();
    for byte_idx in 0..bad_msg.len() {
        for bit in 0..8 {
            bad_msg[byte_idx] ^= 1u8 << bit;
            assert_ne!(bad_msg.as_slice(), msg);
            assert_eq!(
                mldsa87::verify(&pk1_rt, &bad_msg, ctx, &sig1_rt),
                Err(BlindBindError::MlDsa87VerificationFailed),
                "message bit flip byte={byte_idx} bit={bit} unexpectedly verified"
            );
            bad_msg[byte_idx] ^= 1u8 << bit;
        }
    }

    // Every byte offset (with single-bit flip) in public key must fail verification.
    let mut bad_pk_bytes = *pk1.as_bytes();
    for byte_idx in 0..bad_pk_bytes.len() {
        let mask = 1u8 << (byte_idx % 8);
        bad_pk_bytes[byte_idx] ^= mask;
        let bad_pk = mldsa87::PublicKey::from_bytes(&bad_pk_bytes).expect("bad_pk len");
        assert_ne!(bad_pk.as_bytes(), pk1.as_bytes());
        assert_eq!(
            mldsa87::verify(&bad_pk, msg, ctx, &sig1_rt),
            Err(BlindBindError::MlDsa87VerificationFailed),
            "pk 1-bit flip at byte={byte_idx} unexpectedly verified"
        );
        bad_pk_bytes[byte_idx] ^= mask;
    }

    // Every byte offset (with single-bit flip) in signature must fail verification.
    let mut bad_sig_bytes = *sig1_a.as_bytes();
    for byte_idx in 0..bad_sig_bytes.len() {
        let mask = 1u8 << (byte_idx % 8);
        bad_sig_bytes[byte_idx] ^= mask;
        let bad_sig = mldsa87::Signature::from_bytes(&bad_sig_bytes).expect("bad_sig len");
        assert_ne!(bad_sig.as_bytes(), sig1_a.as_bytes());
        assert_eq!(
            mldsa87::verify(&pk1_rt, msg, ctx, &bad_sig),
            Err(BlindBindError::MlDsa87VerificationFailed),
            "sig 1-bit flip at byte={byte_idx} unexpectedly verified"
        );
        bad_sig_bytes[byte_idx] ^= mask;
    }
}

#[test]
fn p1_2_no_p256_tls_group_fallback_and_p384_acme_metrics_laws() {
    assert_eq!(TLS_STRICT_PQC_GROUPS, "X25519MLKEM768:MLKEM1024");
    assert_eq!(
        TLS_COMPAT_PQC_GROUPS,
        "X25519MLKEM768:MLKEM1024:X25519:P-384"
    );
    assert_eq!(TLS_CLASSICAL_FALLBACK_GROUPS, "X25519:P-384");
    assert!(!TLS_STRICT_PQC_GROUPS.contains("P-256"));
    assert!(!TLS_COMPAT_PQC_GROUPS.contains("P-256"));
    assert!(!TLS_CLASSICAL_FALLBACK_GROUPS.contains("P-256"));
    assert!(TLS_COMPAT_PQC_GROUPS.contains("P-384"));
    assert!(TLS_CLASSICAL_FALLBACK_GROUPS.contains("P-384"));

    let tls_src = include_str!("../src/tls.rs");
    let fn_start = tls_src
        .find("unsafe fn configure_pqc_groups")
        .expect("configure_pqc_groups present");
    let fn_end = fn_start + tls_src[fn_start..].find("\n    /// Returns").expect("fn end");
    let configure_body = &tls_src[fn_start..fn_end];
    assert!(
        !configure_body.contains("P-256"),
        "configure_pqc_groups must not contain P-256"
    );
    assert!(
        configure_body.contains("X25519MLKEM768:MLKEM1024:X25519:P-384"),
        "expected P-384 compat group list"
    );
    assert!(
        configure_body.contains("X25519:P-384"),
        "expected P-384 classical fallback group list"
    );

    // Fail-closed CLI check for invalid --acme-profile.
    for bad_prof in ["", "bad profile", "mtc\"bad"] {
        let out = Command::new(env!("CARGO_BIN_EXE_zero-proxy"))
            .args([
                "--listen",
                "127.0.0.1:0",
                "--route",
                "/=127.0.0.1:9",
                "--acme-profile",
                bad_prof,
            ])
            .output()
            .expect("spawn zero-proxy binary");
        assert!(
            !out.status.success(),
            "invalid --acme-profile {:?} must exit non-zero",
            bad_prof
        );
    }

    // Live /metrics JSON surfaces acme.leaf_curve = "P-384" and acme.profile = "mtc".
    let CliAction::Run(mut cfg) = ProxyConfig::from_args([
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--route",
        "/=127.0.0.1:9",
        "--acme-profile",
        "mtc",
    ])
    .expect("parse --acme-profile mtc")
    else {
        panic!("expected Run");
    };
    cfg.rate_limit_rps = 0;
    let server = ProxyServer::bind(*cfg).expect("bind server");
    let admin_addr = server.admin_local_addr().expect("admin addr");
    let handle = server.handle();
    let join = thread::spawn(move || {
        let _ = server.run();
    });

    let metrics_body = http_get_admin(admin_addr, "/metrics");
    let parsed = parse_json(&metrics_body).expect("parse /metrics");
    let acme_obj = parsed.get("acme").expect("/metrics has acme");
    assert_eq!(acme_obj.get_str("leaf_curve"), Some("P-384"));
    assert_eq!(acme_obj.get_str("profile"), Some("mtc"));

    handle.stop();
    let _ = join.join();
}
