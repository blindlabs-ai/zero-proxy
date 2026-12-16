use std::io::ErrorKind;
use std::mem::size_of;
use std::net::UdpSocket;
use std::time::Duration;

use zero_proxy::bpf_filter::{
    attach_udp_magic_socket_filter, bpf_link_update, bpf_link_update_spec, bpf_prog_load_xdp,
    build_udp_magic_cbpf_filter, build_udp_magic_xdp_prog, build_udp_session_sk_reuseport_prog,
    compute_prog_sha256, eval_cbpf_udp_payload, eval_sk_reuseport_payload, eval_xdp_prog_frame,
    verify_ebpf_bounds, BpfInsn, BpfPluginSpec, PluginSlot, SockFilter, UdpMagicFilterSpec,
    UdpSessionSteerSpec, CBPF_ACCEPT_LEN, CBPF_DROP, DEFAULT_MIN_MAGIC_PAYLOAD_BYTES,
};
use zero_proxy::xdp::{ETH_P_ARP, ETH_P_IP, IPPROTO_TCP, IPPROTO_UDP, XDP_DROP, XDP_PASS};

const DEMO_MAGIC: [u8; 8] = *b"DEMO0001";
const ALT_MAGIC: [u8; 8] = *b"QUIC9999";
const DEMO_MSG_DATA: u8 = 0x01;
const DEMO_MSG_KEEPALIVE: u8 = 0x02;
const DEMO_MSG_HANDSHAKE_INIT: u8 = 0x10;
const DEMO_SESSION_ID_OFFSET: usize = 12;

const fn demo_filter_spec() -> UdpMagicFilterSpec {
    UdpMagicFilterSpec::new(DEMO_MAGIC, DEFAULT_MIN_MAGIC_PAYLOAD_BYTES)
}

const fn alt_filter_spec() -> UdpMagicFilterSpec {
    UdpMagicFilterSpec::new(ALT_MAGIC, DEFAULT_MIN_MAGIC_PAYLOAD_BYTES)
}

const fn demo_steer_spec() -> UdpSessionSteerSpec {
    UdpSessionSteerSpec::new(
        DEMO_MAGIC,
        8,
        [DEMO_MSG_DATA, DEMO_MSG_KEEPALIVE],
        DEMO_SESSION_ID_OFFSET,
    )
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn build_eth_ipv4_udp_frame(
    ethertype: u16,
    ihl_words: u8,
    proto: u8,
    frag_off: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ihl_bytes = usize::from(ihl_words) * 4;
    let udp_len = 8usize + payload.len();
    let ip_tot_len = ihl_bytes + udp_len;
    let mut frame = vec![0u8; 14 + ip_tot_len];

    // Ethernet II header (dst MAC, src MAC, EtherType)
    frame[12..14].copy_from_slice(&ethertype.to_be_bytes());

    // IPv4 header
    let ip = &mut frame[14..14 + ihl_bytes];
    ip[0] = (4 << 4) | (ihl_words & 0x0F);
    ip[2..4].copy_from_slice(&(ip_tot_len as u16).to_be_bytes());
    ip[6..8].copy_from_slice(&frag_off.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
    ip[16..20].copy_from_slice(&[10, 0, 0, 2]);

    // L4 UDP header
    let udp = &mut frame[14 + ihl_bytes..];
    udp[0..2].copy_from_slice(&40000u16.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);

    frame
}

#[test]
fn c_abi_struct_sizes_match_linux_uapi() {
    assert_eq!(size_of::<BpfInsn>(), 8);
    assert_eq!(size_of::<SockFilter>(), 8);
}

#[test]
fn live_linux_kernel_cbpf_drops_junk_and_passes_configured_magic() {
    let spec = demo_filter_spec();
    let filtered = UdpSocket::bind("127.0.0.1:0").expect("bind filtered loopback socket");
    let filtered_addr = filtered.local_addr().expect("filtered local_addr");
    filtered
        .set_read_timeout(Some(Duration::from_millis(80)))
        .expect("set_read_timeout");
    attach_udp_magic_socket_filter(&filtered, spec)
        .expect("SO_ATTACH_FILTER on unprivileged UDP socket");

    let unfiltered = UdpSocket::bind("127.0.0.1:0").expect("bind unfiltered loopback socket");
    let unfiltered_addr = unfiltered.local_addr().expect("unfiltered local_addr");
    unfiltered
        .set_read_timeout(Some(Duration::from_millis(80)))
        .expect("set_read_timeout");

    let sender = UdpSocket::bind("127.0.0.1:0").expect("bind sender socket");

    // Counterfactual: unfiltered socket receives junk, filtered socket drops it in-kernel.
    let junk = b"NOT_DEMO_123456";
    sender.send_to(junk, unfiltered_addr).expect("send junk to unfiltered");
    sender.send_to(junk, filtered_addr).expect("send junk to filtered");

    // Short 8-byte magic (< 10B minimum) must also be dropped in-kernel.
    sender
        .send_to(&DEMO_MAGIC, filtered_addr)
        .expect("send short DEMO0001 to filtered");

    let mut buf = [0u8; 256];
    let (unfiltered_len, _) = unfiltered
        .recv_from(&mut buf)
        .expect("unfiltered socket must receive junk");
    assert_eq!(&buf[..unfiltered_len], junk);

    let filtered_junk_res = filtered.recv_from(&mut buf);
    let err = filtered_junk_res.expect_err("filtered socket must drop junk in-kernel");
    assert!(
        matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        "expected WouldBlock/TimedOut from kernel BPF drop, got {err:?}"
    );
    assert_ne!(unfiltered_len, 0);

    // Valid DEMO0001 (>= 10B) passes the real Linux kernel BPF JIT intact.
    let valid_frame = b"DEMO0001\x01\x00hello";
    sender
        .send_to(valid_frame, filtered_addr)
        .expect("send valid DEMO0001");
    let (n, _) = filtered
        .recv_from(&mut buf)
        .expect("filtered socket must pass valid DEMO0001");
    assert_eq!(&buf[..n], valid_frame);
}

#[test]
fn cbpf_emulator_fuzz_1000_payloads_single_bit_flips_and_cross_protocol_knockout() {
    let spec = demo_filter_spec();
    let alt_spec = alt_filter_spec();
    let prog = build_udp_magic_cbpf_filter(spec);
    let alt_prog = build_udp_magic_cbpf_filter(alt_spec);
    assert!(!prog.is_empty());
    assert_ne!(prog, alt_prog);

    let mut rng = 0x5A50_5831_4445_4D4Fu64;
    let mut accepted = 0usize;
    let mut dropped = 0usize;

    for i in 0..1000usize {
        let len = (splitmix64(&mut rng) % 65) as usize;
        let mut payload = vec![0u8; len];
        for b in &mut payload {
            *b = (splitmix64(&mut rng) & 0xFF) as u8;
        }
        // Inject valid DEMO0001 prefix on ~25% of >= 10B samples to test both paths.
        if len >= 10 && (i % 4 == 0) {
            payload[..8].copy_from_slice(&DEMO_MAGIC);
        }

        let verdict = eval_cbpf_udp_payload(&prog, &payload);
        let expected_valid = spec.matches_payload(&payload);
        if expected_valid {
            assert_eq!(verdict, CBPF_ACCEPT_LEN, "valid payload rejected at i={i}");
            accepted += 1;
        } else {
            assert_eq!(verdict, CBPF_DROP, "invalid payload accepted at i={i}");
            dropped += 1;
        }
    }
    assert!(accepted > 100 && dropped > 500);

    // Exhaustive single-bit corruption across all 8 magic bytes (64 single-bit flips).
    let base = b"DEMO0001\x01\x00\xAA\xBB";
    assert_eq!(eval_cbpf_udp_payload(&prog, base), CBPF_ACCEPT_LEN);
    for byte_idx in 0..8 {
        for bit in 0..8 {
            let mut mutated = *base;
            mutated[byte_idx] ^= 1 << bit;
            assert_eq!(
                eval_cbpf_udp_payload(&prog, &mutated),
                CBPF_DROP,
                "single-bit flip at byte={byte_idx} bit={bit} must drop"
            );
        }
    }

    // Cross-protocol counterfactual knockout (matches Agda knockout-cross-protocol-magic).
    let alt_frame = b"QUIC9999\x01\x00\xAA\xBB";
    assert_eq!(eval_cbpf_udp_payload(&prog, alt_frame), CBPF_DROP);
    assert_eq!(eval_cbpf_udp_payload(&alt_prog, alt_frame), CBPF_ACCEPT_LEN);
    assert_ne!(
        eval_cbpf_udp_payload(&prog, alt_frame),
        eval_cbpf_udp_payload(&alt_prog, alt_frame)
    );
}

#[test]
fn xdp_prog_bounds_verified_and_vm_enforces_configured_magic_on_udp_ports() {
    let prog = build_udp_magic_xdp_prog([443, 51820], demo_filter_spec());
    verify_ebpf_bounds(&prog).expect("XDP program must pass static bounds verification");
    assert_eq!(
        prog.last().map(|i| i.code),
        Some(0x95),
        "XDP program must end with BPF_EXIT"
    );

    // Confirm zero backward or out-of-range jumps.
    for (pc, insn) in prog.iter().enumerate() {
        let cls = insn.code & 0x07;
        if (cls == 0x05 || cls == 0x06) && insn.code != 0x95 && insn.code != 0x85 {
            assert!(insn.off >= 0, "backward jump at pc={pc}");
            let target = pc + 1 + (insn.off as usize);
            assert!(target < prog.len(), "jump out of range at pc={pc}");
        }
    }

    // Valid DEMO0001 on UDP :443 and :51820 (including IPv4 IHL=6 options) -> XDP_PASS.
    let valid_443 =
        build_eth_ipv4_udp_frame(ETH_P_IP, 5, IPPROTO_UDP, 0, 443, b"DEMO0001\x01\x00data");
    assert_eq!(eval_xdp_prog_frame(&prog, &valid_443), Ok(XDP_PASS));

    let valid_51820_ihl6 =
        build_eth_ipv4_udp_frame(ETH_P_IP, 6, IPPROTO_UDP, 0, 51820, b"DEMO0001\x10\x00init");
    assert_eq!(eval_xdp_prog_frame(&prog, &valid_51820_ihl6), Ok(XDP_PASS));

    // Junk or truncated UDP on :443 or :51820 -> XDP_DROP.
    let junk_443 =
        build_eth_ipv4_udp_frame(ETH_P_IP, 5, IPPROTO_UDP, 0, 443, b"QUIC_PROBE_1234");
    assert_eq!(eval_xdp_prog_frame(&prog, &junk_443), Ok(XDP_DROP));

    let short_51820 = build_eth_ipv4_udp_frame(ETH_P_IP, 5, IPPROTO_UDP, 0, 51820, b"DEMO");
    assert_eq!(eval_xdp_prog_frame(&prog, &short_51820), Ok(XDP_DROP));

    // Single-bit magic flips on filtered port -> XDP_DROP.
    for byte_idx in 0..8 {
        let mut payload = *b"DEMO0001\x01\x00";
        payload[byte_idx] ^= 0x01;
        let mutated = build_eth_ipv4_udp_frame(ETH_P_IP, 5, IPPROTO_UDP, 0, 443, &payload);
        assert_eq!(eval_xdp_prog_frame(&prog, &mutated), Ok(XDP_DROP));
    }

    // Non-filtered traffic (DNS :53/udp, HTTPS :443/tcp, ARP, fragmented IPv4, truncated Eth) -> XDP_PASS.
    let dns_53 = build_eth_ipv4_udp_frame(ETH_P_IP, 5, IPPROTO_UDP, 0, 53, b"\x12\x34dns");
    assert_eq!(eval_xdp_prog_frame(&prog, &dns_53), Ok(XDP_PASS));

    let https_tcp = build_eth_ipv4_udp_frame(ETH_P_IP, 5, IPPROTO_TCP, 0, 443, b"GET /");
    assert_eq!(eval_xdp_prog_frame(&prog, &https_tcp), Ok(XDP_PASS));

    let arp = build_eth_ipv4_udp_frame(ETH_P_ARP, 5, IPPROTO_UDP, 0, 443, b"junk");
    assert_eq!(eval_xdp_prog_frame(&prog, &arp), Ok(XDP_PASS));

    let non_first_frag = build_eth_ipv4_udp_frame(ETH_P_IP, 5, IPPROTO_UDP, 10, 443, b"frag");
    assert_eq!(eval_xdp_prog_frame(&prog, &non_first_frag), Ok(XDP_PASS));

    assert_eq!(eval_xdp_prog_frame(&prog, &[0u8; 10]), Ok(XDP_PASS));
}

#[test]
fn bpf_prog_load_xdp_rejects_unverified_and_handles_kernel_privilege_cleanly() {
    let empty: Vec<BpfInsn> = Vec::new();
    let err = bpf_prog_load_xdp(&empty).expect_err("empty program must fail pre-syscall check");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    let bad_bounds = vec![
        // r6 = ctx->data; r0 = *(u32 *)(r6 + 0) without data_end check; exit
        BpfInsn::new(0x61, 6, 1, 0, 0),
        BpfInsn::new(0x61, 0, 6, 0, 0),
        BpfInsn::new(0x95, 0, 0, 0, 0),
    ];
    assert!(verify_ebpf_bounds(&bad_bounds).is_err());
    let err = bpf_prog_load_xdp(&bad_bounds)
        .expect_err("unverified packet read must fail pre-syscall check");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    // Valid program: either loads cleanly (CAP_BPF/root) or returns EPERM/EACCES, never EINVAL/EFAULT.
    let prog = build_udp_magic_xdp_prog([443, 51820], demo_filter_spec());
    match bpf_prog_load_xdp(&prog) {
        Ok(fd) => {
            assert!(fd >= 0);
            extern "C" {
                fn close(fd: i32) -> i32;
            }
            // SAFETY: `fd` is a newly returned kernel BPF program file descriptor.
            unsafe {
                let _ = close(fd);
            }
        }
        Err(e) => {
            assert_ne!(
                e.raw_os_error(),
                Some(22),
                "verifier rejected bytecode with EINVAL: {e}"
            );
            assert_ne!(
                e.raw_os_error(),
                Some(14),
                "bad bpf_attr pointer EFAULT: {e}"
            );
        }
    }
}

fn build_demo_udp_payload(msg_type: u8, payload_len_hdr: u16, session_id: u64) -> Vec<u8> {
    let mut pkt = vec![0u8; 44];
    pkt[0..8].copy_from_slice(&DEMO_MAGIC);
    pkt[8] = msg_type;
    pkt[9] = 0;
    pkt[10..12].copy_from_slice(&payload_len_hdr.to_le_bytes());
    pkt[DEMO_SESSION_ID_OFFSET..DEMO_SESSION_ID_OFFSET + 8]
        .copy_from_slice(&session_id.to_le_bytes());
    pkt[20..28].copy_from_slice(&1u64.to_le_bytes());
    pkt
}

#[test]
fn sk_reuseport_routes_framed_sessions_by_congruence_class_and_verifies() {
    let steer = demo_steer_spec();
    let prog4 = build_udp_session_sk_reuseport_prog(steer, 4);
    verify_ebpf_bounds(&prog4).expect("sk_reuseport(4) must pass static bounds verification");
    assert_eq!(prog4.last().map(|i| i.code), Some(0x95));

    // Confirm zero backward or out-of-range jumps.
    for (pc, insn) in prog4.iter().enumerate() {
        let cls = insn.code & 0x07;
        if (cls == 0x05 || cls == 0x06) && insn.code != 0x95 && insn.code != 0x85 {
            assert!(insn.off >= 0, "backward jump at pc={pc}");
            let target = pc + 1 + (insn.off as usize);
            assert!(target < prog4.len(), "jump out of range at pc={pc}");
        }
    }

    // 256 SplitMix64 sessions across congruence classes 0, 1, 2, 3 mod 4 for DATA and KEEPALIVE.
    let mut rng = 0x534B_5245_5553_4534u64;
    let mut seen_cores = [0usize; 4];
    for idx in 0..256usize {
        let shard = (idx % 4) as u64;
        let raw = splitmix64(&mut rng);
        let session_id = (raw & !0xFF) | shard;
        // Inject non-zero payload_len in [10..12] to prove [12..20] (not [10..18]) is read!
        let payload_len_hdr = ((idx as u16).wrapping_mul(37)) ^ 0xA55A;
        let msg_type = if idx % 2 == 0 {
            DEMO_MSG_DATA
        } else {
            DEMO_MSG_KEEPALIVE
        };
        let pkt = build_demo_udp_payload(msg_type, payload_len_hdr, session_id);
        let core = eval_sk_reuseport_payload(&prog4, &pkt, 4)
            .expect("sk_reuseport(4) must evaluate valid payload");
        assert_eq!(core, shard as u32);
        seen_cores[core as usize] += 1;
    }
    assert_eq!(seen_cores, [64, 64, 64, 64]);

    // Counterfactual: distinct congruence classes route to distinct cores (assert_ne!).
    let c0 = eval_sk_reuseport_payload(
        &prog4,
        &build_demo_udp_payload(DEMO_MSG_DATA, 0x1234, 0xDEAD_BEEF_0000_0000),
        4,
    )
    .expect("core 0");
    let c1 = eval_sk_reuseport_payload(
        &prog4,
        &build_demo_udp_payload(DEMO_MSG_DATA, 0x1234, 0xDEAD_BEEF_0000_0001),
        4,
    )
    .expect("core 1");
    let c2 = eval_sk_reuseport_payload(
        &prog4,
        &build_demo_udp_payload(DEMO_MSG_KEEPALIVE, 0x1234, 0xDEAD_BEEF_0000_0002),
        4,
    )
    .expect("core 2");
    let c3 = eval_sk_reuseport_payload(
        &prog4,
        &build_demo_udp_payload(DEMO_MSG_KEEPALIVE, 0x1234, 0xDEAD_BEEF_0000_0003),
        4,
    )
    .expect("core 3");
    assert_eq!([c0, c1, c2, c3], [0, 1, 2, 3]);
    assert_ne!(c0, c1);
    assert_ne!(c1, c2);
    assert_ne!(c2, c3);

    // MSG_HANDSHAKE_INIT (0x10), unknown msg_type, non-matching magic, and short frames route deterministically.
    let mut init_130 = vec![0x7Au8; 130];
    init_130[0..8].copy_from_slice(&DEMO_MAGIC);
    init_130[8] = DEMO_MSG_HANDSHAKE_INIT;
    let init_core_a = eval_sk_reuseport_payload(&prog4, &init_130, 4).expect("init_130 a");
    let init_core_b = eval_sk_reuseport_payload(&prog4, &init_130, 4).expect("init_130 b");
    assert_eq!(init_core_a, init_core_b);
    assert!(init_core_a < 4);
    assert_eq!(
        eval_sk_reuseport_payload(&prog4, &build_demo_udp_payload(0x7F, 0, 3), 4),
        Ok(0)
    );
    assert_eq!(
        eval_sk_reuseport_payload(&prog4, b"NOT_DEMO_000000000000000", 4),
        Ok(0)
    );
    assert_eq!(
        eval_sk_reuseport_payload(&prog4, b"DEMO0001\x01\x00short", 4),
        Ok(0)
    );

    // n_cores == 1 and n_cores == 8 checks + fail-closed n_cores == 0 check.
    let prog1 = build_udp_session_sk_reuseport_prog(steer, 1);
    verify_ebpf_bounds(&prog1).expect("sk_reuseport(1) must verify");
    for shard in 0..8u64 {
        let pkt = build_demo_udp_payload(DEMO_MSG_DATA, 64, 0x1000 | shard);
        assert_eq!(eval_sk_reuseport_payload(&prog1, &pkt, 1), Ok(0));
    }

    let prog8 = build_udp_session_sk_reuseport_prog(steer, 8);
    verify_ebpf_bounds(&prog8).expect("sk_reuseport(8) must verify");
    for shard in 0..8u64 {
        let pkt = build_demo_udp_payload(DEMO_MSG_DATA, 64, 0xABCD_EF00 | shard);
        assert_eq!(
            eval_sk_reuseport_payload(&prog8, &pkt, 8),
            Ok(shard as u32)
        );
    }

    assert!(eval_sk_reuseport_payload(&prog4, &init_130, 0).is_err());
}

#[test]
fn plugin_spec_sha256_avalanche_and_link_update_fail_closed_laws() {
    assert_eq!(PluginSlot::XdpGate as u32, 1);
    assert_eq!(PluginSlot::SkReuseport as u32, 2);
    assert_eq!(PluginSlot::TcRedirect as u32, 3);
    assert_eq!(PluginSlot::CgroupSockOps as u32, 4);
    assert_eq!(PluginSlot::StructOpsCc as u32, 5);

    let prog = build_udp_session_sk_reuseport_prog(demo_steer_spec(), 4);
    let spec = BpfPluginSpec::from_prog(PluginSlot::SkReuseport, true, &prog)
        .expect("verified sk_reuseport spec");
    assert!(spec.verified_only);
    assert_eq!(spec.slot, PluginSlot::SkReuseport);
    assert_eq!(spec.insn_count, prog.len());
    assert_eq!(spec.prog_sha256, compute_prog_sha256(&prog));
    assert_ne!(spec.prog_sha256, [0u8; 32]);

    // Single-bit instruction flip changes compute_prog_sha256 across all instructions.
    let base_hash = compute_prog_sha256(&prog);
    for (idx, _) in prog.iter().enumerate() {
        let mut flipped_imm = prog.clone();
        flipped_imm[idx].imm ^= 1;
        assert_ne!(
            compute_prog_sha256(&flipped_imm),
            base_hash,
            "imm single-bit flip at insn {idx} must alter sha256"
        );
        let mut flipped_code = prog.clone();
        flipped_code[idx].code ^= 0x01;
        assert_ne!(
            compute_prog_sha256(&flipped_code),
            base_hash,
            "code single-bit flip at insn {idx} must alter sha256"
        );
    }

    // Fail-closed: verified_only == true rejects bad bytecode on construction.
    let bad_bounds = vec![
        BpfInsn::new(0x61, 6, 1, 0, 0),
        BpfInsn::new(0x61, 0, 6, 0, 0),
        BpfInsn::new(0x95, 0, 0, 0, 0),
    ];
    assert!(BpfPluginSpec::from_prog(PluginSlot::XdpGate, true, &bad_bounds).is_err());

    // Fail-closed: verified_only == false MUST reject link_update with InvalidInput pre-syscall.
    let unverified = BpfPluginSpec::from_prog(PluginSlot::SkReuseport, false, &bad_bounds)
        .expect("unverified spec construction allowed with verified_only=false");
    assert!(!unverified.verified_only);
    let err = unverified
        .link_update(10, 11, 12)
        .expect_err("verified_only=false must reject link_update fail-closed");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let err2 = bpf_link_update_spec(&unverified, 10, 11, -1)
        .expect_err("bpf_link_update_spec must reject verified_only=false");
    assert_eq!(err2.kind(), ErrorKind::InvalidInput);

    // Invalid FDs must fail closed pre-syscall with InvalidInput.
    assert_eq!(
        bpf_link_update(-1, 5, -1).expect_err("neg link_fd").kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        bpf_link_update(5, -1, -1).expect_err("neg new_prog_fd").kind(),
        ErrorKind::InvalidInput
    );

    // Counterfactual: verified spec with bogus positive FDs reaches SYS_bpf (EBADF/EPERM/ENOSYS),
    // never InvalidInput (and never EFAULT=14).
    let os_err = spec
        .link_update(999_999, 999_998, -1)
        .expect_err("bogus positive FDs must fail in kernel, not pre-syscall");
    assert_ne!(os_err.kind(), ErrorKind::InvalidInput);
    assert_ne!(os_err.raw_os_error(), Some(14));
}
