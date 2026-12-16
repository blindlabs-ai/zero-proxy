use core::mem::{align_of, size_of};

use zero_proxy::bpf_filter::{
    build_udp_magic_xdp_prog, eval_xdp_prog_frame, verify_ebpf_bounds,
    xdp_prog_preserves_control_plane, UdpMagicFilterSpec, DEFAULT_MIN_MAGIC_PAYLOAD_BYTES,
};
use zero_proxy::bypass_hooks::{
    default_bypass_hook, BypassAction, BypassDispatchTable, DefaultBypassHook,
    KernelSafetyBypassHook, MagicPrefixUmemHook, PacketMeta, PacketProto, PassThroughBypassHook,
    StackBypassHook, StaticBypassChain,
};
use zero_proxy::umem_handoff::{
    AlignedUmemSpscRing, UmemDesc, UmemHandoffDesc, UmemRingHeader, UMEM_FLAG_PROXY_HANDOFF,
    UMEM_FLAG_TUNNEL, UMEM_FLAG_VNET_HDR, UMEM_HANDOFF_ACTION_KERNEL, UMEM_HANDOFF_ACTION_PROXY,
    UMEM_HANDOFF_ACTION_TAKEOVER,
};
use zero_proxy::xdp::{
    ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, IPV4_MF_FLAG,
    XDP_DROP, XDP_PASS,
};

fn build_eth_ipv4_l4_frame(
    ihl_words: u8,
    frag_off_be: u16,
    proto: u8,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ip_hdr_len = usize::from(ihl_words) * 4;
    let l4_hdr_len = if proto == IPPROTO_TCP { 20 } else { 8 };
    let total_ip_len = ip_hdr_len + l4_hdr_len + payload.len();
    let mut frame = vec![0u8; 14 + total_ip_len];
    frame[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());

    let ip = &mut frame[14..14 + ip_hdr_len];
    ip[0] = (4 << 4) | (ihl_words & 0x0F);
    ip[2..4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
    ip[6..8].copy_from_slice(&frag_off_be.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&[198, 51, 100, 10]);
    ip[16..20].copy_from_slice(&[203, 0, 113, 42]);

    let l4_off = 14 + ip_hdr_len;
    frame[l4_off..l4_off + 2].copy_from_slice(&51_000u16.to_be_bytes());
    frame[l4_off + 2..l4_off + 4].copy_from_slice(&dst_port.to_be_bytes());
    if proto == IPPROTO_UDP {
        let udp_len = (8 + payload.len()) as u16;
        frame[l4_off + 4..l4_off + 6].copy_from_slice(&udp_len.to_be_bytes());
    }
    frame[l4_off + l4_hdr_len..].copy_from_slice(payload);
    frame
}

fn build_eth_ipv6_icmpv6_frame() -> [u8; 62] {
    let mut frame = [0u8; 62];
    frame[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
    frame[14] = 0x60;
    frame[18..20].copy_from_slice(&8u16.to_be_bytes());
    frame[20] = 58;
    frame[21] = 64;
    frame[54] = 128;
    frame
}

fn build_eth_arp_frame() -> [u8; 42] {
    let mut frame = [0u8; 42];
    frame[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&ETH_P_IP.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame
}

#[test]
fn umem_handoff_abi_layout_and_ring_wraparound_exact() {
    assert_eq!(size_of::<UmemRingHeader>(), 128);
    assert_eq!(align_of::<UmemRingHeader>(), 64);
    assert_eq!(size_of::<UmemHandoffDesc>(), 64);
    assert_eq!(align_of::<UmemHandoffDesc>(), 64);
    assert_eq!(size_of::<UmemDesc>(), 16);
    assert_eq!(UMEM_FLAG_VNET_HDR, 1 << 3);

    let ring = AlignedUmemSpscRing::with_capacity(4).expect("ring capacity 4");
    assert!(ring.is_empty());
    assert_eq!(ring.len(), 0);

    for seq in 0u32..10 {
        let desc = UmemHandoffDesc {
            frame_id: seq + 100,
            offset: 14,
            len: 128 + (seq as u16),
            flags: UMEM_FLAG_TUNNEL | UMEM_FLAG_VNET_HDR,
            flow_hash: 0x9E37_79B9u32.wrapping_mul(seq + 1),
            ts_ns: 1_000_000 + u64::from(seq),
            session_id: 0xABCD_0000 + u64::from(seq),
            proto_port: (17 << 16) | 443,
            route_slot: 0,
            action_tag: UMEM_HANDOFF_ACTION_TAKEOVER,
            ..Default::default()
        };

        assert!(desc.fits_frame(2048));
        assert!(ring.try_push(desc));
        let popped = ring.try_pop().expect("pop after push");
        assert_eq!(popped, desc);
        assert_eq!(popped.to_umem_desc().frame_id, desc.frame_id);
        assert_eq!(popped.to_umem_desc().flow_hash, desc.flow_hash);
    }

    for slot in 0..4u32 {
        let desc = UmemHandoffDesc {
            frame_id: slot,
            ..Default::default()
        };
        assert!(ring.try_push(desc));
    }
    assert!(!ring.try_push(UmemHandoffDesc::default()));
    assert_eq!(ring.len(), 4);
    for slot in 0..4u32 {
        assert_eq!(ring.try_pop().expect("drain").frame_id, slot);
    }
    assert!(ring.is_empty());
}

const DEMO_MAGIC: [u8; 8] = *b"DEMO0001";
const DEMO_SLOT_UDP: u32 = 0;
const DEMO_SLOT_WSS: u32 = 1;

const fn demo_umem_hook() -> MagicPrefixUmemHook {
    MagicPrefixUmemHook::new(
        "demo_tunnel_umem",
        UdpMagicFilterSpec::new(DEMO_MAGIC, DEFAULT_MIN_MAGIC_PAYLOAD_BYTES),
        [443, 51820],
        Some("/relay/ws"),
        DEMO_SLOT_UDP,
        DEMO_SLOT_WSS,
    )
}

#[test]
fn default_bypass_hook_is_neutral_and_preserves_kernel_safety() {
    let table: BypassDispatchTable<DefaultBypassHook> =
        BypassDispatchTable::new(default_bypass_hook());

    let demo_udp = PacketMeta::udp(443, b"DEMO0001\x01\x00hello");
    let demo_wss = PacketMeta::http(443, "/relay/ws?pop=iad", true);
    let ssh_pkt = PacketMeta::tcp(22, b"SSH-2.0-OpenSSH_9.9");
    let acme_pkt = PacketMeta::tcp(80, b"GET /.well-known/acme-challenge/tok HTTP/1.1\r\n");
    let icmp_pkt = PacketMeta::icmp();
    let arp_pkt = PacketMeta::arp();

    // Neutrality: default zero-proxy never claims app-specific UDP or WSS packets.
    assert_eq!(table.classify(&demo_udp), BypassAction::PassToProxy);
    assert_eq!(table.classify(&demo_wss), BypassAction::PassToProxy);
    assert_eq!(table.classify(&ssh_pkt), BypassAction::PassToKernel);
    assert_eq!(table.classify(&acme_pkt), BypassAction::PassToKernel);
    assert_eq!(table.classify(&icmp_pkt), BypassAction::PassToKernel);
    assert_eq!(table.classify(&arp_pkt), BypassAction::PassToKernel);

    // Monoid identity law: StaticBypassChain(PassThrough, H) == H == StaticBypassChain(H, PassThrough).
    let app = demo_umem_hook();
    let left_id = StaticBypassChain::new(PassThroughBypassHook, app);
    let right_id = StaticBypassChain::new(app, PassThroughBypassHook);
    assert_eq!(left_id.classify(&demo_udp), app.classify(&demo_udp));
    assert_eq!(right_id.classify(&demo_udp), app.classify(&demo_udp));
    assert_ne!(table.classify(&demo_udp), app.classify(&demo_udp));
}

#[test]
fn static_bypass_chain_routes_composed_magic_layer_and_rejects_counterfactual_mutations() {
    let table = BypassDispatchTable::new(StaticBypassChain::new(
        KernelSafetyBypassHook,
        demo_umem_hook(),
    ));
    let ring = AlignedUmemSpscRing::with_capacity(4).expect("ring capacity 4");

    let mut demo_payload = Vec::with_capacity(24);
    demo_payload.extend_from_slice(&DEMO_MAGIC);
    demo_payload.extend_from_slice(&[0x01, 0x00, 0x2A, 0x00]);
    demo_payload.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());

    let tunnel_udp_443 = PacketMeta::udp(443, &demo_payload)
        .with_umem_frame(7, 42, demo_payload.len() as u16, 0xDEAD_BEEF, 9001, 42_000);
    let tunnel_udp_51820 = PacketMeta::udp(51820, &demo_payload)
        .with_umem_frame(8, 42, demo_payload.len() as u16, 0xCAFE_BABE, 9002, 43_000);
    let wss_relay = PacketMeta::http(443, "/relay/ws?pop=iad", true)
        .with_umem_frame(9, 0, 0, 0x55AA_55AA, 9003, 44_000);

    let ssh_tcp_22 = PacketMeta::tcp(22, b"SSH-2.0-OpenSSH_9.9");
    let acme_tcp_80 = PacketMeta::tcp(80, b"GET /.well-known/acme-challenge/tok HTTP/1.1\r\n");
    let https_tcp_443 = PacketMeta::http(443, "/index.html", false);
    let icmp_pkt = PacketMeta::icmp();
    let icmpv6_pkt = PacketMeta::icmpv6();
    let arp_pkt = PacketMeta::arp();

    let act_udp_443 = table.dispatch_to_ring(&tunnel_udp_443, &ring);
    let act_udp_51820 = table.dispatch_to_ring(&tunnel_udp_51820, &ring);
    let act_wss = table.dispatch_to_ring(&wss_relay, &ring);
    let act_ssh = table.classify(&ssh_tcp_22);
    let act_acme = table.classify(&acme_tcp_80);
    let act_https = table.classify(&https_tcp_443);
    let act_icmp = table.classify(&icmp_pkt);
    let act_icmpv6 = table.classify(&icmpv6_pkt);
    let act_arp = table.classify(&arp_pkt);

    assert_eq!(act_udp_443, BypassAction::TakeOverUmem(DEMO_SLOT_UDP));
    assert_eq!(act_udp_51820, BypassAction::TakeOverUmem(DEMO_SLOT_UDP));
    assert_eq!(act_wss, BypassAction::TakeOverUmem(DEMO_SLOT_WSS));
    assert_eq!(act_ssh, BypassAction::PassToKernel);
    assert_eq!(act_acme, BypassAction::PassToKernel);
    assert_eq!(act_icmp, BypassAction::PassToKernel);
    assert_eq!(act_icmpv6, BypassAction::PassToKernel);
    assert_eq!(act_arp, BypassAction::PassToKernel);
    assert_eq!(act_https, BypassAction::PassToProxy);

    assert_eq!(act_udp_443.action_tag(), UMEM_HANDOFF_ACTION_TAKEOVER);
    assert_eq!(act_https.action_tag(), UMEM_HANDOFF_ACTION_PROXY);
    assert_eq!(act_ssh.action_tag(), UMEM_HANDOFF_ACTION_KERNEL);

    // Counterfactual knockouts: mutating magic, UDP port, L4 protocol, or WS flag MUST flip routing.
    let mut bad_magic = demo_payload.clone();
    bad_magic[7] = b'2';
    let mut_magic = table.classify(&PacketMeta::udp(443, &bad_magic));
    let mut_port = table.classify(&PacketMeta::udp(444, &demo_payload));
    let mut_proto = table.classify(&PacketMeta::tcp(443, &demo_payload));
    let mut_ws_flag = table.classify(&PacketMeta::http(443, "/relay/ws?pop=iad", false));
    let mut_ws_path = table.classify(&PacketMeta::http(443, "/relay/other", true));

    assert_ne!(act_udp_443, act_ssh);
    assert_ne!(act_udp_443, act_acme);
    assert_ne!(act_udp_443, act_https);
    assert_ne!(act_udp_443, mut_magic);
    assert_ne!(act_udp_443, mut_port);
    assert_ne!(act_udp_443, mut_proto);
    assert_ne!(act_wss, mut_ws_flag);
    assert_ne!(act_wss, mut_ws_path);
    assert_eq!(mut_magic, BypassAction::PassToProxy);
    assert_eq!(mut_port, BypassAction::PassToProxy);
    assert_eq!(mut_proto, BypassAction::PassToProxy);
    assert_eq!(mut_ws_flag, BypassAction::PassToProxy);
    assert_eq!(mut_ws_path, BypassAction::PassToProxy);

    // Inspect exact 64B UmemHandoffDesc pushed into AlignedUmemSpscRing.
    let d0 = ring.try_pop().expect("udp 443 desc");
    assert_eq!(d0.frame_id, 7);
    assert_eq!(d0.offset, 42);
    assert_eq!(d0.len, demo_payload.len() as u16);
    assert_eq!(d0.flags, UMEM_FLAG_TUNNEL);
    assert_eq!(d0.flow_hash, 0xDEAD_BEEF);
    assert_eq!(d0.session_id, 9001);
    assert_eq!(d0.ts_ns, 42_000);
    assert_eq!(d0.proto_port, (17 << 16) | 443);
    assert_eq!(d0.route_slot, DEMO_SLOT_UDP as u16);
    assert_eq!(d0.action_tag, UMEM_HANDOFF_ACTION_TAKEOVER);

    let d1 = ring.try_pop().expect("udp 51820 desc");
    assert_eq!(d1.frame_id, 8);
    assert_eq!(d1.proto_port, (17 << 16) | 51820);

    let d2 = ring.try_pop().expect("wss desc");
    assert_eq!(d2.frame_id, 9);
    assert_eq!(d2.flags, UMEM_FLAG_TUNNEL | UMEM_FLAG_PROXY_HANDOFF);
    assert_eq!(d2.route_slot, DEMO_SLOT_WSS as u16);

    // Fill ring of capacity 4 and verify overflow increments ring_dropped without panic.
    for idx in 0..5u32 {
        let meta = PacketMeta::udp(443, &demo_payload).with_umem_frame(idx, 0, 20, idx, 1, 1);
        assert_eq!(
            table.dispatch_to_ring(&meta, &ring),
            BypassAction::TakeOverUmem(DEMO_SLOT_UDP)
        );
    }
    let snap = table.snapshot();
    assert_eq!(snap.ring_enqueued, 7);
    assert_eq!(snap.ring_dropped, 1);

    // Custom compile-time StaticBypassChain composition still respects KernelSafetyBypassHook first.
    #[derive(Clone, Copy)]
    struct TestUdpOverride;
    impl StackBypassHook for TestUdpOverride {
        fn hook_name(&self) -> &'static str {
            "test_udp_override"
        }
        fn classify(&self, meta: &PacketMeta<'_>) -> BypassAction {
            if matches!(meta.proto, PacketProto::Tcp) && meta.dst_port == 22 {
                return BypassAction::TakeOverUmem(99);
            }
            if matches!(meta.proto, PacketProto::Udp) && meta.dst_port == 44300 {
                return BypassAction::TakeOverUmem(5);
            }
            BypassAction::PassToProxy
        }
    }
    let guarded = StaticBypassChain(
        KernelSafetyBypassHook,
        StaticBypassChain(TestUdpOverride, demo_umem_hook()),
    );
    assert_eq!(guarded.classify(&ssh_tcp_22), BypassAction::PassToKernel);
    assert_eq!(
        guarded.classify(&PacketMeta::udp(44300, b"any")),
        BypassAction::TakeOverUmem(5)
    );

    // Disjoint layers commute (matching Agda thm-disjoint-layers-commute);
    // overlapping layers do not commute (matching Agda knockout-overlapping-non-commutative).
    let ab = StaticBypassChain::new(TestUdpOverride, demo_umem_hook());
    let ba = StaticBypassChain::new(demo_umem_hook(), TestUdpOverride);
    let p_demo = PacketMeta::udp(443, &demo_payload);
    let p_other = PacketMeta::udp(44300, b"any");
    assert_eq!(ab.classify(&p_demo), ba.classify(&p_demo));
    assert_eq!(ab.classify(&p_other), ba.classify(&p_other));

    let alt_same_port = MagicPrefixUmemHook::new(
        "overlap_demo",
        UdpMagicFilterSpec::new(DEMO_MAGIC, DEFAULT_MIN_MAGIC_PAYLOAD_BYTES),
        [443, 51820],
        None,
        77,
        78,
    );
    let ov_ab = StaticBypassChain::new(demo_umem_hook(), alt_same_port);
    let ov_ba = StaticBypassChain::new(alt_same_port, demo_umem_hook());
    assert_ne!(ov_ab.classify(&p_demo), ov_ba.classify(&p_demo));
}

#[test]
fn ebpf_xdp_program_preserves_ssh_and_control_plane_and_drops_spoofed_udp() {
    let spec = UdpMagicFilterSpec::new(DEMO_MAGIC, DEFAULT_MIN_MAGIC_PAYLOAD_BYTES);
    let prog = build_udp_magic_xdp_prog([443, 51820], spec);
    verify_ebpf_bounds(&prog).expect("xdp bounds verify");
    xdp_prog_preserves_control_plane(&prog).expect("control plane preserved");

    let ssh_frame = build_eth_ipv4_l4_frame(5, 0, IPPROTO_TCP, 22, b"SSH-2.0-OpenSSH");
    let ssh_opt_frame = build_eth_ipv4_l4_frame(6, 0, IPPROTO_TCP, 22, b"SSH-2.0-OpenSSH");
    let ssh_frag_mf = build_eth_ipv4_l4_frame(5, IPV4_MF_FLAG, IPPROTO_TCP, 22, b"SSH");
    let acme_frame = build_eth_ipv4_l4_frame(5, 0, IPPROTO_TCP, 80, b"GET /.well-known/acme-challenge/");
    let https_frame = build_eth_ipv4_l4_frame(5, 0, IPPROTO_TCP, 443, b"\x16\x03\x01");
    let icmp_frame = build_eth_ipv4_l4_frame(5, 0, IPPROTO_ICMP, 0, b"echo");
    let icmpv6_frame = build_eth_ipv6_icmpv6_frame();
    let arp_frame = build_eth_arp_frame();

    assert_eq!(eval_xdp_prog_frame(&prog, &ssh_frame), Ok(XDP_PASS));
    assert_eq!(eval_xdp_prog_frame(&prog, &ssh_opt_frame), Ok(XDP_PASS));
    assert_eq!(eval_xdp_prog_frame(&prog, &ssh_frag_mf), Ok(XDP_PASS));
    assert_eq!(eval_xdp_prog_frame(&prog, &acme_frame), Ok(XDP_PASS));
    assert_eq!(eval_xdp_prog_frame(&prog, &https_frame), Ok(XDP_PASS));
    assert_eq!(eval_xdp_prog_frame(&prog, &icmp_frame), Ok(XDP_PASS));
    assert_eq!(eval_xdp_prog_frame(&prog, &icmpv6_frame), Ok(XDP_PASS));
    assert_eq!(eval_xdp_prog_frame(&prog, &arp_frame), Ok(XDP_PASS));

    let mut valid_demo_payload = Vec::from(DEMO_MAGIC);
    valid_demo_payload.extend_from_slice(&[0x01, 0x00, 0x10, 0x00]);
    let demo_udp_443 = build_eth_ipv4_l4_frame(5, 0, IPPROTO_UDP, 443, &valid_demo_payload);
    let demo_udp_51820 = build_eth_ipv4_l4_frame(6, 0, IPPROTO_UDP, 51820, &valid_demo_payload);
    let dns_udp_other_port = build_eth_ipv4_l4_frame(5, 0, IPPROTO_UDP, 53, b"DNS_QUERY_1234");
    let spoof_udp_443 = build_eth_ipv4_l4_frame(5, 0, IPPROTO_UDP, 443, b"NOT_DEMO_JUNK!!");
    let spoof_udp_51820 = build_eth_ipv4_l4_frame(5, 0, IPPROTO_UDP, 51820, b"DEMO0002_BAD");
    let trunc_udp_443 = build_eth_ipv4_l4_frame(5, 0, IPPROTO_UDP, 443, b"DEMO00");

    let res_demo_443 = eval_xdp_prog_frame(&prog, &demo_udp_443);
    let res_demo_51820 = eval_xdp_prog_frame(&prog, &demo_udp_51820);
    let res_dns_53 = eval_xdp_prog_frame(&prog, &dns_udp_other_port);
    let res_spoof_443 = eval_xdp_prog_frame(&prog, &spoof_udp_443);
    let res_spoof_51820 = eval_xdp_prog_frame(&prog, &spoof_udp_51820);
    let res_trunc_443 = eval_xdp_prog_frame(&prog, &trunc_udp_443);

    assert_eq!(res_demo_443, Ok(XDP_PASS));
    assert_eq!(res_demo_51820, Ok(XDP_PASS));
    assert_eq!(res_dns_53, Ok(XDP_PASS));
    assert_eq!(res_spoof_443, Ok(XDP_DROP));
    assert_eq!(res_spoof_51820, Ok(XDP_DROP));
    assert_eq!(res_trunc_443, Ok(XDP_DROP));

    // Counterfactual knockouts: SSH & valid magic MUST diverge from spoofed/truncated UDP.
    assert_ne!(eval_xdp_prog_frame(&prog, &ssh_frame), res_spoof_443);
    assert_ne!(res_demo_443, res_spoof_443);
    assert_ne!(res_demo_51820, res_spoof_51820);
    assert_ne!(res_demo_443, res_trunc_443);
}
