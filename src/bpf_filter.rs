//! Pure-Rust zero-dependency eBPF/XDP + SO_ATTACH_FILTER UDP magic filter & syscall loader.
//!
//! Two complementary kernel filtering layers are provided, parameterized by any
//! caller-supplied 8-byte wire magic ([`UdpMagicFilterSpec`]) or session steering
//! layout ([`UdpSessionSteerSpec`]):
//! 1. Classic cBPF (`SO_ATTACH_FILTER`) via [`build_udp_magic_cbpf_filter`] and
//!    [`attach_udp_magic_socket_filter`]: JIT-compiled by `CONFIG_BPF_JIT=y`, works for
//!    unprivileged daemons (even with `kernel.unprivileged_bpf_disabled=2`), and drops
//!    non-matching UDP traffic inside the kernel before `recv_from()`.
//! 2. Native 64-bit eBPF (`BPF_PROG_TYPE_XDP`) via [`build_udp_magic_xdp_prog`],
//!    [`verify_ebpf_bounds`], and [`bpf_prog_load_xdp`]: verifier-checked XDP
//!    bytecode for `CAP_BPF` / root attachment on NIC drivers (`virtio_net`).

use std::io;
use std::net::UdpSocket;

use crate::acme::Sha256;
use crate::xdp::bpf_emit::{execute_bpf_program, verify_bpf_program};
use crate::xdp::{
    ETH_HDR_BYTES, ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP,
    IPV4_FRAG_OFF_MASK, IPV4_MF_FLAG, IPV4_MIN_HDR_BYTES, UDP_HDR_BYTES, XDP_DROP, XDP_PASS,
};

/// Default minimum accepted UDP payload length in bytes for magic prefix filtering (`10 B`).
pub const DEFAULT_MIN_MAGIC_PAYLOAD_BYTES: usize = 10;

/// Protocol-agnostic 8-byte UDP payload prefix filter descriptor.
///
/// External protocol crates (e.g. tunnels, QUIC gateways, or custom L3 engines)
/// construct a [`UdpMagicFilterSpec`] to synthesize matching kernel cBPF and XDP
/// bytecode without hardcoding protocol constants inside `zero-proxy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpMagicFilterSpec {
    /// Required 8-byte payload prefix at offset `0..8`.
    pub magic: [u8; 8],
    /// Minimum accepted UDP payload length in bytes (clamped below at `8`).
    pub min_payload_bytes: usize,
}

impl UdpMagicFilterSpec {
    /// Constructs a [`UdpMagicFilterSpec`] from an 8-byte wire magic and minimum payload size.
    pub const fn new(magic: [u8; 8], min_payload_bytes: usize) -> Self {
        let min_len = if min_payload_bytes < 8 {
            8
        } else {
            min_payload_bytes
        };
        Self {
            magic,
            min_payload_bytes: min_len,
        }
    }

    /// Big-endian upper 32-bit word of `magic[0..4]`.
    #[inline(always)]
    pub const fn magic_hi_be(self) -> u32 {
        u32::from_be_bytes([self.magic[0], self.magic[1], self.magic[2], self.magic[3]])
    }

    /// Big-endian lower 32-bit word of `magic[4..8]`.
    #[inline(always)]
    pub const fn magic_lo_be(self) -> u32 {
        u32::from_be_bytes([self.magic[4], self.magic[5], self.magic[6], self.magic[7]])
    }

    /// Returns `true` when `payload` satisfies both `min_payload_bytes` and `magic`.
    #[inline(always)]
    pub fn matches_payload(self, payload: &[u8]) -> bool {
        payload.len() >= self.min_payload_bytes
            && payload.len() >= 8
            && payload[0] == self.magic[0]
            && payload[1] == self.magic[1]
            && payload[2] == self.magic[2]
            && payload[3] == self.magic[3]
            && payload[4] == self.magic[4]
            && payload[5] == self.magic[5]
            && payload[6] == self.magic[6]
            && payload[7] == self.magic[7]
    }
}

/// Protocol-agnostic `SO_REUSEPORT` core-steering layout descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpSessionSteerSpec {
    /// Required 8-byte payload magic at offset `0..8`.
    pub magic: [u8; 8],
    /// Byte offset of the 1-byte message type tag.
    pub msg_type_offset: usize,
    /// Two message type tags eligible for session-id core steering.
    pub steered_msg_types: [u8; 2],
    /// Byte offset of the LE64 `session_id` field (at least `8` bytes readable).
    pub session_id_offset: usize,
}

impl UdpSessionSteerSpec {
    /// Constructs a [`UdpSessionSteerSpec`].
    pub const fn new(
        magic: [u8; 8],
        msg_type_offset: usize,
        steered_msg_types: [u8; 2],
        session_id_offset: usize,
    ) -> Self {
        Self {
            magic,
            msg_type_offset,
            steered_msg_types,
            session_id_offset,
        }
    }

    /// Big-endian upper 32-bit word of `magic[0..4]`.
    #[inline(always)]
    pub const fn magic_hi_be(self) -> u32 {
        u32::from_be_bytes([self.magic[0], self.magic[1], self.magic[2], self.magic[3]])
    }

    /// Big-endian lower 32-bit word of `magic[4..8]`.
    #[inline(always)]
    pub const fn magic_lo_be(self) -> u32 {
        u32::from_be_bytes([self.magic[4], self.magic[5], self.magic[6], self.magic[7]])
    }
}

/// Classic cBPF accept verdict (capture/accept full packet up to 65535 bytes).
pub const CBPF_ACCEPT_LEN: u32 = 65_535;

/// Classic cBPF drop verdict.
pub const CBPF_DROP: u32 = 0;

// --- Classic cBPF (Linux <linux/filter.h>) constants ---

const CBPF_LD: u16 = 0x00;
const CBPF_ALU: u16 = 0x04;
const CBPF_JMP: u16 = 0x05;
const CBPF_RET: u16 = 0x06;

const CBPF_W: u16 = 0x00;
const CBPF_H: u16 = 0x08;
const CBPF_B: u16 = 0x10;

const CBPF_IMM: u16 = 0x00;
const CBPF_ABS: u16 = 0x20;
const CBPF_LEN: u16 = 0x80;

const CBPF_JA: u16 = 0x00;
const CBPF_JEQ: u16 = 0x10;
const CBPF_JGT: u16 = 0x20;
const CBPF_JGE: u16 = 0x30;
const CBPF_JSET: u16 = 0x40;

const CBPF_ADD: u16 = 0x00;
const CBPF_SUB: u16 = 0x10;
const CBPF_OR: u16 = 0x40;
const CBPF_AND: u16 = 0x50;
const CBPF_LSH: u16 = 0x60;
const CBPF_RSH: u16 = 0x70;
const CBPF_XOR: u16 = 0xA0;

const CBPF_K: u16 = 0x00;
const CBPF_A: u16 = 0x10;

// --- Native 64-bit eBPF (RFC 9669 / Linux <linux/bpf.h>) constants ---

const EBPF_LDX: u8 = 0x01;
const EBPF_ALU: u8 = 0x04;
const EBPF_JMP: u8 = 0x05;
const EBPF_ALU64: u8 = 0x07;

const EBPF_W: u8 = 0x00;
const EBPF_H: u8 = 0x08;
const EBPF_B: u8 = 0x10;
const EBPF_MEM: u8 = 0x60;

const EBPF_K: u8 = 0x00;
const EBPF_X: u8 = 0x08;
const EBPF_TO_BE: u8 = 0x08;

const EBPF_ADD: u8 = 0x00;
const EBPF_AND: u8 = 0x50;
const EBPF_LSH: u8 = 0x60;
const EBPF_RSH: u8 = 0x70;
const EBPF_MOD: u8 = 0x90;
const EBPF_MOV: u8 = 0xB0;
const EBPF_END: u8 = 0xD0;

const EBPF_JEQ: u8 = 0x10;
const EBPF_JGT: u8 = 0x20;
const EBPF_JNE: u8 = 0x50;
const EBPF_EXIT: u8 = 0x90;
const EBPF_JLT: u8 = 0xA0;

const OP_EBPF_EXIT: u8 = EBPF_JMP | EBPF_EXIT;
const OP_EBPF_END_BE: u8 = EBPF_ALU | EBPF_END | EBPF_TO_BE;

const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R6: u8 = 6;
const R7: u8 = 7;

/// Classic Linux cBPF socket filter instruction (`struct sock_filter`, 8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    /// Opcode (`code`).
    pub code: u16,
    /// Relative jump offset when condition is true (`jt`).
    pub jt: u8,
    /// Relative jump offset when condition is false (`jf`).
    pub jf: u8,
    /// Generic immediate / offset operand (`k`).
    pub k: u32,
}

impl SockFilter {
    /// Constructs a classic cBPF `SockFilter` instruction.
    #[inline]
    pub const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Self {
        Self { code, jt, jf, k }
    }
}

/// Native Linux 64-bit eBPF instruction (`struct bpf_insn`, 8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInsn {
    /// Opcode (`code`).
    pub code: u8,
    /// Packed destination/source register nibble (`(src << 4) | dst` on LE Linux).
    pub regs: u8,
    /// Signed relative jump or memory offset (`off`).
    pub off: i16,
    /// Signed 32-bit immediate (`imm`).
    pub imm: i32,
}

impl BpfInsn {
    /// Constructs a native eBPF instruction from opcode, `dst`, `src`, `off`, and `imm`.
    #[inline]
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        let regs = ((src & 0x0F) << 4) | (dst & 0x0F);
        Self {
            code,
            regs,
            off,
            imm,
        }
    }

    /// Returns the destination register index (`0..16`).
    #[inline]
    pub const fn dst_reg(self) -> u8 {
        self.regs & 0x0F
    }

    /// Returns the source register index (`0..16`).
    #[inline]
    pub const fn src_reg(self) -> u8 {
        (self.regs >> 4) & 0x0F
    }

    /// Encodes the instruction into canonical little-endian 8-byte wire format.
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; 8] {
        let off_b = self.off.to_le_bytes();
        let imm_b = self.imm.to_le_bytes();
        [
            self.code, self.regs, off_b[0], off_b[1], imm_b[0], imm_b[1], imm_b[2], imm_b[3],
        ]
    }
}

/// Builds a classic Linux cBPF socket filter (`SO_ATTACH_FILTER`) that accepts
/// UDP datagrams matching `spec.min_payload_bytes` and `spec.magic`.
///
/// On Linux `SOCK_DGRAM` UDP sockets, `sk_filter` positions `skb->data` at the
/// 8-byte UDP header, so `skb->len == 8 + payload.len()`, `skb[8..12]` is
/// `spec.magic[0..4]`, and `skb[12..16]` is `spec.magic[4..8]`.
pub fn build_udp_magic_cbpf_filter(spec: UdpMagicFilterSpec) -> Vec<SockFilter> {
    let min_payload = if spec.min_payload_bytes < 8 {
        8
    } else {
        spec.min_payload_bytes
    };
    let min_skb_len = (UDP_HDR_BYTES + min_payload) as u32;
    let udp_off_hi = UDP_HDR_BYTES as u32;
    let udp_off_lo = (UDP_HDR_BYTES + 4) as u32;
    vec![
        // [0] A = skb->len
        SockFilter::new(CBPF_LD | CBPF_W | CBPF_LEN, 0, 0, 0),
        // [1] if A >= min_skb_len continue to [2], else jump to [6] (drop)
        SockFilter::new(CBPF_JMP | CBPF_JGE | CBPF_K, 0, 4, min_skb_len),
        // [2] A = be32(skb[8..12]) == payload[0..4]
        SockFilter::new(CBPF_LD | CBPF_W | CBPF_ABS, 0, 0, udp_off_hi),
        // [3] if A == magic_hi_be continue to [4], else jump to [6] (drop)
        SockFilter::new(CBPF_JMP | CBPF_JEQ | CBPF_K, 0, 2, spec.magic_hi_be()),
        // [4] A = be32(skb[12..16]) == payload[4..8]
        SockFilter::new(CBPF_LD | CBPF_W | CBPF_ABS, 0, 0, udp_off_lo),
        // [5] if A == magic_lo_be jump to [7] (accept), else fall through to [6] (drop)
        SockFilter::new(CBPF_JMP | CBPF_JEQ | CBPF_K, 1, 0, spec.magic_lo_be()),
        // [6] return 0 (drop in kernel)
        SockFilter::new(CBPF_RET | CBPF_K, 0, 0, CBPF_DROP),
        // [7] return 65535 (accept)
        SockFilter::new(CBPF_RET | CBPF_K, 0, 0, CBPF_ACCEPT_LEN),
    ]
}

/// Evaluates a classic cBPF socket filter against a raw UDP payload slice
/// (modeling Linux `SOCK_DGRAM` `sk_filter` where `skb[0..8]` is the UDP header).
pub fn eval_cbpf_udp_payload(prog: &[SockFilter], udp_payload: &[u8]) -> u32 {
    const MAX_CBPF_STEPS: usize = 4096;
    let skb_len = match UDP_HDR_BYTES.checked_add(udp_payload.len()) {
        Some(n) => match u32::try_from(n) {
            Ok(v) => v,
            Err(_) => return CBPF_DROP,
        },
        None => return CBPF_DROP,
    };

    let read_skb_byte = |idx: usize| -> Option<u8> {
        if idx < UDP_HDR_BYTES {
            Some(0)
        } else {
            let payload_idx = idx.checked_sub(UDP_HDR_BYTES)?;
            udp_payload.get(payload_idx).copied()
        }
    };

    let mut acc: u32 = 0;
    let mut pc: usize = 0;
    let mut steps: usize = 0;

    while pc < prog.len() && steps < MAX_CBPF_STEPS {
        steps = steps.saturating_add(1);
        let insn = prog[pc];
        let cls = insn.code & 0x07;
        match cls {
            CBPF_LD => {
                let mode = insn.code & 0xE0;
                let size = insn.code & 0x18;
                match (mode, size) {
                    (CBPF_LEN, CBPF_W) => acc = skb_len,
                    (CBPF_IMM, _) => acc = insn.k,
                    (CBPF_ABS, CBPF_B) => {
                        let Some(b0) = read_skb_byte(insn.k as usize) else {
                            return CBPF_DROP;
                        };
                        acc = u32::from(b0);
                    }
                    (CBPF_ABS, CBPF_H) => {
                        let off = insn.k as usize;
                        let Some(off1) = off.checked_add(1) else {
                            return CBPF_DROP;
                        };
                        let (Some(b0), Some(b1)) = (read_skb_byte(off), read_skb_byte(off1)) else {
                            return CBPF_DROP;
                        };
                        acc = u32::from(u16::from_be_bytes([b0, b1]));
                    }
                    (CBPF_ABS, CBPF_W) => {
                        let off = insn.k as usize;
                        let (Some(off1), Some(off2), Some(off3)) =
                            (off.checked_add(1), off.checked_add(2), off.checked_add(3))
                        else {
                            return CBPF_DROP;
                        };
                        let (Some(b0), Some(b1), Some(b2), Some(b3)) = (
                            read_skb_byte(off),
                            read_skb_byte(off1),
                            read_skb_byte(off2),
                            read_skb_byte(off3),
                        ) else {
                            return CBPF_DROP;
                        };
                        acc = u32::from_be_bytes([b0, b1, b2, b3]);
                    }
                    _ => return CBPF_DROP,
                }
                pc = pc.saturating_add(1);
            }
            CBPF_ALU => {
                if (insn.code & 0x08) != CBPF_K {
                    return CBPF_DROP;
                }
                acc = match insn.code & 0xF0 {
                    CBPF_ADD => acc.wrapping_add(insn.k),
                    CBPF_SUB => acc.wrapping_sub(insn.k),
                    CBPF_OR => acc | insn.k,
                    CBPF_AND => acc & insn.k,
                    CBPF_LSH => acc.wrapping_shl(insn.k & 31),
                    CBPF_RSH => acc.wrapping_shr(insn.k & 31),
                    CBPF_XOR => acc ^ insn.k,
                    _ => return CBPF_DROP,
                };
                pc = pc.saturating_add(1);
            }
            CBPF_JMP => {
                let op = insn.code & 0xF0;
                if op == CBPF_JA {
                    pc = pc.saturating_add(1).saturating_add(insn.k as usize);
                    continue;
                }
                if (insn.code & 0x08) != CBPF_K {
                    return CBPF_DROP;
                }
                let cond = match op {
                    CBPF_JEQ => acc == insn.k,
                    CBPF_JGT => acc > insn.k,
                    CBPF_JGE => acc >= insn.k,
                    CBPF_JSET => (acc & insn.k) != 0,
                    _ => return CBPF_DROP,
                };
                let delta = if cond { insn.jt } else { insn.jf } as usize;
                pc = pc.saturating_add(1).saturating_add(delta);
            }
            CBPF_RET => {
                return match insn.code & 0x18 {
                    CBPF_K => insn.k,
                    CBPF_A => acc,
                    _ => CBPF_DROP,
                };
            }
            _ => return CBPF_DROP,
        }
    }

    CBPF_DROP
}

/// Attaches a classic cBPF magic filter (`SO_ATTACH_FILTER`) to `sock`.
///
/// Works for unprivileged processes (even with `kernel.unprivileged_bpf_disabled = 2`)
/// and drops non-matching UDP payloads inside the Linux kernel BPF JIT before `recv_from()`.
pub fn attach_udp_magic_socket_filter(
    sock: &UdpSocket,
    spec: UdpMagicFilterSpec,
) -> io::Result<()> {
    os_impl::attach_udp_magic_socket_filter_impl(sock, spec)
}

struct XdpAsm {
    insns: Vec<BpfInsn>,
}

impl XdpAsm {
    fn new() -> Self {
        Self {
            insns: Vec::with_capacity(64),
        }
    }

    fn emit(&mut self, code: u8, dst: u8, src: u8, off: i16, imm: i32) {
        self.insns.push(BpfInsn::new(code, dst, src, off, imm));
    }

    fn mov64_reg(&mut self, dst: u8, src: u8) {
        self.emit(EBPF_ALU64 | EBPF_MOV | EBPF_X, dst, src, 0, 0);
    }

    fn mov64_imm(&mut self, dst: u8, imm: i32) {
        self.emit(EBPF_ALU64 | EBPF_MOV | EBPF_K, dst, 0, 0, imm);
    }

    fn alu64_reg(&mut self, alu: u8, dst: u8, src: u8) {
        self.emit(EBPF_ALU64 | alu | EBPF_X, dst, src, 0, 0);
    }

    fn alu64_imm(&mut self, alu: u8, dst: u8, imm: i32) {
        self.emit(EBPF_ALU64 | alu | EBPF_K, dst, 0, 0, imm);
    }

    fn alu32_imm(&mut self, alu: u8, dst: u8, imm: i32) {
        self.emit(EBPF_ALU | alu | EBPF_K, dst, 0, 0, imm);
    }

    fn bswap(&mut self, dst: u8, bits: i32) {
        self.emit(OP_EBPF_END_BE, dst, 0, 0, bits);
    }

    fn ldx(&mut self, size: u8, dst: u8, src: u8, off: i16) {
        self.emit(EBPF_LDX | EBPF_MEM | size, dst, src, off, 0);
    }

    fn jmp_reg(&mut self, cond: u8, dst: u8, src: u8) -> usize {
        let idx = self.insns.len();
        self.emit(EBPF_JMP | cond | EBPF_X, dst, src, 0, 0);
        idx
    }

    fn jmp_imm(&mut self, cond: u8, dst: u8, imm: i32) -> usize {
        let idx = self.insns.len();
        self.emit(EBPF_JMP | cond | EBPF_K, dst, 0, 0, imm);
        idx
    }

    fn exit(&mut self) {
        self.emit(OP_EBPF_EXIT, 0, 0, 0, 0);
    }

    fn bounds_check(&mut self, ptr_reg: u8, bytes: usize, fail_jumps: &mut Vec<usize>) {
        self.mov64_reg(R2, ptr_reg);
        self.alu64_imm(EBPF_ADD, R2, bytes as i32);
        fail_jumps.push(self.jmp_reg(EBPF_JGT, R2, R7));
    }

    fn patch_to_here(&mut self, idx: usize) {
        let target = self.insns.len();
        let rel = target.saturating_sub(idx + 1);
        self.insns[idx].off = i16::try_from(rel).unwrap_or(i16::MAX);
    }

    fn patch_all(&mut self, indices: &[usize]) {
        for &idx in indices {
            self.patch_to_here(idx);
        }
    }
}

/// Builds a verifier-clean 64-bit Linux eBPF `BPF_PROG_TYPE_XDP` program that
/// inspects Ethernet + IPv4 (`0x0800`) + unfragmented UDP (`17`) targeting
/// `filtered_ports`, verifies `spec.magic` (and minimum length), returns
/// `XDP_PASS` (`2`) for valid matching frames or traffic on other ports, and
/// returns `XDP_DROP` (`1`) for spoofed/truncated/junk UDP on `filtered_ports`.
pub fn build_udp_magic_xdp_prog(
    filtered_ports: [u16; 2],
    spec: UdpMagicFilterSpec,
) -> Vec<BpfInsn> {
    let mut asm = XdpAsm::new();
    let mut pass_jumps = Vec::with_capacity(12);
    let mut drop_jumps = Vec::with_capacity(4);
    let min_payload = if spec.min_payload_bytes < 8 {
        8
    } else {
        spec.min_payload_bytes
    };

    // R6 = ctx->data, R7 = ctx->data_end
    asm.ldx(EBPF_W, R6, R1, 0);
    asm.ldx(EBPF_W, R7, R1, 4);

    // Ethernet II header bounds check (14 B)
    asm.bounds_check(R6, ETH_HDR_BYTES, &mut pass_jumps);
    asm.ldx(EBPF_H, R3, R6, 12);
    asm.bswap(R3, 16);
    pass_jumps.push(asm.jmp_imm(EBPF_JNE, R3, i32::from(ETH_P_IP)));

    // Advance R6 to IPv4 header and verify 20 B minimum header
    asm.alu64_imm(EBPF_ADD, R6, ETH_HDR_BYTES as i32);
    asm.bounds_check(R6, IPV4_MIN_HDR_BYTES, &mut pass_jumps);

    // IPv4 version == 4, IHL >= 5, proto == UDP (17), fragment offset == 0
    asm.ldx(EBPF_B, R1, R6, 0);
    asm.mov64_reg(R2, R1);
    asm.alu64_imm(EBPF_RSH, R2, 4);
    pass_jumps.push(asm.jmp_imm(EBPF_JNE, R2, 4));

    asm.alu64_imm(EBPF_AND, R1, 0x0F);
    pass_jumps.push(asm.jmp_imm(EBPF_JLT, R1, 5));

    asm.ldx(EBPF_B, R2, R6, 9);
    pass_jumps.push(asm.jmp_imm(EBPF_JNE, R2, i32::from(IPPROTO_UDP)));

    asm.ldx(EBPF_H, R2, R6, 6);
    asm.bswap(R2, 16);
    asm.alu64_imm(
        EBPF_AND,
        R2,
        i32::from(IPV4_MF_FLAG | IPV4_FRAG_OFF_MASK),
    );
    pass_jumps.push(asm.jmp_imm(EBPF_JNE, R2, 0));

    // Advance R6 by IHL * 4 (20..=60) and verify 8 B UDP header
    asm.alu64_imm(EBPF_LSH, R1, 2);
    asm.alu64_reg(EBPF_ADD, R6, R1);
    asm.bounds_check(R6, UDP_HDR_BYTES, &mut pass_jumps);

    // Check UDP destination port against filtered_ports[0] or filtered_ports[1]
    asm.ldx(EBPF_H, R3, R6, 2);
    asm.bswap(R3, 16);
    let j_port0 = asm.jmp_imm(EBPF_JEQ, R3, i32::from(filtered_ports[0]));
    pass_jumps.push(asm.jmp_imm(EBPF_JNE, R3, i32::from(filtered_ports[1])));
    asm.patch_to_here(j_port0);

    // Traffic on a filtered port must carry at least UDP(8) + min_payload
    asm.bounds_check(R6, UDP_HDR_BYTES + min_payload, &mut drop_jumps);

    // Check payload[0..4] == spec.magic[0..4]
    asm.ldx(EBPF_W, R1, R6, UDP_HDR_BYTES as i16);
    asm.bswap(R1, 32);
    drop_jumps.push(asm.jmp_imm(EBPF_JNE, R1, spec.magic_hi_be() as i32));

    // Check payload[4..8] == spec.magic[4..8]
    asm.ldx(EBPF_W, R1, R6, (UDP_HDR_BYTES + 4) as i16);
    asm.bswap(R1, 32);
    drop_jumps.push(asm.jmp_imm(EBPF_JNE, R1, spec.magic_lo_be() as i32));

    // Pass block (valid matching frame or non-filtered traffic)
    asm.patch_all(&pass_jumps);
    asm.mov64_imm(R0, XDP_PASS as i32);
    asm.exit();

    // Drop block (truncated/spoofed/junk UDP on filtered port)
    asm.patch_all(&drop_jumps);
    asm.mov64_imm(R0, XDP_DROP as i32);
    asm.exit();

    asm.insns
}

/// Statically verifies `prog` against strict forward-DAG bounds, dominated
/// `data_end` packet checks, register initialization, and `BPF_EXIT` termination.
pub fn verify_ebpf_bounds(prog: &[BpfInsn]) -> Result<(), &'static str> {
    let Some(last) = prog.last() else {
        return Err("empty eBPF program");
    };
    if last.code != OP_EBPF_EXIT {
        return Err("eBPF program must terminate with BPF_EXIT");
    }
    let raw: Vec<[u8; 8]> = prog.iter().map(|insn| insn.to_le_bytes()).collect();
    verify_bpf_program(&raw).map(|_| ()).map_err(|err| match err {
        crate::xdp::bpf_emit::BpfError::EmptyProgram => "empty eBPF program",
        crate::xdp::bpf_emit::BpfError::TooManyInstructions => {
            "eBPF program exceeds instruction limit"
        }
        crate::xdp::bpf_emit::BpfError::TruncatedLdImm64 => "truncated LD_IMM64 instruction",
        crate::xdp::bpf_emit::BpfError::InvalidOpcode { .. } => "invalid eBPF opcode",
        crate::xdp::bpf_emit::BpfError::InvalidRegister { .. } => "invalid eBPF register",
        crate::xdp::bpf_emit::BpfError::ReadOnlyFramePointerWrite { .. } => {
            "write to read-only R10"
        }
        crate::xdp::bpf_emit::BpfError::JumpTargetOutOfRange { .. } => "jump target out of range",
        crate::xdp::bpf_emit::BpfError::BackwardJump { .. } => {
            "backward jump violates DAG bound"
        }
        crate::xdp::bpf_emit::BpfError::JumpIntoLdImm64SecondSlot { .. } => {
            "jump into LD_IMM64 second slot"
        }
        crate::xdp::bpf_emit::BpfError::MissingExit { .. } => "missing BPF_EXIT on path",
        crate::xdp::bpf_emit::BpfError::UninitializedRegisterRead { .. } => {
            "uninitialized register read"
        }
        crate::xdp::bpf_emit::BpfError::PacketBoundsNotProven { .. } => {
            "packet bounds not proven"
        }
        crate::xdp::bpf_emit::BpfError::InvalidMemoryAccess { .. } => "invalid memory access",
        crate::xdp::bpf_emit::BpfError::UnsupportedHelper { .. } => "unsupported BPF helper",
        crate::xdp::bpf_emit::BpfError::StepLimitExceeded => "VM step limit exceeded",
    })
}

/// Evaluates an XDP eBPF program built from [`BpfInsn`] against a raw Ethernet
/// frame using the in-process eBPF ISA VM (returns `XDP_PASS` or `XDP_DROP`).
pub fn eval_xdp_prog_frame(prog: &[BpfInsn], eth_frame: &[u8]) -> Result<u32, &'static str> {
    verify_ebpf_bounds(prog)?;
    let raw: Vec<[u8; 8]> = prog.iter().map(|insn| insn.to_le_bytes()).collect();
    execute_bpf_program(&raw, eth_frame).map_err(|_| "eBPF VM execution failed")
}

fn build_eth_ipv4_l4_probe_frame(proto: u8, dst_port: u16) -> [u8; 54] {
    let mut frame = [0u8; 54];
    frame[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());
    frame[14] = 0x45;
    let tot = (20u16 + 20u16).to_be_bytes();
    frame[16..18].copy_from_slice(&tot);
    frame[22] = 64;
    frame[23] = proto;
    frame[26..30].copy_from_slice(&[10, 0, 0, 1]);
    frame[30..34].copy_from_slice(&[10, 0, 0, 2]);
    frame[34..36].copy_from_slice(&50000u16.to_be_bytes());
    frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
    frame
}

fn build_eth_ipv6_icmpv6_probe_frame() -> [u8; 62] {
    let mut frame = [0u8; 62];
    frame[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
    frame[14] = 0x60;
    frame[18..20].copy_from_slice(&8u16.to_be_bytes());
    frame[20] = 58; // IPPROTO_ICMPV6
    frame[21] = 64;
    frame[54] = 128; // Echo Request
    frame
}

fn build_eth_arp_probe_frame() -> [u8; 42] {
    let mut frame = [0u8; 42];
    frame[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&ETH_P_IP.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame
}

/// Fail-closed pre-flight guard verifying that `prog` ALWAYS returns `XDP_PASS`
/// for SSH (`tcp/22`), ACME (`tcp/80`), HTTPS/WSS (`tcp/443`), `ICMP`, `ICMPv6`,
/// and `ARP` so attaching XDP on live `virtio_net` hosts cannot brick control-plane traffic.
pub fn xdp_prog_preserves_control_plane(prog: &[BpfInsn]) -> Result<(), &'static str> {
    verify_ebpf_bounds(prog)?;
    let ssh = build_eth_ipv4_l4_probe_frame(IPPROTO_TCP, 22);
    let acme = build_eth_ipv4_l4_probe_frame(IPPROTO_TCP, 80);
    let https = build_eth_ipv4_l4_probe_frame(IPPROTO_TCP, 443);
    let icmp = build_eth_ipv4_l4_probe_frame(IPPROTO_ICMP, 0);
    let icmpv6 = build_eth_ipv6_icmpv6_probe_frame();
    let arp = build_eth_arp_probe_frame();

    let probes: [(&[u8], &'static str); 6] = [
        (&ssh, "XDP filter must XDP_PASS tcp/22 SSH"),
        (&acme, "XDP filter must XDP_PASS tcp/80 ACME"),
        (&https, "XDP filter must XDP_PASS tcp/443 HTTPS/WSS"),
        (&icmp, "XDP filter must XDP_PASS IPv4 ICMP"),
        (&icmpv6, "XDP filter must XDP_PASS IPv6 ICMPv6"),
        (&arp, "XDP filter must XDP_PASS ARP"),
    ];
    for (frame, err_msg) in probes {
        if eval_xdp_prog_frame(prog, frame)? != XDP_PASS {
            return Err(err_msg);
        }
    }
    Ok(())
}

/// Scoped Linux eBPF plugin attachment slots.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginSlot {
    /// NIC-driver XDP pre-conntrack gate (`BPF_PROG_TYPE_XDP`).
    XdpGate = 1,
    /// Socket-level `SO_REUSEPORT` core-steering (`BPF_PROG_TYPE_SK_REUSEPORT`).
    SkReuseport = 2,
    /// Traffic-control ingress/egress redirect (`BPF_PROG_TYPE_SCHED_CLS`).
    TcRedirect = 3,
    /// Cgroup socket ops tuner (`BPF_PROG_TYPE_SOCK_OPS`).
    CgroupSockOps = 4,
    /// Congestion-control struct_ops slot (`BPF_PROG_TYPE_STRUCT_OPS`).
    StructOpsCc = 5,
}

/// Verified metadata descriptor for a generic eBPF kernel plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfPluginSpec {
    /// Target kernel attachment slot.
    pub slot: PluginSlot,
    /// Fail-closed gate requiring static verifier acceptance before `bpf_link_update`.
    pub verified_only: bool,
    /// SHA-256 digest of the canonical little-endian instruction stream.
    pub prog_sha256: [u8; 32],
    /// Instruction count of the plugin program.
    pub insn_count: usize,
}

impl BpfPluginSpec {
    /// Constructs a [`BpfPluginSpec`] from `prog`, verifying bounds when `verified_only` is true.
    pub fn from_prog(
        slot: PluginSlot,
        verified_only: bool,
        prog: &[BpfInsn],
    ) -> Result<Self, &'static str> {
        if verified_only {
            verify_ebpf_bounds(prog)?;
        }
        Ok(Self {
            slot,
            verified_only,
            prog_sha256: compute_prog_sha256(prog),
            insn_count: prog.len(),
        })
    }

    /// Atomically swaps a pinned `bpf_link` program, failing closed if `verified_only` is false.
    pub fn link_update(
        &self,
        link_fd: i32,
        new_prog_fd: i32,
        old_prog_fd: i32,
    ) -> io::Result<()> {
        bpf_link_update_spec(self, link_fd, new_prog_fd, old_prog_fd)
    }
}

/// Computes the canonical FIPS 180-4 SHA-256 digest over a `BpfInsn` sequence.
pub fn compute_prog_sha256(prog: &[BpfInsn]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for insn in prog {
        hasher.update(&insn.to_le_bytes());
    }
    hasher.finalize()
}

/// Builds a verifier-clean 64-bit eBPF `BPF_PROG_TYPE_SK_REUSEPORT` program
/// parameterized by [`UdpSessionSteerSpec`]:
/// - For payloads matching `spec.magic` and either of `spec.steered_msg_types`,
///   computes `core_id = (payload[spec.session_id_offset] & 0xFF) % n_cores`.
/// - For all other message types or truncated/non-matching payloads, routes
///   deterministically to core `0`.
pub fn build_udp_session_sk_reuseport_prog(
    spec: UdpSessionSteerSpec,
    n_cores: u32,
) -> Vec<BpfInsn> {
    let cores = n_cores.max(1);
    let mut asm = XdpAsm::new();
    let mut default_jumps = Vec::with_capacity(6);
    let need_bytes = spec
        .session_id_offset
        .saturating_add(8)
        .max(spec.msg_type_offset.saturating_add(1))
        .max(8);

    // R6 = ctx->data, R7 = ctx->data_end
    asm.ldx(EBPF_W, R6, R1, 0);
    asm.ldx(EBPF_W, R7, R1, 4);

    // Bounds check covering magic[0..8], msg_type, and session_id[offset..offset+8].
    asm.bounds_check(R6, need_bytes, &mut default_jumps);

    // Check payload[0..4] == spec.magic[0..4]
    asm.ldx(EBPF_W, R1, R6, 0);
    asm.bswap(R1, 32);
    default_jumps.push(asm.jmp_imm(EBPF_JNE, R1, spec.magic_hi_be() as i32));

    // Check payload[4..8] == spec.magic[4..8]
    asm.ldx(EBPF_W, R1, R6, 4);
    asm.bswap(R1, 32);
    default_jumps.push(asm.jmp_imm(EBPF_JNE, R1, spec.magic_lo_be() as i32));

    // Check msg_type against steered_msg_types[0] or steered_msg_types[1]
    asm.ldx(EBPF_B, R1, R6, spec.msg_type_offset as i16);
    let j_t0 = asm.jmp_imm(EBPF_JEQ, R1, i32::from(spec.steered_msg_types[0]));
    default_jumps.push(asm.jmp_imm(EBPF_JNE, R1, i32::from(spec.steered_msg_types[1])));
    asm.patch_to_here(j_t0);

    // Session steering: core_id = (session_id & 0xFF) % n_cores
    if cores <= 1 {
        asm.mov64_imm(R0, 0);
    } else {
        asm.ldx(EBPF_B, R0, R6, spec.session_id_offset as i16);
        if let Ok(cores_i32) = i32::try_from(cores) {
            asm.alu32_imm(EBPF_MOD, R0, cores_i32);
        }
    }
    asm.exit();

    // Deterministic default core 0 for handshakes / unknown / short payloads
    asm.patch_all(&default_jumps);
    asm.mov64_imm(R0, 0);
    asm.exit();

    asm.insns
}

/// Evaluates an eBPF `sk_reuseport` program against a raw UDP payload slice
/// via the bounds-verified in-process eBPF VM, failing closed if unverified or
/// if the selected core index exceeds `n_cores`.
pub fn eval_sk_reuseport_payload(
    prog: &[BpfInsn],
    udp_payload: &[u8],
    n_cores: u32,
) -> Result<u32, &'static str> {
    if n_cores == 0 {
        return Err("n_cores must be >= 1");
    }
    verify_ebpf_bounds(prog)?;
    let raw: Vec<[u8; 8]> = prog.iter().map(|insn| insn.to_le_bytes()).collect();
    let core_id = execute_bpf_program(&raw, udp_payload).map_err(|_| "eBPF VM execution failed")?;
    if core_id >= n_cores {
        return Err("sk_reuseport core_id exceeds n_cores");
    }
    Ok(core_id)
}

/// Loads a `BPF_PROG_TYPE_XDP` bytecode program into the Linux kernel via `bpf(2)`
/// (`SYS_bpf = 321` on `x86_64`, `280` on `aarch64`), returning the live program FD.
///
/// Always validates `prog` with [`verify_ebpf_bounds`] and [`xdp_prog_preserves_control_plane`]
/// prior to invoking `syscall`.
pub fn bpf_prog_load_xdp(prog: &[BpfInsn]) -> io::Result<i32> {
    verify_ebpf_bounds(prog).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    xdp_prog_preserves_control_plane(prog)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    os_impl::bpf_prog_load_xdp_impl(prog)
}

/// Atomically updates a pinned `bpf_link` (`BPF_LINK_UPDATE = 29`) with `new_prog_fd`,
/// setting `BPF_F_REPLACE` (`4`) when `old_prog_fd >= 0`.
pub fn bpf_link_update(link_fd: i32, new_prog_fd: i32, old_prog_fd: i32) -> io::Result<()> {
    if link_fd < 0 || new_prog_fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bpf_link_update requires non-negative link_fd and new_prog_fd",
        ));
    }
    os_impl::bpf_link_update_impl(link_fd, new_prog_fd, old_prog_fd)
}

/// Fail-closed wrapper for [`bpf_link_update`] that rejects `spec.verified_only == false`
/// or empty programs before invoking `SYS_bpf`.
pub fn bpf_link_update_spec(
    spec: &BpfPluginSpec,
    link_fd: i32,
    new_prog_fd: i32,
    old_prog_fd: i32,
) -> io::Result<()> {
    if !spec.verified_only {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bpf_link_update rejected unverified plugin spec (verified_only=false)",
        ));
    }
    if spec.insn_count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bpf_link_update rejected empty plugin spec",
        ));
    }
    bpf_link_update(link_fd, new_prog_fd, old_prog_fd)
}

#[cfg(target_os = "linux")]
mod os_impl {
    use core::ffi::{c_int, c_long, c_void};
    use core::mem::size_of;
    use std::io;
    use std::net::UdpSocket;
    use std::os::unix::io::AsRawFd;

    use super::{build_udp_magic_cbpf_filter, BpfInsn, SockFilter, UdpMagicFilterSpec};

    const SOL_SOCKET: c_int = 1;
    const SO_ATTACH_FILTER: c_int = 26;

    const BPF_PROG_LOAD: c_int = 5;
    const BPF_LINK_UPDATE: c_int = 29;
    const BPF_PROG_TYPE_XDP: u32 = 6;
    const BPF_F_REPLACE: u32 = 1 << 2;

    #[cfg(target_arch = "x86_64")]
    const SYS_BPF: c_long = 321;
    #[cfg(target_arch = "aarch64")]
    const SYS_BPF: c_long = 280;

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    #[repr(C, align(8))]
    struct BpfAttrProgLoad {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        reserved: [u64; 8],
    }

    #[repr(C, align(8))]
    struct BpfAttrLinkUpdate {
        link_fd: u32,
        new_prog_fd: u32,
        flags: u32,
        old_prog_fd: u32,
    }

    const _: () = assert!(size_of::<BpfAttrProgLoad>() == 128);
    const _: () = assert!(size_of::<BpfAttrLinkUpdate>() == 16);

    extern "C" {
        fn setsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
        fn syscall(number: c_long, ...) -> c_long;
    }

    pub(super) fn attach_udp_magic_socket_filter_impl(
        sock: &UdpSocket,
        spec: UdpMagicFilterSpec,
    ) -> io::Result<()> {
        let filter = build_udp_magic_cbpf_filter(spec);
        let Ok(len) = u16::try_from(filter.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cBPF filter exceeds u16 length",
            ));
        };
        let fprog = SockFprog {
            len,
            filter: filter.as_ptr(),
        };
        let fd = sock.as_raw_fd();
        // SAFETY: `fd` is a valid open UDP socket descriptor, `filter` stays pinned on stack
        // across `setsockopt`, and `fprog` matches Linux `struct sock_fprog` layout.
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_ATTACH_FILTER,
                (&fprog as *const SockFprog).cast(),
                size_of::<SockFprog>() as u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(super) fn bpf_prog_load_xdp_impl(prog: &[BpfInsn]) -> io::Result<i32> {
        let Ok(insn_cnt) = u32::try_from(prog.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "XDP program exceeds u32 instruction count",
            ));
        };
        let license = b"Proprietary\0";
        let mut attr = BpfAttrProgLoad {
            prog_type: BPF_PROG_TYPE_XDP,
            insn_cnt,
            insns: prog.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: 0,
            log_size: 0,
            log_buf: 0,
            kern_version: 0,
            prog_flags: 0,
            prog_name: [0u8; 16],
            reserved: [0u64; 8],
        };
        let name = b"zpx_xdp_magic";
        attr.prog_name[..name.len()].copy_from_slice(name);

        // SAFETY: `attr` is valid 8-byte-aligned memory of `size_of::<BpfAttrProgLoad>()` bytes
        // with trailing fields zeroed, and `prog`/`license` remain valid for the syscall.
        let fd = unsafe {
            syscall(
                SYS_BPF,
                BPF_PROG_LOAD,
                (&attr as *const BpfAttrProgLoad).cast::<c_void>(),
                size_of::<BpfAttrProgLoad>() as u32,
            )
        };
        if fd >= 0 {
            Ok(fd as i32)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn bpf_prog_load_xdp_impl(_prog: &[BpfInsn]) -> io::Result<i32> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SYS_bpf is only defined for x86_64 and aarch64",
        ))
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(super) fn bpf_link_update_impl(
        link_fd: i32,
        new_prog_fd: i32,
        old_prog_fd: i32,
    ) -> io::Result<()> {
        let (flags, old_fd_u32) = if old_prog_fd >= 0 {
            (BPF_F_REPLACE, old_prog_fd as u32)
        } else {
            (0, 0)
        };
        let attr = BpfAttrLinkUpdate {
            link_fd: link_fd as u32,
            new_prog_fd: new_prog_fd as u32,
            flags,
            old_prog_fd: old_fd_u32,
        };
        // SAFETY: `attr` is 8-byte aligned and matches Linux `union bpf_attr.link_update` layout.
        let rc = unsafe {
            syscall(
                SYS_BPF,
                BPF_LINK_UPDATE,
                (&attr as *const BpfAttrLinkUpdate).cast::<c_void>(),
                size_of::<BpfAttrLinkUpdate>() as u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn bpf_link_update_impl(
        _link_fd: i32,
        _new_prog_fd: i32,
        _old_prog_fd: i32,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SYS_bpf is only defined for x86_64 and aarch64",
        ))
    }
}

#[cfg(not(target_os = "linux"))]
mod os_impl {
    use std::io;
    use std::net::UdpSocket;

    use super::{BpfInsn, UdpMagicFilterSpec};

    pub(super) fn attach_udp_magic_socket_filter_impl(
        _sock: &UdpSocket,
        _spec: UdpMagicFilterSpec,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_ATTACH_FILTER is only supported on Linux",
        ))
    }

    pub(super) fn bpf_prog_load_xdp_impl(_prog: &[BpfInsn]) -> io::Result<i32> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bpf(2) is only supported on Linux",
        ))
    }

    pub(super) fn bpf_link_update_impl(
        _link_fd: i32,
        _new_prog_fd: i32,
        _old_prog_fd: i32,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bpf(2) is only supported on Linux",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_udp_magic_xdp_prog, eval_xdp_prog_frame, xdp_prog_preserves_control_plane,
        UdpMagicFilterSpec, XDP_DROP, XDP_PASS,
    };
    use crate::xdp::{ETH_P_IP, IPPROTO_UDP, IPV4_MF_FLAG};

    #[test]
    fn xdp_prog_always_passes_control_plane_and_first_fragments() {
        let spec = UdpMagicFilterSpec::new(*b"TEST0001", 8);
        let prog = build_udp_magic_xdp_prog([443, 51820], spec);
        xdp_prog_preserves_control_plane(&prog).expect("control plane must always XDP_PASS");

        // Fragmented UDP first fragment (MF=1, frag_off=0) targeting port 443 must XDP_PASS.
        let mut mf_frag = [0u8; 54];
        mf_frag[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());
        mf_frag[14] = 0x45;
        mf_frag[16..18].copy_from_slice(&40u16.to_be_bytes());
        mf_frag[20..22].copy_from_slice(&IPV4_MF_FLAG.to_be_bytes());
        mf_frag[22] = 64;
        mf_frag[23] = IPPROTO_UDP;
        mf_frag[36..38].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(eval_xdp_prog_frame(&prog, &mf_frag), Ok(XDP_PASS));

        // Counterfactual: unfragmented non-matching UDP on port 443 must XDP_DROP.
        mf_frag[20..22].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(eval_xdp_prog_frame(&prog, &mf_frag), Ok(XDP_DROP));
    }
}
