use std::net::UdpSocket;

/// Descending UDP socket buffer ladder (`8 MiB -> 4 MiB -> 2 MiB -> 1 MiB`).
pub const UDP_SOCKBUF_LADDER_BYTES: [usize; 4] = [
    8 * 1024 * 1024,
    4 * 1024 * 1024,
    2 * 1024 * 1024,
    1024 * 1024,
];

/// Tunes `SO_RCVBUF` and `SO_SNDBUF` on a UDP socket using a cross-OS descending ladder.
///
/// - Linux (`SOL_SOCKET=1`): tries `SO_RCVBUFFORCE=33` / `SO_SNDBUFFORCE=32` at `8 MiB`, then
///   falls back to `SO_RCVBUF=8` / `SO_SNDBUF=7` across `[8 MiB, 4 MiB, 2 MiB, 1 MiB]`.
/// - macOS (`SOL_SOCKET=0xffff`): walks `[8 MiB, 4 MiB, 2 MiB, 1 MiB]` for `SO_RCVBUF=0x1002`
///   and `SO_SNDBUF=0x1001`.
/// - Windows (`ws2_32::setsockopt`, `SOL_SOCKET=0xffff`): walks `[8 MiB, 4 MiB, 2 MiB, 1 MiB]`
///   for `SO_RCVBUF=0x1002` and `SO_SNDBUF=0x1001`.
pub fn tune_udp_socket_buffers(sock: &UdpSocket) {
    os_impl::tune_udp_socket_buffers_impl(sock);
}

/// Reads the effective `(SO_RCVBUF, SO_SNDBUF)` sizes in bytes reported by the OS kernel.
pub fn read_udp_socket_buffers(sock: &UdpSocket) -> Option<(usize, usize)> {
    os_impl::read_udp_socket_buffers_impl(sock)
}

#[cfg(target_os = "linux")]
mod os_impl {
    use core::ffi::{c_int, c_void};
    use std::net::UdpSocket;
    use std::os::unix::io::AsRawFd;

    use super::UDP_SOCKBUF_LADDER_BYTES;

    const SOL_SOCKET: c_int = 1;
    const SO_SNDBUF: c_int = 7;
    const SO_RCVBUF: c_int = 8;
    const SO_SNDBUFFORCE: c_int = 32;
    const SO_RCVBUFFORCE: c_int = 33;

    extern "C" {
        fn setsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
        fn getsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *mut c_void,
            optlen: *mut u32,
        ) -> c_int;
    }

    fn try_setsockopt_int(fd: c_int, optname: c_int, bytes: usize) -> bool {
        let Ok(val) = c_int::try_from(bytes) else {
            return false;
        };
        let len = core::mem::size_of::<c_int>() as u32;
        // SAFETY: `val` is a stack `c_int` valid for `len` bytes and `fd` is a live socket fd.
        unsafe { setsockopt(fd, SOL_SOCKET, optname, (&val as *const c_int).cast(), len) == 0 }
    }

    fn try_getsockopt_int(fd: c_int, optname: c_int) -> Option<usize> {
        let mut val: c_int = 0;
        let mut len: u32 = core::mem::size_of::<c_int>() as u32;
        // SAFETY: `val` and `len` are valid stack out-parameters for `getsockopt`.
        let rc = unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                optname,
                (&mut val as *mut c_int).cast(),
                &mut len,
            )
        };
        if rc == 0 && val >= 0 {
            Some(val as usize)
        } else {
            None
        }
    }

    fn apply_ladder(fd: c_int, force_opt: c_int, normal_opt: c_int) {
        if try_setsockopt_int(fd, force_opt, UDP_SOCKBUF_LADDER_BYTES[0]) {
            return;
        }
        for &bytes in &UDP_SOCKBUF_LADDER_BYTES {
            if try_setsockopt_int(fd, normal_opt, bytes) {
                break;
            }
        }
    }

    pub(super) fn tune_udp_socket_buffers_impl(sock: &UdpSocket) {
        let fd = sock.as_raw_fd();
        apply_ladder(fd, SO_RCVBUFFORCE, SO_RCVBUF);
        apply_ladder(fd, SO_SNDBUFFORCE, SO_SNDBUF);
    }

    pub(super) fn read_udp_socket_buffers_impl(sock: &UdpSocket) -> Option<(usize, usize)> {
        let fd = sock.as_raw_fd();
        let rcv = try_getsockopt_int(fd, SO_RCVBUF)?;
        let snd = try_getsockopt_int(fd, SO_SNDBUF)?;
        Some((rcv, snd))
    }
}

#[cfg(target_os = "macos")]
mod os_impl {
    use core::ffi::{c_int, c_void};
    use std::net::UdpSocket;
    use std::os::unix::io::AsRawFd;

    use super::UDP_SOCKBUF_LADDER_BYTES;

    const SOL_SOCKET: c_int = 0xffff;
    const SO_SNDBUF: c_int = 0x1001;
    const SO_RCVBUF: c_int = 0x1002;

    extern "C" {
        fn setsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
        fn getsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *mut c_void,
            optlen: *mut u32,
        ) -> c_int;
    }

    fn try_setsockopt_int(fd: c_int, optname: c_int, bytes: usize) -> bool {
        let Ok(val) = c_int::try_from(bytes) else {
            return false;
        };
        let len = core::mem::size_of::<c_int>() as u32;
        // SAFETY: `val` is a stack `c_int` valid for `len` bytes and `fd` is a live socket fd.
        unsafe { setsockopt(fd, SOL_SOCKET, optname, (&val as *const c_int).cast(), len) == 0 }
    }

    fn try_getsockopt_int(fd: c_int, optname: c_int) -> Option<usize> {
        let mut val: c_int = 0;
        let mut len: u32 = core::mem::size_of::<c_int>() as u32;
        // SAFETY: `val` and `len` are valid stack out-parameters for `getsockopt`.
        let rc = unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                optname,
                (&mut val as *mut c_int).cast(),
                &mut len,
            )
        };
        if rc == 0 && val >= 0 {
            Some(val as usize)
        } else {
            None
        }
    }

    fn apply_ladder(fd: c_int, optname: c_int) {
        for &bytes in &UDP_SOCKBUF_LADDER_BYTES {
            if try_setsockopt_int(fd, optname, bytes) {
                break;
            }
        }
    }

    pub(super) fn tune_udp_socket_buffers_impl(sock: &UdpSocket) {
        let fd = sock.as_raw_fd();
        apply_ladder(fd, SO_RCVBUF);
        apply_ladder(fd, SO_SNDBUF);
    }

    pub(super) fn read_udp_socket_buffers_impl(sock: &UdpSocket) -> Option<(usize, usize)> {
        let fd = sock.as_raw_fd();
        let rcv = try_getsockopt_int(fd, SO_RCVBUF)?;
        let snd = try_getsockopt_int(fd, SO_SNDBUF)?;
        Some((rcv, snd))
    }
}

#[cfg(target_os = "windows")]
mod os_impl {
    use std::net::UdpSocket;
    use std::os::windows::io::AsRawSocket;

    use super::UDP_SOCKBUF_LADDER_BYTES;

    const SOL_SOCKET: i32 = 0xffff;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;

    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn getsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *mut u8,
            optlen: *mut i32,
        ) -> i32;
    }

    fn try_setsockopt_int(raw_sock: usize, optname: i32, bytes: usize) -> bool {
        let Ok(val) = i32::try_from(bytes) else {
            return false;
        };
        let len = core::mem::size_of::<i32>() as i32;
        // SAFETY: `val` is a stack `i32` valid for `len` bytes and `raw_sock` is a live socket.
        unsafe {
            setsockopt(
                raw_sock,
                SOL_SOCKET,
                optname,
                (&val as *const i32).cast::<u8>(),
                len,
            ) == 0
        }
    }

    fn try_getsockopt_int(raw_sock: usize, optname: i32) -> Option<usize> {
        let mut val: i32 = 0;
        let mut len: i32 = core::mem::size_of::<i32>() as i32;
        // SAFETY: `val` and `len` are valid stack out-parameters for `getsockopt`.
        let rc = unsafe {
            getsockopt(
                raw_sock,
                SOL_SOCKET,
                optname,
                (&mut val as *mut i32).cast::<u8>(),
                &mut len,
            )
        };
        if rc == 0 && val >= 0 {
            Some(val as usize)
        } else {
            None
        }
    }

    fn apply_ladder(raw_sock: usize, optname: i32) {
        for &bytes in &UDP_SOCKBUF_LADDER_BYTES {
            if try_setsockopt_int(raw_sock, optname, bytes) {
                break;
            }
        }
    }

    pub(super) fn tune_udp_socket_buffers_impl(sock: &UdpSocket) {
        let raw_sock = sock.as_raw_socket() as usize;
        apply_ladder(raw_sock, SO_RCVBUF);
        apply_ladder(raw_sock, SO_SNDBUF);
    }

    pub(super) fn read_udp_socket_buffers_impl(sock: &UdpSocket) -> Option<(usize, usize)> {
        let raw_sock = sock.as_raw_socket() as usize;
        let rcv = try_getsockopt_int(raw_sock, SO_RCVBUF)?;
        let snd = try_getsockopt_int(raw_sock, SO_SNDBUF)?;
        Some((rcv, snd))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod os_impl {
    use std::net::UdpSocket;

    pub(super) fn tune_udp_socket_buffers_impl(_sock: &UdpSocket) {}

    pub(super) fn read_udp_socket_buffers_impl(_sock: &UdpSocket) -> Option<(usize, usize)> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ladder_is_strictly_descending_8m_to_1m() {
        assert_eq!(
            UDP_SOCKBUF_LADDER_BYTES,
            [8 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024]
        );
        for w in UDP_SOCKBUF_LADDER_BYTES.windows(2) {
            assert!(w[0] > w[1]);
        }
    }

    #[test]
    fn tune_udp_socket_buffers_increases_os_socket_buffers() {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        let before = read_udp_socket_buffers(&sock).expect("read initial sockbufs");
        tune_udp_socket_buffers(&sock);
        let after = read_udp_socket_buffers(&sock).expect("read tuned sockbufs");
        assert!(
            after.0 >= before.0 && after.1 >= before.1,
            "tuned buffers ({:?}) must be >= untuned ({:?})",
            after,
            before
        );
        assert!(
            after.0 >= 1024 * 1024 || after.0 > before.0,
            "expected tuned SO_RCVBUF >= 1 MiB or > before ({:?} -> {:?})",
            before,
            after
        );
    }
}
