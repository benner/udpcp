// SPDX-FileCopyrightText: 2026 Nerijus Bendžiūnas
// SPDX-License-Identifier: MIT

//! Largest chunk that fits the route to a target, from the MTU the kernel
//! reports for that route.

use std::net::{SocketAddr, ToSocketAddrs};

use crate::protocol::*;

const IPV4_HEADER_SIZE: u32 = 20;
const IPV6_HEADER_SIZE: u32 = 40;
const UDP_HEADER_SIZE: u32 = 8;

/// Largest chunk whose `DATA` packet fits one `mtu`-sized IP packet to
/// `target`, kept inside the range `validate_chunk_size` accepts.
pub fn chunk_size_for_mtu(mtu: u32, target: SocketAddr, version: ProtocolVersion) -> u32 {
    let ip_header_size = if target.is_ipv6() {
        IPV6_HEADER_SIZE
    } else {
        IPV4_HEADER_SIZE
    };
    let hash_size = if version.verifies() {
        SHA256_DIGEST_SIZE as u32
    } else {
        0
    };
    let overhead = ip_header_size + UDP_HEADER_SIZE + HEADER_SIZE as u32 + hash_size;

    mtu.saturating_sub(overhead)
        .clamp(1, max_chunk_size(version))
}

/// Largest chunk that fits the route to `target`, or `None` when the target
/// does not resolve or the system cannot report a route MTU. No packet is
/// sent. The kernel knows the outgoing interface and any smaller path MTU it
/// has already learned, not a smaller hop it has never seen.
pub fn largest_chunk_size_for(target: &str, version: ProtocolVersion) -> Option<u32> {
    let address = target.to_socket_addrs().ok()?.next()?;

    Some(chunk_size_for_mtu(route_mtu(address)?, address, version))
}

#[cfg(target_os = "linux")]
fn route_mtu(target: SocketAddr) -> Option<u32> {
    use std::net::UdpSocket;
    use std::os::unix::io::AsRawFd;

    let (bind_address, level, option) = match target {
        SocketAddr::V4(_) => ("0.0.0.0:0", libc::IPPROTO_IP, libc::IP_MTU),
        SocketAddr::V6(_) => ("[::]:0", libc::IPPROTO_IPV6, libc::IPV6_MTU),
    };

    let sock = UdpSocket::bind(bind_address).ok()?;
    sock.connect(target).ok()?;

    let mut mtu: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            level,
            option,
            (&raw mut mtu).cast(),
            &raw mut length,
        )
    };

    (status == 0 && mtu > 0).then_some(mtu as u32)
}

#[cfg(not(target_os = "linux"))]
fn route_mtu(_target: SocketAddr) -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_target() -> SocketAddr {
        "192.0.2.1:9000".parse().unwrap()
    }

    fn ipv6_target() -> SocketAddr {
        "[2001:db8::1]:9000".parse().unwrap()
    }

    #[test]
    fn chunk_leaves_room_for_every_header() {
        assert_eq!(
            chunk_size_for_mtu(1500, ipv4_target(), ProtocolVersion::V1),
            1465
        );
        assert_eq!(
            chunk_size_for_mtu(1500, ipv4_target(), ProtocolVersion::V2),
            1433
        );
        assert_eq!(
            chunk_size_for_mtu(1500, ipv6_target(), ProtocolVersion::V1),
            1445
        );
        assert_eq!(
            chunk_size_for_mtu(1500, ipv6_target(), ProtocolVersion::V2),
            1413
        );
        assert_eq!(
            chunk_size_for_mtu(1024, ipv4_target(), ProtocolVersion::V1),
            989
        );
    }

    #[test]
    fn chunk_stays_inside_the_valid_range() {
        for version in [ProtocolVersion::V1, ProtocolVersion::V2] {
            for mtu in [0, 20, 35, 65_536, u32::MAX] {
                let chunk_size = chunk_size_for_mtu(mtu, ipv4_target(), version);

                assert!(validate_chunk_size(chunk_size, version).is_ok());
            }
        }

        assert_eq!(
            chunk_size_for_mtu(65_536, ipv4_target(), ProtocolVersion::V1),
            MAX_CHUNK_SIZE
        );
    }

    #[test]
    fn unresolvable_target_gives_no_chunk_size() {
        assert_eq!(
            largest_chunk_size_for("not a target", ProtocolVersion::V1),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_route_reports_a_usable_chunk_size() {
        let chunk_size = largest_chunk_size_for("127.0.0.1:9000", ProtocolVersion::V1).unwrap();

        assert!(validate_chunk_size(chunk_size, ProtocolVersion::V1).is_ok());
        assert!(chunk_size >= 1000);
    }
}
