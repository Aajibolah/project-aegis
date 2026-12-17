//! Reads the first message of outgoing TLS connections off the wire with a
//! packet socket (needs CAP_NET_RAW) and works out its JA4. Nothing after the
//! ClientHello is looked at. QUIC (HTTP/3) is not read.

use std::{
    collections::HashSet, fs, mem, net::SocketAddr, path::PathBuf, sync::mpsc::SyncSender, thread,
};

use aegis_core::tls::{tcp_segment, Reassembler, Segment};

use super::{network, process_info};
use crate::{procfs, PlatformError, TlsHello};

/// The program holding the socket, if it is still open when we look.
fn owner(s: &Segment<'_>) -> Option<PathBuf> {
    let inode = ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|p| fs::read_to_string(p).ok())
        .flat_map(|t| procfs::parse_tcp(&t))
        .find(|c| c.local_port == s.source_port && c.remote_port == s.port && c.inode != 0)?
        .inode;
    let pid = *network::owners(&HashSet::from([inode])).get(&inode)?;
    Some(process_info(pid)?.binary)
}

pub fn start(sender: SyncSender<TlsHello>) -> Result<String, PlatformError> {
    // SAFETY: plain socket call; the descriptor is owned by the thread below.
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            i32::from((libc::ETH_P_ALL as u16).to_be()),
        )
    };
    if fd < 0 {
        return Err(PlatformError::Failed(format!(
            "cannot open a packet socket for TLS (needs root): {}",
            std::io::Error::last_os_error()
        )));
    }
    thread::Builder::new()
        .name("aegis-tls".into())
        .spawn(move || {
            let mut buf = vec![0u8; 65536];
            let mut hellos = Reassembler::default();
            loop {
                // SAFETY: zeroed is a valid sockaddr_ll, and both pointers are
                // valid for the lengths given.
                let (n, direction) = unsafe {
                    let mut from: libc::sockaddr_ll = mem::zeroed();
                    let mut len = mem::size_of::<libc::sockaddr_ll>() as u32;
                    let n = libc::recvfrom(
                        fd,
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        0,
                        (&mut from as *mut libc::sockaddr_ll).cast(),
                        &mut len,
                    );
                    (n, from.sll_pkttype)
                };
                if n < 0 {
                    let kind = std::io::Error::last_os_error().kind();
                    if kind == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                // Only what this machine sends: what clients send to a server
                // here says nothing about programs running here.
                if direction != libc::PACKET_OUTGOING as u8 {
                    continue;
                }
                let Some(segment) = tcp_segment(&buf[..n as usize]) else {
                    continue;
                };
                let Some(ja4) = hellos.feed(&segment) else {
                    continue;
                };
                let hello = TlsHello {
                    ja4,
                    destination: SocketAddr::new(segment.destination, segment.port),
                    program: owner(&segment),
                };
                // Dropping when the engine is behind is fine here.
                let _ = sender.try_send(hello);
            }
            // SAFETY: closing the descriptor this thread owns.
            unsafe { libc::close(fd) };
        })
        .map_err(|e| PlatformError::Failed(e.to_string()))?;
    Ok("tls: fingerprinting outgoing connections (JA4)".into())
}
