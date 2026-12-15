//! Reads DNS questions off the wire with a packet socket (needs CAP_NET_RAW).
//!
//! This sees what any program on the machine asks its resolver, but a packet
//! carries no process id, so the findings are about the machine as a whole. It
//! also cannot see lookups that use DNS over HTTPS or TLS.

use std::{sync::mpsc::SyncSender, thread};

use aegis_core::dns::{frame_dns_payload, parse_query_name};

use crate::PlatformError;

/// Starts the reader. Each question is sent as (name, unix milliseconds).
pub fn start(sender: SyncSender<(String, u64)>) -> Result<String, PlatformError> {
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
            "cannot open a packet socket for DNS (needs root): {}",
            std::io::Error::last_os_error()
        )));
    }
    thread::Builder::new()
        .name("aegis-dns".into())
        .spawn(move || {
            let mut buf = vec![0u8; 2048];
            loop {
                // SAFETY: the buffer is valid for its full length.
                let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n < 0 {
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                let frame = &buf[..n as usize];
                if let Some(name) = frame_dns_payload(frame).and_then(parse_query_name) {
                    // Dropping when the engine is behind is fine here.
                    if sender.try_send((name, super::now_ms())).is_err() {
                        continue;
                    }
                }
            }
            // SAFETY: closing the descriptor this thread owns.
            unsafe { libc::close(fd) };
        })
        .map_err(|e| PlatformError::Failed(e.to_string()))?;
    Ok("dns: reading lookups off the wire (names only, no program)".into())
}
