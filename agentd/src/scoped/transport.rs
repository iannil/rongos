//! Linux scoped control only. One request and one response per connection.
//! The caller owns framing, admission, revocation and the absolute deadline.

use super::{
    identity::{Grant, ProcessIdentity},
    wire::MAX_PACKET_BYTES,
};
use crate::auth::PeerCred;
use std::{
    io::{self, ErrorKind},
    mem::{size_of, zeroed},
    os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
    ptr,
    time::Instant,
};

pub mod client;
mod listener;
pub(super) mod process;
#[cfg(test)]
mod tests;

pub use listener::Listener;
pub use process::{capture_process, Connection};

fn socket_int(fd: BorrowedFd<'_>, opt: i32) -> io::Result<i32> {
    let mut result = -1i32;
    let mut len = size_of::<i32>() as libc::socklen_t;
    // SAFETY: integer SOL_SOCKET options write at most len bytes to result.
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            ptr::addr_of_mut!(result).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<i32>() {
        return Err(denied());
    }
    Ok(result)
}

fn denied() -> io::Error {
    io::Error::from_raw_os_error(libc::EPERM)
}

fn check_socket(fd: BorrowedFd<'_>, deadline: Instant) -> io::Result<()> {
    if socket_int(fd, libc::SO_TYPE)? != libc::SOCK_SEQPACKET
        || socket_int(fd, libc::SO_DOMAIN)? != libc::AF_UNIX
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    check_time(deadline)
}

fn check_time(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn peer_cred(fd: BorrowedFd<'_>) -> io::Result<PeerCred> {
    // SAFETY: getsockopt writes at most len bytes into a native ucred.
    unsafe {
        let mut c: libc::ucred = zeroed();
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            ptr::addr_of_mut!(c).cast(),
            &mut len,
        ) != 0
            || len as usize != size_of::<libc::ucred>()
            || c.pid <= 0
        {
            return Err(denied());
        }
        Ok(PeerCred {
            pid: c.pid as u32,
            uid: c.uid,
            gid: c.gid,
        })
    }
}

// Only consume kernel-produced control messages. Scan *before* checking flags,
// payload, deadline or peer: even a truncated message can install descriptors.
// SAFETY: the caller must transfer sole ownership of all received descriptors.
unsafe fn credentials(control: &[usize], used: usize) -> io::Result<libc::ucred> {
    let invalid = || io::Error::from(ErrorKind::InvalidData);
    let mut offset = 0;
    let mut cred = None;
    let mut extra = false;
    // Linux uapi SCM_PIDFD, also an installed fd if SO_PASSPIDFD was enabled.
    const SCM_PIDFD: i32 = 4;
    // SAFETY: aligned backing storage, offsets advance by CMSG_SPACE, and each
    // header and payload is checked against the actual returned byte count.
    unsafe {
        let header = libc::CMSG_LEN(0) as usize;
        if used > size_of_val(control) {
            return Err(invalid());
        }
        while offset < used {
            let left = used - offset;
            if left < header {
                return Err(invalid());
            }
            let start = control.as_ptr().cast::<u8>().add(offset);
            let c = start.cast::<libc::cmsghdr>().read();
            let len = c.cmsg_len as usize;
            if !(header..=left).contains(&len) {
                return Err(invalid());
            }
            let bytes = len - header;
            let data = start.add(header);
            match (c.cmsg_level, c.cmsg_type) {
                (libc::SOL_SOCKET, libc::SCM_CREDENTIALS)
                    if bytes == size_of::<libc::ucred>() && cred.is_none() =>
                {
                    cred = Some(data.cast::<libc::ucred>().read());
                }
                (libc::SOL_SOCKET, libc::SCM_RIGHTS | SCM_PIDFD) => {
                    extra = true;
                    for i in 0..bytes / size_of::<i32>() {
                        drop(OwnedFd::from_raw_fd(data.cast::<i32>().add(i).read()));
                    }
                }
                _ => extra = true,
            }
            offset += libc::CMSG_SPACE(bytes as u32) as usize;
        }
    }
    if extra || offset != used {
        return Err(invalid());
    }
    cred.ok_or_else(invalid)
}

/// One nonblocking attempt. WouldBlock means return to the event loop.
pub fn try_recv_packet(fd: BorrowedFd<'_>, deadline: Instant) -> io::Result<(Vec<u8>, PeerCred)> {
    check_socket(fd, deadline)?;
    let mut packet = vec![0u8; MAX_PACKET_BYTES];
    let mut control = [0usize; 16];
    let mut iov = libc::iovec {
        iov_base: packet.as_mut_ptr().cast(),
        iov_len: packet.len(),
    };
    // SAFETY: the two writable buffers and iov remain live throughout recvmsg.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control) as _;
    let n = unsafe {
        libc::recvmsg(
            fd.as_raw_fd(),
            &mut msg,
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: consume the unmodified recvmsg output exactly once.
    let sender = unsafe { credentials(&control, msg.msg_controllen as usize) };
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 || n as usize > packet.len() {
        return Err(ErrorKind::InvalidData.into());
    }
    if n == 0 {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    let c = sender?;
    let peer = peer_cred(fd)?;
    if c.pid <= 0 || (c.pid as u32, c.uid, c.gid) != (peer.pid, peer.uid, peer.gid) {
        return Err(denied());
    }
    check_time(deadline)?;
    packet.truncate(n as usize);
    Ok((packet, peer))
}

/// Wait for a single packet, retaining the original deadline across interrupts.
pub fn recv_packet(fd: BorrowedFd<'_>, deadline: Instant) -> io::Result<(Vec<u8>, PeerCred)> {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        match try_recv_packet(fd, deadline) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => (),
            result => return result,
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let timeout = libc::timespec {
            tv_sec: left.as_secs().try_into().map_err(|_| io::Error::from(ErrorKind::InvalidInput))?,
            tv_nsec: left.subsec_nanos().into(),
        };
        // SAFETY: a single live pollfd, valid relative timeout and no signal mask.
        if unsafe { libc::ppoll(&mut pfd, 1, &timeout, ptr::null()) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}

/// Single send for the final decision callback. Never retry a failed delivery.
pub fn send_packet(fd: BorrowedFd<'_>, packet: &[u8], deadline: Instant) -> io::Result<()> {
    if packet.is_empty() || packet.len() > MAX_PACKET_BYTES {
        return Err(ErrorKind::InvalidInput.into());
    }
    check_socket(fd, deadline)?;
    // SAFETY: packet remains readable for the full call.
    let n = unsafe {
        libc::send(
            fd.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != packet.len() {
        return Err(ErrorKind::WriteZero.into());
    }
    Ok(())
}
