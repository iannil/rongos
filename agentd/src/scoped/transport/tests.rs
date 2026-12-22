use super::{recv_packet, send_packet, try_recv_packet};

#[path = "instances.rs"]
mod instances;
use crate::auth::PeerCred;
use std::{
    io::ErrorKind,
    mem::{size_of, zeroed},
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

fn pair(passcred: bool) -> (OwnedFd, OwnedFd) {
    let mut fds = [-1; 2];
    unsafe {
        assert_eq!(
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr()
            ),
            0
        );
        if passcred {
            assert_eq!(
                libc::setsockopt(
                    fds[0],
                    libc::SOL_SOCKET,
                    libc::SO_PASSCRED,
                    (&1i32 as *const i32).cast(),
                    4
                ),
                0
            );
        }
        (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
    }
}

#[test]
fn stream_descriptors_cannot_enter_packet_protocol() {
    use std::os::unix::net::UnixStream;
    let (rx, tx) = UnixStream::pair().unwrap();
    assert!(send_packet(tx.as_fd(), b"stream", deadline()).is_err());
    assert_eq!(
        try_recv_packet(rx.as_fd(), deadline()).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn full_packet_and_kernel_sender() {
    let (rx, tx) = pair(true);
    let packet = vec![7; 65536];
    send_packet(tx.as_fd(), &packet, deadline()).unwrap();
    let (got, cred) = recv_packet(rx.as_fd(), deadline()).unwrap();
    assert_eq!(got, packet);
    assert_eq!(
        cred,
        PeerCred {
            pid: std::process::id(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() }
        }
    );
}

#[test]
fn would_block_timeout_expired_queue_and_disconnect() {
    let (rx, tx) = pair(true);
    assert_eq!(
        try_recv_packet(rx.as_fd(), deadline()).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    let end = Instant::now() + Duration::from_millis(15);
    assert_eq!(
        recv_packet(rx.as_fd(), end).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    assert!(Instant::now() >= end);
    assert_eq!(
        send_packet(tx.as_fd(), b"expired", end).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    send_packet(tx.as_fd(), b"live", deadline()).unwrap();
    assert_eq!(
        recv_packet(rx.as_fd(), end).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    assert_eq!(try_recv_packet(rx.as_fd(), deadline()).unwrap().0, b"live");
    drop(tx);
    assert_eq!(
        recv_packet(rx.as_fd(), deadline()).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    assert!(send_packet(rx.as_fd(), b"x", deadline()).is_err());
}

#[test]
fn oversized_and_missing_credential_are_rejected() {
    let (rx, tx) = pair(true);
    let packet = vec![0u8; 65537];
    assert!(send_packet(tx.as_fd(), &packet, deadline()).is_err());
    assert_eq!(
        unsafe { libc::send(tx.as_raw_fd(), packet.as_ptr().cast(), packet.len(), 0) },
        65537
    );
    assert_eq!(
        recv_packet(rx.as_fd(), deadline()).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    let (rx, tx) = pair(false);
    send_packet(tx.as_fd(), b"x", deadline()).unwrap();
    assert!(recv_packet(rx.as_fd(), deadline()).is_err());
}

#[test]
fn inherited_socket_different_sender_is_rejected() {
    let (rx, tx) = pair(true);
    assert!(Command::new("/bin/sh")
        .args(["-c", "printf x"])
        .stdout(Stdio::from(tx))
        .status()
        .unwrap()
        .success());
    assert_eq!(
        recv_packet(rx.as_fd(), deadline()).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
}

#[test]
fn unexpected_rights_closed_even_on_truncation() {
    for (count, bytes) in [(1, 1), (64, 1), (1, 65537)] {
        let (rx, tx) = pair(true);
        let mut pipe = [-1; 2];
        // EOF on the read end proves every received copy of the writer was closed.
        unsafe {
            assert_eq!(
                libc::pipe2(pipe.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC),
                0
            );
            let reader = OwnedFd::from_raw_fd(pipe[0]);
            let writer = OwnedFd::from_raw_fd(pipe[1]);
            let mut data = vec![0u8; bytes];
            let mut iov = libc::iovec {
                iov_base: data.as_mut_ptr().cast(),
                iov_len: bytes,
            };
            let mut control = [0usize; 80];
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            let len = (count * size_of::<i32>()) as u32;
            msg.msg_controllen = libc::CMSG_SPACE(len) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(len) as _;
            for i in 0..count {
                libc::CMSG_DATA(c)
                    .cast::<i32>()
                    .add(i)
                    .write(writer.as_raw_fd());
            }
            assert_eq!(libc::sendmsg(tx.as_raw_fd(), &msg, 0), bytes as isize);
            drop(writer);
            assert_eq!(
                recv_packet(rx.as_fd(), deadline()).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            // Other parallel tests can inherit CLOEXEC writers briefly until exec.
            let mut pfd = libc::pollfd {
                fd: reader.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            assert_eq!(libc::poll(&mut pfd, 1, 3000), 1);
            assert_eq!(
                libc::read(reader.as_raw_fd(), data.as_mut_ptr().cast(), 1),
                0
            );
        }
    }
}

#[test]
fn saturated_send_returns_would_block_without_replay() {
    let (rx, tx) = pair(true);
    let end = deadline();
    // Bound the blocking failure case too, even if MSG_DONTWAIT regresses.
    let socket = std::os::unix::net::UnixDatagram::from(tx);
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut count = 0u32;
    loop {
        assert!(count < 4096 && Instant::now() < end);
        let start = Instant::now();
        match send_packet(socket.as_fd(), &count.to_ne_bytes(), end) {
            Ok(()) => count += 1,
            Err(e) => {
                assert_eq!(e.kind(), ErrorKind::WouldBlock);
                assert!(start.elapsed() < Duration::from_secs(1));
                break;
            }
        }
    }
    assert!(count > 0);
    for i in 0..count {
        assert_eq!(try_recv_packet(rx.as_fd(), end).unwrap().0, i.to_ne_bytes());
    }
    assert_eq!(
        try_recv_packet(rx.as_fd(), end).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}
