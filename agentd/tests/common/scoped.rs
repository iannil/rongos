//! Shared scoped-runtime helpers for integration tests. Guest-only helpers
//! run inside the disposable Linux guest driven by tests/fixtures/scoped_guest.py;
//! they never touch the host and never inherit a grant store across roles.

use std::{
    io::{self, Read, Write},
    os::{
        fd::FromRawFd,
        unix::net::UnixDatagram,
    },
    process::Command,
    time::{Duration, Instant},
};

/// The wire frame budget from the A1 contract: 64 KiB including the prefix.
pub const MAX_PACKET_BYTES: usize = 64 * 1024;
pub const WAIT: Duration = Duration::from_secs(20);

/// One length-prefixed packet from a control stream.
pub fn receive(control: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut prefix = [0; 4];
    control.read_exact(&mut prefix)?;
    let size = u32::from_le_bytes(prefix) as usize;
    assert!(size <= MAX_PACKET_BYTES - 4, "frame budget exceeded");
    let mut buf = vec![0; size + 4];
    buf[..4].copy_from_slice(&prefix);
    control.read_exact(&mut buf[4..])?;
    Ok(buf)
}

/// Children re-exec this exact test binary with a role. The libtest args
/// select `guest::two_service_isolation`, whose first act is to dispatch on
/// `A6_ROLE` (client relay, daemon, …) instead of running the orchestration.
/// Only the environment and the private control stream cross the boundary;
/// the grant store, the authority pins and journal directories never cross it.
pub fn role_command(role: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--ignored", "--nocapture", "--exact", "guest::two_service_isolation"])
        .env_clear()
        .env("RONGOS_TEST_SCOPED_GUEST", "1")
        .env("A6_ROLE", role);
    cmd
}

/// The dedicated guest libtest binary, dispatched by its own role variable.
pub fn guest_test_role(role: &str, env: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new("/guest-test");
    cmd.args([
        "--ignored",
        "--nocapture",
        "--exact",
        "scoped::launch::guest::isolated_probe_guest",
    ])
    .env_clear()
    .env("RONGOS_TEST_SCOPED_GUEST", "1")
    .env("A51_TEST_ROLE", role);
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd
}

/// A real unprivileged client process. After a readiness ping it relays one
/// request packet per reply over the dedicated SOCK_SEQPACKET endpoint. A
/// retired endpoint (revocation) or a silently dropped connection is reported
/// with a single "C" byte so the controller can tell denial-by-closure from a
/// client crash. Guest-only: the endpoint semantics are Linux kernel facts.
/// The relay only ends when its control stream closes or the endpoint is
/// gone; it never returns control to libtest's harness thread.
#[cfg(target_os = "linux")]
pub fn client_relay(socket: &str, uid: u32, gid: u32, timeout: Duration) -> ! {
    assert_eq!(unsafe { libc::geteuid() }, uid, "client must run as its principal uid");
    assert_eq!(unsafe { libc::getegid() }, gid, "client must run as its principal gid");
    let mut control = unsafe { std::os::unix::net::UnixStream::from_raw_fd(0) };
    control.set_read_timeout(Some(WAIT)).unwrap();
    control.write_all(b"R").unwrap();
    loop {
        let Ok(packet) = receive(&mut control) else {
            break;
        };
        let reply = exchange(socket, &packet, timeout);
        match reply {
            Ok(response) => control.write_all(&response).unwrap(),
            Err(()) => {
                let _ = control.write_all(b"C");
                break;
            }
        }
    }
    std::process::exit(0)
}

/// One request packet to one dedicated endpoint. Any connect, send or receive
/// failure collapses to `Err(())`; the controller owns the interpretation.
#[cfg(target_os = "linux")]
fn exchange(socket: &str, packet: &[u8], timeout: Duration) -> Result<Vec<u8>, ()> {
    use std::ptr;
    assert!(socket.len() < 108, "endpoint path must fit sockaddr_un");
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0);
    let sock = unsafe { UnixDatagram::from_raw_fd(fd) };
    sock.set_read_timeout(Some(timeout)).unwrap();
    sock.set_write_timeout(Some(timeout)).unwrap();
    let mut storage: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    storage.sun_family = libc::AF_UNIX as libc::sa_family_t;
    unsafe {
        ptr::copy_nonoverlapping(
            socket.as_ptr(),
            storage.sun_path.as_mut_ptr().cast(),
            socket.len(),
        );
        if libc::connect(
            fd,
            ptr::addr_of!(storage).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as _,
        ) != 0
        {
            return Err(());
        }
    }
    if sock.send(packet).is_err() {
        return Err(());
    }
    let mut response = vec![0; MAX_PACKET_BYTES];
    let len = match sock.recv(&mut response) {
        Ok(len) => len,
        Err(_) => return Err(()),
    };
    if len == 0 {
        return Err(());
    }
    Ok(response[..len].to_vec())
}

/// Poll until `ready` or fail within WAIT. `note` runs every attempt so a
/// hang shows the latest state instead of freezing silently.
pub fn until(mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < WAIT, "condition not reached in time");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Wait for the dedicated endpoint file with its exact retired-proof mode:
/// a bind-owned socket is mode 0o020 (group-writable, never accessible).
pub fn wait_scoped_socket(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    until(|| {
        std::fs::metadata(path)
            .is_ok_and(|m| m.permissions().mode() & 0o7777 == 0o020)
    })
}
