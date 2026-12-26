//! Optional monotonic deadline for synchronous management RPCs. It follows the
//! caller's stack (including nested quota checks), never another connection's
//! thread. No background retries or detached requests after a timeout.
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

thread_local! {
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

pub fn control_deadline() -> Option<Instant> {
    DEADLINE.get()
}

/// Applies to control-plane calls only, never to `Wait`. A nested scope can
/// shorten, but cannot extend, the enclosing request's deadline.
pub fn with_control_deadline<T>(until: Instant, operation: impl FnOnce() -> T) -> T {
    struct Restore(Option<Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DEADLINE.set(self.0);
        }
    }
    let previous = control_deadline();
    let _restore = Restore(previous);
    DEADLINE.set(Some(previous.map_or(until, |outer| outer.min(until))));
    operation()
}

fn remaining(until: Instant) -> io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

struct Channel(UnixStream, Instant);

impl Channel {
    fn connect(path: &Path, until: Instant) -> io::Result<Self> {
        remaining(until)?;
        // Same fail-fast nonblocking UDS connect as the usage projection. A
        // full listen queue must not stall before any IO timeout takes effect.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        addr.sun_family = libc::AF_UNIX as _;
        for (dst, &byte) in addr.sun_path.iter_mut().zip(bytes) {
            *dst = byte as _;
        }
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: exclusive ownership of a new fd passes to stream. The sockaddr
        // is zero-filled and its name occupies fewer bytes than sun_path.
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
        stream.set_nonblocking(true)?;
        if unsafe {
            libc::connect(
                fd,
                std::ptr::addr_of!(addr).cast(),
                std::mem::size_of_val(&addr) as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(stream, until))
    }

    fn transfer(
        &mut self,
        events: libc::c_short,
        mut f: impl FnMut(&mut UnixStream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            remaining(self.1)?;
            match f(&mut self.0) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                result => return result,
            }
            let mut p = libc::pollfd {
                fd: self.0.as_raw_fd(),
                events,
                revents: 0,
            };
            let ms = remaining(self.1)?.as_millis().clamp(1, i32::MAX as u128) as i32;
            if unsafe { libc::poll(&mut p, 1, ms) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
}

impl Read for Channel {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.transfer(libc::POLLIN, |s| s.read(bytes))
    }
}
impl Write for Channel {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.transfer(libc::POLLOUT, |s| s.write(bytes))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn exchange(req: &abi::Request, until: Instant) -> io::Result<abi::Response> {
    let mut channel = Channel::connect(Path::new(&abi::sock_path()), until)?;
    abi::write_msg(&mut channel, req)?;
    let reply = abi::read_msg(&mut channel)?;
    remaining(until)?;
    Ok(reply)
}
