//! Offline A4.2 only. No path, command, environment or policy from the caller.
use super::template::resources::Resources;
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Read},
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    ptr,
    time::Instant,
};

mod child;
mod filter;
use filter::filter;
#[cfg(test)]
mod tests;

pub(super) fn require(ok: bool) -> io::Result<()> {
    ok.then_some(())
        .ok_or(io::ErrorKind::PermissionDenied.into())
}

fn check_files(log: &File, stage: &File) -> io::Result<()> {
    for file in [log, stage] {
        let m = file.metadata()?;
        require(
            m.uid() == 0
                && m.gid() == 0
                && unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) == libc::FD_CLOEXEC },
        )?;
    }
    let m = log.metadata()?;
    let flags = unsafe { libc::fcntl(log.as_raw_fd(), libc::F_GETFL) };
    require(
        m.is_file()
            && m.nlink() == 1
            && m.len() == 0
            && m.mode() & 0o7777 == 0o600
            && flags >= 0
            && flags & (libc::O_ACCMODE | libc::O_APPEND) == libc::O_WRONLY | libc::O_APPEND,
    )?;
    let dir = stage.metadata()?;
    require(
        dir.is_dir()
            && dir.mode() & 0o7777 == 0o700
            && fs::read_dir(format!("/proc/self/fd/{}", stage.as_raw_fd()))?
                .next()
                .is_none(),
    )
}

pub(crate) struct Prepared<'a> {
    _pins: (&'a Resources, &'a File, &'a File),
    pending: Pending,
    child: child::Input,
}

/// After durable Prepared. The manager owns these fresh, private, disjoint
/// objects exclusively and retains the same resources through verification.
pub(crate) fn prepare<'a>(
    resources: &'a Resources,
    log: &'a File,
    stage: &'a File,
    deadline: Instant,
) -> io::Result<Prepared<'a>> {
    check_files(log, stage)?;
    let pre = resources.preflight();
    let files = pre.files();
    let plan = files.plan();
    let deadline = Deadline::new(
        deadline,
        (
            plan.boot_ms,
            plan.boot_deadline_ms.min(plan.grant_boot_deadline_ms),
        ),
        (
            plan.now_ms,
            plan.wall_deadline_ms.min(plan.grant_expires_ms),
        ),
    )?;
    let args = &pre.profile().argv;
    let strings = [
        CString::new(args[0].as_str())?,
        CString::new(args[1].as_str())?,
        CString::new(args[2].as_str())?,
    ];
    let marker = args[1]
        .as_bytes()
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let (pending, descriptors) =
        channels(log.as_raw_fd(), files.entry().as_raw_fd(), marker, deadline)?;
    let asset = files
        .asset()
        .map(|fd| {
            let m = fd.try_clone_to_owned().map(File::from)?.metadata()?;
            Ok::<_, io::Error>((fd.as_raw_fd(), m.len()))
        })
        .transpose()?;
    let child = child::Input {
        argv: [
            strings[0].as_ptr(),
            strings[1].as_ptr(),
            strings[2].as_ptr(),
            ptr::null(),
        ],
        _strings: strings,
        descriptors,
        deadline,
        asset,
        uid: plan.approval.worker_uid,
        gid: plan.approval.worker_gid,
        stage: stage.as_raw_fd(),
        filter: filter()?,
        workspace: files
            .workspace()
            .map_err(|_| io::ErrorKind::PermissionDenied)?
            .as_raw_fd(),
        procs: resources
            .recheck_empty()
            .map_err(|_| io::ErrorKind::PermissionDenied)?
            .as_raw_fd(),
    };
    Ok(Prepared {
        _pins: (resources, log, stage),
        pending,
        child,
    })
}

impl Prepared<'_> {
    #[cfg(test)]
    pub(crate) fn fail_join(&mut self) {
        self.child.procs = -1;
    }

    /// Same thread, immediately under the reaper's Table lock. Bind the PID
    /// before unlocking; caller owns unbound errors, otherwise only reaper waits.
    pub(crate) fn fork(mut self) -> io::Result<Pending> {
        self.child.deadline.check()?;
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            unsafe { child::run(&self.child) }
        }
        self.pending.pid = pid as u32;
        Ok(self.pending)
    }
}

// Convert once, rounding the request deadline down. Bound each poll even
// across suspend or wall-clock adjustments. No allocation on the child path.
#[derive(Clone, Copy)]
struct Deadline([(u64, u64); 3]);
const CLOCKS: [i32; 3] = [
    libc::CLOCK_MONOTONIC,
    libc::CLOCK_BOOTTIME,
    libc::CLOCK_REALTIME,
];
pub(super) fn millis(clock: i32) -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return None;
    }
    u64::try_from(ts.tv_sec)
        .ok()?
        .checked_mul(1000)?
        .checked_add(ts.tv_nsec as u64 / 1_000_000)
}
impl Deadline {
    fn new(request: Instant, boot: (u64, u64), wall: (u64, u64)) -> io::Result<Self> {
        let start = millis(CLOCKS[0]).ok_or(io::ErrorKind::TimedOut)?;
        let ms = request
            .saturating_duration_since(Instant::now())
            .as_millis();
        let end = start.saturating_add(u64::try_from(ms).unwrap_or(u64::MAX));
        let deadline = Self([(start, end), boot, wall]);
        deadline.check()?;
        Ok(deadline)
    }
    fn remaining(self) -> Option<i32> {
        let mut limit = 100;
        for (clock, (start, end)) in CLOCKS.into_iter().zip(self.0) {
            let now = millis(clock)?;
            if now < start || now >= end {
                return None;
            }
            limit = limit.min(end - now);
        }
        Some(limit as i32)
    }
    fn check(self) -> io::Result<()> {
        self.remaining()
            .map(|_| ())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
    // Raw errno only: this also runs in the post-fork child.
    fn readable(self, fd: RawFd) -> Result<(), i32> {
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        while let Some(ms) = self.remaining() {
            // SYS_ppoll writes the remaining interval back. Never reuse it
            // after EINTR: recompute from the original absolute limits.
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: ms as libc::c_long * 1_000_000,
            };
            let n = unsafe {
                libc::syscall(libc::SYS_ppoll, &mut poll, 1, &mut ts, ptr::null::<u8>(), 0)
            };
            if n < 0 {
                let errno = unsafe { *libc::__errno_location() };
                if errno != libc::EINTR {
                    return Err(errno);
                }
            } else if n == 1 {
                if poll.revents & libc::POLLNVAL != 0 {
                    return Err(libc::EBADF);
                }
                return self.remaining().map(|_| ()).ok_or(libc::ETIMEDOUT);
            }
        }
        Err(libc::ETIMEDOUT)
    }
}

// Descriptors 0..=6 are installed from high duplicates, even if agentd was
// launched with missing stdio. Only 0..=3 survive the single execveat.
#[derive(Clone, Copy)]
pub(crate) struct Fds([(u64, u64); 7]);
impl Fds {
    pub(crate) fn verify(&self, pid: u32) -> io::Result<()> {
        let path = format!("/proc/{pid}/fd");
        require(fs::read_dir(&path)?.collect::<io::Result<Vec<_>>>()?.len() == self.0.len())?;
        for (n, &id) in self.0.iter().enumerate() {
            let m = fs::metadata(format!("{path}/{n}"))?;
            require((m.dev(), m.ino()) == id)?;
        }
        Ok(())
    }
}

pub(crate) struct Pending {
    pid: u32,
    release: Release,
    ready: Ready,
}
pub(crate) struct Release {
    gate: UnixStream,
    deadline: Deadline,
    fds: Fds,
}
pub(crate) struct Ready {
    status: File,
    message: File,
    marker: [u8; 32],
    deadline: Deadline,
}

fn pipe() -> io::Result<(File, File)> {
    let mut pair = [-1; 2];
    unsafe {
        if libc::pipe2(pair.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((File::from_raw_fd(pair[0]), File::from_raw_fd(pair[1])))
    }
}
fn channels(
    log: RawFd,
    entry: RawFd,
    marker: [u8; 32],
    deadline: Deadline,
) -> io::Result<(Pending, [File; 7])> {
    let (gate, receive) = UnixStream::pair()?;
    receive.set_nonblocking(true)?;
    let (stdin, _) = pipe()?;
    let (status, report) = pipe()?;
    let (message, ready) = pipe()?;
    let dup = |fd| {
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 7) };
        if copy < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(copy) })
    };
    let files = [
        dup(stdin.as_raw_fd())?,
        dup(log)?,
        dup(log)?,
        dup(ready.as_raw_fd())?,
        dup(entry)?,
        dup(report.as_raw_fd())?,
        dup(receive.as_raw_fd())?,
    ];
    let mut fds = Fds([(0, 0); 7]);
    for (id, file) in fds.0.iter_mut().zip(&files) {
        let m = file.metadata()?;
        *id = (m.dev(), m.ino());
    }
    Ok((
        Pending {
            pid: 0,
            release: Release {
                gate,
                deadline,
                fds,
            },
            ready: Ready {
                status,
                message,
                marker,
                deadline,
            },
        },
        files,
    ))
}

impl Pending {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }
    pub(crate) fn wait_prepared(mut self) -> io::Result<(Release, Ready)> {
        self.ready.status(false)?;
        Ok((self.release, self.ready))
    }
}
impl Drop for Release {
    fn drop(&mut self) {
        // Also shut down duplicates inherited by concurrent forks.
        let _ = self.gate.shutdown(Shutdown::Write);
    }
}
impl Release {
    pub(crate) fn fds(&self) -> Fds {
        self.fds
    }
    /// Only inside the journal's release callback, after the final checks.
    pub(crate) fn send(self) -> io::Result<()> {
        self.deadline.check()?;
        let n = unsafe {
            libc::send(
                self.gate.as_raw_fd(),
                b"G".as_ptr().cast(),
                1,
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if n != 1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
impl Ready {
    fn read(deadline: Deadline, file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
        deadline
            .readable(file.as_raw_fd())
            .map_err(io::Error::from_raw_os_error)?;
        let n = file.read(buf)?;
        deadline.check()?;
        Ok(n)
    }
    // Each status is one atomic i32 write. Only the exec stage expects EOF.
    fn status(&mut self, exec: bool) -> io::Result<()> {
        let mut buf = [0; 4];
        let n = Self::read(self.deadline, &mut self.status, &mut buf)?;
        match (n, i32::from_ne_bytes(buf)) {
            (4, 0) if !exec => Ok(()),
            (0, _) if exec => Ok(()),
            (4, errno) if errno > 0 => Err(io::Error::from_raw_os_error(errno)),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
    pub(crate) fn receive(mut self) -> io::Result<()> {
        self.status(true)?;
        let mut buf = [0; 32];
        require(
            Self::read(self.deadline, &mut self.message, &mut buf)? == 32 && buf == self.marker,
        )?;
        require(Self::read(self.deadline, &mut self.message, &mut buf)? == 0)
    }
}

mod create;
#[cfg(test)]
mod guest;
pub(super) mod inspect;
mod parent;
