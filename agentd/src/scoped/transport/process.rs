//! Kernel evidence for the launcher's trusted unit-to-process mapping.
use super::{denied, peer_cred, Grant, PeerCred, ProcessIdentity};
use std::{
    fs, io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
};

/// Trusted launcher only. Supply the PID of the still-owned child and the
/// actual managed unit instance. The kernel cannot infer a unit from a PID.
/// Never accept these arguments from the service. Publish only after exec,
/// credential drop, cgroup placement and executable verification.
pub fn capture_process(pid: u32, uid: u32, unit_instance: &str) -> io::Result<ProcessIdentity> {
    let pidfd = pin(pid)?;
    Ok(snapshot(pidfd.as_fd(), pid, uid, unit_instance)?.0)
}

pub(in crate::scoped) fn pin(pid: u32) -> io::Result<OwnedFd> {
    if !(1..=i32::MAX as u32).contains(&pid) {
        return Err(denied());
    }
    // SAFETY: pidfd_open returns a new descriptor or -1. No PID-only fallback.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as i32, 0u32) };
    if fd < 0 {
        return Err(denied());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

pub(super) fn peer_pidfd(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    let raw = super::socket_int(fd, libc::SO_PEERPIDFD)?;
    if raw < 0 {
        return Err(denied());
    }
    // SAFETY: SO_PEERPIDFD installs a new fd for the actual connecting task.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

// pidfd_open predates SO_PEERPIDFD. Require both before publishing a name.
fn probe_peer_pidfd() -> io::Result<()> {
    let mut raw = [-1; 2];
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: socketpair fills both slots with new descriptors on success.
    if unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, raw.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let pair = raw.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    alive(peer_pidfd(pair[0].as_fd())?.as_fd())
}

pub(in crate::scoped) fn alive(fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll reads/writes one pollfd. Exit, hangup and errors all deny.
    if unsafe { libc::poll(&mut pfd, 1, 0) } != 0 {
        return Err(denied());
    }
    Ok(())
}

fn status_ids(status: &str, uid: u32) -> io::Result<u32> {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .ok_or_else(denied)
    };
    let number = |s: &str| s.parse::<u32>().map_err(|_| denied());
    let ids = |key| -> io::Result<u32> {
        let values = field(key)?
            .split_ascii_whitespace()
            .map(number)
            .collect::<io::Result<Vec<_>>>()?;
        // Real, effective, saved and fs IDs must agree.
        match values.as_slice() {
            [a, b, c, d] if *a != 0 && *a != u32::MAX && a == b && a == c && a == d => Ok(*a),
            _ => Err(denied()),
        }
    };
    if ids("Uid:")? != uid {
        return Err(denied());
    }
    for group in field("Groups:")?.split_ascii_whitespace() {
        if number(group)? == 0 {
            return Err(denied());
        }
    }
    // CapBnd is an upper bound, not an acquired capability set.
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
        if u64::from_str_radix(field(key)?.trim(), 16) != Ok(0) {
            return Err(denied());
        }
    }
    ids("Gid:")
}

pub(in crate::scoped) fn snapshot(
    pidfd: BorrowedFd<'_>,
    pid: u32,
    uid: u32,
    unit: &str,
) -> io::Result<(ProcessIdentity, PeerCred)> {
    alive(pidfd)?;
    let read = |name: &str| fs::read_to_string(format!("/proc/{pid}/{name}")).map_err(|_| denied());
    let gid = status_ids(&read("status")?, uid)?;
    // comm may itself contain spaces, newlines and ')'. State is field 3.
    let stat = fs::read(format!("/proc/{pid}/stat")).map_err(|_| denied())?;
    let fields = stat.rsplitn(2, |&b| b == b')').next().ok_or_else(denied)?;
    let start_ticks = std::str::from_utf8(fields)
        .map_err(|_| denied())?
        .split_ascii_whitespace()
        .nth(19)
        .ok_or_else(denied)?
        .parse()
        .map_err(|_| denied())?;
    let cgroup = read("cgroup")?;
    let cgroup = cgroup
        .strip_prefix("0::")
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or_else(denied)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| denied())?;
    let id = ProcessIdentity {
        boot_id: boot.trim_end().into(),
        pid,
        start_ticks,
        unit_instance: unit.into(),
        cgroup: cgroup.into(),
    };
    if !id.valid() {
        return Err(denied());
    }
    // Only use numeric /proc lookups while the same pinned process remains alive.
    alive(pidfd)?;
    Ok((id, PeerCred { pid, uid, gid }))
}

pub(in crate::scoped) struct Instance {
    pidfd: OwnedFd,
    grant: Grant,
    pub(in crate::scoped) cred: PeerCred,
}

impl Instance {
    pub(in crate::scoped) fn alive(&self) -> io::Result<()> {
        alive(self.pidfd.as_fd())
    }

    #[cfg(test)]
    pub(in crate::scoped) fn pidfd_for_test(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    pub(in crate::scoped) fn verify(&self) -> io::Result<()> {
        let expected = &self.grant.service_instance;
        let (actual, cred) = snapshot(
            self.pidfd.as_fd(),
            expected.pid,
            self.grant.uid,
            &expected.unit_instance,
        )?;
        if actual != *expected || cred != self.cred {
            return Err(denied());
        }
        Ok(())
    }

    pub(in crate::scoped) fn open(grant: &Grant) -> io::Result<Self> {
        probe_peer_pidfd()?;
        let expected = &grant.service_instance;
        let pidfd = pin(expected.pid)?;
        let (actual, cred) = snapshot(
            pidfd.as_fd(),
            expected.pid,
            grant.uid,
            &expected.unit_instance,
        )?;
        if actual != *expected {
            return Err(denied());
        }
        Ok(Self {
            pidfd,
            grant: grant.clone(),
            cred,
        })
    }
}

pub struct Connection {
    fd: OwnedFd,
    pidfd: OwnedFd,
    grant: Grant,
    cred: PeerCred,
    identity: ProcessIdentity,
}

impl AsFd for Connection {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Connection {
    pub(super) fn authenticate(fd: OwnedFd, instance: &Instance) -> io::Result<Self> {
        let cred = peer_cred(fd.as_fd())?;
        if cred != instance.cred {
            return Err(denied());
        }
        let pidfd = peer_pidfd(fd.as_fd()).map_err(|_| denied())?;
        let grant = &instance.grant;
        let (identity, actual) = snapshot(
            pidfd.as_fd(),
            cred.pid,
            cred.uid,
            &grant.service_instance.unit_instance,
        )?;
        // Both pidfds have overlapping lifetimes with the same kernel peer PID.
        // A reused number cannot satisfy both liveness checks.
        alive(instance.pidfd.as_fd())?;
        if identity != grant.service_instance || actual != cred {
            return Err(denied());
        }
        Ok(Self {
            fd,
            pidfd,
            grant: grant.clone(),
            cred,
            identity,
        })
    }

    pub fn identity(&self) -> &ProcessIdentity {
        &self.identity
    }
    pub fn cred(&self) -> PeerCred {
        self.cred
    }

    /// Pass the independently reloaded grant, including at the delivery boundary.
    /// The policy validation timestamp may change, but no persisted field may.
    pub fn verify(&self, current: &Grant) -> io::Result<()> {
        if **current != *self.grant || peer_cred(self.as_fd())? != self.cred {
            return Err(denied());
        }
        let (id, cred) = snapshot(
            self.pidfd.as_fd(),
            self.cred.pid,
            self.cred.uid,
            &self.identity.unit_instance,
        )?;
        if id != self.identity || cred != self.cred {
            return Err(denied());
        }
        Ok(())
    }
}
