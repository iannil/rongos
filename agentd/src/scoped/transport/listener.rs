use super::{denied, process::Instance, socket_int, Connection, Grant, MAX_PACKET_BYTES};
use crate::scoped::wire::valid_id;
use std::{
    fs::{self, File, Metadata, Permissions},
    io,
    mem::{size_of, zeroed},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::fs::{chown, FileTypeExt, MetadataExt, PermissionsExt},
    },
    path::PathBuf,
    ptr,
};

fn check(value: i32) -> io::Result<i32> {
    if value < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

pub(super) fn capacity(fd: BorrowedFd<'_>) -> io::Result<()> {
    // Linux AF_UNIX reserves space for overhead. Require double the frame
    // size rather than relying on exact per-kernel accounting.
    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        if socket_int(fd, opt)? < (2 * MAX_PACKET_BYTES) as i32 {
            return Err(io::ErrorKind::Unsupported.into());
        }
    }
    if socket_int(fd, libc::SO_PASSCRED)? != 1 {
        return Err(denied());
    }
    Ok(())
}

fn trusted(dir: &File) -> io::Result<Metadata> {
    let m = dir.metadata()?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(denied());
    }
    Ok(m)
}

// Keep the directory and filesystem socket inode pinned. The socket fd itself
// refers to a different (sockfs) inode. Only the trusted manager may mutate
// directory entries, and it must serialize publication and cleanup.
struct Endpoint {
    dir: File,
    path: PathBuf,
    inode: File,
    gid: u32,
    mode: u32,
}
impl Endpoint {
    fn matches(&self) -> io::Result<()> {
        trusted(&self.dir)?;
        let held = self.inode.metadata()?;
        let m = fs::symlink_metadata(&self.path)?;
        if !m.file_type().is_socket()
            || m.nlink() != 1
            || m.dev() != held.dev()
            || m.ino() != held.ino()
            || m.uid() != 0
            || m.gid() != self.gid
            || m.mode() & 0o7777 != self.mode
        {
            return Err(denied());
        }
        Ok(())
    }

    fn create(dir: &File, principal: &str, gid: u32, fd: BorrowedFd<'_>) -> io::Result<Self> {
        let dir = dir.try_clone()?;
        let parent = trusted(&dir)?;
        if !valid_id(principal) || unsafe { libc::geteuid() } != 0 {
            return Err(denied());
        }
        // A leading dot is never a valid principal. A stale staging name is
        // an exclusive-bind conflict, not permission to clean up a stranger.
        let leaf = format!(".new-{principal}");
        let path = PathBuf::from(format!("/proc/self/fd/{}/{leaf}", dir.as_raw_fd()));
        let bytes = path.as_os_str().as_encoded_bytes();
        // SAFETY: zeroed sockaddr supplies the terminating NUL, with length
        // checked before copying. Linux copies the socket mode at bind time.
        let mut addr: libc::sockaddr_un = unsafe { zeroed() };
        addr.sun_family = libc::AF_UNIX as _;
        if bytes.len() >= addr.sun_path.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        unsafe {
            ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                addr.sun_path.as_mut_ptr().cast(),
                bytes.len(),
            );
            check(libc::fchmod(fd.as_raw_fd(), 0))?;
            // Exclusive bind. Never unlink an existing entry, even a stale socket.
            check(libc::bind(
                fd.as_raw_fd(),
                ptr::addr_of!(addr).cast(),
                size_of::<libc::sockaddr_un>() as _,
            ))?;
        }
        #[cfg(test)]
        crate::scoped::online::publication::checkpoint(&path, 0);
        // Without a pinned, matching inode leave any residue for the operator.
        // The musl guest must pin the socket inode without attempting a
        // regular open on a socket (ENXIO). Use the original directory fd.
        let name = std::ffi::CString::new(leaf)?;
        // SAFETY: valid single-component name, owned fd on success only.
        let inode = unsafe {
            let raw = libc::syscall(
                libc::SYS_openat,
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            );
            File::from_raw_fd(check(raw as i32)?)
        };
        let initial_gid = if parent.mode() & 0o2000 != 0 {
            parent.gid()
        } else {
            unsafe { libc::getegid() }
        };
        let mut entry = Self {
            dir,
            path,
            inode,
            gid: initial_gid,
            mode: 0,
        };
        entry.matches()?;
        let pinned = format!("/proc/self/fd/{}", entry.inode.as_raw_fd());
        chown(&pinned, None, Some(gid))?;
        entry.gid = gid;
        fs::set_permissions(&pinned, Permissions::from_mode(0o020))?;
        entry.mode = 0o020;
        entry.matches()?;
        Ok(entry)
    }

    /// Only a listening socket may acquire the public name. Never fall back
    /// to a replacing rename, even when the filesystem lacks NOREPLACE.
    fn publish(&mut self, principal: &str) -> io::Result<()> {
        self.matches()?;
        let dir = self.dir.as_raw_fd();
        let leaf = format!("{principal}.sock");
        let source =
            std::ffi::CString::new(self.path.file_name().ok_or_else(denied)?.as_encoded_bytes())?;
        let target = std::ffi::CString::new(leaf.as_str())?;
        // SAFETY: both single-component C strings and the pinned directory
        // remain live throughout the syscall. The trusted writer serializes it.
        check(unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir,
                source.as_ptr(),
                dir,
                target.as_ptr(),
                libc::RENAME_NOREPLACE,
            ) as i32
        })?;
        self.path.set_file_name(leaf);
        self.matches()
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        if self.matches().is_ok() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// `<principal>.sock`, root-owned and writable only by the verified service's
/// dedicated primary group. The launcher must control group membership. The
/// socket directory and its parents must permit client traversal. Occupied
/// names require administrator verification and cleanup, never auto-adoption.
pub struct Listener {
    fd: OwnedFd,
    endpoint: Endpoint,
    instance: Instance,
}
impl AsFd for Listener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
impl Listener {
    const BACKLOG: i32 = 32;
    /// Use the socket directory from config::directories and a current trusted
    /// grant. Keep this listener bound to the original grant until retirement.
    pub fn bind(dir: &File, grant: &Grant) -> io::Result<Self> {
        let instance = Instance::open(grant)?;
        let kind = libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        // SAFETY: socket returns a new descriptor. PASSCRED is set before
        // listen so packets queued before accept also carry credentials.
        let fd = unsafe { OwnedFd::from_raw_fd(check(libc::socket(libc::AF_UNIX, kind, 0))?) };
        let enabled = 1i32;
        unsafe {
            check(libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                ptr::addr_of!(enabled).cast(),
                size_of::<i32>() as _,
            ))?;
        }
        capacity(fd.as_fd())?;
        let mut endpoint = Endpoint::create(dir, &grant.principal, instance.cred.gid, fd.as_fd())?;
        #[cfg(test)]
        crate::scoped::online::publication::checkpoint(&endpoint.path, 0o020);
        // SAFETY: fd is an exclusively bound, permission-checked socket.
        check(unsafe { libc::listen(fd.as_raw_fd(), Self::BACKLOG) })?;
        endpoint.publish(&grant.principal)?;
        Ok(Self {
            fd,
            endpoint,
            instance,
        })
    }

    pub(in crate::scoped) fn verify(&self) -> io::Result<()> {
        self.endpoint.matches()?;
        self.instance.verify()
    }

    /// One attempt only. Reserve admission capacity before calling. A failed
    /// peer verification closes the new descriptor without disclosing identity.
    pub fn accept(&self) -> io::Result<Connection> {
        self.endpoint.matches()?;
        let fd = self.accept_fd()?;
        capacity(fd.as_fd())?;
        Connection::authenticate(fd, &self.instance)
    }

    /// Drop a stale backlog without authenticating it. Linux may queue one
    /// extra connection. Allow one more probe for EAGAIN, then yield to peers.
    pub(in crate::scoped) fn drain_expired(&self) -> Option<std::time::Instant> {
        for _ in 0..Self::BACKLOG + 2 {
            let before = std::time::Instant::now();
            if let Err(e) = self.accept_fd() {
                return (e.kind() == io::ErrorKind::WouldBlock).then_some(before);
            }
        }
        None
    }

    fn accept_fd(&self) -> io::Result<OwnedFd> {
        // SAFETY: no address requested, accept4 atomically sets both flags.
        let raw = unsafe {
            libc::accept4(
                self.fd.as_raw_fd(),
                ptr::null_mut(),
                ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        Ok(unsafe { OwnedFd::from_raw_fd(check(raw)?) })
    }
}
