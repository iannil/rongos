//! All names are fixed by this module. The manager supplies an already pinned,
//! private directory on a local filesystem with flock and durable directory sync.
use super::{invalid, MAX_BYTES};
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

const LOCK: &CStr = c"writer.lock";
const STATE: &CStr = c"state";
const TEMP: &CStr = c"state.next";

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn root(dir: &File, owner: u32) -> io::Result<()> {
    let m = dir.metadata()?;
    if !m.is_dir() || m.uid() != owner || m.mode() & 0o7777 != 0o700 || m.nlink() == 0 {
        return Err(invalid());
    }
    Ok(())
}

// Check before opening (devices, FIFOs), then check the opened object as well.
fn stat(dir: &File, name: &CStr) -> io::Result<Option<libc::stat>> {
    let mut st = std::mem::MaybeUninit::uninit();
    // SAFETY: valid borrowed fd and C string; success initializes st.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if let Err(e) = check(rc) {
        return if e.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(e)
        };
    }
    let st = unsafe { st.assume_init() };
    if st.st_mode & (libc::S_IFMT | 0o7777) != libc::S_IFREG | 0o600
        || st.st_nlink != 1
        || st.st_uid != dir.metadata()?.uid()
    {
        return Err(invalid());
    }
    Ok(Some(st))
}

fn open(dir: &File, name: &CStr, create: bool) -> io::Result<File> {
    let before = stat(dir, name)?;
    if create == before.is_some() {
        return Err(invalid());
    }
    let flags = libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | if create {
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY
        } else if name == LOCK {
            libc::O_RDWR
        } else {
            libc::O_RDONLY
        };
    // SAFETY: fixed single component, valid dirfd, promoted variadic mode.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, 0o600 as libc::c_int) };
    check(fd)?;
    // SAFETY: openat returned a new owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata()?;
    if !m.is_file()
        || m.mode() & 0o7777 != 0o600
        || m.nlink() != 1
        || m.uid() != dir.metadata()?.uid()
        || before.is_some_and(|st| st.st_ino != m.ino() || st.st_dev as u64 != m.dev())
    {
        return Err(invalid());
    }
    Ok(file)
}

pub(in crate::scoped) struct Writer {
    dir: File,
    lock: File,
    owner: u32,
}
impl Writer {
    pub fn acquire(dir: File, owner: u32, first: bool) -> io::Result<Self> {
        root(&dir, owner)?;
        if first && stat(&dir, STATE)?.is_some() {
            return Err(invalid());
        }
        let lock = open(&dir, LOCK, first)?;
        // SAFETY: lock remains open for the lifetime of this non-cloneable writer.
        check(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) })?;
        let writer = Self { dir, lock, owner };
        writer.ready()?;
        if first {
            writer.dir.sync_all()?;
        }
        Ok(writer)
    }

    #[cfg(target_os = "linux")]
    pub fn lock_id(&self) -> io::Result<(u64, u64)> {
        self.ready()?;
        let m = self.lock.metadata()?;
        Ok((m.dev(), m.ino()))
    }

    fn ready(&self) -> io::Result<()> {
        root(&self.dir, self.owner)?;
        let st = stat(&self.dir, LOCK)?.ok_or_else(invalid)?;
        let m = self.lock.metadata()?;
        if st.st_ino != m.ino()
            || st.st_dev as u64 != m.dev()
            || m.len() != 0
            || stat(&self.dir, TEMP)?.is_some()
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn read(&self) -> io::Result<Vec<u8>> {
        self.ready()?;
        let file = open(&self.dir, STATE, false)?;
        if file.metadata()?.len() > MAX_BYTES {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid());
        }
        Ok(bytes)
    }

    // A nonempty lock blocks recovery. Only a successful sync makes it durable.
    pub fn pending(&self, dirty: bool) -> io::Result<()> {
        #[cfg(test)]
        inject(Fault::PendingSetLen(dirty))?;
        self.lock.set_len(u64::from(dirty))?;
        #[cfg(test)]
        inject(Fault::PendingSync(dirty))?;
        self.lock.sync_all()
    }
    /// Only the outer authority lacks another durable pending marker above it.
    #[cfg(target_os = "linux")]
    pub fn finish_handoff(&self) -> io::Result<()> {
        self.handoff(false)
    }
    #[cfg(target_os = "linux")]
    pub fn begin_handoff(&self) -> io::Result<()> {
        self.handoff(true)
    }
    #[cfg(target_os = "linux")]
    fn handoff(&self, dirty: bool) -> io::Result<()> {
        // Both a failed initial set_len and a failed clear sync can leave a
        // reusable zero length. Reserve a reference before either write.
        let guard = self.lock.try_clone()?;
        let Err(error) = self.pending(dirty) else {
            return Ok(());
        };
        if self.pending(true).is_err() {
            // A leftover state.next already fences every acquire via ready().
            // Never remove this evidence automatically, even if syncing fails.
            let witness = open(&self.dir, TEMP, true)
                .and_then(|file| file.sync_all())
                .and_then(|()| self.dir.sync_all());
            if witness.is_err() {
                // No stable write can be assumed. Keep this authority locked
                // until process exit. Require external reconciliation before
                // restart, since flock cannot survive a crash or exec.
                std::mem::forget(guard);
                return Err(io::Error::other(
                    "authority locked, reconcile before restart",
                ));
            }
        }
        Err(error)
    }

    pub fn commit(&self, bytes: &[u8]) -> io::Result<()> {
        commit_record(&self.dir, "state", bytes)
    }
}

fn commit_record(dir: &File, key: &str, bytes: &[u8]) -> io::Result<()> {
    if key != "state" || bytes.len() as u64 > MAX_BYTES {
        return Err(invalid());
    }
    stat(dir, STATE)?;
    let mut temp = open(dir, TEMP, true)?;
    let fd = dir.as_raw_fd();
    let result = (|| {
        #[cfg(test)]
        inject(Fault::Write)?;
        temp.write_all(bytes)?;
        #[cfg(test)]
        inject(Fault::FileSync)?;
        temp.sync_all()?;
        #[cfg(test)]
        inject(Fault::Rename)?;
        // SAFETY: both fixed names are relative to the same live directory.
        check(unsafe { libc::renameat(fd, TEMP.as_ptr(), fd, STATE.as_ptr()) })
    })();
    if let Err(e) = result {
        // SAFETY: only the exclusive creator cleans up, and only before rename.
        unsafe { libc::unlinkat(fd, TEMP.as_ptr(), 0) };
        return Err(e);
    }
    #[cfg(test)]
    inject(Fault::DirSync)?;
    dir.sync_all()
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::scoped) enum Fault {
    #[cfg(target_os = "linux")]
    SyncAndRearm(bool),
    #[cfg(target_os = "linux")]
    AllowedDecisionWrite,
    PendingSetLen(bool),
    PendingSync(bool),
    Write,
    FileSync,
    Rename,
    DirSync,
}
#[cfg(test)]
thread_local! {static FAULT:std::cell::Cell<Option<Fault>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
pub(in crate::scoped) fn fail_next(f: Fault) {
    FAULT.set(Some(f));
}
#[cfg(all(test, target_os = "linux"))]
pub(super) fn arm_allowed_decision_write() {
    if FAULT.get() == Some(Fault::AllowedDecisionWrite) {
        fail_next(Fault::Write);
    }
}
#[cfg(all(test, target_os = "linux"))]
pub(in crate::scoped) fn fail_clear_and_rearm() {
    fail_next(Fault::SyncAndRearm(false));
}
#[cfg(test)]
fn inject(f: Fault) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if matches!(FAULT.get(), Some(Fault::SyncAndRearm(dirty)) if f == Fault::PendingSync(dirty)) {
        fail_next(Fault::PendingSetLen(true));
        return Err(io::Error::other("injected marker sync failure"));
    }
    if FAULT.get() == Some(f) {
        FAULT.set(None);
        return Err(io::Error::other("injected I/O failure"));
    }
    Ok(())
}
