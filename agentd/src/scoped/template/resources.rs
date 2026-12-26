//! The manager owns exclusive cgroup delegation, worker reservation, instance
//! generation and serialization, including mkdir-to-open and check-to-unlink.
//! Only after durable Prepared may the manager create a leaf. No launch authority.
//! Before release A4.2 must recheck live authorization, revocation, peer, approval
//! and original deadlines, verify the actual child and membership, deny inheritance
//! of all unrelated fds, clear groups and capabilities, and verify the worker IDs,
//! private namespaces, restricted mount view, no_new_privs and seccomp filter.
use super::{Limits, ENTRY_NAME};
use crate::{cgroup, sandbox::SandboxPolicy};

/// Fixed requirements for the child. Neither this nor an empty leaf proves isolation.
#[non_exhaustive]
pub struct Profile {
    pub argv: [String; 3],
    pub env: [String; 0],
    pub supplementary_groups: [u32; 0],
    pub sandbox: SandboxPolicy,
}

fn profile(
    (uid, gid): (u32, u32),
    reserved: (u32, u32),
    marker: &str,
    run_ms: u64,
) -> Option<Profile> {
    if (uid, gid) != reserved
        || [uid, gid].iter().any(|&id| id == 0 || id == u32::MAX)
        || marker.len() != 32
        || !marker
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some(Profile {
        argv: [ENTRY_NAME.into(), marker.into(), run_ms.to_string()],
        env: [],
        supplementary_groups: [],
        sandbox: SandboxPolicy {
            uid: Some(uid),
            gid: Some(gid),
            isolate_net: true,
            isolate_pid: false,
            isolate_mnt: true,
            isolate_uts_ipc: true,
            no_new_privs: true,
            seccomp: true,
        },
    })
}

// A 100 ms period needs at least 1000 us of quota. Never round memory up.
fn representable(q: &Limits, page: u64) -> bool {
    q.valid() && q.pids_max == 1 && q.cpu_ms >= 10 && page != 0 && q.mem_bytes % page == 0
}

fn limit_settings(q: &Limits) -> [(&'static str, String); 4] {
    [
        ("cpu.max", cgroup::cpu_max_line(q.cpu_ms)),
        ("memory.max", q.mem_bytes.to_string()),
        ("pids.max", cgroup::pids_max_line(q.pids_max)),
        ("cpu.max.burst", "0".into()),
    ]
}

fn exact_limits(q: &Limits, actual: [&str; 4]) -> bool {
    q.valid()
        && q.pids_max == 1
        && limit_settings(q)
            .into_iter()
            .zip(actual)
            .all(|((_, expected), line)| line.strip_suffix('\n').unwrap_or(line) == expected)
}

fn controllers(text: &str) -> bool {
    ["cpu", "memory", "pids"]
        .iter()
        .all(|&name| text.split_ascii_whitespace().any(|s| s == name))
}

fn controlled(uid: u32, gid: u32, mode: u32, required: u32) -> bool {
    uid == 0 && gid == 0 && mode & 0o7022 == 0 && mode & required == required
}

fn field(text: &str, key: &str, value: &str) -> bool {
    let mut rows = text
        .lines()
        .map(str::split_ascii_whitespace)
        .filter(|row| row.clone().next() == Some(key));
    rows.next().is_some_and(|row| row.eq([key, value])) && rows.next().is_none()
}

fn leaf_matches(pid: Option<u32>, stat: &str, events: &str, pids: &str, procs: &str) -> bool {
    let count = match pid {
        None if procs.is_empty() => "0",
        Some(id) if id != 0 && procs == format!("{id}\n") => "1",
        _ => return false,
    };
    pids.strip_suffix('\n').unwrap_or(pids) == count
        && field(stat, "nr_descendants", "0")
        && field(stat, "nr_dying_descendants", "0")
        && field(events, "populated", count)
        && field(events, "frozen", "0")
}

#[cfg(target_os = "linux")]
pub(in crate::scoped) fn sealed(flags: i32) -> bool {
    const REQUIRED: i32 = libc::F_SEAL_WRITE
        | libc::F_SEAL_GROW
        | libc::F_SEAL_SHRINK
        | libc::F_SEAL_EXEC
        | libc::F_SEAL_SEAL;
    flags >= 0 && flags & REQUIRED == REQUIRED
}

fn live(start: u64, now: u64, deadline: u64, grant: u64) -> bool {
    now >= start && now < deadline && now < grant
}

fn delegated(relative: &str) -> bool {
    relative.split('/').next() != Some("agents")
        && relative.split('/').all(|s| !matches!(s, "" | "." | ".."))
        && !relative
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .bytes()
            .all(|b| b.is_ascii_digit())
}

fn capable(effective: u64) -> bool {
    // Linux CAP_SETGID, CAP_SETUID, CAP_SYS_CHROOT and CAP_SYS_ADMIN.
    const REQUIRED: u64 = (1 << 6) | (1 << 7) | (1 << 18) | (1 << 21);
    effective & REQUIRED == REQUIRED
}

fn setgroups_allowed(control: std::io::Result<&str>, absent: impl FnMut(&str) -> bool) -> bool {
    match control {
        Ok(text) => matches!(text, "allow\n" | "allow"),
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
            ["setgroups", "uid_map", "gid_map", "ns/user"]
                .into_iter()
                .all(absent)
        }
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "linux")]
mod linux {
    use super::super::files::Prepared;
    use super::*;
    use std::{
        ffi::CString,
        fs::{self, File},
        io::{self, Read, Write},
        os::{
            fd::{AsFd, AsRawFd, BorrowedFd},
            unix::fs::{MetadataExt, OpenOptionsExt},
        },
    };

    #[derive(Debug, PartialEq, Eq)]
    pub enum Error {
        Input,
        Workspace,
        Deadline,
        Isolation,
        Parent,
        ReadOnly,
        Leaf,
    }

    pub struct Preflight {
        files: Prepared,
        profile: Profile,
        parent: File,
        relative: String,
        leaf_name: String,
    }

    pub struct Resources {
        preflight: Preflight,
        leaf: File,
        procs: File,
    }

    /// Dropping the fds never removes the leaf. Only the manager knows whether
    /// fork was avoided or the sole reaper has confirmed exit.
    #[must_use]
    pub(crate) struct LeafGuard {
        parent: File,
        relative: String,
        name: String,
        leaf: File,
    }

    impl LeafGuard {
        pub(crate) fn verify(&self, r: &Resources) -> io::Result<()> {
            let p = &r.preflight;
            require(self.relative == p.relative && self.name == p.leaf_name)?;
            same(&self.parent, &p.parent)?;
            same(&self.leaf, &r.leaf)?;
            require(r.recheck_empty().is_ok())
        }

        /// Call only before fork or after confirmed exit, even on failure.
        /// Expired deadlines and partially written limits must not block rollback.
        pub(crate) fn cleanup(self) -> io::Result<()> {
            let name = CString::new(self.name.as_str())?;
            check_parent(&self.parent, &self.relative)?;
            check_membership(&self.leaf, None)?;
            same(&self.leaf, &directory(&self.parent, &self.name)?)?;
            // SAFETY: both objects stay pinned. The sole writer serializes this
            // name through unlinkat, which also refuses a populated cgroup.
            if unsafe { libc::unlinkat(self.parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) }
                != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    /// `reserved`, `marker` and `parent` come independently from the trusted
    /// manager, never the request, manifest or daemon environment. A4.1a already
    /// excludes the authenticated service UID/GID. Only the same Prepared moves on.
    pub fn preflight(
        files: Prepared,
        reserved: (u32, u32),
        marker: &str,
        parent: &File,
    ) -> Result<Preflight, Error> {
        let plan = files.plan();
        let a = &plan.approval;
        let profile = profile((a.worker_uid, a.worker_gid), reserved, marker, plan.run_ms)
            .ok_or(Error::Input)?;
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page <= 0 || !representable(&plan.limits, page as u64) {
            return Err(Error::Input);
        }
        check_files(&files)?;
        let parent = parent.try_clone().map_err(|_| Error::Parent)?;
        let path = fs::read_link(format!("/proc/self/fd/{}", parent.as_raw_fd()))
            .map_err(|_| Error::Parent)?;
        let relative = path
            .strip_prefix(cgroup::CGROUP_BASE)
            .ok()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let pre = Preflight {
            files,
            profile,
            parent,
            relative: relative.into(),
            leaf_name: format!("task-{marker}"),
        };
        pre.recheck()?;
        Ok(pre)
    }

    impl Preflight {
        pub fn files(&self) -> &Prepared {
            &self.files
        }
        pub fn profile(&self) -> &Profile {
            &self.profile
        }
        pub fn parent(&self) -> BorrowedFd<'_> {
            self.parent.as_fd()
        }
        pub fn leaf_name(&self) -> &str {
            &self.leaf_name
        }

        /// Pin the expected name and parent identity before Prepared, without creating a leaf.
        pub(in crate::scoped) fn recovery_group(&self) -> io::Result<(String, (u64, u64))> {
            let path = format!("/{}/{}", self.relative, self.leaf_name);
            recovery_parts(&path, &self.profile.argv[1])?;
            require(writable_cgroup2(&self.parent).is_ok())?;
            check_parent(&self.parent, &self.relative)?;
            Ok((path, id(&self.parent)?))
        }

        pub fn recheck(&self) -> Result<(), Error> {
            writable_cgroup2(&self.parent)?;
            check_parent(&self.parent, &self.relative).map_err(|_| Error::Parent)?;
            check_isolation()?;
            check_files(&self.files)
        }

        /// The system manager must have persisted Prepared and reserved this
        /// unique name. Never adopt or roll back an existing or unpinned entry.
        pub(crate) fn create_leaf(&self) -> io::Result<LeafGuard> {
            require(self.recheck().is_ok())?;
            let parent = self.parent.try_clone()?;
            let name = CString::new(self.leaf_name.as_str())?;
            // SAFETY: name is a validated single component and parent stays open.
            if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let leaf = directory(&parent, &self.leaf_name)?;
            let guard = LeafGuard {
                parent,
                relative: self.relative.clone(),
                name: self.leaf_name.clone(),
                leaf,
            };
            if let Err(err) = self.configure(&guard.leaf) {
                guard.cleanup()?;
                return Err(err);
            }
            Ok(guard)
        }

        fn configure(&self, leaf: &File) -> io::Result<()> {
            check_membership(leaf, None)?;
            let limits = &self.files.plan().limits;
            for (name, value) in limit_settings(limits) {
                let mut file = open(leaf, name, libc::O_WRONLY, 0o600)?;
                // Each write is a separate cgroup command. Never retry a suffix.
                require(file.write(value.as_bytes())? == value.len())?;
            }
            check_leaf(leaf, limits, None)?;
            same(leaf, &directory(&self.parent, &self.leaf_name)?)?;
            require(self.recheck().is_ok())
        }

        /// Only after durable Prepared and exclusive creation by the manager.
        /// Hold the advisory lock across all subsequent empty-leaf checks.
        pub fn bind_empty(self) -> Result<Resources, Error> {
            self.recheck()?;
            let leaf = directory(&self.parent, &self.leaf_name).map_err(|_| Error::Leaf)?;
            lock_leaf(&leaf).map_err(|_| Error::Leaf)?;
            let procs =
                open(&leaf, "cgroup.procs", libc::O_RDWR, 0o600).map_err(|_| Error::Leaf)?;
            let bound = Resources {
                preflight: self,
                leaf,
                procs,
            };
            bound.recheck_empty()?;
            Ok(bound)
        }
    }

    impl Resources {
        pub fn preflight(&self) -> &Preflight {
            &self.preflight
        }
        pub fn leaf(&self) -> BorrowedFd<'_> {
            self.leaf.as_fd()
        }

        /// Reopen only for comparison. Return the original membership fd to the
        /// trusted parent. After joining, A4.2 must verify actual membership instead.
        pub fn recheck_empty(&self) -> Result<BorrowedFd<'_>, Error> {
            self.recheck(None)?;
            Ok(self.procs.as_fd())
        }

        /// The parent must independently match the child's procfs cgroup and
        /// process instance before release. A PID alone is not an identity.
        pub(crate) fn member(&self, pid: u32) -> io::Result<(String, (u64, u64))> {
            require(self.recheck(Some(pid)).is_ok())?;
            let p = &self.preflight;
            Ok((format!("/{}/{}", p.relative, p.leaf_name), id(&self.leaf)?))
        }

        fn recheck(&self, pid: Option<u32>) -> Result<(), Error> {
            let p = &self.preflight;
            let leaf = directory(&p.parent, &p.leaf_name).map_err(|_| Error::Leaf)?;
            same(&leaf, &self.leaf).map_err(|_| Error::Leaf)?;
            let procs =
                check_leaf(&self.leaf, &p.files.plan().limits, pid).map_err(|_| Error::Leaf)?;
            same(&procs, &self.procs).map_err(|_| Error::Leaf)?;
            p.recheck()
        }
    }

    fn check_files(files: &Prepared) -> Result<(), Error> {
        files.workspace().map_err(|_| Error::Workspace)?;
        // Prepared verified the digests on these same sealed snapshots.
        for fd in [Some(files.entry()), files.asset()].into_iter().flatten() {
            if !sealed(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) }) {
                return Err(Error::Input);
            }
        }
        let p = files.plan();
        let boot = millis(libc::CLOCK_BOOTTIME)?;
        let wall = millis(libc::CLOCK_REALTIME)?;
        if !live(
            p.boot_ms,
            boot,
            p.boot_deadline_ms,
            p.grant_boot_deadline_ms,
        ) || !live(p.now_ms, wall, p.wall_deadline_ms, p.grant_expires_ms)
        {
            return Err(Error::Deadline);
        }
        Ok(())
    }

    fn millis(clock: libc::clockid_t) -> Result<u64, Error> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
            return Err(Error::Deadline);
        }
        u64::try_from(ts.tv_sec)
            .ok()
            .and_then(|s| s.checked_mul(1000))
            .and_then(|ms| ms.checked_add(ts.tv_nsec as u64 / 1_000_000))
            .ok_or(Error::Deadline)
    }

    // Bind the calling thread by numeric IDs on procfs. openat2 rejects masked
    // components, symlinks and nested mounts, including procfs bind mounts.
    fn proc_thread() -> io::Result<File> {
        let root = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open("/proc")?;
        let mut stat = std::mem::MaybeUninit::uninit();
        // SAFETY: only read stat after successful initialization.
        require(
            unsafe { libc::fstatfs(root.as_raw_fd(), stat.as_mut_ptr()) } == 0
                && unsafe { stat.assume_init() }.f_type as u64 == libc::PROC_SUPER_MAGIC as u64,
        )?;
        let name = format!("{}/task/{}", std::process::id(), unsafe { libc::gettid() });
        require(fs::read_link("/proc/thread-self")? == std::path::Path::new(&name))?;
        let thread = cgroup::open_beneath(&root, &name, libc::O_DIRECTORY)?;
        same(&thread, &File::open("/proc/thread-self")?)?;
        Ok(thread)
    }

    // CONFIG_USER_NS=n omits all four interfaces. Require agreement between
    // directory enumeration and independent no-follow lookups on the pinned
    // tree. A missing parent, unreadable entry, or partial view proves nothing.
    fn absent_interface(thread: &File, name: &str) -> io::Result<bool> {
        let (dir, path, entry, sentinel) = if let Some(entry) = name.strip_prefix("ns/") {
            (
                cgroup::open_beneath(thread, "ns", libc::O_DIRECTORY)?,
                "/proc/thread-self/ns",
                entry,
                "mnt",
            )
        } else {
            (thread.try_clone()?, "/proc/thread-self", name, "status")
        };
        same(&dir, &File::open(path)?)?;
        let mut complete = false;
        for item in fs::read_dir(path)? {
            let file = item?.file_name();
            if file == entry {
                return Ok(false);
            }
            complete |= file == sentinel;
        }
        same(&dir, &File::open(path)?)?;
        Ok(complete
            && cgroup::open_beneath(&dir, entry, libc::O_PATH)
                .is_err_and(|err| err.raw_os_error() == Some(libc::ENOENT)))
    }

    fn may_setgroups(thread: &File) -> io::Result<bool> {
        let text;
        let control = match cgroup::open_beneath(thread, "setgroups", libc::O_RDONLY) {
            Ok(file) => {
                text = std::io::read_to_string(file)?;
                Ok(text.as_str())
            }
            Err(err) => Err(err),
        };
        Ok(setgroups_allowed(control, |name| {
            absent_interface(thread, name).unwrap_or(false)
        }))
    }

    /// Read-only probes on the thread that will create the child. These cannot
    /// prove that the eventual unshare, mounts, credential drop or filter succeed.
    pub fn check_isolation() -> Result<(), Error> {
        let thread = proc_thread().map_err(|_| Error::Isolation)?;
        let status = cgroup::open_beneath(&thread, "status", libc::O_RDONLY)
            .and_then(io::read_to_string)
            .map_err(|_| Error::Isolation)?;
        let caps = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
            .ok_or(Error::Isolation)?;
        if !capable(caps) || !may_setgroups(&thread).map_err(|_| Error::Isolation)? {
            return Err(Error::Isolation);
        }
        for (name, kind) in [
            ("net", libc::CLONE_NEWNET),
            ("mnt", libc::CLONE_NEWNS),
            ("ipc", libc::CLONE_NEWIPC),
            ("uts", libc::CLONE_NEWUTS),
        ] {
            let ns =
                File::open(format!("/proc/thread-self/ns/{name}")).map_err(|_| Error::Isolation)?;
            if unsafe { libc::ioctl(ns.as_raw_fd(), libc::NS_GET_NSTYPE) } != kind {
                return Err(Error::Isolation);
            }
        }
        let action = libc::SECCOMP_RET_ERRNO;
        // SAFETY: both queries are non-mutating. The action lives through syscall.
        if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } < 0
            || unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_GET_ACTION_AVAIL,
                    0,
                    &action,
                )
            } != 0
        {
            return Err(Error::Isolation);
        }
        Ok(())
    }

    #[test]
    fn real_proc_thread_agrees_with_visible_user_namespace_controls() {
        let thread = proc_thread().unwrap();
        assert!(!absent_interface(&thread, "status").unwrap());
        assert!(!absent_interface(&thread, "ns/mnt").unwrap());
        // Exercise both enumeration and negative lookup on real procfs even
        // when this kernel exposes all USER_NS controls.
        assert!(absent_interface(&thread, "nonexistent-test-entry").unwrap());
        assert!(absent_interface(&thread, "ns/nonexistent-test-entry").unwrap());
        if let Ok(control) = fs::read_to_string("/proc/thread-self/setgroups") {
            for name in ["setgroups", "uid_map", "gid_map", "ns/user"] {
                assert!(!absent_interface(&thread, name).unwrap());
            }
            assert_eq!(may_setgroups(&thread).unwrap(), control == "allow\n");
        }
    }

    // Match the raw procfs path before lookup. Path components must not be normalized.
    fn recovery_parts<'a>(path: &'a str, instance: &str) -> io::Result<(&'a str, &'a str)> {
        let (relative, name) = path
            .strip_prefix('/')
            .and_then(|s| s.rsplit_once('/'))
            .ok_or(io::ErrorKind::PermissionDenied)?;
        require(
            path.len() < 4096
                && !relative.chars().any(char::is_control)
                && relative.split('/').all(|s| s.len() <= 255)
                && delegated(relative)
                && crate::scoped::store::probe_instance(instance)
                && name.strip_prefix("task-") == Some(instance),
        )?;
        Ok((relative, name))
    }

    // Only ENOENT from the single-component lookup proves absence. Never
    // reinterpret an error inspecting an opened object as a missing leaf.
    fn known_leaf(
        lookup: io::Result<File>,
        expected: Option<(u64, u64)>,
    ) -> io::Result<Option<File>> {
        let leaf = match lookup {
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            result => result?,
        };
        let m = leaf.metadata()?;
        require(
            expected == Some((m.dev(), m.ino())) && controlled(m.uid(), m.gid(), m.mode(), 0o700),
        )?;
        Ok(Some(leaf))
    }

    fn lock_leaf(leaf: &File) -> io::Result<()> {
        // SAFETY: the caller keeps this open description through cleanup or binding.
        if unsafe { libc::flock(leaf.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn recovery_leaf(
        parent: &File,
        parent_id: (u64, u64),
        name: &str,
        expected: Option<(u64, u64)>,
    ) -> io::Result<Option<File>> {
        require(id(parent)? == parent_id)?;
        if let Some((dev, ino)) = expected {
            require(dev == parent_id.0 && ino != 0 && ino != parent_id.1)?;
        }
        known_leaf(
            cgroup::open_beneath(parent, name, libc::O_DIRECTORY),
            expected,
        )
    }

    /// The manager serializes the name and proves it is safe to retire. A
    /// Prepared record without a pinned leaf can only attest to absence.
    pub(in crate::scoped) fn reconcile_empty(
        path: &str,
        parent_id: (u64, u64),
        leaf_id: Option<(u64, u64)>,
        instance: &str,
    ) -> io::Result<()> {
        let (relative, name) = recovery_parts(path, instance)?;
        let parent = directory(&File::open(cgroup::CGROUP_BASE)?, relative)?;
        require(writable_cgroup2(&parent).is_ok())?;
        check_parent(&parent, relative)?;
        if let Some(leaf) = recovery_leaf(&parent, parent_id, name, leaf_id)? {
            lock_leaf(&leaf)?;
            LeafGuard {
                parent: parent.try_clone()?,
                relative: relative.into(),
                name: name.into(),
                leaf,
            }
            .cleanup()?;
            // With no expected identity any replacement is a conflict.
            recovery_leaf(&parent, parent_id, name, None)?;
        }
        // ENOENT in a detached parent does not prove absence in the delegation.
        check_parent(&parent, relative)
    }

    #[cfg(test)]
    mod recovery_tests {
        use super::*;

        const INSTANCE: &str = "0123456789abcdef0123456789abcdef";

        #[test]
        fn recovery_preserves_nondefault_and_nested_delegations() {
            let leaf = "task-0123456789abcdef0123456789abcdef";
            for relative in [
                "scoped",
                "workers",
                "managed/scoped",
                "system.slice/workers",
            ] {
                let path = format!("/{relative}/{leaf}");
                assert_eq!(recovery_parts(&path, INSTANCE).unwrap(), (relative, leaf));
            }
        }

        #[test]
        fn recovery_rejects_path_aliases_and_wrong_instances() {
            let path = "/scoped/task-0123456789abcdef0123456789abcdef";
            for other in [
                format!("/agents/task-{INSTANCE}"),
                format!("/agents{path}"),
                format!("/managed/42/task-{INSTANCE}"),
                format!("/task-{INSTANCE}"),
                format!("managed{path}"),
                format!("/{path}"),
                format!("/managed/..{path}"),
                format!("/managed/.{path}"),
                format!("/managed/{path}"),
                format!("/managed\0{path}"),
                format!("/managed\n{path}"),
                format!("/{}{path}", "a".repeat(256)),
                format!("/{}{path}", "dir/".repeat(1024) + "sub"),
                format!("/scoped/./task-{INSTANCE}"),
                format!("/scoped//task-{INSTANCE}"),
                format!("{path}/"),
                format!("{path}\0"),
                format!("/scoped/task-{}", "0".repeat(32)),
            ] {
                assert!(recovery_parts(&other, INSTANCE).is_err(), "{other:?}");
            }
            for bad in [
                "",
                &INSTANCE[..31],
                &format!("{INSTANCE}0"),
                &INSTANCE.to_uppercase(),
                &format!("/{}", &INSTANCE[1..]),
                &"g".repeat(32),
            ] {
                assert!(recovery_parts(&format!("/scoped/task-{bad}"), bad).is_err());
            }
        }

        #[test]
        fn absent_leaf_still_requires_the_original_parent_and_consistent_ids() {
            // Use a private procfs directory for the negative openat2 lookup.
            let parent = File::open("/proc/thread-self").unwrap();
            let (dev, ino) = id(&parent).unwrap();
            let name = format!("task-{INSTANCE}");
            let check = |p, leaf| recovery_leaf(&parent, p, &name, leaf);
            for leaf in [None, Some((dev, ino + 1))] {
                assert!(check((dev, ino), leaf).unwrap().is_none());
                assert!(check((dev ^ 1, ino), leaf).is_err());
                assert!(check((dev, ino ^ 1), leaf).is_err());
            }
            for bad in [(dev, 0), (dev, ino), (dev ^ 1, ino + 1)] {
                assert!(check((dev, ino), Some(bad)).is_err());
            }
        }

        #[test]
        fn cleanup_lock_cannot_steal_an_active_binding() {
            // Independent open descriptions for this test thread's own directory.
            let first = File::open("/proc/thread-self").unwrap();
            let other = File::open("/proc/thread-self").unwrap();
            lock_leaf(&first).unwrap();
            assert_eq!(
                lock_leaf(&other).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            drop(first);
            lock_leaf(&other).unwrap();
        }

        #[test]
        fn recovery_only_accepts_absence_or_the_recorded_leaf() {
            let dir = || File::open("/");
            let (dev, ino) = id(&dir().unwrap()).unwrap();
            assert!(known_leaf(dir(), None).is_err());
            assert!(known_leaf(dir(), Some((dev ^ 1, ino))).is_err());
            assert!(known_leaf(dir(), Some((dev, ino ^ 1))).is_err());
            assert!(known_leaf(dir(), Some((dev, ino))).unwrap().is_some());
            for expected in [None, Some((dev, ino))] {
                let lookup = |errno| Err(io::Error::from_raw_os_error(errno));
                assert!(known_leaf(lookup(libc::ENOENT), expected)
                    .unwrap()
                    .is_none());
                for errno in [
                    libc::EACCES,
                    libc::EPERM,
                    libc::EIO,
                    libc::ENOTDIR,
                    libc::EXDEV,
                    libc::ELOOP,
                ] {
                    assert!(known_leaf(lookup(errno), expected).is_err());
                }
            }
        }
    }

    fn writable_cgroup2(dir: &File) -> Result<(), Error> {
        let mut fs = std::mem::MaybeUninit::uninit();
        let mut vfs = std::mem::MaybeUninit::uninit();
        // SAFETY: each successful stat initializes the corresponding buffer.
        unsafe {
            if libc::fstatfs(dir.as_raw_fd(), fs.as_mut_ptr()) != 0
                || fs.assume_init().f_type as u64 != libc::CGROUP2_SUPER_MAGIC as u64
                || libc::fstatvfs(dir.as_raw_fd(), vfs.as_mut_ptr()) != 0
            {
                return Err(Error::Parent);
            }
            if vfs.assume_init().f_flag & libc::ST_RDONLY != 0 {
                return Err(Error::ReadOnly);
            }
        }
        Ok(())
    }

    fn require(ok: bool) -> io::Result<()> {
        if ok {
            Ok(())
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    fn id(file: &File) -> io::Result<(u64, u64)> {
        let m = file.metadata()?;
        Ok((m.dev(), m.ino()))
    }

    fn same(left: &File, right: &File) -> io::Result<()> {
        require(id(left)? == id(right)?)
    }

    // All lookups stay on the same cgroup2 mount, including control files.
    // O_RDWR proves openability even when DAC alone is insufficient. No writes.
    fn open(dir: &File, name: &str, flags: i32, required: u32) -> io::Result<File> {
        let file = cgroup::open_beneath(dir, name, flags)?;
        let m = file.metadata()?;
        require(
            controlled(m.uid(), m.gid(), m.mode(), required)
                && (flags & libc::O_DIRECTORY != 0 || m.is_file()),
        )?;
        Ok(file)
    }

    fn directory(dir: &File, name: &str) -> io::Result<File> {
        open(dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0o700)
    }

    fn text(file: &File) -> io::Result<String> {
        let mut s = String::new();
        file.take(4097).read_to_string(&mut s)?;
        require(s.len() <= 4096)?;
        Ok(s)
    }

    fn read(dir: &File, name: &str) -> io::Result<String> {
        text(&open(dir, name, libc::O_RDONLY, 0o400)?)
    }

    fn setting(dir: &File, name: &str) -> io::Result<String> {
        text(&open(dir, name, libc::O_RDWR, 0o600)?)
    }

    fn check_parent(parent: &File, relative: &str) -> io::Result<()> {
        require(delegated(relative))?;
        let mut current = File::open(cgroup::CGROUP_BASE)?;
        for component in relative.split('/') {
            current = directory(&current, component)?;
        }
        same(parent, &current)?;
        let flags = libc::AT_EMPTY_PATH | libc::AT_EACCESS;
        require(
            unsafe {
                libc::syscall(
                    libc::SYS_faccessat2,
                    parent.as_raw_fd(),
                    c"".as_ptr(),
                    libc::W_OK | libc::X_OK,
                    flags,
                )
            } == 0,
        )?;
        require(
            read(parent, "cgroup.type")?.trim_end() == "domain"
                && controllers(&read(parent, "cgroup.controllers")?)
                && controllers(&setting(parent, "cgroup.subtree_control")?)
                && setting(parent, "cgroup.procs")?.is_empty(),
        )
    }

    /// Verify an existing member without creating, locking or configuring a leaf.
    pub(in crate::scoped) fn verify_member(
        path: &str,
        expected: (u64, u64),
        q: &Limits,
        pid: u32,
    ) -> io::Result<()> {
        let (relative, name) = path
            .strip_prefix('/')
            .and_then(|s| s.rsplit_once('/'))
            .ok_or(io::ErrorKind::PermissionDenied)?;
        require(delegated(relative))?;
        let parent = directory(&File::open(cgroup::CGROUP_BASE)?, relative)?;
        require(writable_cgroup2(&parent).is_ok())?;
        check_parent(&parent, relative)?;
        let leaf = directory(&parent, name)?;
        require(id(&leaf)? == expected)?;
        check_leaf(&leaf, q, Some(pid))?;
        same(&leaf, &directory(&parent, name)?)
    }

    fn check_leaf(leaf: &File, q: &Limits, pid: Option<u32>) -> io::Result<File> {
        require(exact_limits(
            q,
            [
                &setting(leaf, "cpu.max")?,
                &setting(leaf, "memory.max")?,
                &setting(leaf, "pids.max")?,
                &setting(leaf, "cpu.max.burst")?,
            ],
        ))?;
        check_membership(leaf, pid)
    }

    fn check_membership(leaf: &File, pid: Option<u32>) -> io::Result<File> {
        require(
            read(leaf, "cgroup.type")?.trim_end() == "domain"
                && controllers(&read(leaf, "cgroup.controllers")?)
                && read(leaf, "cgroup.subtree_control")?.trim().is_empty()
                && read(leaf, "cgroup.freeze")?.trim_end() == "0",
        )?;
        let procs = open(leaf, "cgroup.procs", libc::O_RDWR, 0o600)?;
        require(leaf_matches(
            pid,
            &read(leaf, "cgroup.stat")?,
            &read(leaf, "cgroup.events")?,
            &read(leaf, "pids.current")?,
            &text(&procs)?,
        ))?;
        Ok(procs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoped::wire::Limits;

    const MARKER: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn parent_is_separate_from_root_and_legacy_agents() {
        assert!(delegated("scoped"));
        assert!(delegated("managed/scoped"));
        for path in [
            "",
            "agents",
            "agents/123",
            "42",
            "/scoped",
            "../scoped",
            "managed/../agents",
            "a//b",
        ] {
            assert!(!delegated(path), "{path}");
        }
    }

    #[test]
    fn setgroups_missing_requires_all_user_namespace_interfaces_absent() {
        let missing = || Err(std::io::Error::from_raw_os_error(libc::ENOENT));
        assert!(setgroups_allowed(missing(), |_| true));
        for present in ["setgroups", "uid_map", "gid_map", "ns/user"] {
            assert!(
                !setgroups_allowed(missing(), |name| name != present),
                "{present}"
            );
        }
    }

    #[test]
    fn setgroups_denial_and_bad_evidence_never_fall_back() {
        assert!(setgroups_allowed(Ok("allow\n"), |_| false));
        for text in ["deny\n", "", " allow\n", "allow\n\n", "allow deny"] {
            assert!(!setgroups_allowed(Ok(text), |_| true), "{text:?}");
        }
        for errno in [libc::EACCES, libc::EPERM, libc::EIO, libc::ENOTDIR] {
            assert!(!setgroups_allowed(
                Err(std::io::Error::from_raw_os_error(errno)),
                |_| true
            ));
        }
    }

    #[test]
    fn all_effective_capabilities_required() {
        let needed = (1 << 6) | (1 << 7) | (1 << 18) | (1 << 21);
        assert!(capable(needed));
        for bit in [6, 7, 18, 21] {
            assert!(!capable(needed ^ (1 << bit)));
        }
    }

    #[test]
    fn reject_unrepresentable_limits_before_binding() {
        let mut q = Limits {
            cpu_ms: 10,
            mem_bytes: 4096,
            pids_max: 1,
            wall_ms: 900,
        };
        assert!(representable(&q, 4096));
        assert!(!representable(&q, 0));
        assert!(!representable(&q, 65536));
        q.cpu_ms = 9;
        assert!(!representable(&q, 4096));
    }

    #[test]
    fn exact_kernel_limits_only() {
        let mut q = Limits {
            cpu_ms: 40,
            mem_bytes: 67108864,
            pids_max: 1,
            wall_ms: 900,
        };
        assert_eq!(
            limit_settings(&q),
            [
                ("cpu.max", "4000 100000".into()),
                ("memory.max", "67108864".into()),
                ("pids.max", "1".into()),
                ("cpu.max.burst", "0".into()),
            ]
        );
        let good = ["4000 100000\n", "67108864\n", "1\n", "0\n"];
        assert!(exact_limits(&q, good));
        for (i, bad) in [
            (0, "40000 100000"),
            (0, "4000 10000"),
            (0, "4001 100000"),
            (0, "max 100000"),
            (0, "0 100000"),
            (0, "4000 100000 0"),
            (1, "max"),
            (1, "0"),
            (1, "67108865"),
            (1, "67108863"),
            (2, "0"),
            (2, "max"),
            (2, "2"),
            (2, "1\n2"),
            (3, "1000"),
            (3, ""),
        ] {
            let mut actual = good;
            actual[i] = bad;
            assert!(!exact_limits(&q, actual), "{bad}");
        }
        q.mem_bytes -= 1;
        assert!(!exact_limits(&q, good));
        q.mem_bytes = 0;
        assert!(!exact_limits(&q, [good[0], "0", good[2], good[3]]));
    }

    #[test]
    fn delegation_needs_all_three_controllers_and_root_control() {
        assert!(controllers("cpuset cpu io memory pids\n"));
        for bad in [
            "cpu memory",
            "cpu pids",
            "memory pids",
            "cpuset memory pids",
            "cpu memory +pids",
        ] {
            assert!(!controllers(bad));
        }
        assert!(controlled(0, 0, 0o755, 0o700));
        assert!(controlled(0, 0, 0o644, 0o600));
        for (uid, gid, mode) in [
            (1, 0, 0o644),
            (0, 1, 0o644),
            (0, 0, 0o444),
            (0, 0, 0o664),
            (0, 0, 0o646),
            (0, 0, 0o4644),
        ] {
            assert!(!controlled(uid, gid, mode, 0o600));
        }
    }

    #[test]
    fn leaf_must_be_empty_unfrozen_and_without_descendants() {
        let stat = "nr_descendants 0\nnr_dying_descendants 0\n";
        let events = "populated 0\nfrozen 0\n";
        assert!(leaf_matches(None, stat, events, "0\n", ""));
        for bad in [
            "",
            "nr_descendants 1\nnr_dying_descendants 0",
            "nr_descendants 0\nnr_dying_descendants 1",
        ] {
            assert!(!leaf_matches(None, bad, events, "0", ""));
        }
        for bad in [
            "",
            "populated 1\nfrozen 0",
            "populated 0\nfrozen 1",
            "populated 0\nfrozen 0\npopulated 1\n",
            "populated 0\nfrozen 1\nfrozen 0\n",
        ] {
            assert!(!leaf_matches(None, stat, bad, "0", ""));
        }
        assert!(!leaf_matches(None, stat, events, "1", ""));
        assert!(!leaf_matches(None, stat, events, "0", "42\n"));
    }

    #[test]
    fn member_requires_exactly_one_expected_pid_and_a_live_unfrozen_leaf() {
        let stat = "nr_descendants 0\nnr_dying_descendants 0\n";
        let events = "populated 1\nfrozen 0\n";
        let member = |stat, events, pids, procs| leaf_matches(Some(42), stat, events, pids, procs);
        assert!(member(stat, events, "1\n", "42\n"));
        for procs in ["", "0\n", "41\n", "042\n", "42\n42\n", "42\n43\n", "42\n\n"] {
            assert!(!member(stat, events, "1\n", procs), "{procs:?}");
        }
        for pids in ["0", "2", "1\n1", ""] {
            assert!(!member(stat, events, pids, "42\n"));
        }
        for bad in [
            "populated 0\nfrozen 0",
            "populated 1\nfrozen 1",
            "populated 1",
        ] {
            assert!(!member(stat, bad, "1", "42\n"));
        }
        for bad in [
            "nr_descendants 1\nnr_dying_descendants 0",
            "nr_descendants 0\nnr_dying_descendants 1",
        ] {
            assert!(!member(bad, events, "1", "42\n"));
        }
        assert!(!leaf_matches(Some(0), stat, events, "1", "0\n"));
    }

    #[test]
    fn worker_pair_and_system_marker_are_mandatory() {
        let worker = (2001, 2002);
        assert!(profile(worker, worker, MARKER, 100).is_some());
        for bad in [(2001, 1002), (1001, 2002), (0, 2002), (2001, 0)] {
            assert!(profile(worker, bad, MARKER, 100).is_none());
        }
        for bad in [(0, 2002), (2001, 0), (u32::MAX, 2002), (2001, u32::MAX)] {
            assert!(profile(bad, bad, MARKER, 100).is_none());
        }
        for bad in [
            "1",
            &MARKER[..31],
            &format!("{MARKER}0"),
            &MARKER.to_uppercase(),
            &format!("/{}", &MARKER[1..]),
        ] {
            assert!(profile(worker, worker, bad, 100).is_none());
        }
    }

    #[test]
    fn fixed_probe_profile_ignores_daemon_defaults() {
        let p = profile((2001, 2002), (2001, 2002), MARKER, 100).unwrap();
        assert_eq!(p.argv, ["scoped-probe", MARKER, "100"]);
        assert!(p.env.is_empty() && p.supplementary_groups.is_empty());
        let s = p.sandbox;
        assert_eq!((s.uid, s.gid), (Some(2001), Some(2002)));
        assert!(s.isolate_net && s.isolate_mnt && s.isolate_uts_ipc && s.no_new_privs && s.seccomp);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_inputs_require_all_snapshot_seals_and_successful_query() {
        // Linux F_SEAL_{SEAL,SHRINK,GROW,WRITE,EXEC}.
        assert!(sealed(0x2f));
        assert!(!sealed(-1));
        for missing in [1, 2, 4, 8, 32] {
            assert!(!sealed(0x2f ^ missing));
        }
    }

    #[test]
    fn clocks_cannot_regress_or_reach_either_original_deadline() {
        assert!(live(50, 50, 950, 4800));
        assert!(live(100, 999, 1000, 5000));
        assert!(!live(50, 49, 950, 4800));
        assert!(!live(50, 950, 950, 4800));
        assert!(!live(100, 1000, 1000, 5000));
        assert!(!live(100, 500, 1000, 500));
    }
}
