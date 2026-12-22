//! Read-only evidence for an already started probe. Never signal or adopt a PID.
use super::Record;
use crate::scoped::{
    config::{trusted_directory, Config},
    identity::{Grant, ProcessIdentity},
    journal::{Child, Phase},
    launch::{
        inspect::{id, private_mounts, restricted},
        require,
    },
    store::probe_instance,
    template::{self, files, resources, Approval},
    transport::process,
    wire::{self, Limits},
};
use std::{
    fs::{self, File},
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub(super) struct Live {
    pidfd: OwnedFd,
    child: Child,
    marker: String,
    log: (u64, u64),
    approval: Approval,
    limits: Limits,
    template_dir: PathBuf,
    templates: File,
    executable: File,
    workspace: File,
    entry: String,
    asset: Option<String>,
}

fn templates(path: &Path) -> io::Result<File> {
    trusted_directory(path).map_err(|_| io::ErrorKind::PermissionDenied.into())
}

impl Live {
    pub(super) fn open(r: &Record, cfg: &Config, grant: &Grant) -> io::Result<Self> {
        let child = r.child.as_ref().ok_or(io::ErrorKind::PermissionDenied)?;
        require(
            r.phase == Phase::Started
                && r.cleanup.is_none()
                && r.key.0 == grant.principal
                && r.key.1 == grant.epoch
                && r.scope == grant.scope
                && grant.allows("spawn", Some(&r.template_id))
                && template::bounded(&r.limits, &grant.limits)
                && ![0, u32::MAX, grant.uid].contains(&r.worker_uid)
                && ![0, u32::MAX].contains(&r.worker_gid)
                && wire::valid_id(&r.workspace_id)
                && probe_instance(&r.task.instance_id)
                && child.boot_id == grant.service_instance.boot_id
                && child.pid != grant.service_instance.pid,
        )?;
        let pidfd = process::pin(child.pid)?;
        // Reject stale PIDs before following the process's exe and cwd links.
        let (actual, cred) =
            process::snapshot(pidfd.as_fd(), child.pid, r.worker_uid, &r.task.instance_id)?;
        require(matches_child(&actual, child) && cred.gid == r.worker_gid)?;
        let proc = PathBuf::from(format!("/proc/{}", child.pid));
        let live = Self {
            pidfd,
            child: child.clone(),
            marker: r.task.instance_id.clone(),
            log: r.log_id,
            approval: Approval {
                principal: r.key.0.clone(),
                scope: r.scope.clone(),
                epoch: r.key.1,
                template_id: r.template_id.clone(),
                workspace_id: r.workspace_id.clone(),
                manifest_sha256: r.manifest_sha256.clone(),
                worker_uid: r.worker_uid,
                worker_gid: r.worker_gid,
            },
            limits: r.limits.clone(),
            template_dir: cfg.template_dir.clone(),
            templates: templates(&cfg.template_dir)?,
            executable: File::open(proc.join("exe"))?,
            workspace: File::options()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                .open(proc.join("cwd"))?,
            entry: r.entry_sha256.clone(),
            asset: r.asset_sha256.clone(),
        };
        live.verify()?;
        Ok(live)
    }

    pub(super) fn pidfd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        let c = &self.child;
        let a = &self.approval;
        let (actual, cred) = process::snapshot(self.pidfd(), c.pid, a.worker_uid, &self.marker)?;
        require(matches_child(&actual, c) && cred.gid == a.worker_gid)?;
        let proc = PathBuf::from(format!("/proc/{}", c.pid));
        require(restricted(&fs::read_to_string(proc.join("status"))?))?;
        require(
            id(&templates(&self.template_dir)?.metadata()?) == id(&self.templates.metadata()?),
        )?;
        files::verify_installed(
            &self.templates,
            a,
            &self.limits,
            &self.entry,
            self.asset.as_deref(),
        )?;
        check_exe(&self.executable, &self.entry)?;
        require(id(&fs::metadata(proc.join("exe"))?) == id(&self.executable.metadata()?))?;
        self.check_view(&proc)?;
        check_logs(&proc, self.log)?;
        resources::verify_member(&c.cgroup, c.cgroup_id, &self.limits, c.pid)?;
        // Bracket every numeric procfs lookup with the same original pidfd.
        process::alive(self.pidfd())
    }

    fn check_view(&self, proc: &Path) -> io::Result<()> {
        for name in ["net", "mnt", "uts", "ipc"] {
            let ours = fs::metadata(format!("/proc/thread-self/ns/{name}"))?;
            require(id(&ours) != id(&fs::metadata(proc.join("ns").join(name))?))?;
        }
        require(private_mounts(&fs::read_to_string(proc.join("mountinfo"))?))?;
        let root = proc.join("root");
        let m = fs::metadata(&root)?;
        require(m.is_dir() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o7777 == 0o555)?;
        for item in fs::read_dir(&root)? {
            let name = item?.file_name();
            require(name == "work" || (self.asset.is_some() && name == template::ASSET_NAME))?;
        }
        let work = fs::symlink_metadata(root.join("work"))?;
        require(
            work.is_dir()
                && work.uid() == self.approval.worker_uid
                && work.gid() == self.approval.worker_gid
                && work.mode() & 0o7777 == 0o700
                && id(&work) == id(&self.workspace.metadata()?)
                && id(&work) == id(&fs::metadata(proc.join("cwd"))?),
        )?;
        if let Some(hash) = &self.asset {
            let asset = File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(root.join(template::ASSET_NAME))?;
            let meta = asset.metadata()?;
            require(
                meta.is_file()
                    && meta.dev() == m.dev()
                    && meta.nlink() == 1
                    && meta.uid() == 0
                    && meta.gid() == 0
                    && meta.mode() & 0o7777 == 0o444,
            )?;
            check_digest(&asset, hash)?;
        }
        Ok(())
    }
}

fn matches_child(actual: &ProcessIdentity, c: &Child) -> bool {
    actual.pid == c.pid
        && actual.boot_id == c.boot_id
        && actual.start_ticks == c.start_ticks
        && actual.cgroup == c.cgroup
        // snapshot receives the expected instance from us. Bind it to the
        // kernel's actual cgroup, independently of the recorded path.
        && actual.cgroup.ends_with(&format!("/task-{}", actual.unit_instance))
}

fn check_digest(file: &File, digest: &str) -> io::Result<()> {
    let len = file.metadata()?.len();
    require(len <= files::MAX_OBJECT_BYTES as u64)?;
    let mut bytes = vec![0; len as usize];
    file.read_exact_at(&mut bytes, 0)?;
    require(abi::sha256::sha256_hex(&bytes) == digest)
}

fn check_logs(proc: &Path, expected: (u64, u64)) -> io::Result<()> {
    for name in ["fd/1", "fd/2"] {
        let m = fs::metadata(proc.join(name))?;
        require(m.is_file() && id(&m) == expected)?;
    }
    Ok(())
}

fn check_exe(exe: &File, digest: &str) -> io::Result<()> {
    let m = exe.metadata()?;
    require(
        m.is_file()
            && m.nlink() == 0
            && m.mode() & 0o7777 == 0o555
            && resources::sealed(unsafe { libc::fcntl(exe.as_raw_fd(), libc::F_GET_SEALS) }),
    )?;
    check_digest(exe, digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        os::{
            fd::FromRawFd,
            unix::fs::{symlink, PermissionsExt},
        },
    };

    #[test]
    fn same_pid_cannot_substitute_a_different_boot_start_or_task() {
        fn shareable<T: Send + Sync>() {}
        shareable::<Live>();
        let actual = ProcessIdentity {
            pid: 42,
            start_ticks: 77,
            boot_id: "same-boot".into(),
            unit_instance: "1234567890abcdef1234567890abcdef".into(),
            cgroup: "/scoped/task-1234567890abcdef1234567890abcdef".into(),
        };
        let child = Child {
            pid: 42,
            start_ticks: 77,
            boot_id: "same-boot".into(),
            cgroup: actual.cgroup.clone(),
            cgroup_id: (8, 42),
        };
        assert!(matches_child(&actual, &child));
        for wrong in [
            ProcessIdentity {
                pid: 43,
                ..actual.clone()
            },
            ProcessIdentity {
                boot_id: "later-boot".into(),
                ..actual.clone()
            },
            ProcessIdentity {
                start_ticks: 78,
                ..actual.clone()
            },
            ProcessIdentity {
                cgroup: "/agents/42".into(),
                ..actual.clone()
            },
            ProcessIdentity {
                unit_instance: "b".repeat(32),
                ..actual.clone()
            },
        ] {
            assert!(!matches_child(&wrong, &child));
        }
    }

    #[test]
    fn executable_requires_sealed_bytes_with_the_expected_digest() {
        let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING | libc::MFD_EXEC;
        let fd = unsafe { libc::memfd_create(c"test-exe".as_ptr(), flags) };
        assert!(fd >= 0);
        let mut exe = unsafe { fs::File::from_raw_fd(fd) };
        exe.write_all(b"abc").unwrap();
        exe.set_permissions(fs::Permissions::from_mode(0o555))
            .unwrap();
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(check_exe(&exe, expected).is_err());
        let seals = libc::F_SEAL_WRITE
            | libc::F_SEAL_GROW
            | libc::F_SEAL_SHRINK
            | libc::F_SEAL_EXEC
            | libc::F_SEAL_SEAL;
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
        check_exe(&exe, expected).unwrap();
        assert!(check_exe(&exe, &"0".repeat(64)).is_err());
    }

    #[test]
    fn both_outputs_must_still_point_to_the_original_log() {
        let root = std::env::temp_dir().join(format!("scoped-outputs-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("fd")).unwrap();
        let log = root.join("log");
        fs::write(&log, []).unwrap();
        let m = log.metadata().unwrap();
        let expected = (m.dev(), m.ino());
        for name in ["fd/1", "fd/2"] {
            symlink(&log, root.join(name)).unwrap();
        }
        let original = check_logs(&root, expected);
        let wrong_device = check_logs(&root, (expected.0 ^ 1, expected.1));
        for name in ["fd/1", "fd/2"] {
            let path = root.join(name);
            fs::remove_file(&path).unwrap();
            assert!(check_logs(&root, expected).is_err());
            fs::write(&path, []).unwrap();
            assert!(check_logs(&root, expected).is_err());
            fs::remove_file(&path).unwrap();
            symlink(&log, path).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
        original.unwrap();
        assert!(wrong_device.is_err());
    }
}
