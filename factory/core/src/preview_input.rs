//! The only host data projected into the preview is a fresh copy of the assembled app.
use crate::{ids::is_safe_id, preview::bytes_digest};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

pub const MOUNT: &str = "/mnt/rongos/preview";
pub const BUNDLE: &str = "/agents/preview";
pub const HOST_BUNDLE: &str = "/opt/rongos/agents/preview";
pub const HOST_SHARED: &str = "/var/lib/rongos/apps/org.rongos.factory/shared";
pub fn bundle(shared: &Path) -> &str {
    if shared == Path::new(HOST_SHARED) {
        HOST_BUNDLE
    } else {
        BUNDLE
    }
}
pub fn entry_app(args: &[String]) -> Result<&str, String> {
    let [path, mode] = args else {
        return Err("preview arguments".into());
    };
    let app = path
        .strip_prefix(MOUNT)
        .and_then(|s| s.strip_prefix('/'))
        .and_then(|s| s.strip_suffix("/run.sh"))
        .filter(|s| is_safe_id(s, 64))
        .ok_or("preview path")?;
    if mode != "--healthcheck" {
        return Err("preview mode".into());
    }
    Ok(app)
}

// Include paths, types and lengths so a different hook or a different partition of
// the same bytes cannot inherit authorization. Do not follow links or special files.
pub fn tree_digest(root: &Path) -> Result<String, String> {
    fn visit(path: &Path, h: &mut Sha256) -> std::io::Result<()> {
        let m = path.symlink_metadata()?;
        let name = path
            .file_name()
            .ok_or(std::io::ErrorKind::InvalidInput)?
            .as_bytes();
        h.update((name.len() as u64).to_be_bytes());
        h.update(name);
        if m.is_dir() {
            h.update(b"d");
            let mut entries = fs::read_dir(path)?
                .map(|e| e.map(|e| e.path()))
                .collect::<Result<Vec<_>, _>>()?;
            entries.sort();
            h.update((entries.len() as u64).to_be_bytes());
            for child in entries {
                visit(&child, h)?;
            }
        } else if m.is_file() && m.nlink() == 1 {
            h.update(b"f");
            h.update([(m.mode() & 0o111) as u8]);
            h.update(m.len().to_be_bytes());
            let mut f = fs::File::open(path)?;
            if std::io::copy(&mut f, h)? != m.len() {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
        } else {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }
    let mut h = Sha256::new();
    visit(root, &mut h).map_err(|e| format!("preview input: {e}"))?;
    Ok(format!("{:x}", h.finalize()))
}

pub struct Input {
    private: PathBuf,
    hosted: bool,
}
impl Input {
    pub fn stage(shared: &Path, app: &Path, digest: &str) -> Result<Self, String> {
        let name = app
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| is_safe_id(s, 64))
            .ok_or("invalid app")?;
        let root = shared.canonicalize().map_err(|e| e.to_string())?;
        let meta = root.metadata().map_err(|e| e.to_string())?;
        if meta.mode() & 0o022 != 0 || !app.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return Err("unsafe preview root".into());
        }
        let mut random = [0; 16];
        fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .map_err(|e| e.to_string())?;
        let private = root.join(format!(".pv-{}", &bytes_digest(&random)[..24]));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&private)
            .map_err(|e| e.to_string())?;
        let input = Self {
            private,
            hosted: bundle(&root) == HOST_BUNDLE,
        };
        let dst = input.source().join("mnt/rongos/preview").join(name);
        crate::assembler::copy_dir_strict(app, &dst)?;
        if tree_digest(&dst)? != digest {
            return Err("preview tree changed".into());
        }
        // Only the private copy is made traversable by the sandbox uid. The outer
        // directory remains owner-only, including when factoryd has a restrictive umask.
        fn readable(p: &Path) -> std::io::Result<()> {
            let m = p.symlink_metadata()?;
            if m.is_dir() {
                for e in fs::read_dir(p)? {
                    readable(&e?.path())?
                }
            } else if !m.is_file() {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            fs::set_permissions(
                p,
                fs::Permissions::from_mode(if m.is_dir() {
                    0o755
                } else {
                    0o444 | (m.mode() & 0o111)
                }),
            )
        }
        readable(&input.source()).map_err(|e| e.to_string())?;
        Ok(input)
    }
    fn source(&self) -> PathBuf {
        self.private.join("input")
    }
    pub fn mount(&self) -> Result<abi::MountSpec, String> {
        Ok(abi::MountSpec {
            source: self.source().to_str().ok_or("invalid shared path")?.into(),
            target: MOUNT.into(),
        })
    }
    // Production images provide a trusted static BusyBox. Copy only the fixed
    // interpreter and its required applets, never a host root or a worker bundle.
    pub(crate) fn local_mount(&self) -> Result<abi::MountSpec, String> {
        if self.hosted && self.private.metadata().map_err(|e| e.to_string())?.uid() != 0 {
            return Err("hosted preview requires an authorized runtime identity with Logs/Kill; unprivileged legacy transport refused".into());
        }
        let bin = self.source().join("bin");
        let prepare = || -> std::io::Result<()> {
            let shell = if self.hosted {
                Path::new("/opt/rongos/agents/preview/busybox")
            } else {
                Path::new("/bin/busybox")
            };
            let md = shell.symlink_metadata()?;
            if !md.is_file()
                || md.uid() != 0
                || md.mode() & 0o7022 != 0
                || self.private.metadata()?.uid()
                    != self
                        .private
                        .parent()
                        .ok_or(std::io::ErrorKind::InvalidInput)?
                        .metadata()?
                        .uid()
                || self.private.metadata()?.uid() != 0
            {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            fs::create_dir(&bin)?;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
            fs::copy(shell, bin.join("busybox"))?;
            fs::set_permissions(bin.join("busybox"), fs::Permissions::from_mode(0o555))?;
            for applet in [
                "sh", "dirname", "test", "cat", "echo", "sleep", "touch", "true", "false", "ls",
                "pwd", "id",
            ] {
                std::os::unix::fs::symlink("busybox", bin.join(applet))?;
            }
            Ok(())
        };
        prepare().map_err(|e| format!("static preview shell unavailable: {e}"))?;
        self.mount()
    }
    // The runner waits for this root-owned, per-process receipt. Neither arbitrary
    // Spawn args nor replaying a previous mount can authorize another pid/aid.
    pub(crate) fn authorize(
        &self,
        info: &abi::AgentInfo,
        spec: &abi::AgentSpec,
    ) -> Result<(), String> {
        let pid = info.pid.ok_or("preview pid unavailable")?;
        if info.state != abi::AgentState::Running
            || info.parent != 0
            || info.name != "preview"
            || info.labels != spec.labels
            || info.quota != spec.quota
        {
            return Err("preview identity mismatch".into());
        }
        let group = cgroup(info.aid);
        for (file, expected) in [
            ("cgroup.procs", pid.to_string()),
            ("pids.max", spec.quota.pids_max.to_string()),
            (
                "cpu.max",
                format!("{} 100000", spec.quota.cpu_ms as u64 * 100),
            ),
        ] {
            if fs::read_to_string(group.join(file))
                .map_err(|e| e.to_string())?
                .trim()
                != expected
            {
                return Err(format!("preview cgroup mismatch: {file}"));
            }
        }
        if !fs::read_to_string(group.join("memory.max"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .is_some_and(|n| n > 0 && n <= spec.quota.mem_bytes)
        {
            return Err("preview memory limit".into());
        }
        let tmp = self.private.join("permit");
        let grant = permit(
            info.aid,
            pid,
            spec.quota.disk_bytes,
            entry_app(&spec.args)?,
            spec.labels
                .get("rongos.tree")
                .ok_or("missing input digest")?,
            spec.labels
                .get("rongos.entry")
                .ok_or("missing entry digest")?,
        );
        fs::write(&tmp, grant)
            .and_then(|_| fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444)))
            .and_then(|_| fs::rename(tmp, self.source().join(".permit")))
            .map_err(|e| e.to_string())
    }
    pub fn cleanup(&self) -> std::io::Result<()> {
        fs::remove_dir_all(&self.private)
    }
}
impl Drop for Input {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}
pub(crate) fn cgroup(aid: abi::Aid) -> PathBuf {
    Path::new("/sys/fs/cgroup/agents").join(aid.to_string())
}
pub fn permit(aid: abi::Aid, pid: u32, disk: u64, app: &str, tree: &str, entry: &str) -> String {
    format!("preview-ro-v2 {aid} {pid} {disk} {app} {tree} {entry}\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn preview_input_is_single_use_and_bound_to_every_hook() {
        let dir = std::env::temp_dir().join(format!("preview-stage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("shared");
        let app = dir.join("space/preview/p1/app");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(app.join("components/c")).unwrap();
        fs::write(app.join("run.sh"), b"original").unwrap();
        let hook = app.join("components/c/hook.sh");
        fs::write(&hook, b"a").unwrap();
        let digest = tree_digest(&app).unwrap();
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(
            tree_digest(&app).unwrap(),
            digest,
            "execution bits change the authorized input"
        );
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o644)).unwrap();
        let staged = Input::stage(&root, &app, &digest).unwrap();
        let mount = staged.mount().unwrap();
        assert_eq!(mount.target, MOUNT);
        assert!(Path::new(&mount.source).starts_with(root.canonicalize().unwrap()));
        fs::write(&hook, b"b").unwrap();
        assert_ne!(tree_digest(&app).unwrap(), digest);
        assert_eq!(
            tree_digest(&Path::new(&mount.source).join("mnt/rongos/preview/app")).unwrap(),
            digest
        );
        assert!(Input::stage(&root, &app, &digest).is_err());
        drop(staged);
        assert!(!Path::new(&mount.source).exists());
        fs::remove_file(&hook).unwrap();
        symlink(app.join("run.sh"), &hook).unwrap();
        assert!(tree_digest(&app).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn preview_bundle_is_pinned_to_each_deployment() {
        assert_eq!(bundle(Path::new(HOST_SHARED)), "/opt/rongos/agents/preview");
        assert_eq!(
            bundle(Path::new("/var/lib/rongos/shared")),
            "/agents/preview"
        );
        assert_eq!(bundle(Path::new("/tmp/custom")), "/agents/preview");
    }

    #[test]
    fn preview_entry_rejects_other_arguments_and_aliases() {
        for path in [
            "/tmp/run.sh",
            "/mnt/rongos/preview/../run.sh",
            "/mnt/rongos/preview/a/b/run.sh",
            "/mnt/rongos/preview//app/run.sh",
            "/mnt/rongos/preview/app/hook.sh",
        ] {
            assert!(entry_app(&[path.into(), "--healthcheck".into()]).is_err());
        }
        let path = format!("{MOUNT}/app/run.sh");
        assert_eq!(
            entry_app(&[path.clone(), "--healthcheck".into()]).unwrap(),
            "app"
        );
        assert!(entry_app(&[path.clone(), "--healthcheck".into(), "x".into()]).is_err());
        assert!(entry_app(&[path, "-c".into()]).is_err());
    }
}
