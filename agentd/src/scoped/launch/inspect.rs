//! Evidence from the blocked child, sampled before Bound and on both sides of Launching.
use super::{check_files, require, Fds, Resources};
use crate::scoped::{journal::Child, template::files::Prepared, transport::process};
use std::{
    fs::{self, File, Metadata},
    io,
    os::{fd::BorrowedFd, unix::fs::MetadataExt},
    path::Path,
};

// snapshot checks all four uid/gid columns and the capability sets. Unlike a
// service, a worker may not have even non-root supplementary groups.
pub(in crate::scoped) fn restricted(status: &str) -> bool {
    [("Groups:", ""), ("NoNewPrivs:", "1"), ("Seccomp:", "2")]
        .into_iter()
        .all(|(key, expected)| {
            let mut values = status.lines().filter_map(|line| line.strip_prefix(key));
            values.next().map(str::trim) == Some(expected) && values.next().is_none()
        })
}

pub(in crate::scoped) fn private_mounts(text: &str) -> bool {
    let has = |opts: &str, flag: &str| opts.split(',').any(|v| v == flag);
    let mut root = None;
    let mut work = None;
    for row in text.lines() {
        let cols: Vec<_> = row.split_ascii_whitespace().collect();
        // Private mounts have no optional propagation fields before '-'.
        let [id, parent, _, source, path, options, "-", kind, _, sb] = cols[..] else {
            return false;
        };
        if !["nosuid", "nodev", "noexec"]
            .iter()
            .all(|flag| has(options, flag))
        {
            return false;
        }
        let (want, deny) = match path {
            "/" if root.is_none() && source == "/" && kind == "tmpfs" => {
                root = Some(id);
                ("ro", "rw")
            }
            "/work" if work.is_none() && id != parent => {
                work = Some(parent);
                ("rw", "ro")
            }
            _ => return false,
        };
        if ![options, sb].iter().all(|o| has(o, want) && !has(o, deny)) {
            return false;
        }
    }
    root.is_some() && root == work
}

pub(in crate::scoped) fn id(m: &Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}

fn root_view(proc: &Path, files: &Prepared) -> io::Result<()> {
    require(private_mounts(&fs::read_to_string(proc.join("mountinfo"))?))?;
    let root = proc.join("root");
    let m = fs::metadata(&root)?;
    require(m.is_dir() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o7777 == 0o555)?;
    let asset = files.asset();
    for entry in fs::read_dir(&root)? {
        let name = entry?.file_name();
        require(name == "work" || (asset.is_some() && name == "asset"))?;
    }
    let workspace = files
        .workspace()
        .map_err(|_| io::ErrorKind::PermissionDenied)?;
    let pinned = File::from(workspace.try_clone_to_owned()?).metadata()?;
    let work = fs::symlink_metadata(root.join("work"))?;
    require(
        work.is_dir()
            && id(&work) == id(&pinned)
            && id(&fs::metadata(proc.join("cwd"))?) == id(&work),
    )?;
    if let Some(fd) = asset {
        let path = root.join("asset");
        let copy = fs::symlink_metadata(&path)?;
        let len = File::from(fd.try_clone_to_owned()?).metadata()?.len();
        require(
            copy.is_file()
                && copy.dev() == m.dev()
                && copy.nlink() == 1
                && copy.uid() == 0
                && copy.gid() == 0
                && copy.mode() & 0o7777 == 0o444
                && copy.len() == len,
        )?;
        // The private tmpfs is already read-only. The sealed source bounds this read.
        let bytes = fs::read(path)?;
        require(
            bytes.len() as u64 == len
                && files.plan().asset_sha256.as_ref() == Some(&abi::sha256::sha256_hex(&bytes)),
        )?;
    }
    Ok(())
}

pub(super) fn child(
    pid: u32,
    pidfd: BorrowedFd<'_>,
    resources: &Resources,
    fds: Fds,
    log: &File,
    stage: &File,
) -> io::Result<Child> {
    let pre = resources.preflight();
    let a = &pre.files().plan().approval;
    let (identity, cred) = process::snapshot(pidfd, pid, a.worker_uid, &pre.profile().argv[1])?;
    let (cgroup, cgroup_id) = resources.member(pid)?;
    require(cred.gid == a.worker_gid && identity.cgroup == cgroup)?;
    check_files(log, stage)?;
    fds.verify(pid)?;
    let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
    require(restricted(&fs::read_to_string(proc.join("status"))?))?;
    for name in ["net", "mnt", "uts", "ipc"] {
        let ours = fs::metadata(format!("/proc/thread-self/ns/{name}"))?;
        let theirs = fs::metadata(proc.join("ns").join(name))?;
        require(id(&ours) != id(&theirs))?;
    }
    root_view(&proc, pre.files())?;
    // Reject PID reuse throughout every numeric /proc lookup.
    process::alive(pidfd)?;
    Ok(Child {
        pid,
        start_ticks: identity.start_ticks,
        boot_id: identity.boot_id,
        cgroup,
        cgroup_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_needs_empty_groups_nnp_and_filter() {
        let status = "Name:\tprobe\nGroups:\t\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";
        assert!(restricted(status));
        for (key, wrong) in [("Groups:", "1001"), ("NoNewPrivs:", "0"), ("Seccomp:", "1")] {
            let row = status.lines().find(|s| s.starts_with(key)).unwrap();
            assert!(!restricted(&status.replace(row, "")));
            assert!(!restricted(
                &status.replace(row, &format!("{key}\t{wrong}"))
            ));
            assert!(!restricted(&format!("{status}{row}\n")));
        }
    }

    #[test]
    fn require_exact_private_mounts_with_per_mount_restrictions() {
        let root = "45 21 0:42 / / ro,nosuid,nodev,noexec,relatime - tmpfs none ro,size=9216k\n";
        let work = "46 45 8:1 /srv/space /work rw,nosuid,nodev,noexec - ext4 /dev/vda1 rw\n";
        let mounts = format!("{root}{work}");
        assert!(private_mounts(&mounts));
        assert!(private_mounts(&format!("{work}{root}")));
        for invalid in [
            root.to_owned(),
            work.to_owned(),
            format!("{root}{root}"),
            format!("{mounts}47 45 0:9 / /proc ro,nosuid,nodev,noexec - proc proc ro\n"),
            mounts.replace("46 45", "46 21"),
            mounts.replace("46 45", "45 45"),
            mounts.replace(" /work ", " /other "),
            mounts.replace("tmpfs", "devtmpfs"),
            mounts.replace(" - tmpfs", " shared:1 - tmpfs"),
            mounts.replace("none ro,", "none rw,"),
            mounts.replace("vda1 rw", "vda1 ro"),
            mounts.replace("ro,nosuid", "rw,nosuid"),
            mounts.replace("rw,nosuid", "ro,nosuid"),
            mounts.replace("ro,nosuid", "ro,rw,nosuid"),
        ] {
            assert!(!private_mounts(&invalid), "{invalid}");
        }
        for flag in ["nosuid", "nodev", "noexec"] {
            for invalid in [
                format!("{}{work}", root.replace(flag, "relatime")),
                format!("{root}{}", work.replace(flag, "relatime")),
            ] {
                assert!(!private_mounts(&invalid), "{invalid}");
            }
        }
    }
}
