#![cfg(target_os = "linux")]

use abi::sha256::sha256_hex;
use agentd::{
    auth::PeerCred,
    scoped::{
        config::Config,
        identity::{Grant, GrantRecord, Policy, ProcessIdentity},
        template::{files, resources, Approval, Context},
        wire::{Limits, Request},
    },
};
use serde_json::json;
use std::{
    fs::{self, DirBuilder, File, Permissions},
    os::{
        fd::{AsRawFd, BorrowedFd},
        unix::fs::{chown, symlink, DirBuilderExt, FileExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

struct Root(PathBuf);
impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, Permissions::from_mode(bits)).unwrap();
}

fn probe(root: &Path) -> &'static [u8] {
    static ELF: OnceLock<Vec<u8>> = OnceLock::new();
    ELF.get_or_init(|| {
        let target = format!("{}-unknown-linux-musl", std::env::consts::ARCH);
        let out = root.join("fixture");
        assert!(Command::new("rustc")
            .args([
                "--edition=2021",
                "--target",
                &target,
                "-C",
                "relocation-model=static",
                "-C",
                "strip=symbols",
                "tests/fixtures/scoped_probe.rs",
                "-o"
            ])
            .arg(&out)
            .status()
            .unwrap()
            .success());
        fs::read(out).unwrap()
    })
}

struct Case {
    root: Root,
    cfg: Config,
    authority: PathBuf,
    work: PathBuf,
    dir: PathBuf,
    grant: Grant,
    approval: Approval,
    request: Request,
}

impl Case {
    fn new(name: &str) -> Self {
        Self::with_expiry(name, 5000)
    }

    fn with_expiry(name: &str, expires_ms: u64) -> Self {
        assert_eq!(
            std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
            Ok("1")
        );
        assert!(Path::new("/.dockerenv").is_file());
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let path = PathBuf::from(format!("/root/scoped-files-{}-{name}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let root = Root(path);
        let dir = |name: &str| {
            let p = root.0.join(name);
            DirBuilder::new().mode(0o700).create(&p).unwrap();
            p
        };
        let cfg = Config {
            version: 1,
            socket_dir: dir("socket"),
            state_dir: dir("state"),
            template_dir: dir("templates"),
            max_connections: 4,
            max_per_principal: 1,
            request_timeout_ms: 3000,
            audit_max_bytes: 10485760,
        };
        let authority = dir("authority");
        let work = dir("work");
        chown(dir("work/ws"), Some(2001), Some(2002)).unwrap();
        let dir = dir("templates/probe");
        fs::write(dir.join("scoped-probe"), probe(&root.0)).unwrap();
        mode(&dir.join("scoped-probe"), 0o555);
        fs::write(dir.join("asset"), b"asset fixture").unwrap();
        mode(&dir.join("asset"), 0o444);
        let record = GrantRecord {
            principal: "svc".into(),
            uid: 1001,
            epoch: 7,
            expires_ms,
            scope: "area".into(),
            service_instance: ProcessIdentity {
                boot_id: "boot".into(),
                pid: 23,
                start_ticks: 9,
                unit_instance: "unit".into(),
                cgroup: "/svc".into(),
            },
            actions: vec!["spawn".into()],
            template_ids: vec!["probe".into()],
            limits: Limits {
                cpu_ms: 40,
                mem_bytes: 134217728,
                pids_max: 2,
                wall_ms: 900,
            },
        };
        let grant = Policy::new(0, 2001, &[], &["probe", "other"])
            .unwrap()
            .validate_current(&[record], Some(90))
            .unwrap()
            .remove(0);
        let approval = Approval {
            principal: "svc".into(),
            scope: "area".into(),
            epoch: 7,
            template_id: "probe".into(),
            workspace_id: "ws".into(),
            manifest_sha256: String::new(),
            worker_uid: 2001,
            worker_gid: 2002,
        };
        let request = Request::Spawn {
            version: 1,
            request_id: "req".into(),
            template_id: "probe".into(),
            workspace_id: "ws".into(),
            run_ms: 100,
            limits: None,
        };
        let mut case = Self {
            root,
            cfg,
            authority,
            work,
            dir,
            grant,
            approval,
            request,
        };
        case.publish(probe(&case.root.0), true);
        case
    }

    fn publish(&mut self, entry: &[u8], asset: bool) {
        let mut m = json!({"version":1,"kind":"probe","template_id":"probe","workspace_id":"ws",
            "entry":{"name":"scoped-probe","sha256":sha256_hex(entry)},
            "limits":{"cpu_ms":50,"mem_bytes":67108864,"pids_max":1,"wall_ms":1000}});
        if asset {
            m["asset"] = json!({"name":"asset","sha256":sha256_hex(b"asset fixture")});
        }
        self.approve(&serde_json::to_vec(&m).unwrap());
    }

    fn approve(&mut self, raw: &[u8]) {
        let path = self.dir.join("manifest.json");
        fs::write(&path, raw).unwrap();
        mode(&path, 0o444);
        self.approval.manifest_sha256 = sha256_hex(raw);
    }

    fn prepare(&self) -> Result<files::Prepared, agentd::scoped::template::Error> {
        self.prepare_at(100, 50, 4800)
    }

    fn prepare_at(
        &self,
        now_ms: u64,
        boot_ms: u64,
        grant_boot_deadline_ms: u64,
    ) -> Result<files::Prepared, agentd::scoped::template::Error> {
        let ctx = Context {
            grant: &self.grant,
            peer: &self.grant.service_instance,
            cred: PeerCred {
                pid: 23,
                uid: 1001,
                gid: 1002,
            },
            revoked_through: 6,
            now_ms,
            boot_ms,
            grant_boot_deadline_ms,
        };
        files::prepare(
            &self.cfg,
            &self.authority,
            &self.work,
            &ctx,
            &self.approval,
            &self.request,
        )
    }
}

#[test]
#[ignore = "requires the opted-in unprivileged Linux container with read-only cgroup2"]
fn resource_gates_recheck_prepared_and_real_kernel_inputs() {
    use resources::Error;
    let clock = |id| {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(unsafe { libc::clock_gettime(id, &mut ts) }, 0);
        ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000
    };
    let wall = || clock(libc::CLOCK_REALTIME);
    let boot = || clock(libc::CLOCK_BOOTTIME);
    let c = Case::with_expiry("resources", wall() + 60000);
    let current = || c.prepare_at(wall(), boot(), boot() + 60000).unwrap();
    let root = File::open("/sys/fs/cgroup").unwrap();
    let mut vfs = std::mem::MaybeUninit::uninit();
    assert_eq!(
        unsafe { libc::fstatvfs(root.as_raw_fd(), vfs.as_mut_ptr()) },
        0
    );
    assert_ne!(unsafe { vfs.assume_init() }.f_flag & libc::ST_RDONLY, 0);
    let worker = (2001, 2002);
    let marker = "0123456789abcdef0123456789abcdef";
    let denied = |files, worker, marker: &str, dir: &File| {
        resources::preflight(files, worker, marker, dir).err()
    };
    let p = current();
    p.workspace().unwrap();
    check_snapshot(p.entry(), probe(&c.root.0), 0o555);
    check_snapshot(p.asset().unwrap(), b"asset fixture", 0o444);
    assert_eq!(denied(p, worker, marker, &root), Some(Error::ReadOnly));
    assert_eq!(
        denied(current(), worker, marker, &File::open(&c.work).unwrap()),
        Some(Error::Parent)
    );
    assert_eq!(
        denied(current(), (2001, 1002), marker, &root),
        Some(Error::Input)
    );
    assert_eq!(
        denied(current(), worker, "../bad", &root),
        Some(Error::Input)
    );
    for expired in [
        c.prepare_at(wall() - 900, boot(), boot() + 60000),
        c.prepare_at(wall(), boot() - 900, boot() + 60000),
        c.prepare_at(wall(), boot() - 1, boot()),
    ] {
        assert_eq!(
            denied(expired.unwrap(), worker, marker, &root),
            Some(Error::Deadline)
        );
    }
    let p = current();
    fs::write(c.work.join("ws/occupied"), b"occupied").unwrap();
    assert_eq!(denied(p, worker, marker, &root), Some(Error::Workspace));
    let status = fs::read_to_string("/proc/thread-self/status").unwrap();
    let caps = status
        .lines()
        .find_map(|s| s.strip_prefix("CapEff:"))
        .unwrap();
    assert_eq!(u64::from_str_radix(caps.trim(), 16).unwrap() & (1 << 21), 0);
    assert_eq!(resources::check_isolation(), Err(Error::Isolation));
}

fn check_snapshot(fd: BorrowedFd<'_>, expected: &[u8], bits: u32) {
    let file = File::from(fd.try_clone_to_owned().unwrap());
    let m = file.metadata().unwrap();
    assert!(m.is_file());
    assert_eq!(
        (m.uid(), m.mode() & 0o7777, m.len()),
        (0, bits, expected.len() as u64)
    );
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
    let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
    assert_eq!(
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) },
        libc::FD_CLOEXEC
    );
    let required = libc::F_SEAL_WRITE
        | libc::F_SEAL_GROW
        | libc::F_SEAL_SHRINK
        | libc::F_SEAL_EXEC
        | libc::F_SEAL_SEAL;
    assert!(seals >= 0 && seals & required == required);
    let mut bytes = vec![0; expected.len()];
    file.read_exact_at(&mut bytes, 0).unwrap();
    assert_eq!(sha256_hex(&bytes), sha256_hex(expected));
}

#[test]
#[ignore = "requires an opted-in disposable Linux container"]
fn snapshots_survive_old_writers_and_directory_replacement() {
    let mut c = Case::new("pin");
    let entry = c.dir.join("scoped-probe");
    let asset = c.dir.join("asset");
    let old_writer = |p: &Path, bits| {
        mode(p, 0o600);
        let f = File::options().write(true).open(p).unwrap();
        mode(p, bits);
        f
    };
    let old_entry = old_writer(&entry, 0o555);
    let old_asset = old_writer(&asset, 0o444);
    let pinned = c.prepare().unwrap();
    let p = pinned.plan();
    assert_eq!(p.approval, c.approval);
    assert_eq!(
        (
            p.run_ms,
            p.limits.cpu_ms,
            p.limits.pids_max,
            p.limits.wall_ms
        ),
        (100, 40, 1, 900)
    );
    assert_eq!(p.entry_sha256, sha256_hex(probe(&c.root.0)));
    assert_eq!(p.asset_sha256, Some(sha256_hex(b"asset fixture")));
    old_entry.write_all_at(b"changed", 0).unwrap();
    old_asset.write_all_at(b"changed", 0).unwrap();
    assert!(c.prepare().is_err());
    fs::rename(&asset, c.root.0.join("old")).unwrap();
    fs::write(&asset, b"new").unwrap();
    fs::rename(&c.dir, c.root.0.join("retired")).unwrap();
    fs::create_dir(&c.dir).unwrap();
    fs::write(&entry, b"new").unwrap();
    check_snapshot(pinned.entry(), probe(&c.root.0), 0o555);
    check_snapshot(pinned.asset().unwrap(), b"asset fixture", 0o444);
    fs::write(&entry, probe(&c.root.0)).unwrap();
    mode(&entry, 0o555);
    c.publish(probe(&c.root.0), false);
    assert!(c.prepare().unwrap().asset().is_none());
    fs::write(&asset, b"not declared").unwrap();
    assert!(c.prepare().unwrap().asset().is_none());
}

#[test]
#[ignore = "requires an opted-in disposable Linux container"]
fn workspace_is_exclusive_empty_and_rechecked_by_identity() {
    let mut c = Case::new("workspace");
    let ws = c.work.join("ws");
    let pinned = c.prepare().unwrap();
    let fd = pinned.workspace().unwrap();
    let m = File::from(fd.try_clone_to_owned().unwrap())
        .metadata()
        .unwrap();
    assert_eq!(
        (m.uid(), m.gid(), m.ino()),
        (2001, 2002, fs::metadata(&ws).unwrap().ino())
    );
    for bits in [0o777, 0o750, 0o1700, 0o500] {
        mode(&ws, bits);
        assert!(pinned.workspace().is_err() && c.prepare().is_err());
    }
    mode(&ws, 0o700);
    for (uid, gid) in [(0, 2002), (2001, 1002)] {
        chown(&ws, Some(uid), Some(gid)).unwrap();
        assert!(pinned.workspace().is_err() && c.prepare().is_err());
    }
    chown(&ws, Some(2001), Some(2002)).unwrap();
    fs::create_dir(ws.join("nested")).unwrap();
    assert!(pinned.workspace().is_err() && c.prepare().is_err());
    fs::remove_dir(ws.join("nested")).unwrap();
    mode(&c.work, 0o755);
    assert!(c.prepare().is_err() && pinned.workspace().is_err());
    mode(&c.work, 0o700);
    pinned.workspace().unwrap();
    fs::rename(&ws, c.work.join("old")).unwrap();
    DirBuilder::new().mode(0o700).create(&ws).unwrap();
    chown(&ws, Some(2001), Some(2002)).unwrap();
    assert!(pinned.workspace().is_err());
    let pinned = c.prepare().unwrap();
    let retired = c.root.0.join("retired");
    fs::rename(&c.work, &retired).unwrap();
    DirBuilder::new().mode(0o700).create(&c.work).unwrap();
    fs::rename(retired.join("ws"), &ws).unwrap();
    assert!(pinned.workspace().is_err());
    c.prepare().unwrap();
    let work = c.work.clone();
    // Move a known-good workspace intact. Include strict descendants where
    // the directory identity check alone cannot detect the overlap.
    for protected in [
        c.cfg.state_dir.clone(),
        c.cfg.socket_dir.clone(),
        c.cfg.template_dir.clone(),
        c.authority.clone(),
    ] {
        let nested = protected.join("nested");
        DirBuilder::new().mode(0o700).create(&nested).unwrap();
        for bad in [protected, nested] {
            fs::rename(&ws, bad.join("ws")).unwrap();
            c.work = bad;
            assert!(c.prepare().is_err(), "{:?}", c.work);
            fs::rename(c.work.join("ws"), &ws).unwrap();
            c.work = work.clone();
            c.prepare().unwrap();
        }
    }
    c.work = c.root.0.clone();
    fs::rename(&ws, c.work.join("ws")).unwrap();
    assert!(c.prepare().is_err());
    fs::rename(c.work.join("ws"), &ws).unwrap();
    for bad in [work.join("."), work.join("../work")] {
        c.work = bad;
        assert!(c.prepare().is_err());
    }
    c.work = work;
    c.prepare().unwrap();
    c.cfg.state_dir = c.work.clone();
    assert!(c.prepare().is_err());
}

#[test]
#[ignore = "requires an opted-in disposable Linux container"]
fn only_approved_inputs_reach_the_prepared_boundary() {
    let mut c = Case::new("approval");
    let mut accepted = 0;
    let mut observe = |case: &Case| {
        if let Ok(prepared) = case.prepare() {
            prepared.workspace().unwrap();
            accepted += 1;
        }
        accepted
    };
    assert_eq!(observe(&c), 1);
    c.approval.epoch += 1;
    assert_eq!(observe(&c), 1);
    c.approval.epoch -= 1;
    for id in ["other", "../probe", "probe/."] {
        if let Request::Spawn { template_id, .. } = &mut c.request {
            *template_id = id.into();
        }
        assert_eq!(observe(&c), 1);
    }
    if let Request::Spawn {
        template_id,
        workspace_id,
        ..
    } = &mut c.request
    {
        *template_id = "probe".into();
        *workspace_id = "other".into();
    }
    assert_eq!(observe(&c), 1);
    if let Request::Spawn { workspace_id, .. } = &mut c.request {
        *workspace_id = "ws".into();
    }
    assert_eq!(observe(&c), 2);
    c.approval.manifest_sha256 = "0".repeat(64);
    assert_eq!(observe(&c), 2);
    c.publish(b"wrong", true);
    assert_eq!(observe(&c), 2);
    c.publish(probe(&c.root.0), true);
    let raw = fs::read(c.dir.join("manifest.json")).unwrap();
    let mut m: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    m["mounts"] = json!([{"source":"asset","writable":true}]);
    c.approve(&serde_json::to_vec(&m).unwrap());
    assert_eq!(observe(&c), 2);
    let mut long = raw.clone();
    long.resize(65537, b' ');
    c.approve(&long);
    assert_eq!(observe(&c), 2);
    c.approve(&raw);
    assert_eq!(observe(&c), 3);
    fs::write(c.dir.join("asset"), b"unapproved").unwrap();
    assert_eq!(observe(&c), 3);
}

#[test]
#[ignore = "requires an opted-in disposable Linux container"]
fn rejects_untrusted_roots_links_special_files_and_privileges() {
    let c = Case::new("paths");
    c.prepare().unwrap();
    for p in [
        &c.authority,
        &c.cfg.state_dir,
        &c.cfg.socket_dir,
        &c.cfg.template_dir,
        &c.dir,
        &c.work,
        &c.root.0,
    ] {
        mode(p, 0o777);
        assert!(c.prepare().is_err(), "{p:?}");
        mode(p, 0o700);
    }
    let saved = c.root.0.join("saved");
    for p in [
        c.dir.clone(),
        c.work.join("ws"),
        c.dir.join("manifest.json"),
        c.dir.join("scoped-probe"),
        c.dir.join("asset"),
    ] {
        fs::rename(&p, &saved).unwrap();
        symlink(&saved, &p).unwrap();
        assert!(c.prepare().is_err());
        fs::remove_file(&p).unwrap();
        fs::rename(&saved, &p).unwrap();
        if p.is_dir() {
            continue;
        }
        fs::hard_link(&p, &saved).unwrap();
        assert!(c.prepare().is_err());
        fs::remove_file(&saved).unwrap();
        fs::rename(&p, &saved).unwrap();
        let name = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o444) }, 0);
        assert!(c.prepare().is_err());
        fs::remove_file(&p).unwrap();
        fs::rename(&saved, &p).unwrap();
        let bits = fs::metadata(&p).unwrap().mode() & 0o777;
        for extra in [0o200, 0o020, 0o4000, 0o2000] {
            mode(&p, bits | extra);
            assert!(c.prepare().is_err());
        }
        mode(&p, bits);
        chown(&p, Some(1001), None).unwrap();
        assert!(c.prepare().is_err());
        chown(&p, Some(0), None).unwrap();
    }
    c.prepare().unwrap();
}

#[test]
#[ignore = "requires an opted-in disposable Linux container"]
fn snapshots_must_not_expand_source_permissions() {
    let c = Case::new("permissions");
    c.prepare().unwrap();
    for (name, restricted, normal) in [("scoped-probe", 0o500, 0o555), ("asset", 0o400, 0o444)] {
        let path = c.dir.join(name);
        mode(&path, restricted);
        assert!(c.prepare().is_err(), "{name}");
        mode(&path, normal);
    }
    c.prepare().unwrap();
}

#[test]
#[ignore = "requires an opted-in disposable Linux container"]
fn even_matching_digests_require_native_static_elf() {
    let mut c = Case::new("elf");
    c.prepare().unwrap();
    let real = probe(&c.root.0);
    let entry = c.dir.join("scoped-probe");
    mode(&entry, 0o444);
    assert!(c.prepare().is_err());
    mode(&entry, 0o555);
    let phoff = u64::from_le_bytes(real[32..40].try_into().unwrap()) as usize;
    // Change only p_offset on a loadable segment, keeping the entry and
    // the file extent in bounds and approving the new bytes independently.
    let mut misaligned = real.to_vec();
    let load = misaligned[phoff..]
        .chunks_exact_mut(56)
        .find(|p| p[..4] == libc::PT_LOAD.to_le_bytes() && p[8..16] != [0; 8])
        .unwrap();
    let file_offset = u64::from_le_bytes(load[8..16].try_into().unwrap());
    load[8..16].copy_from_slice(&(file_offset - 1).to_le_bytes());
    fs::write(&entry, &misaligned).unwrap();
    c.publish(&misaligned, true);
    assert!(c.prepare().is_err(), "incongruent PT_LOAD accepted");
    let mut foreign = real.to_vec();
    foreign[18..20].fill(0);
    // Replace a non-load segment so the entry still lies in executable text.
    let offset = phoff
        + 56 * real[phoff..]
            .chunks_exact(56)
            .position(|p| p[..4] == libc::PT_TLS.to_le_bytes())
            .unwrap();
    let mut interp = real.to_vec();
    interp[offset..offset + 4].copy_from_slice(&libc::PT_INTERP.to_le_bytes());
    let mut dynamic = real.to_vec();
    dynamic[offset..offset + 4].copy_from_slice(&libc::PT_DYNAMIC.to_le_bytes());
    for bytes in [
        b"#!/bin/false\n".as_slice(),
        &real[..64],
        &foreign,
        &interp,
        &dynamic,
    ] {
        fs::write(&entry, bytes).unwrap();
        c.publish(bytes, true);
        assert!(c.prepare().is_err());
    }
}
