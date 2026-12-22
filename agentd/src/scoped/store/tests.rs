use super::*;
use crate::scoped::wire::Limits;
use serde_json::{json, Value};
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "scoped-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn fd(&self) -> File {
        File::open(&self.0).unwrap()
    }
    fn path(&self) -> PathBuf {
        self.0.join("state")
    }
    fn bytes(&self) -> Vec<u8> {
        fs::read(self.path()).unwrap()
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes()).unwrap()
    }
    fn start(&self) -> Store {
        open(self.fd(), None, Some(10), 4096).unwrap()
    }
    fn recover(&self, pin: Pin, now: u64) -> io::Result<Store> {
        open(self.fd(), Some(pin), Some(now), 4096)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn open(dir: File, pin: Option<Pin>, now: Option<u64>, capacity: u64) -> io::Result<Store> {
    let policy = Policy::new(10, 20, &[30], &["probe"]).unwrap();
    let owner = unsafe { libc::geteuid() };
    if owner == 0 {
        return match pin {
            None => Store::initialize(dir, policy, capacity, now),
            Some(p) => Store::recover(dir, policy, capacity, now, p),
        };
    }
    Store::open(dir, policy, capacity, now, pin, owner)
}
fn record() -> GrantRecord {
    GrantRecord {
        principal: "service-a".into(),
        uid: 1001,
        epoch: 999,
        expires_ms: 100,
        scope: "area-1".into(),
        service_instance: ProcessIdentity {
            boot_id: "b".into(),
            pid: 23,
            start_ticks: 9,
            unit_instance: "u".into(),
            cgroup: "/a".into(),
        },
        actions: vec!["list".into(), "spawn".into(), "info".into()],
        template_ids: vec!["probe".into()],
        limits: Limits {
            cpu_ms: 50,
            mem_bytes: 67108864,
            pids_max: 1,
            wall_ms: 1000,
        },
    }
}
fn request(peer: &ProcessIdentity) -> Decision<'_> {
    Decision {
        request_id: "q1",
        principal: "service-a",
        expected_epoch: 1,
        peer,
        uid: 1001,
        action: "list",
        template_id: None,
        target: None,
    }
}

#[test]
fn revoke_and_reissue_never_upgrade_bound_connections() {
    let dir = Dir::new();
    let mut s = dir.start();
    let peer = record().service_instance;
    let q = request(&peer);
    assert!(!s.decide(q, Some(10)).unwrap());
    assert_eq!(s.issue(record(), Some(11)).unwrap(), 1);
    assert!(s.issue(record(), Some(11)).is_err());
    assert!(s.decide(q, Some(11)).unwrap());
    s.revoke("service-a", 1, Some(12)).unwrap();
    let pin = s.pin().unwrap();
    drop(s);
    let mut s = dir.recover(pin, 12).unwrap();
    assert!(!s.decide(q, Some(12)).unwrap());
    assert_eq!(s.issue(record(), Some(12)).unwrap(), 2);
    assert!(!s.decide(q, Some(12)).unwrap());
    assert!(s
        .decide(
            Decision {
                expected_epoch: 2,
                ..q
            },
            Some(12)
        )
        .unwrap());
    assert!(s.revoke("service-a", 1, Some(12)).is_err());
    assert_eq!(dir.json()["entries"][0]["revoked_through"], 1);
}

#[test]
fn expired_records_survive_reopen_for_explicit_revocation() {
    let dir = Dir::new();
    let mut s = dir.start();
    s.issue(record(), Some(10)).unwrap();
    let pin = s.pin().unwrap();
    drop(s);
    let mut s = dir.recover(pin, 100).unwrap();
    let peer = record().service_instance;
    assert!(!s.decide(request(&peer), Some(100)).unwrap());
    s.revoke("service-a", 1, Some(101)).unwrap();
    assert!(s.issue(record(), Some(101)).is_err());
    assert_eq!(
        s.issue(
            GrantRecord {
                expires_ms: 200,
                ..record()
            },
            Some(101)
        )
        .unwrap(),
        2
    );
}

#[test]
fn policy_conflicts_do_not_consume_epochs() {
    let dir = Dir::new();
    let mut s = dir.start();
    s.issue(record(), Some(10)).unwrap();
    let b = GrantRecord {
        principal: "other".into(),
        ..record()
    };
    let before = dir.bytes();
    for bad in [
        b.clone(),
        GrantRecord {
            uid: 20,
            ..b.clone()
        },
        GrantRecord {
            uid: 1002,
            template_ids: vec!["bad".into()],
            ..b.clone()
        },
        GrantRecord {
            uid: 1002,
            actions: vec!["wait".into()],
            ..b.clone()
        },
    ] {
        assert!(s.issue(bad, Some(10)).is_err());
        assert_eq!(dir.bytes(), before);
    }
    assert_eq!(
        s.issue(GrantRecord { uid: 1002, ..b }, Some(10)).unwrap(),
        2
    );
}

#[test]
fn every_decision_is_audited_with_only_bounded_fields() {
    let dir = Dir::new();
    let mut s = dir.start();
    s.issue(record(), Some(10)).unwrap();
    let peer = record().service_instance;
    let q = request(&peer);
    let target = TaskRef {
        aid: 3,
        instance_id: "i1".into(),
    };
    let wrong = ProcessIdentity {
        start_ticks: 10,
        ..peer.clone()
    };
    let info = Decision {
        action: "info",
        target: Some(&target),
        ..q
    };
    for bad in [
        Decision { peer: &wrong, ..q },
        Decision { uid: 1002, ..q },
        Decision {
            principal: "missing",
            ..q
        },
        Decision { principal: "", ..q },
        Decision {
            request_id: "private/token",
            action: "secret",
            principal: "bad\nsecret",
            ..q
        },
        Decision {
            action: "spawn",
            template_id: Some("secret"),
            ..q
        },
        Decision {
            action: "logs",
            ..info
        },
        Decision {
            action: "info",
            ..q
        },
        Decision {
            target: Some(&target),
            ..q
        },
    ] {
        assert!(!s.decide(bad, Some(11)).unwrap());
    }
    assert!(s
        .decide(
            Decision {
                action: "spawn",
                template_id: Some("probe"),
                ..q
            },
            Some(11)
        )
        .unwrap());
    assert!(s.decide(info, Some(12)).unwrap());
    let state = dir.json();
    let audit = state["audit"].as_array().unwrap();
    assert_eq!(audit.len(), 11);
    assert!(audit[..9].iter().all(|a| a["allowed"] == false));
    assert_eq!(
        audit[10],
        json!({"request_id":"q1","principal":"service-a","epoch":1,"instance":"i1","action":"info","time_ms":12,"allowed":true,"reason":"ok"})
    );
    let text = state["audit"].to_string();
    for forbidden in ["secret", "private", "uid", "probe", "cgroup", "template"] {
        assert!(!text.contains(forbidden));
    }
}

#[test]
fn untrusted_time_is_denied_and_cannot_resume() {
    for t in [None, Some(0), Some(10), Some(u64::MAX)] {
        let dir = Dir::new();
        let mut s = dir.start();
        s.issue(record(), Some(11)).unwrap();
        let peer = record().service_instance;
        assert!(s.decide(request(&peer), t).is_err());
        assert_eq!(dir.json()["audit"][0]["allowed"], false);
        assert!(s.decide(request(&peer), Some(12)).is_err());
        assert!(s.pin().is_none());
    }
}

#[test]
fn management_clock_failure_also_fences_existing_grants() {
    for revoke in [false, true] {
        let dir = Dir::new();
        let mut s = dir.start();
        s.issue(record(), Some(11)).unwrap();
        let pin = s.pin().unwrap();
        if revoke {
            assert!(s.revoke("service-a", 1, None).is_err());
        } else {
            assert!(s.issue(record(), Some(10)).is_err());
        }
        assert!(s.pin().is_none());
        assert!(s
            .decide(request(&record().service_instance), Some(12))
            .is_err());
        drop(s);
        assert!(dir.recover(pin, 12).is_err());
    }
}

#[test]
fn rejected_management_cannot_hide_a_clock_rollback() {
    let dir = Dir::new();
    let mut s = dir.start();
    s.issue(record(), Some(11)).unwrap();
    assert!(s.issue(record(), Some(100)).is_err());
    assert!(s
        .decide(request(&record().service_instance), Some(99))
        .is_err());
}

fn check_rejected_reopen(reject: impl FnOnce(&mut Store)) {
    let dir = Dir::new();
    let mut s = dir.start();
    s.issue(record(), Some(11)).unwrap();
    let old = s.pin().unwrap();
    let mut expected = dir.json();
    reject(&mut s);
    let latest = s.pin().unwrap();
    drop(s);
    assert!(dir.recover(old.clone(), 99).is_err());
    assert!(dir.recover(old.clone(), 100).is_err());
    assert!(dir.recover(latest.clone(), 99).is_err());
    expected["last_ms"] = json!(100);
    expected["revision"] = json!(old.revision + 1);
    assert_eq!(dir.json(), expected);
    let mut s = dir.recover(latest, 100).unwrap();
    assert!(!s
        .decide(request(&record().service_instance), Some(100))
        .unwrap());
    s.revoke("service-a", 1, Some(100)).unwrap();
    assert_eq!(
        s.issue(
            GrantRecord {
                expires_ms: 200,
                ..record()
            },
            Some(100)
        )
        .unwrap(),
        2
    );
}

#[test]
fn rejected_issue_persists_clock_across_reopen() {
    check_rejected_reopen(|s| assert!(s.issue(record(), Some(100)).is_err()));
}

#[test]
fn rejected_issue_early_return_persists_clock_across_reopen() {
    check_rejected_reopen(|s| {
        let too_many = GrantRecord {
            actions: vec!["list".into(); 5],
            ..record()
        };
        assert!(s.issue(too_many, Some(100)).is_err());
    });
}

#[test]
fn rejected_revoke_persists_clock_across_reopen() {
    check_rejected_reopen(|s| assert!(s.revoke("service-a", 2, Some(100)).is_err()));
}

#[test]
fn rejected_management_clock_write_failure_fences_the_store() {
    for fault in [disk::Fault::Rename, disk::Fault::DirSync] {
        let dir = Dir::new();
        let mut s = dir.start();
        s.issue(record(), Some(11)).unwrap();
        let old = s.pin().unwrap();
        disk::fail_next(fault);
        assert!(s.revoke("service-a", 2, Some(100)).is_err());
        assert!(s.pin().is_none());
        assert!(s
            .decide(request(&record().service_instance), Some(100))
            .is_err());
        drop(s);
        assert!(dir.recover(old, 99).is_err());
    }
}

#[test]
fn failed_revocation_and_issue_never_publish() {
    for revoke in [false, true] {
        let dir = Dir::new();
        let mut s = dir.start();
        if revoke {
            s.issue(record(), Some(11)).unwrap();
        }
        let pin = s.pin().unwrap();
        let before = dir.bytes();
        disk::fail_next(disk::Fault::Rename);
        if revoke {
            assert!(s.revoke("service-a", 1, Some(12)).is_err());
        } else {
            assert!(s.issue(record(), Some(12)).is_err());
        }
        assert!(s.pin().is_none());
        assert_eq!(before, dir.bytes());
        drop(s);
        assert!(dir.recover(pin, 12).is_err());
    }
}

#[test]
fn missing_corrupt_or_rolled_back_state_never_bootstraps() {
    let dir = Dir::new();
    let mut s = dir.start();
    let empty = dir.bytes();
    s.issue(record(), Some(12)).unwrap();
    let pin = s.pin().unwrap();
    let mut changed = dir.json();
    let mut other = record();
    other.epoch = 1;
    other.scope = "other".into();
    changed["entries"][0]["record"] = json!(other);
    changed["entries"][0]["digest"] = json!(other.digest().unwrap());
    drop(s);
    assert!(dir.recover(pin.clone(), 11).is_err());
    assert!(open(dir.fd(), Some(pin.clone()), None, 4096).is_err());
    for bytes in [serde_json::to_vec(&changed).unwrap(), empty, b"{".to_vec()] {
        fs::write(dir.path(), bytes).unwrap();
        assert!(dir.recover(pin.clone(), 12).is_err());
        assert!(open(dir.fd(), None, Some(12), 4096).is_err());
    }
    fs::remove_file(dir.path()).unwrap();
    assert!(dir.recover(pin, 12).is_err());
    assert!(open(dir.fd(), None, Some(12), 4096).is_err());
}

#[test]
fn even_matching_pin_cannot_bypass_snapshot_invariants() {
    let dir = Dir::new();
    let mut s = dir.start();
    s.issue(record(), Some(10)).unwrap();
    let state = dir.json();
    let mut pin = s.pin().unwrap();
    drop(s);
    for (path, bad) in [
        ("/format", json!(2)),
        ("/high", json!(2)),
        ("/entries/0/revoked_through", json!(2)),
        ("/entries/0/digest", json!("bad")),
        ("/high", json!(u64::MAX)),
    ] {
        let mut changed = state.clone();
        *changed.pointer_mut(path).unwrap() = bad;
        let bytes = serde_json::to_vec(&changed).unwrap();
        pin.digest = abi::sha256::sha256_hex(&bytes);
        fs::write(dir.path(), bytes).unwrap();
        assert!(dir.recover(pin.clone(), 10).is_err());
    }
}

#[test]
fn matching_pin_cannot_hide_invalid_issuance_in_revoked_history() {
    let dir = Dir::new();
    let mut s = dir.start();
    s.issue(record(), Some(99)).unwrap();
    s.revoke("service-a", 1, Some(101)).unwrap();
    let mut pin = s.pin().unwrap();
    drop(s);
    drop(dir.recover(pin.clone(), 101).unwrap());

    // Expiry is 100. All cases are at or below the persisted clock floor.
    let mut state = dir.json();
    for issued_ms in [0, 100, 101] {
        state["entries"][0]["issued_ms"] = json!(issued_ms);
        let bytes = serde_json::to_vec(&state).unwrap();
        pin.digest = abi::sha256::sha256_hex(&bytes);
        fs::write(dir.path(), bytes).unwrap();
        assert!(
            dir.recover(pin.clone(), 101).is_err(),
            "issued_ms={issued_ms}"
        );
    }
}

#[test]
fn invalid_audit_and_exhausted_counters_fail_on_recovery() {
    let dir = Dir::new();
    let mut s = dir.start();
    s.issue(record(), Some(10)).unwrap();
    assert!(s
        .decide(request(&record().service_instance), Some(10))
        .unwrap());
    let original = dir.bytes();
    drop(s);
    for case in [
        "epoch",
        "revision",
        "action",
        "time",
        "reason",
        "identifier",
    ] {
        let mut state: Snapshot = serde_json::from_slice(&original).unwrap();
        match case {
            "epoch" => {
                let e = &mut state.entries[0];
                e.record.epoch = u64::MAX;
                e.digest = e.record.digest().unwrap();
                state.high = u64::MAX;
            }
            "revision" => state.revision = u64::MAX,
            "action" => state.audit[0].action = Some("wait".into()),
            "time" => state.audit[0].time_ms = Some(1000),
            "reason" => state.audit[0].allowed = false,
            _ => state.audit[0].principal = Some("bad/identifier".into()),
        }
        let bytes = serde_json::to_vec(&state).unwrap();
        let pin = Pin {
            revision: state.revision,
            digest: abi::sha256::sha256_hex(&bytes),
        };
        fs::write(dir.path(), bytes).unwrap();
        assert!(dir.recover(pin, 10).is_err(), "{case}");
    }
}

#[test]
fn audit_capacity_failure_fences_the_old_pin() {
    let dir = Dir::new();
    let mut s = dir.start();
    s.issue(record(), Some(10)).unwrap();
    let peer = record().service_instance;
    for n in 0..100 {
        let pin = s.pin().unwrap();
        let before = dir.bytes();
        if s.decide(request(&peer), Some(10)).is_err() {
            assert!(n > 0);
            assert_eq!(before, dir.bytes());
            assert!(s.pin().is_none());
            drop(s);
            assert!(dir.recover(pin, 10).is_err());
            return;
        }
    }
    panic!("audit was silently truncated");
}

#[test]
fn failed_audit_commit_is_never_published_or_automatically_resumed() {
    for point in [
        disk::Fault::Write,
        disk::Fault::FileSync,
        disk::Fault::Rename,
        disk::Fault::DirSync,
    ] {
        let dir = Dir::new();
        let mut s = dir.start();
        s.issue(record(), Some(10)).unwrap();
        let pin = s.pin().unwrap();
        let before = dir.bytes();
        let peer = record().service_instance;
        disk::fail_next(point);
        assert!(s.decide(request(&peer), Some(10)).is_err());
        assert!(s.pin().is_none());
        assert_eq!(dir.bytes() == before, point != disk::Fault::DirSync);
        assert!(!dir.0.join("state.next").exists());
        assert!(s.decide(request(&peer), Some(11)).is_err());
        drop(s);
        assert!(dir.recover(pin, 11).is_err());
    }
}

#[test]
fn pending_marker_errors_never_publish_an_allow_or_reuse_the_handle() {
    use disk::Fault::{PendingSetLen, PendingSync};

    // true sets the marker before commit, false clears it afterwards.
    // A failed sync leaves the new length visible here, with no crash guarantee.
    for (point, lock_len, committed, old_pin_opens) in [
        (PendingSetLen(true), 0, false, true),
        (PendingSync(true), 1, false, false),
        (PendingSetLen(false), 1, true, false),
        (PendingSync(false), 0, true, false),
    ] {
        let dir = Dir::new();
        let mut s = dir.start();
        s.issue(record(), Some(10)).unwrap();
        let old = s.pin().unwrap();
        let before = dir.bytes();
        let peer = record().service_instance;
        disk::fail_next(point);
        assert!(s.decide(request(&peer), Some(10)).is_err(), "{point:?}");
        assert!(s.pin().is_none());
        assert!(s.decide(request(&peer), Some(11)).is_err());
        drop(s);

        let lock = fs::metadata(dir.0.join("writer.lock")).unwrap();
        assert_eq!(lock.len(), lock_len, "{point:?}");
        if committed {
            assert_eq!(dir.json()["audit"][0]["allowed"], true, "{point:?}");
        } else {
            assert_eq!(dir.bytes(), before, "{point:?}");
        }
        // Probe local recovery only. The manager must already have fenced the old pin.
        assert_eq!(dir.recover(old, 10).is_ok(), old_pin_opens, "{point:?}");
    }
}

#[test]
fn directory_anchor_and_fresh_reads_survive_path_replacement() {
    let mut dir = Dir::new();
    let mut s = dir.start();
    let old = dir.bytes();
    let moved = dir.0.with_extension("moved");
    fs::rename(&dir.0, &moved).unwrap();
    dir.0 = moved;
    s.issue(record(), Some(10)).unwrap();
    assert_eq!(fs::metadata(dir.path()).unwrap().mode() & 0o777, 0o600);
    fs::write(dir.path(), old).unwrap();
    assert!(s
        .decide(request(&record().service_instance), Some(10))
        .is_err());
    assert!(s.pin().is_none());
}

#[test]
fn reject_nonprivate_roots_unsafe_targets_and_stale_temporary_files() {
    let dir = Dir::new();
    if unsafe { libc::geteuid() } != 0 {
        assert!(Store::initialize(
            dir.fd(),
            Policy::new(10, 20, &[], &[]).unwrap(),
            4096,
            Some(10)
        )
        .is_err());
    }
    fs::set_permissions(&dir.0, Permissions::from_mode(0o755)).unwrap();
    assert!(open(dir.fd(), None, Some(10), 4096).is_err());
    for kind in [
        "link", "hardlink", "dir", "mode", "temp", "oversize", "lock",
    ] {
        let dir = Dir::new();
        let mut s = dir.start();
        let path = dir.path();
        let extra = dir.0.join("state.next");
        match kind {
            "link" => {
                let other = dir.0.join("other");
                fs::rename(&path, &other).unwrap();
                symlink(&other, &path).unwrap()
            }
            "hardlink" => fs::hard_link(&path, dir.0.join("other")).unwrap(),
            "dir" => {
                fs::remove_file(&path).unwrap();
                fs::create_dir(&path).unwrap()
            }
            "mode" => fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap(),
            "temp" => fs::write(&extra, b"untouched").unwrap(),
            "oversize" => File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(64 * 1024 * 1024)
                .unwrap(),
            _ => {
                fs::remove_file(dir.0.join("writer.lock")).unwrap();
            }
        }
        assert!(s.issue(record(), Some(10)).is_err(), "{kind}");
        if kind == "temp" {
            assert_eq!(fs::read(extra).unwrap(), b"untouched");
        }
    }
}

#[test]
fn writer_lock_survives_replacement_across_processes() {
    if let Some(path) = std::env::var_os("SCOPED_TEST_LOCK_DIR") {
        let dir = File::open(path).unwrap();
        let pin = Pin {
            revision: 1,
            digest: String::new(),
        };
        assert_eq!(
            open(dir, Some(pin), Some(10), 4096).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        return;
    }
    let dir = Dir::new();
    let mut s = dir.start();
    s.issue(record(), Some(10)).unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "scoped::store::tests::writer_lock_survives_replacement_across_processes",
        ])
        .env("SCOPED_TEST_LOCK_DIR", &dir.0)
        .output()
        .unwrap();
    assert!(child.status.success(), "{child:?}");
    assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
    let pin = s.pin().unwrap();
    drop(s);
    dir.recover(pin, 10).unwrap();
}
