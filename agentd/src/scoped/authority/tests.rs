use super::*;
use crate::scoped::{
    identity::ProcessIdentity,
    wire::{Limits, TaskRef},
};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::{Mutex, MutexGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

// The flock subprocess can briefly inherit unrelated locks before exec.
// Keep fixtures separate even in a parallel harness. Contention within a
// fixture still uses independent handles and a separate process.
struct Fixture(Config, PathBuf, #[allow(dead_code)] MutexGuard<'static, ()>);
impl Fixture {
    fn new() -> Self {
        static FIXTURE: Mutex<()> = Mutex::new(());
        let guard = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
        let root = PathBuf::from("/root").join(std::thread::current().name().unwrap());
        for dir in ["", "socket", "store", "templates", "authority"] {
            DirBuilder::new()
                .mode(0o700)
                .create(root.join(dir))
                .unwrap();
        }
        Self(
            Config {
                version: 1,
                socket_dir: root.join("socket"),
                state_dir: root.join("store"),
                template_dir: root.join("templates"),
                max_connections: 8,
                max_per_principal: 2,
                request_timeout_ms: 3000,
                audit_max_bytes: 4096,
            },
            root.join("authority"),
            guard,
        )
    }
    fn provision(&self) -> Authority {
        Authority::provision(&self.0, &self.1, 2000, &[2001]).unwrap()
    }
    fn open(&self) -> io::Result<Authority> {
        Authority::open(&self.0, &self.1)
    }
    fn state(&self) -> serde_json::Value {
        serde_json::from_slice(&fs::read(self.0.state_dir.join("state")).unwrap()).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(self.1.parent().unwrap()).unwrap();
    }
}
fn record() -> GrantRecord {
    GrantRecord {
        principal: "service".into(),
        uid: 1001,
        epoch: 99,
        expires_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 60000,
        scope: "area".into(),
        actions: vec!["list".into(), "info".into(), "logs".into()],
        template_ids: vec![],
        service_instance: ProcessIdentity {
            boot_id: "boot".into(),
            pid: 42,
            start_ticks: 9,
            unit_instance: "unit".into(),
            cgroup: "/service".into(),
        },
        limits: Limits {
            cpu_ms: 50,
            mem_bytes: 67108864,
            pids_max: 1,
            wall_ms: 1000,
        },
    }
}
fn query(g: &Grant) -> Decision<'_> {
    Decision {
        request_id: "req",
        principal: &g.principal,
        expected_epoch: g.epoch,
        peer: &g.service_instance,
        uid: g.uid,
        action: "list",
        template_id: None,
        target: None,
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}
fn never() -> io::Result<()> {
    panic!("unexpected success delivery")
}

#[test]
#[ignore = "disposable Linux container root only"]
fn restart_keeps_policy_and_rejected_clock_floor_without_poll_writes() {
    let f = Fixture::new();
    assert!(f.open().is_err());
    let a = f.provision();
    assert!(Authority::provision(&f.0, &f.1, 2000, &[]).is_err());
    assert!(a.current().unwrap().is_empty());
    let first = f.state()["last_ms"].as_u64().unwrap();
    std::thread::sleep(Duration::from_millis(5));
    assert!(a
        .issue(GrantRecord {
            uid: 2000,
            ..record()
        })
        .is_err());
    assert!(f.state()["last_ms"].as_u64().unwrap() > first);
    let b = f.open().unwrap();
    assert!(b
        .issue(GrantRecord {
            uid: 2001,
            ..record()
        })
        .is_err());
    assert!(b
        .issue(GrantRecord {
            template_ids: vec!["worker".into()],
            ..record()
        })
        .is_err());
    assert_eq!(b.issue(record()).unwrap(), 1);
    assert!(b.revoke("service", 2).is_err());
    let g = f.open().unwrap().current().unwrap().remove(0);
    let pin = fs::read(f.1.join("state")).unwrap();
    std::thread::sleep(Duration::from_millis(5));
    assert!(a.is_current(&g).unwrap());
    assert_eq!(fs::read(f.1.join("state")).unwrap(), pin);
    assert_eq!(g.epoch, 1);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn independent_pin_rejects_rollback_and_unfinished_handoff() {
    let f = Fixture::new();
    let a = f.provision();
    let path = f.0.state_dir.join("state");
    let old = fs::read(&path).unwrap();
    a.issue(record()).unwrap();
    fs::write(path, old).unwrap();
    assert!(a.current().is_err());
    assert!(f.open().is_err());
    assert_ne!(fs::metadata(f.1.join("writer.lock")).unwrap().len(), 0);
    drop(f);
    let f = Fixture::new();
    let a = f.provision();
    fs::write(f.1.join("writer.lock"), [1]).unwrap();
    assert!(a.current().is_err());
    assert!(f.open().is_err());
    drop(f);
    let f = Fixture::new();
    let a = f.provision();
    fs::remove_file(f.1.join("state")).unwrap();
    assert!(a.issue(record()).is_err());
    assert!(f.open().is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn directories_config_and_authority_contents_are_bound() {
    let mut f = Fixture::new();
    assert!(Authority::provision(&f.0, &f.0.state_dir, 2000, &[]).is_err());
    let alias = f.1.with_file_name("alias");
    std::os::unix::fs::symlink(&f.1, &alias).unwrap();
    assert!(Authority::provision(&f.0, &alias, 2000, &[]).is_err());
    let a = f.provision();
    f.0.audit_max_bytes *= 2;
    assert!(f.open().is_err());
    f.0.audit_max_bytes /= 2;
    let other = f.1.with_file_name("copy");
    DirBuilder::new().mode(0o700).create(&other).unwrap();
    for name in ["writer.lock", "state"] {
        fs::copy(f.0.state_dir.join(name), other.join(name)).unwrap();
    }
    f.0.state_dir = other;
    assert!(f.open().is_err());
    let path = f.1.join("state");
    let bytes = String::from_utf8(fs::read(&path).unwrap()).unwrap();
    assert!(bytes.contains("2000"));
    fs::write(path, bytes.replace("2000", "1001")).unwrap();
    assert!(a.current().is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn delivery_holds_lock_after_publish_and_revocation_fences_old_epoch() {
    let f = Fixture::new();
    let a = f.provision();
    let b = f.open().unwrap();
    let epoch = a.issue(record()).unwrap();
    let g = b.current().unwrap().remove(0);
    let pin = fs::read(f.1.join("state")).unwrap();
    let mut sent = false;
    assert!(b
        .decide_and_send(
            query(&g),
            deadline(),
            |verified| {
                assert_eq!(verified.service_instance, g.service_instance);
                Ok(())
            },
            || {
                assert_ne!(pin, fs::read(f.1.join("state"))?);
                let lock = f.1.join("writer.lock");
                assert_eq!(fs::metadata(&lock)?.len(), 0);
                assert_eq!(
                    a.revoke("service", epoch).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
                let status = std::process::Command::new("flock")
                    .args(["-n", "-E", "73"])
                    .arg(lock)
                    .arg("true")
                    .status()?;
                assert_eq!(status.code(), Some(73));
                sent = true;
                Ok(())
            }
        )
        .unwrap());
    assert!(sent);
    a.revoke("service", epoch).unwrap();
    assert!(!b.is_current(&g).unwrap());
    assert_eq!(a.issue(record()).unwrap(), epoch + 1);
    assert!(!b
        .decide_and_send(query(&g), deadline(), |_| Ok(()), never)
        .unwrap());
    assert_eq!(f.state()["audit"][1]["allowed"], false);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn stage_denials_are_durable_and_final_rechecks_gate_success() {
    let f = Fixture::new();
    let a = f.provision();
    a.issue(record()).unwrap();
    let g = a.current().unwrap().remove(0);
    let target = TaskRef {
        aid: 7,
        instance_id: "task".into(),
    };
    for (i, action) in ["info", "logs", "spawn"].into_iter().enumerate() {
        let q = Decision {
            action,
            target: (action != "spawn").then_some(&target),
            ..query(&g)
        };
        assert!(!a.decide_and_send(q, deadline(), |_| Ok(()), never).unwrap());
        let audit = &f.state()["audit"][i];
        assert_eq!(audit["action"], action);
        assert_eq!(audit["allowed"], false);
    }
    let b = f.open().unwrap();
    assert!(b
        .decide_and_send(
            query(&g),
            deadline(),
            |_| Err(io::Error::other("gone")),
            never
        )
        .is_err());
    assert!(!b
        .decide_and_send(query(&g), Instant::now(), |_| Ok(()), never)
        .unwrap());
    assert_eq!(f.state()["audit"][4]["allowed"], false);
    assert!(b
        .decide_and_send(
            query(&g),
            deadline(),
            |_| Ok(()),
            || Err(io::Error::other("send"))
        )
        .is_err());
    a.revoke("service", g.epoch).unwrap();
    a.issue(GrantRecord {
        actions: vec!["info".into()],
        ..record()
    })
    .unwrap();
    let g = b.current().unwrap().remove(0);
    assert!(!b
        .decide_and_send(query(&g), deadline(), |_| Ok(()), never)
        .unwrap());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn restart_never_renews_boot_deadline_and_delivery_rechecks_request_time() {
    let f = Fixture::new();
    let a = f.provision();
    let epoch = a.issue(record()).unwrap();
    let g = a.current().unwrap().remove(0);
    let end = Instant::now() + Duration::from_millis(50);
    assert!(!a
        .decide_and_send(
            query(&g),
            end,
            |_| {
                std::thread::sleep(end.saturating_duration_since(Instant::now()));
                Ok(())
            },
            never
        )
        .unwrap());
    // Model an earlier monotonic expiry without changing either system clock.
    a.lock()
        .unwrap()
        .update(|_, h, now| {
            h.deadlines.insert(epoch, now.boot);
            Ok(())
        })
        .unwrap();
    let b = f.open().unwrap();
    assert!(!b.is_current(&g).unwrap());
    assert!(!b
        .decide_and_send(query(&g), deadline(), |_| Ok(()), never)
        .unwrap());
    assert_eq!(f.state()["audit"][1]["allowed"], false);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn busy_store_is_retryable_before_handoff() {
    let f = Fixture::new();
    let a = f.provision();
    let busy = Writer::acquire(File::open(&f.0.state_dir).unwrap(), 0, false).unwrap();
    assert_eq!(
        a.issue(record()).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(busy);
    assert_eq!(a.issue(record()).unwrap(), 1);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn clear_sync_and_rearm_failure_fence_even_a_matching_new_pin() {
    let f = Fixture::new();
    let a = f.provision();
    let epoch = a.issue(record()).unwrap();
    let before = fs::read(f.1.join("state")).unwrap();
    let result = a.lock().unwrap().update(|store, h, now| {
        store.revoke("service", epoch, Some(now.wall))?;
        h.deadlines.remove(&epoch);
        // Arm only the outer writer, after Store completed its own syncs.
        crate::scoped::store::fail_clear_and_rearm();
        Ok(())
    });
    assert!(result.is_err());
    assert_ne!(fs::read(f.1.join("state")).unwrap(), before);
    assert_eq!(fs::metadata(f.1.join("writer.lock")).unwrap().len(), 0);
    let err = f
        .open()
        .err()
        .expect("reopened after failed clear and failed rearm");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData); // not a transient lock conflict
    assert!(f.1.join("state.next").is_file());
    assert!(a.current().is_err());
    assert!(a.issue(record()).is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn unwritable_witness_retains_flock_after_writer_drops() {
    let f = Fixture::new();
    let a = f.provision();
    let locked = a.lock().unwrap();
    locked.writer.pending(true).unwrap();
    // Deny exclusive witness creation without changing mounts or host permissions.
    let obstacle = f.1.join("state.next");
    fs::create_dir(&obstacle).unwrap();
    crate::scoped::store::fail_clear_and_rearm();
    assert!(locked.writer.finish_handoff().is_err());
    drop(locked);
    fs::remove_dir(obstacle).unwrap();
    assert_eq!(fs::metadata(f.1.join("writer.lock")).unwrap().len(), 0);
    assert_eq!(f.open().err().unwrap().kind(), io::ErrorKind::WouldBlock);
    assert_eq!(a.current().unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn pin_commit_failure_fences_after_store_change() {
    let f = Fixture::new();
    let a = f.provision();
    let epoch = a.issue(record()).unwrap();
    let path = f.1.join("state.next");
    let result = a.lock().unwrap().update(|store, _, now| {
        store.revoke("service", epoch, Some(now.wall))?;
        fs::create_dir(&path)
    });
    assert!(result.is_err());
    fs::remove_dir(path).unwrap();
    assert!(f.open().is_err());
    assert!(a.current().is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn full_audit_never_delivers_or_reopens() {
    let f = Fixture::new();
    let a = f.provision();
    a.issue(record()).unwrap();
    let g = a.current().unwrap().remove(0);
    let mut sends = 0;
    for i in 0..64 {
        if a.decide_and_send(
            query(&g),
            deadline(),
            |_| Ok(()),
            || {
                sends += 1;
                Ok(())
            },
        )
        .is_err()
        {
            assert!(i > 0);
            assert_eq!(sends, i);
            assert!(a.current().is_err());
            assert!(f.open().is_err());
            return;
        }
    }
    panic!("audit never filled");
}

#[test]
#[ignore = "disposable Linux container root only"]
fn first_pending_failure_fences_unchanged_pin_and_old_handle() {
    use crate::scoped::store::{fail_next, Fault};
    for fault in [
        Fault::PendingSetLen(true),
        Fault::PendingSync(true),
        Fault::SyncAndRearm(true),
    ] {
        let f = Fixture::new();
        let a = f.provision();
        let epoch = a.issue(record()).unwrap();
        let old = a.current().unwrap().remove(0);
        let before = f.state();
        fail_next(fault);
        assert!(a.revoke("service", epoch).is_err());
        assert_eq!(before, f.state());
        if fault == Fault::SyncAndRearm(true) {
            assert!(f.1.join("state.next").is_file());
        }
        assert!(f.open().is_err(), "reopened after {fault:?}");
        assert!(a.is_current(&old).is_err());
        assert!(a
            .decide_and_send(query(&old), deadline(), |_| Ok(()), never)
            .is_err());
    }
}

#[test]
#[ignore = "disposable Linux container root only"]
fn missing_store_pin_preserves_operation_error() {
    let f = Fixture::new();
    let a = f.provision();
    let epoch = a.issue(record()).unwrap();
    let err = a
        .lock()
        .unwrap()
        .update(|store, _, now| {
            crate::scoped::store::fail_next(crate::scoped::store::Fault::Write);
            store.revoke("service", epoch, Some(now.wall))
        })
        .unwrap_err();
    assert_eq!(err.to_string(), "injected I/O failure");
    assert!(f.open().is_err());
}
