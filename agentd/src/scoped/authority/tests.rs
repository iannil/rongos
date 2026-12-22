use super::*;
use crate::scoped::{
    identity::ProcessIdentity,
    owned::{OwnedTable, OwnedTask},
    wire::{encode_response, Limits, Request, Response, TaskRef, TaskState, TaskSummary},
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
fn query(g: &Grant) -> Query<'_> {
    Query {
        original: g,
        peer: &g.service_instance,
        uid: g.uid,
        request: Request::List {
            version: 1,
            request_id: "req".into(),
        },
    }
}
fn logs(aid: abi::Aid) -> Request {
    Request::Logs {
        version: 1,
        request_id: "req".into(),
        aid,
        instance_id: task(aid).instance_id,
        tail_lines: 1,
    }
}
fn spawn() -> Request {
    Request::Spawn {
        version: 1,
        request_id: "req".into(),
        template_id: "worker".into(),
        workspace_id: "area".into(),
        run_ms: 1,
        limits: None,
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}
fn never(_: &[u8]) -> io::Result<()> {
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
            &OwnedTable::default(),
            query(&g),
            deadline(),
            |verified| {
                assert_eq!(verified.service_instance, g.service_instance);
                Ok(())
            },
            |_| {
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
        .decide_and_send(
            &OwnedTable::default(),
            query(&g),
            deadline(),
            |_| Ok(()),
            never
        )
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
    for (i, (action, request)) in [("info", info(7)), ("logs", logs(7)), ("spawn", spawn())]
        .into_iter()
        .enumerate()
    {
        let q = Query {
            request,
            ..query(&g)
        };
        assert!(!a
            .decide_and_send(&OwnedTable::default(), q, deadline(), |_| Ok(()), never)
            .unwrap());
        let audit = &f.state()["audit"][i];
        assert_eq!(audit["action"], action);
        assert_eq!(audit["allowed"], false);
    }
    let b = f.open().unwrap();
    assert!(b
        .decide_and_send(
            &OwnedTable::default(),
            query(&g),
            deadline(),
            |_| Err(io::Error::other("gone")),
            never
        )
        .is_err());
    assert!(!b
        .decide_and_send(
            &OwnedTable::default(),
            query(&g),
            Instant::now(),
            |_| Ok(()),
            never
        )
        .unwrap());
    assert_eq!(f.state()["audit"][4]["allowed"], false);
    assert!(b
        .decide_and_send(
            &OwnedTable::default(),
            query(&g),
            deadline(),
            |_| Ok(()),
            |_| Err(io::Error::other("send"))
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
        .decide_and_send(
            &OwnedTable::default(),
            query(&g),
            deadline(),
            |_| Ok(()),
            never
        )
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
            &OwnedTable::default(),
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
        .decide_and_send(
            &OwnedTable::default(),
            query(&g),
            deadline(),
            |_| Ok(()),
            never
        )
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

fn task(aid: abi::Aid) -> TaskRef {
    TaskRef {
        aid,
        instance_id: format!("i{aid}"),
    }
}
fn insert(table: &mut OwnedTable, g: &Grant, aid: abi::Aid, log: Option<File>) {
    table
        .insert(
            OwnedTask::new(
                g,
                task(aid),
                TaskState::Running,
                "worker".into(),
                g.limits.clone(),
                log,
                Clock::read().unwrap().wall,
            )
            .unwrap(),
        )
        .unwrap();
}
fn info(aid: abi::Aid) -> Request {
    Request::Info {
        version: 1,
        request_id: "req".into(),
        aid,
        instance_id: task(aid).instance_id,
    }
}

#[test]
#[ignore = "disposable Linux container root only"]
fn owned_info_requires_a_published_allow_before_delivery() {
    let f = Fixture::new();
    let a = f.provision();
    a.issue(record()).unwrap();
    let g = a.current().unwrap().remove(0);
    let mut table = OwnedTable::default();
    insert(&mut table, &g, 7, None);
    let expected = encode_response(&Response::Info {
        version: 1,
        request_id: "req".into(),
        task: task(7),
        state: TaskState::Running,
        template_id: "worker".into(),
        limits: g.limits.clone(),
    })
    .unwrap();
    check_delivery(
        &f,
        &a,
        &table,
        Query {
            request: info(7),
            ..query(&g)
        },
        &expected,
        "info",
        Some("i7"),
    );
}

fn check_delivery(
    f: &Fixture,
    a: &Authority,
    table: &OwnedTable,
    q: Query<'_>,
    expected: &[u8],
    action: &str,
    instance: Option<&str>,
) {
    let g = q.original;
    let before = f.state()["audit"].as_array().unwrap().len();
    let verified = std::cell::Cell::new(false);
    let mut delivered = false;
    let sent = a
        .decide_and_send(
            table,
            q,
            deadline(),
            |current| {
                assert_eq!(**current, **g);
                verified.set(true);
                Ok(())
            },
            |bytes| {
                assert!(verified.get());
                assert_eq!(bytes, expected);
                let state = f.state();
                let audit = &state["audit"][before];
                assert_eq!(audit["request_id"], "req");
                assert_eq!(audit["principal"], g.principal);
                assert_eq!(audit["epoch"], g.epoch);
                assert_eq!(audit["action"], action);
                assert_eq!(audit["instance"].as_str(), instance);
                assert_eq!(
                    audit["allowed"],
                    !matches!(
                        crate::scoped::wire::decode_response(bytes).unwrap(),
                        Response::Error { .. }
                    )
                );
                let (history, _): (History, String) =
                    serde_json::from_slice(&fs::read(f.1.join("state"))?)?;
                assert_eq!(history.pin.revision, state["revision"].as_u64().unwrap());
                assert_eq!(
                    history.pin.digest,
                    abi::sha256::sha256_hex(&fs::read(f.0.state_dir.join("state"))?)
                );
                assert_eq!(fs::metadata(f.1.join("writer.lock"))?.len(), 0);
                delivered = true;
                Ok(())
            },
        )
        .unwrap();
    assert!(sent && delivered);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn list_and_logs_filter_other_owners_epochs_and_scopes() {
    let f = Fixture::new();
    let a = f.provision();
    let epoch = a.issue(record()).unwrap();
    let old = a.current().unwrap().remove(0);
    let mut table = OwnedTable::default();
    insert(&mut table, &old, 1, None);
    a.revoke("service", epoch).unwrap();
    a.issue(record()).unwrap();
    a.issue(GrantRecord {
        principal: "other".into(),
        uid: 1002,
        actions: vec!["list".into()],
        ..record()
    })
    .unwrap();
    let [g, other]: [Grant; 2] = a.current().unwrap().try_into().unwrap();
    insert(&mut table, &other, 2, None);
    let wrong_scope = Policy::new(0, 2000, &[], &[])
        .unwrap()
        .validate_current(
            &[GrantRecord {
                scope: "elsewhere".into(),
                ..(*g).clone()
            }],
            Some(Clock::read().unwrap().wall),
        )
        .unwrap()
        .remove(0);
    insert(&mut table, &wrong_scope, 3, None);
    let path = f.1.with_file_name("task.log");
    fs::write(&path, "first\nlast\n").unwrap();
    insert(&mut table, &g, 7, Some(File::open(path).unwrap()));
    for (owner, aid) in [(&g, 7), (&other, 2)] {
        let list = encode_response(&Response::List {
            version: 1,
            request_id: "req".into(),
            tasks: vec![TaskSummary {
                task: task(aid),
                state: TaskState::Running,
            }],
        })
        .unwrap();
        check_delivery(&f, &a, &table, query(owner), &list, "list", None);
    }
    let expected = encode_response(&Response::Logs {
        version: 1,
        request_id: "req".into(),
        text: "last\n".into(),
        truncated: false,
    })
    .unwrap();
    check_delivery(
        &f,
        &a,
        &table,
        Query {
            request: logs(7),
            ..query(&g)
        },
        &expected,
        "logs",
        Some("i7"),
    );
    let mut wrong_instance = info(7);
    if let Request::Info { instance_id, .. } = &mut wrong_instance {
        *instance_id = "wrong".into();
    }
    for (owner, request) in [
        (&g, info(1)),
        (&g, logs(2)),
        (&g, info(3)),
        (&g, wrong_instance),
        (&other, info(2)),
        (&other, logs(2)),
        (&g, spawn()),
        (&wrong_scope, info(3)),
        (&old, info(1)),
    ] {
        let q = Query {
            request,
            ..query(owner)
        };
        let next = f.state()["audit"].as_array().unwrap().len();
        assert!(!a
            .decide_and_send(&table, q, deadline(), |_| Ok(()), never)
            .unwrap());
        let audit = &f.state()["audit"][next];
        assert_eq!(audit["allowed"], false);
        assert_eq!(audit["principal"], owner.principal);
        assert_eq!(audit["epoch"], owner.epoch);
    }
    assert!(!f.state()["audit"].to_string().contains("last"));
}

#[test]
#[ignore = "disposable Linux container root only"]
fn missing_log_requires_current_authorization_and_final_verification() {
    let f = Fixture::new();
    let a = f.provision();
    a.issue(record()).unwrap();
    let g = a.current().unwrap().remove(0);
    let mut table = OwnedTable::default();
    insert(&mut table, &g, 7, None);
    let q = || Query {
        request: logs(7),
        ..query(&g)
    };
    let error = encode_response(&Response::Error {
        version: 1,
        request_id: "req".into(),
        code: abi::EIO,
    })
    .unwrap();
    check_delivery(&f, &a, &table, q(), &error, "logs", Some("i7"));
    assert!(a
        .decide_and_send(
            &table,
            q(),
            deadline(),
            |_| Err(io::Error::other("gone")),
            never
        )
        .is_err());
    let mut peer = g.service_instance.clone();
    peer.start_ticks += 1;
    for bad in [Query { peer: &peer, ..q() }, Query { uid: 1002, ..q() }] {
        assert!(!a
            .decide_and_send(&table, bad, deadline(), |_| Ok(()), never)
            .unwrap());
    }
    assert!(!a
        .decide_and_send(&table, q(), Instant::now(), |_| Ok(()), never)
        .unwrap());
    a.revoke("service", g.epoch).unwrap();
    a.issue(record()).unwrap();
    assert!(!a
        .decide_and_send(&table, q(), deadline(), |_| Ok(()), never)
        .unwrap());
    let state = f.state();
    let audit = state["audit"].as_array().unwrap();
    assert_eq!(audit.len(), 6);
    assert!(audit.iter().all(|row| row["allowed"] == false));
}

#[test]
#[ignore = "disposable Linux container root only"]
fn failed_store_write_withholds_owned_info() {
    check_failed_info_write(crate::scoped::store::Fault::Write);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn failed_allowed_decision_write_withholds_owned_info() {
    check_failed_info_write(crate::scoped::store::Fault::AllowedDecisionWrite);
}

fn check_failed_info_write(fault: crate::scoped::store::Fault) {
    let f = Fixture::new();
    let a = f.provision();
    a.issue(record()).unwrap();
    let g = a.current().unwrap().remove(0);
    let mut table = OwnedTable::default();
    insert(&mut table, &g, 7, None);
    let q = Query {
        request: info(7),
        ..query(&g)
    };
    crate::scoped::store::fail_next(fault);
    let err = a
        .decide_and_send(&table, q, deadline(), |_| Ok(()), never)
        .unwrap_err();
    assert_eq!(err.to_string(), "injected I/O failure");
    assert!(f.state()["audit"].as_array().unwrap().is_empty());
    assert!(f.open().is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn full_audit_never_delivers_or_reopens() {
    let f = Fixture::new();
    let a = f.provision();
    a.issue(record()).unwrap();
    let g = a.current().unwrap().remove(0);
    let mut table = OwnedTable::default();
    insert(&mut table, &g, 7, None);
    let mut sends = 0;
    for i in 0..64 {
        if a.decide_and_send(
            &table,
            query(&g),
            deadline(),
            |_| Ok(()),
            |_| {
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
            .decide_and_send(
                &OwnedTable::default(),
                query(&old),
                deadline(),
                |_| Ok(()),
                never
            )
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

#[test]
#[ignore = "disposable Linux container root only"]
fn probe_internal_spawn_audit_binds_instance_and_recovers() {
    let f = Fixture::new();
    let policy = || Policy::new(0, 2000, &[], &["probe"]).unwrap();
    let dir = || File::open(&f.0.state_dir).unwrap();
    let now = Clock::read().unwrap().wall;
    let mut store = Store::initialize(dir(), policy(), 4096, Some(now)).unwrap();
    let mut r = record();
    r.actions.push("spawn".into());
    r.template_ids.push("probe".into());
    let epoch = store.issue(r.clone(), Some(now)).unwrap();
    let target = TaskRef {
        aid: 3,
        instance_id: "ab".repeat(16),
    };
    let q = Decision {
        request_id: "req",
        principal: &r.principal,
        expected_epoch: epoch,
        peer: &r.service_instance,
        uid: r.uid,
        action: "spawn",
        template_id: Some("probe"),
        target: Some(&target),
    };
    assert!(!store.decide(q, Some(now)).unwrap());
    assert!(store.decide_if(q, Some(now), true).unwrap());
    assert_eq!(f.state()["audit"][1]["instance"], target.instance_id);
    let pin = store.pin().unwrap();
    drop(store);
    Store::recover(dir(), policy(), 4096, Some(now), pin).unwrap();
}

#[cfg(test)]
mod durable {
    use super::*;
    use crate::{
        auth::PeerCred,
        scoped::{
            journal::*,
            store::{fail_next, Fault},
            template::{self, Approval, Plan},
        },
    };
    use std::os::unix::fs::OpenOptionsExt;

    fn inputs() -> (GrantRecord, Approval, Vec<u8>) {
        let mut r = record();
        r.actions.push("spawn".into());
        r.template_ids.push("probe".into());
        r.epoch = 1;
        let raw = serde_json::to_vec(&serde_json::json!({
            "version":1,"kind":"probe","template_id":"probe","workspace_id":"area",
            "limits":r.limits,"entry":{"name":"scoped-probe","sha256":"a".repeat(64)},
            "asset":{"name":"asset","sha256":"b".repeat(64)}
        }))
        .unwrap();
        let a = Approval {
            principal: "service".into(),
            scope: "area".into(),
            epoch: 1,
            template_id: "probe".into(),
            workspace_id: "area".into(),
            worker_uid: 2000,
            worker_gid: 2002,
            manifest_sha256: abi::sha256::sha256_hex(&raw),
        };
        (r, a, raw)
    }
    fn target() -> TaskRef {
        TaskRef {
            aid: 4,
            instance_id: "ab".repeat(16),
        }
    }
    fn child() -> Child {
        Child {
            pid: 55,
            start_ticks: 77,
            boot_id: "boot".into(),
            cgroup: format!("/test/task-{}", target().instance_id),
            cgroup_id: (8, 99),
        }
    }
    fn verify(_: &Grant, _: &Child) -> io::Result<()> {
        Ok(())
    }
    fn never_release() -> io::Result<()> {
        panic!("unexpected barrier release")
    }
    struct Case {
        f: Fixture,
        probe: Probe,
        plan: Plan,
        peer: ProcessIdentity,
        cred: PeerCred,
        request: Request,
        path: PathBuf,
        log: File,
        task: TaskRef,
        deadline: Instant,
    }
    impl Case {
        fn new() -> Self {
            Self::with_gid(2002)
        }
        fn with_gid(gid: u32) -> Self {
            let f = Fixture::new();
            let (r, mut a, raw) = inputs();
            a.worker_gid = gid;
            let peer = r.service_instance.clone();
            let cred = PeerCred {
                pid: peer.pid,
                uid: r.uid,
                gid: 1001,
            };
            let probe =
                Authority::provision_probe(&f.0, &f.1, &[2001], r, a.clone(), &raw).unwrap();
            let request = Request::Spawn {
                version: 1,
                request_id: "req".into(),
                template_id: "probe".into(),
                workspace_id: "area".into(),
                run_ms: 1,
                limits: None,
            };
            let ctx = probe.context(&peer, cred).unwrap();
            let plan = template::preflight(&ctx, &a, &request, &raw).unwrap();
            let path = f.1.with_file_name("journal");
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            let mut log = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(f.1.with_file_name("log"))
                .unwrap();
            std::io::Write::write_all(&mut log, b"private payload").unwrap();
            Self {
                f,
                probe,
                plan,
                peer,
                cred,
                request,
                path,
                log,
                task: target(),
                deadline: deadline(),
            }
        }
        fn prepare(self) -> io::Result<(Fixture, Transaction)> {
            let t = self.probe.prepare(
                Input {
                    plan: &self.plan,
                    peer: &self.peer,
                    cred: self.cred,
                    request: &self.request,
                    task: self.task,
                    deadline: self.deadline,
                    log: &self.log,
                    dir: &self.path,
                },
                |_| Ok(()),
            )?;
            Ok((self.f, t))
        }
    }
    fn state(f: &Fixture) -> serde_json::Value {
        let bytes = fs::read(f.1.with_file_name("journal/state")).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("private payload"));
        serde_json::from_slice(&bytes).unwrap()
    }
    fn spawned() -> Response {
        Response::Spawned {
            version: 1,
            request_id: "req".into(),
            task: target(),
        }
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn prepared_hash_binds_worker_even_with_identical_manifest() {
        let hash = |gid| {
            let (f, _t) = Case::with_gid(gid).prepare().unwrap();
            state(&f)["input_sha256"].clone()
        };
        assert_ne!(hash(2002), hash(2003));
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn ordered_commits_hold_authority_through_single_release() {
        let (f, mut t) = Case::new().prepare().unwrap();
        let s = state(&f);
        assert_eq!(s["phase"], "Prepared");
        assert_eq!(s["key"], serde_json::json!(["service", 1, "req"]));
        assert_eq!(s["task"], serde_json::json!(target()));
        assert_eq!(s["asset_sha256"], "b".repeat(64));
        assert_eq!(s["worker_gid"], 2002);
        assert_eq!(s["limits"]["cpu_ms"], 50);
        assert_eq!(s["input_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(s["audit"].as_array().unwrap().len(), 1);
        assert_eq!(f.state()["audit"][0]["instance"], target().instance_id);
        t.bind(child()).unwrap();
        assert_eq!(state(&f)["phase"], "Bound");
        assert_eq!(state(&f)["child"]["start_ticks"], 77);
        let other = f.open().unwrap();
        let pin = fs::read(f.1.join("state")).unwrap();
        let mut checks = 0;
        let released = t
            .release(
                |_, _| {
                    checks += 1;
                    Ok(())
                },
                || {
                    assert_eq!(state(&f)["phase"], "Launching");
                    assert_eq!(f.state()["audit"][1]["allowed"], true);
                    assert_ne!(fs::read(f.1.join("state"))?, pin);
                    assert_eq!(fs::metadata(f.1.join("writer.lock"))?.len(), 0);
                    assert_eq!(
                        other.revoke("service", 1).unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(checks, 2);
        assert!(t.release(verify, never_release).is_err());
        other.revoke("service", 1).unwrap();
        assert!(other.current().unwrap().is_empty());
        assert_eq!(
            released.confirm(|| Ok((target(), child()))).unwrap(),
            target()
        );
        assert_eq!(state(&f)["phase"], "Started");
        assert_eq!(state(&f)["audit"].as_array().unwrap().len(), 4);
        assert_eq!(state(&f)["response"], serde_json::json!(spawned()));
    }
    #[test]
    #[ignore = "disposable Linux container root only"]
    fn replay_hash_matches_prepared_and_rejects_invalid_inputs() {
        let c = Case::new();
        let mut a = c.plan.approval.clone();
        let hash = fingerprint(&c.request, &a).unwrap();
        let mut req = c.request.clone();
        if let Request::Spawn { run_ms, .. } = &mut req {
            *run_ms = 2;
        }
        assert_ne!(fingerprint(&req, &a).unwrap(), hash);
        if let Request::Spawn { run_ms, .. } = &mut req {
            *run_ms = 0;
        }
        assert!(fingerprint(&req, &a).is_err());
        assert!(fingerprint(&info(4), &a).is_err());
        a.manifest_sha256 = "0".repeat(64);
        assert_ne!(fingerprint(&c.request, &a).unwrap(), hash);
        let (f, _t) = c.prepare().unwrap();
        assert_eq!(state(&f)["input_sha256"], hash);
        assert!(!state(&f).to_string().contains("run_ms"));
    }

    fn started() -> (Fixture, Saved) {
        let (f, mut tx) = Case::new().prepare().unwrap();
        tx.bind(child()).unwrap();
        let released = tx.release(verify, || Ok(())).unwrap();
        assert!(state(&f)["response"].is_null());
        let saved = released.confirm_saved(|| Ok((target(), child()))).unwrap();
        (f, saved)
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn exited_retains_ready_response_and_reaper_evidence() {
        for status in [0, 7 << 8, libc::SIGKILL] {
            let (f, mut saved) = started();
            assert_eq!(saved.response().unwrap(), spawned());
            saved.exited(status).unwrap();
            let s = state(&f);
            assert_eq!(s["phase"], "Exited");
            assert_eq!(s["cleanup"]["status"], status);
            assert_eq!(s["response"], serde_json::json!(spawned()));
            assert_eq!(saved.response().unwrap(), spawned());
            let phases: Vec<_> = s["audit"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a["phase"].as_str().unwrap())
                .collect();
            assert_eq!(
                phases,
                ["Prepared", "Bound", "Launching", "Started", "Exited"]
            );
            assert!(saved.exited(status).is_err());
            assert!(saved.response().is_err());
            assert_eq!(state(&f), s);
        }
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn failed_requires_definite_pre_release_evidence() {
        let expected = Response::Error {
            version: 1,
            request_id: "req".into(),
            code: abi::EIO,
        };
        for (bind, status) in [
            (false, None),
            (false, Some(125 << 8)),
            (true, Some(125 << 8)),
        ] {
            let (f, mut tx) = Case::new().prepare().unwrap();
            if bind {
                tx.bind(child()).unwrap();
            }
            let mut saved = tx.failed(abi::EIO, status).unwrap();
            let s = state(&f);
            assert_eq!(s["phase"], "Failed");
            assert_eq!(s["audit"][if bind { 2 } else { 1 }]["phase"], "Failed");
            assert_eq!(
                s["cleanup"]["kind"],
                if status.is_some() { "Reaped" } else { "NoFork" }
            );
            assert_eq!(s["cleanup"]["status"], serde_json::json!(status));
            assert_eq!(s["response"], serde_json::json!(expected));
            assert_eq!(saved.response().unwrap(), expected);
            assert!(saved.exited(0).is_err());
            assert!(saved.response().is_err());
            assert_eq!(state(&f), s);
        }
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn ambiguous_or_consumed_transactions_cannot_be_failed() {
        for status in [
            None,
            Some(0),
            Some(126 << 8),
            Some(libc::SIGKILL),
            Some(0x17d00),
        ] {
            let (f, mut tx) = Case::new().prepare().unwrap();
            tx.bind(child()).unwrap();
            assert!(tx.failed(abi::EIO, status).is_err());
            assert_eq!(state(&f)["phase"], "Bound");
        }
        for code in [abi::EAGAIN, abi::EINVAL, abi::EPERM] {
            let (f, tx) = Case::new().prepare().unwrap();
            assert!(tx.failed(code, None).is_err());
            assert_eq!(state(&f)["phase"], "Prepared");
        }
        let (f, mut tx) = Case::new().prepare().unwrap();
        tx.bind(child()).unwrap();
        assert!(tx.release(verify, || Err(invalid())).is_err());
        assert!(tx.failed(abi::EIO, Some(125 << 8)).is_err());
        assert_eq!(state(&f)["phase"], "Launching");
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn invalid_exit_or_failed_sync_poisons_saved_outcome() {
        for status in [-1, 0xffff, 0x137f, 0x10000, 0x80] {
            let (f, mut saved) = started();
            assert!(saved.exited(status).is_err());
            assert!(saved.exited(0).is_err());
            assert!(saved.response().is_err());
            assert_eq!(state(&f)["phase"], "Started");
        }
        for fault in [
            Fault::Write,
            Fault::FileSync,
            Fault::Rename,
            Fault::DirSync,
            Fault::PendingSync(false),
        ] {
            {
                let (_f, tx) = Case::new().prepare().unwrap();
                fail_commit(Phase::Failed, fault);
                assert!(tx.failed(abi::EIO, None).is_err());
            }
            let (_f, mut saved) = started();
            fail_commit(Phase::Exited, fault);
            assert!(saved.exited(0).is_err());
            assert!(saved.response().is_err());
            assert!(saved.exited(0).is_err());
        }
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn saved_result_requires_intact_journal_and_log() {
        for object in [
            "journal/state",
            "journal/writer.lock",
            "journal/state.next",
            "log",
            "journal",
        ] {
            let (f, mut saved) = started();
            let path = f.1.with_file_name(object);
            match object {
                "log" => fs::remove_file(path).unwrap(),
                "journal" => fs::rename(path, f.1.with_file_name("old")).unwrap(),
                _ => fs::write(path, "damaged").unwrap(),
            }
            assert!(saved.response().is_err(), "{object}");
            assert!(saved.exited(0).is_err());
        }
        let (f, tx) = Case::new().prepare().unwrap();
        let path = f.1.with_file_name("journal/state");
        fs::write(&path, "damaged").unwrap();
        assert!(tx.failed(abi::EIO, None).is_err());
        assert_eq!(fs::read(path).unwrap(), b"damaged");
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn mismatches_and_expiry_deny_preparation() {
        for i in 0..15 {
            let mut c = Case::new();
            match i {
                0 => c.task.aid = 0,
                1 => c.task.instance_id = "A".repeat(32),
                2 => c.task.instance_id.truncate(31),
                3 => c.peer.start_ticks += 1,
                4 => c.cred.uid = 2000,
                5 => c.cred.gid = 2002,
                6 => c.cred.pid += 1,
                7 => c.request = spawn(),
                8 => c.deadline = Instant::now(),
                9 => c.f.open().unwrap().revoke("service", 1).unwrap(),
                10 => {
                    if let Request::Spawn { request_id, .. } = &mut c.request {
                        request_id.push('a')
                    }
                }
                11 => {
                    if let Request::Spawn { run_ms, .. } = &mut c.request {
                        *run_ms = 2
                    }
                }
                12 => fs::write(c.path.join("old"), "existing").unwrap(),
                13 => fs::write(c.path.join("state"), "damaged").unwrap(),
                _ => c.path = c.f.0.socket_dir.clone(),
            }
            assert!(c.prepare().is_err(), "case {i}");
        }
    }
    #[test]
    #[ignore = "disposable Linux container root only"]
    fn only_independent_approval_and_reserved_worker_are_accepted() {
        for i in 0..8 {
            let f = Fixture::new();
            let (mut r, mut a, raw) = inputs();
            match i {
                0 => a.template_id = "worker".into(),
                1 => a.epoch += 1,
                2 => a.workspace_id = "other".into(),
                3 => a.manifest_sha256 = "0".repeat(64),
                4 => a.worker_gid = 0,
                5 => r.uid = 2001,
                6 => r.uid = 2000,
                _ => a.scope = "other".into(),
            }
            assert!(
                Authority::provision_probe(&f.0, &f.1, &[2001], r, a, &raw).is_err(),
                "case {i}"
            );
        }
        let f = Fixture::new();
        assert!(f.provision().issue(inputs().0).is_err());
    }
    #[test]
    #[ignore = "disposable Linux container root only"]
    fn out_of_order_stale_or_damaged_transactions_are_terminal() {
        for i in 0..9 {
            let (f, mut t) = Case::new().prepare().unwrap();
            if i == 0 {
                assert!(t.release(verify, never_release).is_err());
                assert!(t.bind(child()).is_err());
                continue;
            }
            if i == 1 {
                let mut b = child();
                b.boot_id = "wrong".into();
                assert!(t.bind(b).is_err());
            } else {
                t.bind(child()).unwrap();
            }
            match i {
                2 => assert!(t.bind(child()).is_err()),
                3 => fs::write(f.1.with_file_name("journal/state"), "damaged").unwrap(),
                4 => f.open().unwrap().revoke("service", 1).unwrap(),
                5 => fs::write(f.1.join("state"), "damaged").unwrap(),
                6 => fs::write(f.0.state_dir.join("state"), "damaged").unwrap(),
                7 => fail_next(Fault::AllowedDecisionWrite),
                8 => fail_next(Fault::PendingSync(true)),
                _ => {}
            }
            assert!(t.release(verify, never_release).is_err());
            assert!(t.release(verify, never_release).is_err());
        }
    }
    #[test]
    #[ignore = "disposable Linux container root only"]
    fn late_identity_failure_or_missing_ready_never_reports_success() {
        for i in 0..5 {
            let (f, mut t) = Case::new().prepare().unwrap();
            t.bind(child()).unwrap();
            let mut n = 0;
            if i <= 1 {
                assert!(t
                    .release(
                        |_, _| {
                            n += 1;
                            if n == i + 1 {
                                Err(invalid())
                            } else {
                                Ok(())
                            }
                        },
                        never_release
                    )
                    .is_err());
            } else if i == 2 {
                assert!(t.release(verify, || Err(invalid())).is_err());
            } else {
                let released = t.release(verify, || Ok(())).unwrap();
                let mut wrong = child();
                wrong.pid += 1;
                assert!(released
                    .confirm(|| if i == 3 {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    } else {
                        Ok((target(), wrong))
                    })
                    .is_err());
            }
            assert!(t.release(verify, never_release).is_err());
            assert_eq!(
                state(&f)["phase"],
                if i == 0 { "Bound" } else { "Launching" }
            );
        }
    }
    #[test]
    #[ignore = "disposable Linux container root only"]
    fn final_check_rejects_late_damage_even_after_handoff() {
        for object in [
            "authority/state",
            "store/state",
            "journal/state",
            "log",
            "journal/writer.lock",
        ] {
            let (f, mut t) = Case::new().prepare().unwrap();
            t.bind(child()).unwrap();
            let mut checks = 0;
            let result = t.release(
                |_, _| {
                    checks += 1;
                    if checks == 2 {
                        let path = f.1.with_file_name(object);
                        if object == "log" {
                            fs::remove_file(path)?;
                        } else {
                            fs::write(path, b"damaged")?;
                        }
                    }
                    Ok(())
                },
                never_release,
            );
            assert_eq!(checks, 2);
            assert!(result.is_err(), "{object}");
            assert!(t.release(verify, never_release).is_err());
        }
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn original_grant_deadline_and_approval_cannot_be_replaced_by_preflight() {
        for change_approval in [true, false] {
            let mut c = Case::new();
            let (_, mut approval, raw) = inputs();
            let mut ctx = c.probe.context(&c.peer, c.cred).unwrap();
            if change_approval {
                approval.worker_gid += 1;
            } else {
                ctx.grant_boot_deadline_ms += 1;
            }
            c.plan = template::preflight(&ctx, &approval, &c.request, &raw).unwrap();
            assert!(c.prepare().is_err());
        }
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn deadline_elapsed_during_verification_cannot_commit_launching() {
        let mut c = Case::new();
        let end = Instant::now() + Duration::from_millis(300);
        c.deadline = end;
        let (f, mut t) = c.prepare().unwrap();
        t.bind(child()).unwrap();
        assert!(t
            .release(
                |_, _| {
                    std::thread::sleep(end.saturating_duration_since(Instant::now()));
                    Ok(())
                },
                never_release
            )
            .is_err());
        assert_eq!(state(&f)["phase"], "Bound");
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn original_wall_and_boot_limits_expire_while_bound() {
        let (f, mut t) = Case::new().prepare().unwrap();
        t.bind(child()).unwrap();
        let remaining = state(&f)["boot_deadline_ms"]
            .as_u64()
            .unwrap()
            .saturating_sub(Clock::read().unwrap().boot);
        std::thread::sleep(Duration::from_millis(remaining + 5));
        assert!(t.release(verify, never_release).is_err());
        assert_eq!(state(&f)["phase"], "Bound");
        assert_eq!(f.state()["audit"][1]["allowed"], false);
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn release_rechecks_original_deadline_after_commit() {
        let mut c = Case::new();
        let end = Instant::now() + Duration::from_millis(300);
        c.deadline = end;
        let (f, mut t) = c.prepare().unwrap();
        t.bind(child()).unwrap();
        let mut checks = 0;
        assert!(t
            .release(
                |_, _| {
                    checks += 1;
                    if checks == 2 {
                        std::thread::sleep(end.saturating_duration_since(Instant::now()));
                    }
                    Ok(())
                },
                never_release
            )
            .is_err());
        assert_eq!(state(&f)["phase"], "Launching");
        assert!(t.release(verify, never_release).is_err());
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn lock_sample_older_than_launching_audit_must_deny_even_if_clock_recovers() {
        let (f, mut t) = Case::new().prepare().unwrap();
        t.bind(child()).unwrap();
        let old = Clock::read().unwrap().wall;
        assert!(old >= f.state()["last_ms"].as_u64().unwrap());
        assert!(old >= state(&f)["wall_ms"].as_u64().unwrap());
        std::thread::sleep(Duration::from_millis(5));
        assert!(Clock::read().unwrap().wall > old);
        // Only the first locked sample rewinds. Later checks see real time.
        WALL_SAMPLES.set(vec![old].into());
        assert!(t.release(verify, never_release).is_err());
        assert_eq!(state(&f)["phase"], "Bound");
        assert_eq!(f.state()["audit"][1]["allowed"], false);
        assert!(t.release(verify, never_release).is_err());
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn release_never_forgets_a_higher_wall_sample_seen_under_lock() {
        for (samples, phase) in [([300, 200, 400], "Bound"), ([200, 400, 300], "Launching")] {
            let (f, mut t) = Case::new().prepare().unwrap();
            t.bind(child()).unwrap();
            let base = Clock::read().unwrap().wall;
            assert!(base + 400 < state(&f)["wall_deadline_ms"].as_u64().unwrap());
            WALL_SAMPLES.set(samples.into_iter().map(|delta| base + delta).collect());
            assert!(t.release(verify, never_release).is_err());
            WALL_SAMPLES.set(Default::default());
            assert_eq!(state(&f)["phase"], phase);
            assert_eq!(f.state()["audit"][1]["allowed"], true);
            assert!(t.release(verify, never_release).is_err());
        }
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn audited_release_stops_on_pin_publication_or_pending_clear_failure() {
        for fault in [
            Fault::Write,
            Fault::FileSync,
            Fault::Rename,
            Fault::DirSync,
            Fault::PendingSetLen(false),
            Fault::PendingSync(false),
        ] {
            let (f, mut t) = Case::new().prepare().unwrap();
            t.bind(child()).unwrap();
            let old = fs::read(f.1.join("state")).unwrap();
            PIN_FAULT.set(Some(fault));
            assert!(t.release(verify, never_release).is_err(), "{fault:?}");
            assert_eq!(PIN_FAULT.get(), None);
            let store = f.state();
            assert_eq!(store["audit"][1]["allowed"], true);
            assert_eq!(store["audit"][1]["instance"], target().instance_id);
            assert_eq!(
                fs::metadata(f.0.state_dir.join("writer.lock"))
                    .unwrap()
                    .len(),
                0
            );
            let pin = fs::read(f.1.join("state")).unwrap();
            if matches!(fault, Fault::Write | Fault::FileSync | Fault::Rename) {
                assert_eq!(old, pin);
            } else {
                let (history, _): (History, String) = serde_json::from_slice(&pin).unwrap();
                assert_eq!(history.pin.revision, store["revision"].as_u64().unwrap());
                assert_eq!(
                    history.pin.digest,
                    abi::sha256::sha256_hex(&fs::read(f.0.state_dir.join("state")).unwrap())
                );
            }
            assert_ne!(fs::metadata(f.1.join("writer.lock")).unwrap().len(), 0);
            assert_eq!(state(&f)["phase"], "Bound");
            assert!(f.open().is_err());
            assert!(t.release(verify, never_release).is_err());
        }
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn each_phase_fences_write_and_sync_failures() {
        for phase in [
            Phase::Prepared,
            Phase::Bound,
            Phase::Launching,
            Phase::Started,
        ] {
            for fault in [Fault::Write, Fault::FileSync, Fault::Rename, Fault::DirSync] {
                let c = Case::new();
                fail_commit(phase, fault);
                let prepared = c.prepare();
                if phase == Phase::Prepared {
                    assert!(prepared.is_err());
                    continue;
                }
                let (_f, mut t) = prepared.unwrap();
                let result = t.bind(child());
                if phase == Phase::Bound {
                    assert!(result.is_err());
                } else {
                    result.unwrap();
                }
                if phase == Phase::Started {
                    let released = t.release(verify, || Ok(())).unwrap();
                    assert!(released.confirm(|| Ok((target(), child()))).is_err());
                }
                assert!(t.release(verify, never_release).is_err());
            }
        }
    }
}
