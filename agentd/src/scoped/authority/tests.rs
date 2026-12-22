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
