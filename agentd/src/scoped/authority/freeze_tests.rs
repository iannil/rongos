use super::*;
use crate::scoped::{
    journal::{Child, Input},
    store::Fault,
    wire::Limits,
};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    time::Duration,
};

struct Roots(Config, PathBuf);
impl Drop for Roots {
    fn drop(&mut self) {
        fs::remove_dir_all(self.1.parent().unwrap()).unwrap();
    }
}
impl Roots {
    fn new() -> Self {
        assert_eq!(
            std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
            Ok("1")
        );
        let root = PathBuf::from("/root").join(std::thread::current().name().unwrap());
        for dir in ["", "socket", "store", "templates", "authority", "journal"] {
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
        )
    }
    fn open(&self) -> io::Result<Authority> {
        Authority::open(&self.0, &self.1)
    }
    fn history(&self) -> serde_json::Value {
        let history: serde_json::Value =
            serde_json::from_slice(&fs::read(self.1.join("state")).unwrap()).unwrap();
        history[0].clone()
    }
    fn audit(&self) -> Vec<serde_json::Value> {
        let state: serde_json::Value =
            serde_json::from_slice(&fs::read(self.0.state_dir.join("state")).unwrap()).unwrap();
        state["audit"].as_array().unwrap().clone()
    }
    fn probe(&self) -> Probe {
        let mut r = record();
        r.actions.push("spawn".into());
        r.template_ids.push("probe".into());
        let raw = serde_json::to_vec(&serde_json::json!({
            "version":1,"kind":"probe","template_id":"probe","workspace_id":"area",
            "limits":r.limits,"entry":{"name":"scoped-probe","sha256":"a".repeat(64)}
        }))
        .unwrap();
        let approval = Approval {
            principal: r.principal.clone(),
            scope: r.scope.clone(),
            epoch: 1,
            template_id: "probe".into(),
            workspace_id: "area".into(),
            worker_uid: 2000,
            worker_gid: 2002,
            manifest_sha256: abi::sha256::sha256_hex(&raw),
        };
        Authority::provision_probe(&self.0, &self.1, &[], r, approval, &raw).unwrap()
    }
}
const CLIENT: PeerCred = PeerCred {
    pid: 42,
    uid: 1001,
    gid: 1001,
};
fn record() -> GrantRecord {
    GrantRecord {
        principal: "service".into(),
        uid: CLIENT.uid,
        epoch: 1,
        expires_ms: Clock::read().unwrap().wall + 60000,
        scope: "area".into(),
        actions: vec!["list".into()],
        template_ids: vec![],
        service_instance: ProcessIdentity {
            boot_id: "boot".into(),
            pid: CLIENT.pid,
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
fn spawn() -> Request {
    Request::Spawn {
        version: 1,
        request_id: "create".into(),
        template_id: "probe".into(),
        workspace_id: "area".into(),
        run_ms: 1,
        limits: None,
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

#[test]
#[ignore = "disposable Linux container root only"]
fn recovery_requires_frozen_epoch_and_never_follows_reissue() {
    let f = Roots::new();
    let a = Authority::provision(&f.0, &f.1, 2000, &[]).unwrap();
    assert_eq!(a.freeze_for_restart().unwrap(), 0);
    assert_eq!(a.issue(record()).unwrap(), 1);
    let g = a.current().unwrap().remove(0);
    let hash = g.digest().unwrap();
    let end = a.lock().unwrap().history.deadlines[&1];
    assert!(a.restored_grant(1, &hash, end).is_err());
    assert_eq!(f.open().unwrap().freeze_for_restart().unwrap(), 1);
    let restored = a.restored_grant(1, &hash, end).unwrap();
    assert_eq!(*restored, *g);
    assert!(restored.allows("list", None));
    let mut table = OwnedTable::default();
    let task = TaskRef {
        aid: 7,
        instance_id: "original".into(),
    };
    table
        .insert(
            crate::scoped::owned::OwnedTask::new(
                &restored,
                task,
                crate::scoped::wire::TaskState::Running,
                "worker".into(),
                restored.limits.clone(),
                None,
                Clock::read().unwrap().wall,
            )
            .unwrap(),
        )
        .unwrap();
    a.revoke("service", 1).unwrap();
    assert!(a.restored_grant(1, &hash, end).is_err());
    assert_eq!(a.issue(record()).unwrap(), 2);
    let new = a.current().unwrap().remove(0);
    let next = a.lock().unwrap().history.deadlines[&2];
    assert!(a.restored_grant(2, &new.digest().unwrap(), next).is_err());
    assert_eq!(a.freeze_for_restart().unwrap(), 2);
    assert!(a.restored_grant(1, &hash, end).is_err());
    assert!(a.restored_grant(2, &hash, next).is_err());
    assert!(a
        .decide_and_send(
            &table,
            Query {
                original: &new,
                uid: new.uid,
                peer: &new.service_instance,
                request: Request::List {
                    version: 1,
                    request_id: "new".into()
                },
            },
            deadline(),
            |_| Ok(()),
            |bytes| {
                let crate::scoped::wire::Response::List { tasks, .. } =
                    crate::scoped::wire::decode_response(bytes).unwrap()
                else {
                    panic!()
                };
                assert!(tasks.is_empty());
                Ok(())
            }
        )
        .unwrap());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn recovery_binds_the_original_digest_and_boot_deadline() {
    let f = Roots::new();
    let p = f.probe();
    let a = f.open().unwrap();
    a.freeze_for_restart().unwrap();
    let hash = p.grant.digest().unwrap();
    let g = a.restored_grant(1, &hash, p.end).unwrap();
    assert_eq!(*g, *p.grant);
    assert!(g.allows("list", None));
    assert!(a.restored_grant(1, &hash, p.end + 1).is_err());
    assert!(a.restored_grant(1, &hash, p.end - 1).is_err());
    assert!(a.restored_grant(1, &"0".repeat(64), p.end).is_err());
    assert!(a.restored_grant(2, &hash, p.end).is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn recovery_rechecks_expiry_after_reading_the_pinned_grant() {
    let f = Roots::new();
    let p = f.probe();
    let a = &p.authority;
    a.freeze_for_restart().unwrap();
    let hash = p.grant.digest().unwrap();
    WALL_SAMPLES.set(vec![Clock::read().unwrap().wall, p.grant.expires_ms].into());
    let result = a.restored_grant(1, &hash, p.end);
    WALL_SAMPLES.set(Default::default());
    assert!(result.is_err());
    let end = a
        .lock()
        .unwrap()
        .update(|_, h, now| {
            h.deadlines.insert(1, now.boot);
            Ok(now.boot)
        })
        .unwrap();
    assert!(f.open().unwrap().restored_grant(1, &hash, end).is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn frozen_delivery_requires_audit_peer_recheck_and_intact_pin() {
    let f = Roots::new();
    let p = f.probe();
    let a = &p.authority;
    a.freeze_for_restart().unwrap();
    let query = || Query {
        original: &p.grant,
        uid: CLIENT.uid,
        peer: &p.grant.service_instance,
        request: Request::List {
            version: 1,
            request_id: "read".into(),
        },
    };
    let table = OwnedTable::default();
    let never = |_: &[u8]| panic!("unexpected delivery");
    assert!(!a
        .decide_and_send(
            &table,
            Query {
                request: spawn(),
                ..query()
            },
            deadline(),
            |_| Ok(()),
            never
        )
        .unwrap());
    assert_eq!(f.audit()[0]["allowed"], false);
    assert!(a
        .decide_and_send(&table, query(), deadline(), |_| Err(invalid()), never)
        .is_err());
    assert!(a
        .decide_and_send(
            &table,
            query(),
            deadline(),
            |_| {
                assert_eq!(f.audit()[2]["allowed"], true);
                fs::write(f.1.join("state"), b"damaged")
            },
            never
        )
        .is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn unused_probe_loses_lookup_and_replay_only_after_explicit_freeze() {
    let f = Roots::new();
    let p = f.probe();
    let manager = f.open().unwrap();
    let attempt = || {
        p.with_spawn_verified(
            &p.grant.service_instance,
            CLIENT,
            &spawn(),
            deadline(),
            || Ok(CLIENT),
            || (),
        )
    };
    assert_eq!(attempt(), Ok(()));
    assert_eq!(manager.freeze_for_restart().unwrap(), 1);
    drop(manager);
    let _reopened = f.open().unwrap();
    assert_eq!(attempt(), Err(abi::EPERM));
    assert_eq!(f.audit()[1]["allowed"], false);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn freeze_serializes_with_reservation_and_stops_owner_preflight() {
    let f = Roots::new();
    let p = f.probe();
    let peer = &p.grant.service_instance;
    let manager = f.open().unwrap();
    p.with_spawn_verified(
        peer,
        CLIENT,
        &spawn(),
        deadline(),
        || Ok(CLIENT),
        || {
            assert_eq!(
                manager.freeze_for_restart().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        },
    )
    .unwrap();
    manager.freeze_for_restart().unwrap();
    assert!(p.owner_context(peer, CLIENT, deadline()).is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn freeze_blocks_cached_plan() {
    check_creation(false);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn freeze_blocks_bound_release() {
    check_creation(true);
}

fn check_creation(bound: bool) {
    let f = Roots::new();
    let p = f.probe();
    let peer = p.grant.service_instance.clone();
    let request = spawn();
    let ctx = p.context(&peer, CLIENT).unwrap();
    let plan = template::preflight(&ctx, p.approval(), &request, &p.manifest).unwrap();
    let dir = f.1.with_file_name("journal");
    let log = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(f.1.with_file_name("log"))
        .unwrap();
    let instance_id = "ab".repeat(16);
    if !bound {
        assert_eq!(f.open().unwrap().freeze_for_restart().unwrap(), 1);
    }
    let prepared = p.prepare(
        Input {
            plan: &plan,
            peer: &peer,
            cred: CLIENT,
            request: &request,
            task: TaskRef {
                aid: 4,
                instance_id: instance_id.clone(),
            },
            deadline: deadline(),
            log: &log,
            dir: &dir,
        },
        |_| Ok(()),
    );
    if bound {
        let mut tx = prepared.unwrap();
        tx.bind(Child {
            pid: 55,
            start_ticks: 77,
            boot_id: "boot".into(),
            cgroup: format!("/test/task-{instance_id}"),
            cgroup_id: (8, 99),
        })
        .unwrap();
        assert_eq!(f.open().unwrap().freeze_for_restart().unwrap(), 1);
        let before = fs::read(dir.join("state")).unwrap();
        assert!(tx
            .release(|_, _| Ok(()), || panic!("released frozen epoch"))
            .is_err());
        assert_eq!(fs::read(dir.join("state")).unwrap(), before);
    } else {
        assert!(prepared.is_err());
        assert!(!dir.join("state").exists());
    }
    assert_eq!(f.audit().last().unwrap()["allowed"], false);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn restart_persists_store_high_even_when_every_grant_was_revoked() {
    let f = Roots::new();
    let old = Authority::provision(&f.0, &f.1, 2000, &[]).unwrap();
    assert!(f.history().get("frozen_through").is_none());
    assert_eq!(old.issue(record()).unwrap(), 1);
    old.revoke("service", 1).unwrap();
    assert!(old.current().unwrap().is_empty());
    assert_eq!(f.open().unwrap().freeze_for_restart().unwrap(), 1);
    assert_eq!(f.history()["frozen_through"], 1);
    assert_eq!(old.issue(record()).unwrap(), 2);
    let manager = f.open().unwrap();
    assert_eq!(f.history()["frozen_through"], 1);
    assert!(manager.issue(record()).is_err());
    assert_eq!(manager.freeze_for_restart().unwrap(), 2);
    assert_eq!(f.history()["frozen_through"], 2);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn restart_fails_closed_on_pin_publication_failure() {
    for fault in [
        Fault::Write,
        Fault::FileSync,
        Fault::Rename,
        Fault::DirSync,
        Fault::PendingSync(false),
    ] {
        let f = Roots::new();
        let p = f.probe();
        PIN_FAULT.set(Some(fault));
        assert!(p.authority.freeze_for_restart().is_err());
        assert_eq!(PIN_FAULT.get(), None);
        assert!(f.open().is_err());
        assert!(p.authority.current().is_err());
    }
}
