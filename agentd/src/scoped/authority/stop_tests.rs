use super::*;
use crate::scoped::{
    store::{fail_next, Fault},
    wire::Limits,
};
use serde_json::{json, Value};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::DirBuilderExt,
    time::Duration,
};

struct Roots(Config, PathBuf);
impl Roots {
    fn new() -> Self {
        assert_eq!(
            std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
            Ok("1")
        );
        let root = PathBuf::from("/root").join(std::thread::current().name().unwrap());
        for name in ["", "socket", "store", "templates", "authority"] {
            DirBuilder::new()
                .mode(0o700)
                .create(root.join(name))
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
    fn provision(&self) -> Authority {
        Authority::provision(&self.0, &self.1, 2000, &[]).unwrap()
    }
    fn open(&self) -> io::Result<Authority> {
        Authority::open(&self.0, &self.1)
    }
    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.0.state_dir.join("state")).unwrap()).unwrap()
    }
    fn history(&self) -> Value {
        serde_json::from_slice::<Value>(&fs::read(self.1.join("state")).unwrap()).unwrap()[0]
            .clone()
    }
    fn snapshots(&self) -> [(u64, Vec<u8>); 2] {
        [&self.1, &self.0.state_dir].map(|dir| {
            let path = dir.join("state");
            (fs::metadata(&path).unwrap().ino(), fs::read(path).unwrap())
        })
    }
    fn hold_store(&self) -> Writer {
        Writer::acquire(File::open(&self.0.state_dir).unwrap(), 0, false).unwrap()
    }
}
impl Drop for Roots {
    fn drop(&mut self) {
        fs::remove_dir_all(self.1.parent().unwrap()).unwrap();
    }
}

fn record() -> GrantRecord {
    GrantRecord {
        principal: "service".into(),
        uid: 1001,
        epoch: 1,
        expires_ms: Clock::read().unwrap().wall + 60000,
        scope: "area".into(),
        actions: vec!["list".into()],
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
fn other() -> GrantRecord {
    GrantRecord {
        principal: "other".into(),
        uid: 1002,
        ..record()
    }
}
fn query(g: &Grant) -> Query<'_> {
    Query {
        original: g,
        peer: &g.service_instance,
        uid: g.uid,
        request: Request::List {
            version: 1,
            request_id: "read".into(),
        },
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

fn assert_closed(a: &Authority, grant: &Grant) {
    assert!(a.issue(other()).is_err());
    assert!(a.with_current(|_, _| panic!("listener restarted")).is_err());
    assert!(a.is_current(grant).is_err());
    assert!(a
        .decide_and_send(
            &OwnedTable::default(),
            query(grant),
            deadline(),
            |_| Ok(()),
            |_| panic!("delivered after stop")
        )
        .is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn interrupted_stop_reopens_only_for_management() {
    let f = Roots::new();
    let old = f.provision();
    old.issue(record()).unwrap();
    let grant = old.current().unwrap().remove(0);
    let store = f.hold_store();
    assert_eq!(
        old.stop_for_downgrade().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(store);
    assert_eq!(f.history()["downgrade"], "stopping");
    assert_eq!(f.state()["entries"][0]["revoked_through"], 0);
    let reopened = f.open().unwrap();
    for a in [&old, &reopened] {
        assert_closed(a, &grant);
        assert!(a.stopped_high().is_err());
    }
    assert_eq!(reopened.stop_for_downgrade().unwrap(), 1);
    assert_eq!(old.stopped_high().unwrap(), 1);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn restart_can_freeze_for_reconciliation_without_restoring_access() {
    let f = Roots::new();
    let old = f.provision();
    old.issue(record()).unwrap();
    let grant = old.current().unwrap().remove(0);
    let end = old.lock().unwrap().history.deadlines[&1];
    let store = f.hold_store();
    assert!(old.stop_for_downgrade().is_err());
    drop(store);
    for stopped in [false, true] {
        if stopped {
            assert_eq!(old.stop_for_downgrade().unwrap(), 1);
        }
        let a = f.open().unwrap();
        assert_eq!(a.freeze_for_restart().unwrap(), 1);
        assert!(a.restored_grant(1, &grant.digest().unwrap(), end).is_err());
        assert_closed(&a, &grant);
        assert_eq!(old.stopped_high().ok(), stopped.then_some(1));
    }
}

#[test]
#[ignore = "disposable Linux container root only"]
fn stop_serializes_with_delivery_and_revokes_expired_and_live_entries() {
    let f = Roots::new();
    let now = Clock::read().unwrap().wall;
    let expired = GrantRecord {
        expires_ms: now - 60000,
        ..record()
    };
    WALL_SAMPLES.set(vec![now - 120000; 2].into());
    let old = f.provision();
    assert_eq!(old.issue(expired).unwrap(), 1);
    assert!(old.current().unwrap().is_empty());
    assert_eq!(old.issue(other()).unwrap(), 2);
    let grant = old.current().unwrap().remove(0);
    let manager = f.open().unwrap();
    assert_eq!(manager.freeze_for_restart().unwrap(), 2);
    assert!(f.history().get("downgrade").is_none());
    assert!(old
        .decide_and_send(
            &OwnedTable::default(),
            query(&grant),
            deadline(),
            |_| Ok(()),
            |_| {
                let result = std::thread::scope(|s| {
                    s.spawn(|| manager.stop_for_downgrade()).join().unwrap()
                });
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
                Ok(())
            }
        )
        .unwrap());
    let mut expected = f.state();
    assert_eq!(expected["audit"][0]["allowed"], true);
    expected["entries"][0]["revoked_through"] = json!(1);
    expected["entries"][1]["revoked_through"] = json!(2);
    assert_eq!(manager.stop_for_downgrade().unwrap(), 2);
    let stopped = f.state();
    assert_eq!(stopped["entries"], expected["entries"]);
    assert_eq!(stopped["audit"], expected["audit"]);
    assert_eq!(stopped["high"], 2);
    assert_eq!(f.history()["frozen_through"], 2);
    assert_eq!(f.history()["pin"]["revision"], stopped["revision"]);
    let reopened = f.open().unwrap();
    let saved = f.snapshots();
    for a in [&old, &reopened] {
        assert_closed(a, &grant);
        assert_eq!(a.stopped_high().unwrap(), 2);
        assert_eq!(a.stop_for_downgrade().unwrap(), 2);
    }
    assert_eq!(f.snapshots(), saved);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn empty_or_revoked_is_not_confirmation_and_damage_invalidates_it() {
    for high in [0, 1] {
        let f = Roots::new();
        let a = f.provision();
        if high == 1 {
            a.issue(record()).unwrap();
            a.revoke("service", 1).unwrap();
        }
        let before = f.snapshots();
        assert!(a.stopped_high().is_err());
        assert_eq!(f.snapshots(), before);
        assert_eq!(a.stop_for_downgrade().unwrap(), high);
        let reopened = f.open().unwrap();
        assert_eq!(reopened.stopped_high().unwrap(), high);
        assert!(reopened.issue(record()).is_err());
        fs::write(f.0.state_dir.join("state"), b"damaged").unwrap();
        assert!(a.stopped_high().is_err());
        assert!(a.stop_for_downgrade().is_err());
    }
}

#[test]
#[ignore = "disposable Linux container root only"]
fn confirmation_cannot_replace_proof_of_revocation_even_after_expiry() {
    let f = Roots::new();
    let a = f.provision();
    let r = record();
    let expires = r.expires_ms;
    a.issue(r).unwrap();
    let mut locked = a.lock().unwrap();
    locked.history.deadlines.clear();
    locked.history.downgrade = Some(Downgrade::Stopped(1));
    locked.writer.begin_handoff().unwrap();
    locked.history.publish(&locked.writer).unwrap();
    drop(locked);
    WALL_SAMPLES.set(vec![expires; 2].into());
    assert!(a.stopped_high().is_err());
    assert!(a.stop_for_downgrade().is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn stopping_blocks_cached_probe_before_store_revocation() {
    let f = Roots::new();
    let mut r = record();
    r.actions.push("spawn".into());
    r.template_ids.push("probe".into());
    let raw = serde_json::to_vec(&json!({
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
    let p = Authority::provision_probe(&f.0, &f.1, &[], r, approval, &raw).unwrap();
    let peer = &p.grant.service_instance;
    let cred = PeerCred {
        pid: peer.pid,
        uid: p.grant.uid,
        gid: p.grant.uid,
    };
    let request = Request::Spawn {
        version: 1,
        request_id: "create".into(),
        template_id: "probe".into(),
        workspace_id: "area".into(),
        run_ms: 1,
        limits: None,
    };
    let attempt =
        |action: fn()| p.with_spawn_verified(peer, cred, &request, deadline(), || Ok(cred), action);
    assert!(p.context(peer, cred).is_ok());
    assert_eq!(attempt(|| ()), Ok(()));
    let manager = f.open().unwrap();
    let store = f.hold_store();
    assert_eq!(
        manager.stop_for_downgrade().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(store);
    assert_eq!(f.state()["entries"][0]["revoked_through"], 0);
    assert!(p.owner_context(peer, cred, deadline()).is_err());
    assert!(attempt(|| panic!("spawn after fence")).is_err());
    assert_eq!(manager.stop_for_downgrade().unwrap(), 1);
    assert!(attempt(|| panic!("spawn after stop")).is_err());
}

#[test]
#[ignore = "disposable Linux container root only"]
fn intent_revoke_and_final_pin_failures_fence_old_and_new_handles() {
    for step in ["intent", "revoke", "pin"] {
        let f = Roots::new();
        let a = f.provision();
        a.issue(record()).unwrap();
        let grant = a.current().unwrap().remove(0);
        if step != "intent" {
            let _store = f.hold_store();
            assert!(a.stop_for_downgrade().is_err());
        }
        // Keep recover_after from writing a newer clock floor before revoke.
        WALL_SAMPLES.set(vec![f.state()["last_ms"].as_u64().unwrap()].into());
        if step == "revoke" {
            fail_next(Fault::Write);
        } else {
            PIN_FAULT.set(Some(Fault::Rename));
        }
        assert!(a.stop_for_downgrade().is_err(), "{step}");
        WALL_SAMPLES.set(Default::default());
        assert_eq!(PIN_FAULT.get(), None);
        assert_eq!(
            f.state()["entries"][0]["revoked_through"],
            u64::from(step == "pin")
        );
        assert!(f.open().is_err());
        assert_closed(&a, &grant);
        assert!(a.stopped_high().is_err());
    }
}
