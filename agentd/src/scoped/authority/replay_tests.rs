use super::*;
use crate::scoped::{
    store::{fail_next, Fault},
    wire::Limits,
};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::DirBuilderExt,
    time::Duration,
};

const CLIENT: PeerCred = PeerCred {
    pid: 42,
    uid: 1001,
    gid: 1001,
};

struct Case {
    root: PathBuf,
    probe: Probe,
    peer: ProcessIdentity,
    cred: PeerCred,
    request: Request,
    deadline: Instant,
}

impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

impl Case {
    fn new() -> Self {
        assert_eq!(
            std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
            Ok("1")
        );
        let root = PathBuf::from("/root").join(std::thread::current().name().unwrap());
        for dir in ["", "socket", "store", "templates", "authority"] {
            DirBuilder::new()
                .mode(0o700)
                .create(root.join(dir))
                .unwrap();
        }
        let cfg = Config {
            version: 1,
            socket_dir: root.join("socket"),
            state_dir: root.join("store"),
            template_dir: root.join("templates"),
            max_connections: 8,
            max_per_principal: 2,
            request_timeout_ms: 3000,
            audit_max_bytes: 4096,
        };
        let peer = ProcessIdentity {
            boot_id: "boot".into(),
            pid: CLIENT.pid,
            start_ticks: 9,
            unit_instance: "unit".into(),
            cgroup: "/service".into(),
        };
        let record = GrantRecord {
            principal: "service".into(),
            uid: CLIENT.uid,
            epoch: 1,
            expires_ms: Clock::read().unwrap().wall + 60000,
            scope: "area".into(),
            actions: vec!["spawn".into()],
            template_ids: vec!["probe".into()],
            service_instance: peer.clone(),
            limits: Limits {
                cpu_ms: 50,
                mem_bytes: 67108864,
                pids_max: 1,
                wall_ms: 1000,
            },
        };
        let raw = serde_json::to_vec(&serde_json::json!({
            "version":1,"kind":"probe","template_id":"probe","workspace_id":"area",
            "limits":record.limits,"entry":{"name":"scoped-probe","sha256":"a".repeat(64)}
        }))
        .unwrap();
        let approval = Approval {
            principal: record.principal.clone(),
            scope: record.scope.clone(),
            epoch: 1,
            template_id: "probe".into(),
            workspace_id: "area".into(),
            worker_uid: 2000,
            worker_gid: 2002,
            manifest_sha256: abi::sha256::sha256_hex(&raw),
        };
        let probe =
            Authority::provision_probe(&cfg, &root.join("authority"), &[], record, approval, &raw)
                .unwrap();
        let request = Request::Spawn {
            version: 1,
            request_id: "retry".into(),
            template_id: "probe".into(),
            workspace_id: "area".into(),
            run_ms: 1,
            limits: None,
        };
        Self {
            root,
            probe,
            peer,
            cred: CLIENT,
            request,
            deadline: Instant::now() + Duration::from_secs(3),
        }
    }

    fn audit(&self) -> Vec<serde_json::Value> {
        let state: serde_json::Value =
            serde_json::from_slice(&fs::read(self.root.join("store/state")).unwrap()).unwrap();
        state["audit"].as_array().unwrap().clone()
    }

    fn denied(&self, code: u16) {
        assert_eq!(
            self.probe.with_spawn_verified(
                &self.peer,
                self.cred,
                &self.request,
                self.deadline,
                || Ok(CLIENT),
                never
            ),
            Err(code)
        );
    }
}

fn never() {
    panic!("unexpected replay access")
}

#[test]
#[ignore = "disposable Linux container root only"]
fn read_and_delivery_are_separately_audited_and_serialized_with_revoke() {
    let c = Case::new();
    let p = &c.probe;
    let (cfg, root) = p.roots();
    let manager = Authority::open(cfg, root).unwrap();
    let revoke = || manager.revoke(&p.grant().principal, p.approval().epoch);
    for i in 1..=2 {
        let result = p.with_spawn_verified(
            &c.peer,
            c.cred,
            &c.request,
            c.deadline,
            || Ok(CLIENT),
            || {
                assert_eq!(revoke().unwrap_err().kind(), io::ErrorKind::WouldBlock);
                i
            },
        );
        assert_eq!(result, Ok(i));
        let audit = c.audit();
        assert_eq!(audit.len(), i);
        assert_eq!(audit[i - 1]["allowed"], true);
        assert_eq!(audit[i - 1]["action"], "spawn");
        assert_eq!(audit[i - 1]["request_id"], "retry");
    }
    revoke().unwrap();
    c.denied(abi::EPERM);
    assert_eq!(c.audit()[2]["allowed"], false);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn real_entry_requires_a_live_kernel_instance() {
    let c = Case::new();
    assert_eq!(
        c.probe
            .with_spawn(&c.peer, c.cred, &c.request, c.deadline, never),
        Err(abi::EPERM)
    );
    assert_eq!(c.audit()[0]["allowed"], false);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn wrong_peer_credentials_approval_or_deadline_are_audited() {
    for i in 0..10 {
        let mut c = Case::new();
        let Request::Spawn {
            template_id,
            workspace_id,
            ..
        } = &mut c.request
        else {
            unreachable!()
        };
        match i {
            0 => c.peer.start_ticks += 1,
            1 => c.cred.uid += 1,
            2 => c.cred.pid += 1,
            3 => c.cred.gid += 1,
            4 => *template_id = "other".into(),
            5 => *workspace_id = "other".into(),
            6 => c.probe.approval.worker_gid += 1,
            7 => c.probe.end += 1,
            8 => c.probe.manifest.push(b' '),
            _ => c.deadline = Instant::now(),
        }
        c.denied(abi::EPERM);
        assert_eq!(c.audit()[0]["allowed"], false, "case {i}");
    }
}

#[test]
#[ignore = "disposable Linux container root only"]
fn non_spawn_malformed_and_over_limit_inputs_are_invalid() {
    let mut c = Case::new();
    if let Request::Spawn { run_ms, .. } = &mut c.request {
        *run_ms = 1001;
    }
    c.denied(abi::EINVAL);
    assert_eq!(c.audit()[0]["allowed"], false);
    if let Request::Spawn { version, .. } = &mut c.request {
        *version = 2;
    }
    c.denied(abi::EINVAL);
    c.request = Request::List {
        version: 1,
        request_id: "retry".into(),
    };
    c.denied(abi::EINVAL);
}

#[test]
#[ignore = "disposable Linux container root only"]
fn busy_writer_is_retryable_but_audit_or_pin_failure_is_io_error() {
    for pin in [false, true] {
        let c = Case::new();
        let lock = c.probe.authority.lock().unwrap();
        c.denied(abi::EAGAIN);
        let deadline = Instant::now() + std::time::Duration::from_millis(10);
        let busy = c
            .probe
            .owner_context(&c.peer, c.cred, deadline)
            .err()
            .unwrap();
        assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
        assert!(Instant::now() >= deadline);
        assert!(c.audit().is_empty());
        drop(lock);
        if pin {
            PIN_FAULT.set(Some(Fault::Write));
        } else {
            fail_next(Fault::AllowedDecisionWrite);
        }
        c.denied(abi::EIO);
        assert_eq!(c.audit().len(), usize::from(pin));
        assert!(c.probe.authority.current().is_err());
    }
}

#[test]
#[ignore = "disposable Linux container root only"]
fn final_liveness_and_clock_checks_follow_pin_recheck() {
    for i in 0..3 {
        let c = Case::new();
        let mut first = true;
        let verify = || {
            if !std::mem::take(&mut first) {
                // Only recheck holds the Store writer again after audit publication.
                assert_eq!(c.audit()[0]["allowed"], true);
                let dir = File::open(c.root.join("store")).unwrap();
                let busy = Writer::acquire(dir, 0, false).err().unwrap();
                assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
                match i {
                    0 => return Err(invalid()),
                    1 => WALL_SAMPLES.set(vec![c.probe.grant().expires_ms].into()),
                    _ => WALL_SAMPLES.set(vec![1].into()),
                }
            }
            Ok(CLIENT)
        };
        let result = c
            .probe
            .with_spawn_verified(&c.peer, c.cred, &c.request, c.deadline, verify, never);
        WALL_SAMPLES.set(Default::default());
        assert_eq!(result, Err(abi::EPERM), "case {i}");
        assert_eq!(c.audit()[1]["allowed"], false);
    }
}

#[test]
#[ignore = "disposable Linux container root only"]
fn handoff_recheck_rejects_damage_to_either_record() {
    for path in ["store/state", "authority/state"] {
        let c = Case::new();
        let authority = &c.probe.authority;
        let mut locked = authority.lock().unwrap();
        locked.update(|_, _, _| Ok(())).unwrap();
        fs::write(c.root.join(path), b"bad").unwrap();
        assert!(locked.recheck(authority).is_err());
    }
}
