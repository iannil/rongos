use super::*;
use factory_core::membership::{MembershipRecord, MembershipStore, Term};

fn assign(service: &mut Svc, org: &str) {
    let mut members = MembershipStore::empty();
    members
        .bind_department(&service.spaces, org, "dept")
        .unwrap();
    members
        .add_membership(
            &service.spaces,
            MembershipRecord {
                organization: org.into(),
                space: "sp".into(),
                principal: "dev".into(),
                post: "qa".into(),
                term: Term {
                    not_before: 0,
                    not_after: None,
                },
                policy_version: 1,
            },
        )
        .unwrap();
    service.memberships = members;
}

#[test]
fn original_inspection_owner_survives_restart_and_blocks_reassignment() {
    let (rig, token, dir) = setup(60_000, 60_000);
    assign(&mut rig.svc.lock().unwrap(), "alpha");
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    assert_eq!(err(call(&rig.root, run(&token, None))).0, abi::EPERM);
    let (restored, sock) = rig.rebuild(60_000, 60_000);
    assign(&mut restored.lock().unwrap(), "beta");
    assert!(matches!(call(&sock, Request::TaskList), Response::Tasks(tasks) if tasks.is_empty()));
    assign(&mut rig.svc.lock().unwrap(), "beta");
    assert!(
        matches!(call(&rig.dev, Request::TaskList), Response::Tasks(tasks) if tasks.is_empty())
    );
    assert_eq!(err(call(&rig.dev, run(&token, None))).0, abi::EPERM);
    assert!(rig.snapshot().leases.is_empty());
}

#[test]
fn reassigned_space_cannot_cancel_an_inflight_inspection() {
    let (rig, token, dir) = setup(60_000, 60_000);
    let authorize = |org: &str| {
        let mut svc = rig.svc.lock().unwrap();
        let svc = &mut *svc;
        assign(svc, org);
        svc.memberships
            .add_membership(
                &svc.spaces,
                MembershipRecord {
                    organization: org.into(),
                    space: "sp".into(),
                    principal: "arch".into(),
                    post: "qa".into(),
                    term: Term {
                        not_before: 0,
                        not_after: None,
                    },
                    policy_version: 1,
                },
            )
            .unwrap();
    };
    let cancel = || Request::TaskCancel {
        task_id: "check".into(),
        reason: "stop".into(),
    };
    authorize("alpha");
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    assert!(matches!(
        call(&rig.dev, run(&token, None)),
        Response::InspectionRunning { .. }
    ));
    authorize("beta");
    let before = rig.snapshot();
    for socket in [&rig.arch, &rig.root] {
        assert_eq!(err(call(socket, cancel())).0, abi::EPERM);
        assert!(rig
            .svc
            .lock()
            .unwrap()
            .audits
            .last()
            .is_some_and(|a| !a.allowed && a.target == "task:check"));
        assert_eq!(rig.snapshot().leases, before.leases);
        assert_eq!(rig.snapshot().tasks, before.tasks);
    }
    authorize("alpha");
    assert!(matches!(call(&rig.arch, cancel()), Response::Ok));
    assert_eq!(rig.snapshot().tasks["check"].state, TaskState::Cancelled);
}

#[test]
fn reassignment_cannot_poll_or_read_an_older_receipt() {
    use factory_core::wal::FactoryWalOp;
    let (rig, token, dir) = setup(60_000, 60_000);
    assign(&mut rig.svc.lock().unwrap(), "alpha");
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    assert!(matches!(
        call(&rig.dev, run(&token, None)),
        Response::InspectionRunning { attempt: 1, .. }
    ));
    let mut snapshot = rig.snapshot();
    assign(&mut rig.svc.lock().unwrap(), "beta");
    assert_eq!(err(call(&rig.dev, run(&token, Some(1)))).0, abi::EPERM);
    assert_eq!(rig.snapshot().leases[0].state, LeaseState::Held);
    // Recovery fixture, not evidence of real execution.
    snapshot
        .apply(&FactoryWalOp::TaskSettled {
            task_id: "check".into(),
            attempt: 1,
            node_id: "local".into(),
            digest: "digest".into(),
            summary: "report".into(),
            at_ms: 1,
        })
        .unwrap();
    let dest = tmp_dir("entry-read");
    std::fs::write(
        dest.join("factory.state.json"),
        serde_json::to_vec(&snapshot).unwrap(),
    )
    .unwrap();
    let mut restored = build(&dest, 60_000, 60_000);
    restored.actors = rig.svc.lock().unwrap().actors.clone();
    let dev = UdsCaller {
        uid: 1002,
        gid: 1002,
        pid: None,
    };
    assign(&mut restored, "alpha");
    assert!(matches!(
        restored.handle_uds(dev, run(&token, Some(1))),
        Response::TaskResult { .. }
    ));
    assign(&mut restored, "beta");
    assert_eq!(
        err(restored.handle_uds(dev, run(&token, Some(1)))).0,
        abi::EPERM
    );
    let mut legacy = serde_json::to_value(snapshot).unwrap();
    legacy["inspections"]["check"]
        .as_object_mut()
        .unwrap()
        .remove("origin");
    let dest = tmp_dir("entry-old");
    std::fs::write(
        dest.join("factory.state.json"),
        serde_json::to_vec(&legacy).unwrap(),
    )
    .unwrap();
    let mut legacy = build(&dest, 60_000, 60_000);
    assert_eq!(
        err(legacy.handle_uds(UdsCaller::root(None), run(&token, Some(1)))).0,
        abi::EPERM
    );
}

#[test]
fn formally_empty_membership_directory_does_not_authorize_local_fallback() {
    let (rig, token, dir) = setup(60_000, 60_000);
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    let path = rig.dir.join("memberships.toml");
    std::fs::write(&path, "membership = []\n").unwrap();
    rig.svc.lock().unwrap().memberships_path = Some(path);
    assert_eq!(err(call(&rig.root, run(&token, None))).0, abi::EPERM);
    assert!(
        matches!(call(&rig.root, Request::TaskList), Response::Tasks(tasks) if tasks.is_empty())
    );
    assert_eq!(
        err(call(
            &rig.root,
            Request::InspectionSubmit {
                task: task_in("later", "qa", 0, true, &dir)
            }
        ))
        .0,
        abi::EPERM
    );
}

#[test]
fn snapshot_drift_does_not_starve_the_next_approved_task() {
    let (rig, token, dir) = setup(60_000, 60_000);
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    std::fs::write(dir.join("file"), "updated").unwrap();
    let later = task_in("next", "qa", 0, true, &dir);
    assert!(matches!(
        call(&rig.root, Request::InspectionSubmit { task: later }),
        Response::Ok
    ));
    assert!(
        matches!(call(&rig.dev, run(&token, None)), Response::InspectionRunning { task_id, .. } if task_id == "next")
    );
    assert_eq!(rig.snapshot().tasks["check"].state, TaskState::Queued);
    assert_eq!(rig.snapshot().leases.len(), 1);
    assert!(rig
        .svc
        .lock()
        .unwrap()
        .audits
        .iter()
        .any(|a| !a.allowed && a.reason.contains("snapshot")));
}

#[test]
fn invalid_reregistration_does_not_expire_a_live_worker() {
    let (rig, token, dir) = setup(60_000, 60_000);
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    assert!(matches!(
        call(&rig.dev, run(&token, None)),
        Response::InspectionRunning { attempt: 1, .. }
    ));
    for (capacity, teams) in [(0, vec!["qa".into()]), (1, vec![])] {
        assert_eq!(
            err(call(
                &rig.root,
                Request::NodeRegister {
                    node_id: "local".into(),
                    capacity,
                    teams,
                    sandbox_active: true
                }
            ))
            .0,
            abi::EINVAL
        );
        assert_eq!(rig.snapshot().leases[0].state, LeaseState::Held);
        assert!(matches!(
            call(&rig.dev, run(&token, None)),
            Response::InspectionRunning { attempt: 1, .. }
        ));
    }
}
