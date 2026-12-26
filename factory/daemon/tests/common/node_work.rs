//! Exercise the scheduler with the parent rig's real UDS transport. The rig's
//! FakeRuntime only starts work. Actual Worker output is tested in node_work.py.
use super::*;

fn setup(timeout: u64, ttl: u64) -> (Rig, String, PathBuf) {
    let rig = Rig::new("node-work", timeout, ttl);
    seed_space_budget(&rig);
    set_team(&rig.root, "qa");
    let token = register(&rig, "local", 2, &["qa"], true);
    let dir = rig.dir.join("workspaces/input");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("file"), b"private").unwrap();
    (rig, token, dir)
}

fn run(token: &str, attempt: Option<u64>) -> Request {
    Request::NodeWork {
        node_id: "local".into(),
        token: token.into(),
        cursor: attempt.map(|a| ("check".into(), a)),
    }
}

fn approve(dir: &Path) -> Request {
    Request::InspectionSubmit {
        task: task_in("check", "qa", 1, true, dir),
    }
}

#[test]
fn inspection_requires_admin_local_transport_and_explicit_approval() {
    let (rig, token, dir) = setup(60_000, 60_000);
    assert_eq!(err(call(&rig.arch, approve(&dir))).0, abi::EPERM);
    assert_eq!(err(call(&rig.root, approve(&rig.dir))).0, abi::EPERM);
    assert!(matches!(
        submit(&rig.root, task_in("manual", "qa", 2, true, &dir)),
        Response::Ok
    ));
    assert!(matches!(
        call(&rig.dev, run(&token, None)),
        Response::InspectionIdle
    ));
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    let mut service = rig.svc.lock().unwrap();
    let pending = service.begin_as("root", ActorRole::Admin, run(&token, None));
    assert_eq!(err(service.finish_locked(pending)).0, abi::EPERM);
    assert!(service.leases.is_empty());
    assert!(service
        .audits
        .iter()
        .any(|a| !a.allowed && a.target == "inspection:local"));
    assert!(!serde_json::to_string(&service.audits)
        .unwrap()
        .contains(&token));
}

#[test]
fn inspection_heartbeat_loss_or_lease_timeout_invalidates_the_old_cursor() {
    for (heartbeat, ttl) in [(1_000, 60_000), (60_000, 1_000)] {
        let (rig, token, dir) = setup(heartbeat, ttl);
        assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
        assert!(matches!(
            call(&rig.dev, run(&token, None)),
            Response::InspectionRunning { attempt: 1, .. }
        ));
        // FakeRuntime allocated 1. Supply an actual gateway settlement before retrying.
        rig.gateway.register(1, "sp", 500).unwrap();
        rig.gateway.unregister(1).unwrap();
        std::thread::sleep(Duration::from_millis(1_100));
        assert!(err(call(&rig.dev, run(&token, Some(1))))
            .1
            .contains("stale"));
        assert!(matches!(
            call(&rig.dev, run(&token, None)),
            Response::InspectionRunning { attempt: 2, .. }
        ));
        let snapshot = rig.snapshot();
        assert_eq!(snapshot.leases.len(), 2);
        assert_eq!(snapshot.leases[0].state, LeaseState::Expired);
        assert!(snapshot.task_results.is_empty());
    }
}

#[test]
fn inspection_cannot_keep_work_after_team_loses_authority() {
    let (rig, token, dir) = setup(60_000, 60_000);
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    assert!(matches!(
        call(&rig.dev, run(&token, None)),
        Response::InspectionRunning { .. }
    ));
    let mut profile = team_profile("qa");
    profile.spaces.clear();
    assert!(matches!(
        call(&rig.root, Request::TeamProfileSet { profile }),
        Response::Ok
    ));
    assert_eq!(err(call(&rig.dev, run(&token, None))).0, abi::EPERM);
    assert_eq!(rig.snapshot().leases[0].state, LeaseState::Expired);
    assert!(rig.snapshot().task_results.is_empty());
}

#[test]
fn node_token_alone_cannot_cross_an_organization_boundary() {
    let (rig, token, dir) = setup(60_000, 60_000);
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    {
        let mut service = rig.svc.lock().unwrap();
        let service = &mut *service;
        service
            .memberships
            .bind_department(&service.spaces, "org", "dept")
            .unwrap();
    }
    assert_eq!(err(call(&rig.dev, run(&token, None))).0, abi::EPERM);
    assert!(rig.snapshot().leases.is_empty());
}

#[test]
fn temporary_team_revocation_cannot_restore_the_running_attempt() {
    let (rig, token, dir) = setup(60_000, 60_000);
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    assert!(matches!(
        call(&rig.dev, run(&token, None)),
        Response::InspectionRunning { attempt: 1, .. }
    ));
    let mut profile = team_profile("qa");
    profile.spaces.clear();
    assert!(matches!(
        call(&rig.root, Request::TeamProfileSet { profile }),
        Response::Ok
    ));
    rig.gateway.register(1, "sp", 500).unwrap();
    rig.gateway.unregister(1).unwrap();
    set_team(&rig.root, "qa");
    assert_eq!(rig.snapshot().leases[0].state, LeaseState::Expired);
    assert!(err(call(&rig.dev, run(&token, Some(1))))
        .1
        .contains("stale"));
    assert!(matches!(
        call(&rig.dev, run(&token, None)),
        Response::InspectionRunning { attempt: 2, .. }
    ));
    let (restored, _) = rig.rebuild(60_000, 60_000);
    assert_eq!(
        restored.lock().unwrap().leases[0].state,
        LeaseState::Expired
    );
}

#[test]
fn manual_result_does_not_reveal_an_inspection_or_its_lease() {
    let (rig, token, dir) = setup(60_000, 60_000);
    let foreign = register(&rig, "outsider", 1, &["unrelated"], true);
    let probe = |task| err(call(&rig.dev, result_req("outsider", &foreign, task, 1)));
    let unknown = probe("unknown");
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    assert_eq!(unknown, probe("check"));
    assert!(matches!(
        call(&rig.dev, run(&token, None)),
        Response::InspectionRunning { .. }
    ));
    assert_eq!(unknown, probe("check"));
    assert_eq!(
        unknown,
        err(call(&rig.dev, result_req("local", &token, "check", 1)))
    );
    assert!(rig.snapshot().task_results.is_empty());
}

#[test]
fn node_skips_invisible_work_and_replays_visible_receipt_independently() {
    use factory_core::membership::{MembershipRecord, Term};
    use factory_core::wal::FactoryWalOp;
    let (rig, token, dir) = setup(60_000, 60_000);
    let mut profile = team_profile("qa");
    profile.spaces.push("dept".into());
    assert!(matches!(
        call(&rig.root, Request::TeamProfileSet { profile }),
        Response::Ok
    ));
    {
        let mut service = rig.svc.lock().unwrap();
        let service = &mut *service;
        service
            .memberships
            .bind_department(&service.spaces, "org", "dept")
            .unwrap();
        service
            .memberships
            .add_membership(
                &service.spaces,
                MembershipRecord {
                    organization: "org".into(),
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
    }
    // Admin approval does not confer runtime membership. Give the department
    // operator an explicit post; dev still sees only the child project.
    {
        let mut service = rig.svc.lock().unwrap();
        let service = &mut *service;
        service.memberships.add_membership(&service.spaces, MembershipRecord {
            organization: "org".into(), space: "dept".into(), principal: "root".into(),
            post: "qa".into(), term: Term { not_before: 0, not_after: None }, policy_version: 1,
        }).unwrap();
    }
    for (id, space) in [("a", "dept"), ("b", "sp")] {
        let mut task = task_in(id, "qa", 1, true, &dir);
        task.space_id = space.into();
        assert!(matches!(
            call(&rig.root, Request::InspectionSubmit { task }),
            Response::Ok
        ));
    }
    assert!(
        matches!(call(&rig.dev, run(&token, None)), Response::InspectionRunning { task_id, .. } if task_id == "b")
    );
    assert!(rig
        .svc
        .lock()
        .unwrap()
        .audits
        .iter()
        .any(|a| !a.allowed && a.actor == "dev"));
    // Model an already settled receipt via the public WAL recovery seam, not a
    // node-supplied report. Real settlement is covered by the process scenario.
    let mut snapshot = rig.snapshot();
    snapshot
        .apply(&FactoryWalOp::TaskSettled {
            task_id: "b".into(),
            attempt: 1,
            node_id: "local".into(),
            digest: "digest".into(),
            summary: "report".into(),
            at_ms: 1,
        })
        .unwrap();
    let dir2 = tmp_dir("replay");
    std::fs::write(
        dir2.join("factory.state.json"),
        serde_json::to_vec(&snapshot).unwrap(),
    )
    .unwrap();
    let mut restored = build(&dir2, 60_000, 60_000);
    let restored_meter = gateway::usage::LocalGateway::start(&dir2, ["dept".into(), "sp".into()].into()).unwrap();
    restored.use_local_gateway(&restored_meter);
    restored.actors = rig.svc.lock().unwrap().actors.clone();
    restored.memberships = rig.svc.lock().unwrap().memberships.clone();
    restored.workspaces_root = rig.dir.join("workspaces");
    std::fs::write(dir2.join("ledger.json"), "{}").unwrap();
    assert!(
        matches!(restored.handle_uds(UdsCaller::root(None), run(&token, None)), Response::InspectionRunning { task_id, .. } if task_id == "a")
    );
    let cursor = Request::NodeWork {
        node_id: "local".into(),
        token,
        cursor: Some(("b".into(), 1)),
    };
    assert!(
        matches!(restored.handle_uds(UdsCaller { uid:1002,gid:1002,pid:None }, cursor), Response::TaskResult { result,.. } if result.task_id == "b")
    );
}

#[test]
fn lease_expiry_alone_never_releases_an_unconfirmed_inspection() {
    let (rig, token, dir) = setup(60_000, 500);
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    assert!(matches!(call(&rig.dev, run(&token, None)), Response::InspectionRunning { attempt: 1, .. }));
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(err(call(&rig.dev, run(&token, None))).0, abi::EAGAIN);
    rig.gateway.register(1, "sp", 500).unwrap();
    rig.gateway.unregister(1).unwrap();
    assert!(matches!(call(&rig.dev, run(&token, None)), Response::InspectionRunning { attempt: 2, .. }));
}

#[test]
fn inspection_reserves_the_role_cap_not_the_entire_space() {
    let (rig, token, dir) = setup(60_000, 60_000);
    rig.svc.lock().unwrap().spaces.spaces.get_mut("sp").unwrap().quota.tokens = 80_000;
    assert!(matches!(call(&rig.root, Request::SpaceSetBudget {
        space_id: "dept".into(), token_budget: 40_000,
    }), Response::Ok));
    assert!(matches!(call(&rig.root, approve(&dir)), Response::Ok));
    let started = call(&rig.dev, run(&token, None));
    assert!(matches!(started, Response::InspectionRunning { attempt: 1, .. }), "{started:?}");
    rig.gateway.register(1, "sp", 40_000).unwrap();
    rig.gateway.unregister(1).unwrap();
    let after = call(&rig.root, Request::SpaceBudget { space_id: "sp".into() });
    assert!(matches!(after, Response::Budget(ref status) if status.available == Some(40_000)), "{after:?}");
}

#[path = "entry.rs"]
mod entry;
