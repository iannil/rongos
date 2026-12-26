//! The production RuntimeClient against an instrumented local ABI peer. This
//! tests transport deadlines and admission state, not successful execution.
use factory_core::runtime::LocalLibrongosClient;
use factory_core::scheduler::{LeaseState, TaskRecord, TaskState, TeamProfile};
use factory_core::space::{Space, SpaceKind};
use factoryd::{
    cred::UdsCaller, handle_uds_unlocked, FactoryRequest as Req, FactoryResponse as Resp,
    FactoryService,
};
use std::os::unix::net::UnixListener;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

#[test]
fn stalled_worker_observation_releases_service_lock_and_keeps_uncertain_attempt() {
    let dir = std::path::PathBuf::from("/tmp").join(format!(
        "node-rpc-{}-{}",
        std::process::id(),
        factory_core::workflow::now_ms()
    ));
    let ws = dir.join("ws/input");
    std::fs::create_dir_all(&ws).unwrap();
    let sock = dir.join("a");
    let listener = UnixListener::bind(&sock).unwrap();
    std::env::set_var("RONGOS_SOCK", &sock);
    let (tx, rx) = mpsc::channel();
    let (logs_tx, logs_rx) = mpsc::channel();

    let server = std::thread::spawn(move || {
        let mut original = abi::AgentSpec::default();
        let mut reads = 0;
        let mut log_requests = 0;
        let mut spawns = 0;
        for incoming in listener.incoming() {
            let mut stream = incoming.unwrap();
            let request = abi::read_msg(&mut stream).unwrap();
            match request {
                abi::Request::List => {
                    abi::write_msg(&mut stream, &abi::Response::List(vec![])).unwrap()
                }
                abi::Request::Spawn(spec) => {
                    original = spec;
                    spawns += 1;
                    if spawns == 1 {
                        abi::write_msg(&mut stream, &abi::Response::Spawned(1)).unwrap();
                    } else {
                        // No confirmation: could have started. Never return an explicit rejection.
                        std::thread::sleep(Duration::from_millis(3000));
                        return;
                    }
                }
                abi::Request::Info { .. } => {
                    reads += 1;
                    if reads > 1 {
                        let mut labels = original.labels.clone();
                        if reads == 5 {
                            labels.clear();
                        } // replaced while fetching logs
                        let info = abi::AgentInfo {
                            aid: 1,
                            parent: 0,
                            name: "worker".into(),
                            state: abi::AgentState::Zombie,
                            quota: original.quota,
                            pid: None,
                            labels,
                            exit: Some(abi::ExitStatus {
                                code: Some(0),
                                signal: None,
                                reason: abi::ExitReason::Normal,
                            }),
                        };
                        abi::write_msg(&mut stream, &abi::Response::Info(info)).unwrap();
                        continue;
                    }
                    tx.send(()).unwrap();
                    // Do not let slow partial responses reset the total deadline.
                    std::thread::spawn(move || {
                        use std::io::Write;
                        for byte in [1u8, 0, 0, 0, 0] {
                            std::thread::sleep(Duration::from_millis(750));
                            if stream.write_all(&[byte]).is_err() {
                                break;
                            }
                        }
                    });
                }
                abi::Request::Logs { .. } => {
                    log_requests += 1;
                    let (tx, rx) = mpsc::channel();
                    if log_requests != 2 {
                        logs_tx.send(tx).unwrap();
                    } else {
                        tx.send(()).unwrap();
                    }
                    std::thread::spawn(move || {
                        rx.recv_timeout(Duration::from_secs(4)).unwrap();
                        let out = "snapshot-v1 files=0 bytes=0 duplicates=0 redundant_bytes=0\n";
                        abi::write_msg(&mut stream, &abi::Response::Logs(out.into())).unwrap();
                    });
                }
                _ => panic!("unexpected agent request"),
            }
        }
    });
    let gateway =
        gateway::usage::LocalGateway::start(&dir, ["dept".into(), "sp".into()].into()).unwrap();
    let mut service = FactoryService::new(
        LocalLibrongosClient,
        dir.join("state.json"),
        dir.join("tools"),
        dir.join("shared"),
        dir.join("ws"),
    )
    .unwrap();
    service.use_local_gateway(&gateway);
    let service = Arc::new(Mutex::new(service));
    let request = |req| handle_uds_unlocked(&service, UdsCaller::root(None), req);
    for (id, kind, parent) in [
        ("dept", SpaceKind::Department, None),
        ("sp", SpaceKind::Project, Some("dept".into())),
    ] {
        assert!(matches!(
            request(Req::SpaceCreate(Space {
                id: id.into(),
                name: id.into(),
                parent_id: parent,
                kind,
                quota: abi::Quota {
                    tokens: 500,
                    ..abi::Quota::unspecified()
                },
                shared_assets: vec![],
                allowed_slots: vec![]
            })),
            Resp::Ok
        ));
    }
    assert!(matches!(
        request(Req::SpaceSetBudget {
            space_id: "dept".into(),
            token_budget: 5000
        }),
        Resp::Ok
    ));
    assert!(matches!(
        request(Req::TeamProfileSet {
            profile: TeamProfile {
                team: "qa".into(),
                spaces: vec!["sp".into()],
                lines: vec!["main".into()],
                department: "dept".into()
            }
        }),
        Resp::Ok
    ));
    let Resp::NodeRegistered(reg) = request(Req::NodeRegister {
        node_id: "local".into(),
        capacity: 1,
        teams: vec!["qa".into()],
        sandbox_active: true,
    }) else {
        panic!()
    };
    let submit = |id: &str| Req::InspectionSubmit {
        task: TaskRecord {
            task_id: id.into(),
            space_id: "sp".into(),
            line: "main".into(),
            title: "scan".into(),
            priority: 1,
            team: "qa".into(),
            sandbox_required: true,
            workspace: ws.to_str().unwrap().into(),
            state: TaskState::Queued,
        },
    };
    let work = |cursor| Req::NodeWork {
        node_id: "local".into(),
        token: reg.token.clone(),
        cursor,
    };
    assert!(matches!(request(submit("one")), Resp::Ok));
    assert!(matches!(
        request(work(None)),
        Resp::InspectionRunning { .. }
    ));
    let s = service.clone();
    let poll = work(Some(("one".into(), 1)));
    let started = Instant::now();
    let pending = std::thread::spawn(move || handle_uds_unlocked(&s, UdsCaller::root(None), poll));
    rx.recv_timeout(Duration::from_secs(3)).unwrap();
    assert!(matches!(request(Req::TaskList), Resp::Tasks(_)));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "observation blocked unrelated control requests"
    );
    assert!(matches!(
        pending.join().unwrap(),
        Resp::Err {
            code: abi::EAGAIN,
            ..
        }
    ));
    assert!(started.elapsed() < Duration::from_millis(2800));
    assert_eq!(service.lock().unwrap().leases[0].state, LeaseState::Held);
    // A privileged caller cannot replay a previously valid read after the
    // workspace has changed owners while the service lock was released.
    let observe = || {
        let s = service.clone();
        let poll = work(Some(("one".into(), 1)));
        std::thread::spawn(move || handle_uds_unlocked(&s, UdsCaller::root(None), poll))
    };
    let pending = observe();
    let continue_tx = logs_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let original = {
        let mut g = service.lock().unwrap();
        let mut replacement = factory_core::membership::MembershipStore::empty();
        replacement
            .bind_department(&g.spaces, "other", "dept")
            .unwrap();
        std::mem::replace(&mut g.memberships, replacement)
    };
    continue_tx.send(()).unwrap();
    assert!(matches!(
        pending.join().unwrap(),
        Resp::Err {
            code: abi::EPERM,
            ..
        }
    ));
    service.lock().unwrap().memberships = original;
    // An AID reused between Info and Logs cannot authorize the old output.
    assert!(matches!(
        observe().join().unwrap(),
        Resp::Err {
            code: abi::EAGAIN,
            ..
        }
    ));
    assert!(service.lock().unwrap().task_results.is_empty());
    // Cancellation wins even if the slow log read returns the correct result.
    let pending = observe();
    let continue_tx = logs_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    gateway.register(1, "sp", 500).unwrap();
    gateway.unregister(1).unwrap();
    assert!(matches!(
        request(Req::TaskCancel {
            task_id: "one".into(),
            reason: "stop".into()
        }),
        Resp::Ok
    ));
    continue_tx.send(()).unwrap();
    assert!(matches!(
        pending.join().unwrap(),
        Resp::Err {
            code: abi::EPERM,
            ..
        }
    ));
    assert!(service.lock().unwrap().task_results.is_empty());
    assert!(matches!(request(submit("two")), Resp::Ok));
    let started = Instant::now();
    assert!(matches!(
        request(work(None)),
        Resp::Err {
            code: abi::EAGAIN,
            ..
        }
    ));
    assert!(started.elapsed() < Duration::from_millis(2800));
    assert_eq!(service.lock().unwrap().leases[1].state, LeaseState::Held);
    assert!(matches!(
        request(work(Some(("two".into(), 1)))),
        Resp::Err {
            code: abi::EAGAIN,
            ..
        }
    ));
    assert_eq!(service.lock().unwrap().leases[1].state, LeaseState::Held);
    server.join().unwrap();
    let bytes = std::fs::read(dir.join("state.usage-v1/committed.json")).unwrap();
    let cp: serde_json::Value = serde_json::from_slice(&bytes[64..]).unwrap();
    let hold = &cp["reservations"]["inspection:two:1"];
    assert!(hold.is_object() && hold["aid"].is_null());
    drop(gateway);
    let _ = std::fs::remove_dir_all(dir);
}
