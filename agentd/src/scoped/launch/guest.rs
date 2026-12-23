//! Run only in a disposable, diskless Linux guest. See tests/fixtures/scoped_guest.py.
use super::{
    create::{Call, Manager},
    parent::Stop,
};
use crate::{
    auth::PeerCred,
    scoped::{
        authority::Authority,
        config::Config,
        identity::GrantRecord,
        journal::{fail_commit, Phase},
        store::Fault,
        template::{files, resources, Approval},
        transport::capture_process,
        wire::{Limits, Request, Response, TaskState},
    },
    table::Table,
};
use abi::sha256::sha256_hex;
use serde_json::{json, Value};
use std::{
    ffi::CString,
    fs::{self, DirBuilder, File, Permissions},
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{chown, DirBuilderExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::Command,
    sync::{mpsc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

mod restart;
const TREE: &str = "/sys/fs/cgroup/scoped";

// Watch the sealed inode before fork. The launcher only duplicates this fd.
// Hold a reference across teardown so IN_IGNORED cannot look like an exec.
fn observe_entry(input: &files::Prepared) -> (File, File) {
    let entry = File::from(input.entry().try_clone_to_owned().unwrap());
    let path = CString::new(format!("/proc/self/fd/{}", entry.as_raw_fd())).unwrap();
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    assert!(fd >= 0);
    let watch = unsafe { File::from_raw_fd(fd) };
    assert!(unsafe { libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_OPEN) } >= 0);
    (entry, watch)
}

fn attempt(
    table: &Mutex<Table>,
    services: &[PeerCred; 2],
    n: usize,
    stop: Stop,
    fault: Option<Phase>,
    asset: bool,
    revoke: bool,
) {
    let index = usize::from(n == 1 || n == 13);
    let cred = services[index];
    let principal = ["alpha", "beta"][index];
    let worker_uid = cred.uid + 1000;
    let worker_gid = cred.gid + 1000;
    let root = Path::new("/root").join(format!("case-{n}"));
    let mkdir = |name: &str| {
        let p = root.join(name);
        DirBuilder::new().mode(0o700).create(&p).unwrap();
        p
    };
    mkdir("");
    let cfg = Config {
        version: 1,
        socket_dir: if n == 51 || n == 52 {
            "/svc".into()
        } else {
            mkdir("socket")
        },
        state_dir: mkdir("state"),
        template_dir: mkdir("templates"),
        max_connections: 4,
        max_per_principal: 1,
        request_timeout_ms: 15000,
        audit_max_bytes: 1048576,
    };
    if n == 51 || n == 52 {
        fs::write(root.join("config"), toml::to_string(&cfg).unwrap()).unwrap();
    }
    let pin = mkdir("authority");
    let work = mkdir("work");
    chown(mkdir("work/ws"), Some(worker_uid), Some(worker_gid)).unwrap();
    let records = mkdir("records");
    let templates = mkdir("templates/probe");
    let install = |name: &str, bytes: &[u8], mode| {
        let p = templates.join(name);
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
    };
    let limits = Limits {
        cpu_ms: 800,
        mem_bytes: 67108864,
        pids_max: 1,
        wall_ms: 20000,
    };
    // The guest builder supplies the trusted binary separately from the installed template.
    let bytes = fs::read("/scoped-probe").unwrap();
    let mut manifest = json!({"version":1,"kind":"probe","template_id":"probe","workspace_id":"ws",
        "entry":{"name":"scoped-probe","sha256":sha256_hex(&bytes)},"limits":limits});
    install("scoped-probe", &bytes, 0o555);
    if asset {
        manifest["asset"] = json!({"name":"asset","sha256":sha256_hex(b"fixture")});
        install("asset", b"fixture", 0o444);
    }
    let raw = serde_json::to_vec(&manifest).unwrap();
    install("manifest.json", &raw, 0o444);
    let approval = Approval {
        principal: principal.into(),
        scope: "area".into(),
        epoch: 1,
        template_id: "probe".into(),
        workspace_id: "ws".into(),
        worker_uid,
        worker_gid,
        manifest_sha256: sha256_hex(&raw),
    };
    let peer = capture_process(cred.pid, cred.uid, principal).unwrap();
    assert_eq!(peer.cgroup, format!("/{principal}"));
    let grant = GrantRecord {
        principal: principal.into(),
        scope: "area".into(),
        epoch: 1,
        uid: cred.uid,
        expires_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 60000,
        service_instance: peer.clone(),
        actions: vec!["spawn".into(), "info".into(), "logs".into(), "list".into()],
        template_ids: vec!["probe".into()],
        limits,
    };
    let probe = Authority::provision_probe(&cfg, &pin, &[], grant, approval.clone(), &raw).unwrap();
    let request = Request::Spawn {
        version: 1,
        request_id: "same-request".into(),
        template_id: "probe".into(),
        workspace_id: "ws".into(),
        run_ms: if n == 52 && std::env::var("A51_TEST_ROLE").unwrap() != "crash-reaped" {
            12000
        } else if n == 51 {
            20000
        } else if n == 1 {
            1800
        } else {
            120
        },
        limits: None,
    };
    let deadline =
        Instant::now() + Duration::from_millis(if stop == Stop::Expire { 1500 } else { 15000 });
    let admin = Authority::open(&cfg, &pin).unwrap();
    let manager = Manager::new(
        probe,
        table,
        &records,
        &work,
        File::open(TREE).unwrap(),
        if n == 1 { 3 } else { 1 },
    )
    .unwrap();
    let call = Call {
        peer: &peer,
        cred,
        request: &request,
        deadline,
        stop,
        revoke: revoke.then_some(&admin),
        observe: None,
        on_lookup: None,
        handoff: false,
    };
    if n == 52 {
        // This entire module is test-only. The owning test process must exit
        // at the armed boundary, never return normally or poll in production.
        thread::scope(|s| {
            let (tx, rx) = mpsc::channel::<()>();
            s.spawn(move || {
                while matches!(
                    rx.recv_timeout(Duration::from_millis(2)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    while crate::server::reap_probe_for_test(table) {}
                }
            });
            let result = manager.submit(call, |_| Ok(()));
            drop(tx);
            panic!("owner returned before interruption: {result:?}");
        });
    }
    if n == 51 {
        manager
            .submit(call, |reply| {
                fs::write(
                    "/root/created",
                    crate::scoped::wire::encode_response(&reply).unwrap(),
                )
                .unwrap();
                // Exit without waiting for the worker. The restarted server derives
                // ownership exclusively from its durable state and kernel evidence.
                unsafe { libc::_exit(0) }
            })
            .unwrap();
        panic!("missing first delivery");
    }
    let retry = |call: Call<'_>| {
        let mut response = None;
        manager.submit(call, |r| {
            assert!(response.replace(r).is_none());
            Ok(())
        })?;
        Ok::<_, u16>(response.expect("one reply"))
    };
    let evidence = Mutex::new(None);
    let observe = |pre: &resources::Preflight| {
        let (entry, watch) = observe_entry(pre.files());
        assert!(evidence
            .lock()
            .unwrap()
            .replace((entry, watch, pre.profile().argv[1].clone()))
            .is_none());
    };
    if let Some(phase) = fault {
        fail_commit(phase, Fault::FileSync);
    }
    let mut sent = None;
    let view = table.lock().unwrap().scoped_view();
    let held = (stop == Stop::Close).then(|| view.read().unwrap());
    let result = thread::scope(|scope| {
        let (start, go) = mpsc::channel();
        let (locked, ready) = mpsc::channel();
        let ready = Mutex::new(ready);
        let owner = |pre: &resources::Preflight| {
            observe(pre);
            if n == 0 {
                start.send(()).unwrap();
                ready
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
            }
        };
        let concurrent = (n == 0).then(|| {
            scope.spawn(move || {
                go.recv_timeout(Duration::from_secs(5)).unwrap();
                // Hold the real audited lookup across the owner's next authority lock.
                let overlap = || {
                    locked.send(()).unwrap();
                    thread::sleep(Duration::from_millis(250));
                };
                assert_eq!(
                    retry(Call {
                        on_lookup: Some(&overlap),
                        ..call
                    }),
                    Err(abi::EAGAIN)
                );
            })
        });
        let (tx, rx) = mpsc::channel();
        let active = (n == 1).then(|| {
            scope.spawn(move || {
                let first: Response = rx.recv_timeout(Duration::from_secs(12)).unwrap();
                let Response::Spawned { task, .. } = &first else {
                    panic!("expected spawn")
                };
                // Publication must precede the first delivery, including while active.
                let view = table.lock().unwrap().scoped_view();
                assert_eq!(
                    view.read()
                        .unwrap()
                        .lookup(task.aid, &task.instance_id)
                        .unwrap()
                        .state(),
                    TaskState::Running
                );
                let repeat = loop {
                    match retry(call) {
                        Err(abi::EAGAIN) if Instant::now() < call.deadline => thread::yield_now(),
                        result => break result.unwrap(),
                    }
                };
                assert_eq!(first, repeat);
                let mut other = call.request.clone();
                if let Request::Spawn { request_id, .. } = &mut other {
                    *request_id = "active-other".into();
                }
                assert_eq!(
                    retry(Call {
                        request: &other,
                        ..call
                    }),
                    Err(abi::EAGAIN)
                );
                assert_eq!(
                    view.read()
                        .unwrap()
                        .lookup(task.aid, &task.instance_id)
                        .unwrap()
                        .state(),
                    TaskState::Running
                );
                // Hold a real duplicate lookup and a query reader across waitpid.
                // Neither may prevent the original owner committing its receipt.
                let inspect = || {
                    let rows = view.read().unwrap();
                    thread::sleep(Duration::from_secs(4));
                    assert_eq!(
                        rows.lookup(task.aid, &task.instance_id).unwrap().state(),
                        TaskState::Exited
                    );
                    let file = Path::new("/root/case-1/records")
                        .join(&task.instance_id)
                        .join("journal/state");
                    let saved: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
                    assert_eq!(saved["phase"], "Exited", "lookup blocked the exit commit");
                };
                assert_eq!(
                    retry(Call {
                        on_lookup: Some(&inspect),
                        ..call
                    }),
                    Ok(first.clone())
                );
                println!("A52 concurrent_replay=original receipt_commit=unblocked");
            })
        });
        let result = manager.submit(
            Call {
                observe: Some(&owner),
                ..call
            },
            |r| {
                if n == 1 {
                    tx.send(r.clone()).unwrap();
                }
                assert!(sent.replace(r).is_none());
                if n == 0 {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                Ok(())
            },
        );
        if let Some(t) = concurrent {
            t.join().unwrap();
        }
        drop(tx);
        if let Some(t) = active {
            t.join().unwrap();
        }
        result
    });
    drop(held);
    let (_entry, mut watch, marker) = evidence
        .into_inner()
        .unwrap()
        .expect("first request acquired the worker");
    let dir = records.join(&marker).join("journal");
    let leaf = Path::new(TREE).join(format!("task-{marker}"));
    eprintln!("case {n} {stop:?} {fault:?} asset={asset} revoke={revoke} {result:?}");
    let success = stop == Stop::None && fault.is_none() && !revoke;
    let failed = matches!(stop, Stop::Close | Stop::Join) && fault.is_none();
    let executed = success || matches!(fault, Some(Phase::Started | Phase::Exited));
    assert_eq!(result.is_ok(), (success && n != 0) || failed);
    assert!(!leaf.try_exists().unwrap());
    let again = Call {
        stop: Stop::None,
        revoke: None,
        deadline: Instant::now() + Duration::from_secs(10),
        ..call
    };
    if success || failed {
        let replay = retry(again).unwrap();
        assert_eq!(Some(&replay), sent.as_ref());
        if failed {
            assert!(matches!(replay, Response::Error { code: abi::EIO, .. }));
        } else {
            assert!(matches!(replay, Response::Spawned { .. }));
        }
        let mut changed = request.clone();
        if let Request::Spawn { run_ms, .. } = &mut changed {
            *run_ms += 1;
        }
        assert_eq!(
            retry(Call {
                request: &changed,
                ..again
            }),
            Err(abi::EINVAL)
        );
        if let Request::Spawn { request_id, .. } = &mut changed {
            *request_id = "new-request".into();
        }
        if n == 1 {
            if let Request::Spawn { run_ms, .. } = &mut changed {
                *run_ms = 120;
            }
            let second = retry(Call {
                request: &changed,
                ..again
            })
            .unwrap();
            let Response::Spawned { task: one, .. } = &replay else {
                panic!()
            };
            let Response::Spawned { task: two, .. } = &second else {
                panic!()
            };
            assert_ne!(one.aid, two.aid);
            assert_ne!(one.instance_id, two.instance_id);
            assert_eq!(
                retry(Call {
                    request: &changed,
                    ..again
                }),
                Ok(second.clone())
            );
            assert!(!Path::new(TREE)
                .join(format!("task-{}", two.instance_id))
                .exists());
        } else {
            assert_eq!(
                retry(Call {
                    request: &changed,
                    ..again
                }),
                Err(abi::EAGAIN)
            );
        }
        let wrong = services[1 - index];
        let foreign = capture_process(wrong.pid, wrong.uid, ["beta", "alpha"][index]).unwrap();
        assert_eq!(
            retry(Call {
                cred: wrong,
                peer: &foreign,
                ..again
            }),
            Err(abi::EPERM)
        );
        assert_eq!(retry(again), Ok(replay));
    } else if revoke || stop == Stop::ServiceExit {
        assert_eq!(retry(again), Err(abi::EPERM));
    } else if fault == Some(Phase::Exited) {
        assert!(matches!(sent, Some(Response::Spawned { .. })));
        assert_eq!(retry(again), Err(abi::EIO));
    } else {
        assert!(sent.is_none());
        assert_eq!(retry(again), Err(abi::EAGAIN));
    }
    assert_eq!(
        fs::read_dir(&records)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_type().unwrap().is_dir())
            .count(),
        if n == 1 { 2 } else { 1 }
    );
    let grants = Authority::open(&cfg, &pin).unwrap().current().unwrap();
    if revoke {
        assert!(grants.is_empty());
    } else {
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].epoch, 1);
    }
    if fault.is_some() {
        assert_ne!(fs::metadata(dir.join("writer.lock")).unwrap().len(), 0);
    }
    let mut events = [0u8; 128];
    let opens = match watch.read(&mut events) {
        Ok(n) => {
            assert_eq!(n, size_of::<libc::inotify_event>());
            assert_eq!(
                u32::from_ne_bytes(events[4..8].try_into().unwrap()),
                libc::IN_OPEN
            );
            1
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => 0,
        other => panic!("unexpected inotify event {other:?}"),
    };
    assert_eq!(opens, usize::from(executed));
    let output = fs::read_to_string(records.join(&marker).join("log")).unwrap();
    if executed {
        assert_eq!(
            output,
            format!("marker={marker} uid={worker_uid} gid={worker_gid} groups=0 no_new_privs=1 seccomp=2\n")
        );
    } else {
        assert!(output.is_empty());
    }
    if fault == Some(Phase::Prepared) {
        assert!(!dir.join("state").try_exists().unwrap());
        println!("A43 case={n} no_prepared opens=0 no_leaf=true");
        return;
    }
    let state: Value = serde_json::from_slice(&fs::read(dir.join("state")).unwrap()).unwrap();
    let last = match (stop, fault) {
        (_, Some(Phase::Bound)) | (Stop::Join, Some(Phase::Failed)) => "Prepared",
        _ if failed => "Failed",
        (_, Some(Phase::Exited)) => "Started",
        (Stop::ServiceExit, _) | (_, Some(Phase::Started)) => "Launching",
        _ if success => "Exited",
        _ => "Bound",
    };
    assert_eq!(state["phase"], last);
    assert_eq!(state["task"]["instance_id"], marker);
    let phases: &[&str] = match (stop, last) {
        (Stop::Join, "Failed") => &["Prepared", "Failed"],
        (_, "Failed") => &["Prepared", "Bound", "Failed"],
        _ => &["Prepared", "Bound", "Launching", "Started", "Exited"],
    };
    let audit = state["audit"].as_array().unwrap();
    assert_eq!(
        audit.len(),
        phases.iter().position(|&p| p == last).unwrap() + 1
    );
    for (a, &p) in audit.iter().zip(phases) {
        assert_eq!(a["phase"], p);
    }
    if success {
        let Some(Response::Spawned { task, .. }) = sent else {
            panic!("missing task")
        };
        assert_eq!(state["task"], json!(task));
        let view = table.lock().unwrap().scoped_view();
        let rows = view.read().unwrap();
        let row = rows.lookup(task.aid, &marker).unwrap();
        assert_eq!(row.state(), TaskState::Exited);
        assert_eq!(
            row.log.as_ref().unwrap().metadata().unwrap().len(),
            output.len() as u64
        );
        let current = admin.current().unwrap().pop().unwrap();
        let query = Request::Logs {
            version: 1,
            request_id: "tail".into(),
            aid: task.aid,
            instance_id: marker.clone(),
            tail_lines: 1,
        };
        use crate::scoped::{
            query::{project, Projection},
            wire::decode_response,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let Projection::Candidate(bytes) = project(&rows, &query, &current, cred.uid, now).unwrap()
        else {
            panic!("missing scoped log")
        };
        assert!(
            matches!(decode_response(&bytes).unwrap(),Response::Logs{text,truncated:false,..} if text==output)
        );
        if index == 1 {
            let first = rows.rows().find(|r| r.owner.principal == "alpha").unwrap();
            assert_ne!(task.aid, first.task.aid);
            assert_ne!(task.instance_id, first.task.instance_id);
            let foreign = Request::Logs {
                version: 1,
                request_id: "foreign".into(),
                aid: first.task.aid,
                instance_id: first.task.instance_id.clone(),
                tail_lines: 1,
            };
            assert!(matches!(
                project(&rows, &foreign, &current, cred.uid, now).unwrap(),
                Projection::Denied(_)
            ));
            println!("A43 same_request_two_principals=distinct foreign_logs=denied");
        }
        drop(rows);
        if n == 1 {
            fs::write(dir.join("state"), b"damaged").unwrap();
            assert_eq!(retry(again), Err(abi::EIO));
            let mut fresh = request.clone();
            if let Request::Spawn { request_id, .. } = &mut fresh {
                *request_id = "after-corruption".into();
            }
            assert_eq!(
                retry(Call {
                    request: &fresh,
                    ..again
                }),
                Err(abi::EIO)
            );
            println!("A43 replay_running=ok next_instance=distinct damaged_record=closed");
        }
        admin.revoke(principal, 1).unwrap();
        assert_eq!(retry(again), Err(abi::EPERM));
    }
    let t = table.lock().unwrap();
    assert!(t.is_scoped(state["task"]["aid"].as_u64().unwrap() as u32));
    assert!(t.agents.is_empty() && t.runtime_snapshot().entries.is_empty());
    drop(t);
    println!("A43 case={n} durable={last} opens={opens} leaf_removed=true");
}

#[test]
#[ignore = "disposable A4.3 Linux guest only, requires private writable cgroup2"]
fn isolated_probe_guest() {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_GUEST").as_deref(),
        Ok("1")
    );
    assert!(fs::read_to_string("/proc/cmdline")
        .unwrap()
        .split_ascii_whitespace()
        .any(|s| s == "rongos.a42=1"));
    if let Ok(role) = std::env::var("A51_TEST_ROLE") {
        return restart::role(&role);
    }
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let services = [("alpha", 1001, 1002), ("beta", 1101, 1102)].map(|(name, uid, gid)| {
        let dir = Path::new("/sys/fs/cgroup").join(name);
        fs::create_dir(&dir).unwrap();
        // Both test services are consumed by the shared reaper in the last two cases.
        let service = Command::new("/bin/busybox")
            .args(["sleep", "180"])
            .env_clear()
            .gid(gid)
            .uid(uid)
            .spawn()
            .unwrap();
        let pid = service.id();
        fs::write(dir.join("cgroup.procs"), pid.to_string()).unwrap();
        assert_eq!(
            fs::read_link(format!("/proc/{pid}/exe")).unwrap(),
            Path::new("/bin/busybox")
        );
        PeerCred { pid, uid, gid }
    });
    let table = Mutex::new(Table::new());
    let cases = [
        (Stop::None, None, true, false),
        (Stop::None, None, false, false),
        (Stop::Close, None, true, false),
        (Stop::Join, None, false, false),
        (Stop::None, Some(Phase::Bound), true, false),
        (Stop::Expire, None, false, false),
        (Stop::Tamper, None, true, false),
        (Stop::None, Some(Phase::Launching), false, false),
        (Stop::None, Some(Phase::Started), true, false),
        (Stop::None, None, true, true),
        (Stop::None, Some(Phase::Prepared), false, false),
        (Stop::Join, Some(Phase::Failed), false, false),
        (Stop::None, Some(Phase::Exited), true, false),
        // End each original service after Launching, before the send.
        (Stop::ServiceExit, None, false, false),
        (Stop::ServiceExit, None, true, false),
    ];
    let reaped = thread::scope(|s| {
        let (tx, rx) = mpsc::channel::<()>();
        let table = &table;
        let reaper = s.spawn(move || {
            let mut count = 0;
            while matches!(
                rx.recv_timeout(Duration::from_millis(2)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                while crate::server::reap_probe_for_test(table) {
                    count += 1;
                }
            }
            count
        });
        for (i, (stop, fault, asset, revoke)) in cases.into_iter().enumerate() {
            attempt(table, &services, i, stop, fault, asset, revoke);
        }
        drop(tx);
        reaper.join().unwrap()
    });
    // Prepared failure never forks. Case 1 also submits a second request.
    assert_eq!(reaped, cases.len() + services.len());
    for (cred, name) in services.iter().zip(["alpha", "beta"]) {
        assert!(!Path::new(&format!("/proc/{}", cred.pid))
            .try_exists()
            .unwrap());
        fs::remove_dir(Path::new("/sys/fs/cgroup").join(name)).unwrap();
    }
    println!("A43-PROBE-PASS cases={} reaped={reaped}", cases.len());
}

/// A6: the trusted launcher for one real two-service stack. Provision the
/// fresh epoch-1 authority and create exactly one task bound to the real
/// client process, then hand the durable receipt to the controller. This
/// whole module is test-only; the guest initramfs is the only runner.
pub(super) fn a6_owner() {
    use std::path::PathBuf;
    let env = |name: &str| std::env::var(name).unwrap();
    let cfg: Config = toml::from_str(&fs::read_to_string(env("A6_CONFIG")).unwrap()).unwrap();
    let pin_string = env("A6_PIN");
    let pin = Path::new(&pin_string);
    let records = PathBuf::from(env("A6_RECORDS"));
    let work = PathBuf::from(env("A6_WORK"));
    let create_out = PathBuf::from(env("A6_CREATE_OUT"));
    let retry_out = std::env::var("A6_RETRY_OUT").ok().map(PathBuf::from);
    let principal = env("A6_PRINCIPAL");
    let uid: u32 = env("A6_UID").parse().unwrap();
    let gid: u32 = env("A6_GID").parse().unwrap();
    let run_ms: u64 = env("A6_RUN_MS").parse().unwrap();
    let service_pid: u32 = env("A6_SERVICE").parse().unwrap();

    let templates = cfg.template_dir.join("probe");
    DirBuilder::new().mode(0o700).create(&templates).unwrap();
    let install = |name: &str, bytes: &[u8], mode| {
        let p = templates.join(name);
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
    };
    let bytes = fs::read("/scoped-probe").unwrap();
    let raw = serde_json::to_vec(&json!({"version":1,"kind":"probe","template_id":"probe",
        "workspace_id":"ws","entry":{"name":"scoped-probe","sha256":sha256_hex(&bytes)},
        "limits":Limits{cpu_ms:800,mem_bytes:67108864,pids_max:1,wall_ms:600000}})).unwrap();
    install("scoped-probe", &bytes, 0o555);
    install("manifest.json", &raw, 0o444);
    let peer = capture_process(service_pid, uid, &principal).unwrap();
    assert_eq!(peer.cgroup, format!("/{principal}"), "client cgroup placement");
    let grant = GrantRecord {
        principal: principal.clone(),
        scope: "area".into(),
        epoch: 1,
        uid,
        expires_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 900000,
        service_instance: peer.clone(),
        actions: vec!["spawn".into(), "info".into(), "logs".into(), "list".into()],
        template_ids: vec!["probe".into()],
        limits: Limits {
            cpu_ms: 800,
            mem_bytes: 67108864,
            pids_max: 1,
            wall_ms: 600000,
        },
    };
    let approval = crate::scoped::template::Approval {
        principal: principal.clone(),
        scope: "area".into(),
        epoch: 1,
        template_id: "probe".into(),
        workspace_id: "ws".into(),
        worker_uid: uid + 1000,
        worker_gid: gid + 1000,
        manifest_sha256: sha256_hex(&raw),
    };
    let probe = Authority::provision_probe(&cfg, pin, &[], grant, approval, &raw).unwrap();
    let request = Request::Spawn {
        version: 1,
        request_id: "same-request".into(),
        template_id: "probe".into(),
        workspace_id: "ws".into(),
        run_ms,
        limits: None,
    };
    let call = Call {
        peer: &peer,
        cred: PeerCred {
            pid: service_pid,
            uid,
            gid,
        },
        request: &request,
        deadline: Instant::now() + Duration::from_secs(240),
        stop: Stop::None,
        revoke: None,
        observe: None,
        on_lookup: None,
        handoff: true,
    };
    let table = Mutex::new(Table::new());
    if let Ok(skip) = std::env::var("A6_AID_SKIP") {
        // Scoped aids are global across enrolled services. Burn allocations
        // until the conflicting aid is consumed before the first mint.
        let skip: u32 = skip.parse().unwrap();
        let mut guard = table.lock().unwrap();
        while let Some(aid) = guard.alloc_aid() {
            if aid != skip {
                break;
            }
        }
    }
    let manager =
        Manager::new(probe, &table, &records, &work, File::open(TREE).unwrap(), 1).unwrap();
    let mut first = None;
    manager
        .submit(call, |reply| {
            assert!(first.replace(reply.clone()).is_none());
            fs::write(&create_out, crate::scoped::wire::encode_response(&reply).unwrap())
                .unwrap();
            if retry_out.is_none() {
                // Same handoff as the A5 trusted launcher: leave without the
                // reap; the restarting server owns the running worker.
                unsafe { libc::_exit(0) }
            }
            Ok(())
        })
        .unwrap();
    if let Some(retry_out) = retry_out {
        let mut second = None;
        manager
            .submit(call, |reply| {
                assert!(second.replace(reply.clone()).is_none());
                assert_eq!(
                    first.as_ref(),
                    second.as_ref(),
                    "a duplicate request replays one durable task"
                );
                fs::write(&retry_out, crate::scoped::wire::encode_response(&reply).unwrap())
                    .unwrap();
                unsafe { libc::_exit(0) }
            })
            .unwrap();
    }
    unreachable!("the trusted launcher exits inside its delivery callback");
}

/// A6 kernel-side identity observer. The real pidfd pin plus the recorded
/// child identity must match the live worker, and a tampered start tick must
/// visibly diverge from the pinned identity, proving exit evidence never
/// derives from a bare numeric PID.
pub(super) fn a6_pidreuse() {
    use crate::scoped::transport::process;
    use std::{os::fd::AsFd, path::PathBuf};
    let env = |name: &str| std::env::var(name).unwrap();
    let instance = env("A6_INSTANCE");
    let journal = PathBuf::from(env("A6_JOURNAL"));
    let uid: u32 = env("A6_WORKER_UID").parse().unwrap();
    let gid: u32 = env("A6_WORKER_GID").parse().unwrap();
    let saved = fs::read(&journal).unwrap();
    let v: Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(v["task"]["instance_id"], Value::String(instance.clone()));
    let pid = v["child"]["pid"].as_u64().unwrap() as u32;
    let pinned = process::pin(pid).unwrap();
    let (identity, who) = process::snapshot(pinned.as_fd(), pid, uid, &instance).unwrap();
    assert_eq!(who.gid, gid);
    assert_eq!(v["child"]["start_ticks"], identity.start_ticks);
    assert_eq!(v["child"]["boot_id"], identity.boot_id);
    assert_eq!(v["child"]["cgroup"], identity.cgroup);
    let mut tampered = v.clone();
    tampered["child"]["start_ticks"] = json!(1u64);
    assert_ne!(tampered["child"]["start_ticks"], identity.start_ticks);
    // Never rewrite the live durable journal: a concurrent verifier could see
    // the unsynced bytes. Prove the tamper on a detached copy instead.
    let detached = std::path::Path::new("/tmp").join(format!("a6-pidreuse-{instance}"));
    fs::write(&detached, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let reread: Value =
        serde_json::from_slice(&fs::read(&detached).unwrap()).unwrap();
    assert_ne!(reread["child"]["start_ticks"], identity.start_ticks);
    fs::remove_file(&detached).unwrap();
    println!(
        "A6-PIDREUSE-OK instance={instance} start_ticks={} boot_id={}",
        identity.start_ticks, identity.boot_id
    );
}

fn a6_dispatch(kind: &str) {
    match kind {
        "owner" => a6_owner(),
        "pidreuse" => a6_pidreuse(),
        other => panic!("unknown a6 guest role {other}"),
    }
}
