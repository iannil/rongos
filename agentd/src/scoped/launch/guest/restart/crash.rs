//! Test-only crash owner and restart observer. Each case runs on a fresh guest.
use super::*;
use crate::scoped::recovery::prepare_downgrade;

const POINTS: [&str; 6] = [
    "prepared",
    "bound",
    "launching",
    "ready",
    "started",
    "reaped",
];

pub(super) fn owner(point: &str) {
    let point = POINTS.into_iter().find(|&name| name == point).unwrap();
    let cred = PeerCred {
        pid: std::env::var("A51_SERVICE").unwrap().parse().unwrap(),
        uid: 1001,
        gid: 1002,
    };
    crate::scoped::launch::parent::set_crash_point(point);
    let table = Mutex::new(Table::new());
    attempt(&table, &[cred; 2], 52, Stop::None, None, true, false);
    panic!("missed crash point");
}

fn state(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn marker_count(log: &Path) -> usize {
    fs::read_to_string(log)
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("marker="))
        .count()
}

pub(super) fn exercise(case: &str) {
    let point = match case {
        "damaged" | "replaced" => "bound",
        "orphan" => "prepared",
        _ => case,
    };
    let i = POINTS.iter().position(|&s| s == point).unwrap();
    let dir = Path::new("/sys/fs/cgroup/alpha");
    fs::create_dir(dir).unwrap();
    DirBuilder::new().mode(0o755).create("/svc").unwrap();
    let (mut control, input) = UnixStream::pair().unwrap();
    control.set_read_timeout(Some(WAIT)).unwrap();
    let mut peer = command("client")
        .uid(1001)
        .gid(1002)
        .stdin(Stdio::from(OwnedFd::from(input)))
        .spawn()
        .unwrap();
    let mut ready = [0];
    control.read_exact(&mut ready).unwrap();
    assert_eq!(&ready, b"R");
    fs::write(dir.join("cgroup.procs"), peer.id().to_string()).unwrap();
    let status = command(&format!("crash-{point}"))
        .env("A51_SERVICE", peer.id().to_string())
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(86),
        "test owner must exit at its exact boundary"
    );
    let parent = Path::new("/root/case-52");
    let records = parent.join("records");
    let instances = || {
        fs::read_dir(&records)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|e| e.is_dir())
            .collect::<Vec<_>>()
    };
    let all = instances();
    assert_eq!(all.len(), 1);
    let base = &all[0];
    let path = base.join("journal/state");
    let log = base.join("log");
    let original = state(&path);
    let before = [
        "Prepared",
        "Bound",
        "Launching",
        "Launching",
        "Started",
        "Started",
    ][i];
    assert_eq!(original["phase"], before);
    assert_eq!(original.get("wait_status").is_some(), point == "reaped");
    let id = original["task"]["instance_id"].as_str().unwrap();
    let leaf = Path::new(TREE).join(format!("task-{id}"));
    if i == 0 {
        assert!(!leaf.try_exists().unwrap());
    } else {
        assert!(leaf.is_dir());
        if i <= 2 || i == 5 {
            until(|| {
                fs::read_to_string(leaf.join("pids.current"))
                    .unwrap()
                    .trim()
                    == "0"
            });
        }
    }
    let executions = usize::from(i >= 3);
    assert_eq!(marker_count(&log), executions);
    let corrupted = case == "damaged";
    if corrupted {
        fs::write(&path, b"damaged").unwrap();
    }
    if case == "replaced" {
        // The old leaf is empty, but the same name now refers to a different object.
        let old = File::open(&leaf).unwrap();
        fs::remove_dir(&leaf).unwrap();
        fs::create_dir(&leaf).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_ne!(
            old.metadata().unwrap().ino(),
            leaf.metadata().unwrap().ino()
        );
    }
    if case == "orphan" {
        fs::create_dir(records.join("unregistered")).unwrap();
    }
    let expected = if case == "replaced" {
        "Bound"
    } else if corrupted {
        "damaged"
    } else {
        [
            "Failed",
            "Failed",
            "Launching",
            "Launching",
            "Started",
            "Exited",
        ][i]
    };
    let terminal = matches!(expected, "Failed" | "Exited");
    let clear = terminal && case != "orphan";
    let expected_instances = instances();
    let cfg_file = parent.join("config");
    let cfg: Config = toml::from_str(&fs::read_to_string(&cfg_file).unwrap()).unwrap();
    let pin = parent.join("authority");
    let mut daemon = command("daemon")
        .env("RONGOS_SCOPED_CONFIG", &cfg_file)
        .env("RONGOS_SCOPED_AUTHORITY_DIR", &pin)
        .spawn()
        .unwrap();
    until(|| {
        assert!(daemon.try_wait().unwrap().is_none());
        fs::metadata(SOCKET).is_ok_and(|m| m.permissions().mode() & 0o7777 == 0o020)
    });
    admin_list();
    let mut rpc = |req: &Request| {
        control.write_all(&encode_request(req).unwrap()).unwrap();
        decode_response(&receive(&mut control).unwrap()).unwrap()
    };
    let tasks = rpc(&Request::List {
        version: 1,
        request_id: "check".into(),
    });
    let Response::List { tasks, .. } = tasks else {
        panic!("expected a list")
    };
    assert_eq!(tasks.len(), usize::from(point == "started"));
    if let Some(row) = tasks.first() {
        assert_eq!(json!(row.task), original["task"]);
    }
    let retry = Request::Spawn {
        version: 1,
        request_id: "same-request".into(),
        template_id: "probe".into(),
        workspace_id: "ws".into(),
        run_ms: if i == 5 { 120 } else { 12000 },
        limits: None,
    };
    for _ in 0..2 {
        assert!(matches!(
            rpc(&retry),
            Response::Error {
                code: abi::EPERM,
                ..
            }
        ));
    }
    assert_eq!(instances(), expected_instances);
    assert_eq!(marker_count(&log), executions);
    if corrupted {
        assert_eq!(fs::read(&path).unwrap(), b"damaged");
    } else {
        let after = state(&path);
        assert_eq!(after["phase"], expected);
        assert_eq!(after["task"], original["task"]);
        if expected == "Exited" {
            assert_eq!(after["response"], original["response"]);
            assert_eq!(after["cleanup"]["status"], original["wait_status"]);
        } else if expected == "Failed" {
            assert_eq!(after["cleanup"]["kind"], "Unreleased");
            assert!(after["cleanup"].get("status").is_none());
        } else {
            assert_eq!(after, original);
        }
    }
    assert_eq!(leaf.try_exists().unwrap(), !terminal);
    let audit = state(Path::new("/var/lib/rongos/agentd-recovery/state"));
    let seal = &audit[0]["roots"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()["tasks"][id];
    assert_eq!(
        seal["observed"],
        if terminal {
            "Terminal"
        } else if point == "started" {
            "Started"
        } else {
            "Pending"
        }
    );
    let sentinel = Path::new("/svc/unrelated.sock");
    let other = std::os::unix::net::UnixListener::bind(sentinel).unwrap();
    let auth = admin(|| Authority::open(&cfg, &pin));
    assert_eq!(admin(|| auth.current()).len(), 1);
    if case == "prepared" || case == "bound" {
        // Stop must already prevent delivery after the *first* failed pass,
        // even if the individual authority has not yet accepted its fence.
        if case == "prepared" {
            let displaced = parent.join("offline-records");
            fs::rename(&records, &displaced).unwrap();
            assert!(prepare_downgrade().is_err());
            fs::rename(&displaced, &records).unwrap();
        } else {
            let lock = File::open(cfg.state_dir.join("writer.lock")).unwrap();
            until(|| lock.try_lock().is_ok());
            assert!(prepare_downgrade().is_err());
            drop(lock);
        }
        let denied = |result: io::Result<_>| {
            assert!(
                matches!(result,Err(e) if e.kind()==io::ErrorKind::PermissionDenied),
                "expected the persistent global gate"
            )
        };
        denied(auth.current());
        denied(admin(|| Authority::open(&cfg, &pin)).current());
        until(|| !Path::new(SOCKET).exists());
        println!("A52 first_stop_failure=closed retry_not_required=true");
    }
    assert!(prepare_downgrade().is_err());
    until(|| {
        let _ = prepare_downgrade();
        auth.stopped_high().is_ok() && !Path::new(SOCKET).exists()
    });
    assert!(sentinel.try_exists().unwrap());
    assert!(prepare_downgrade().is_err());
    drop(other);
    fs::remove_file(sentinel).unwrap();
    admin_list();
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    drop(control);
    assert!(peer.wait().unwrap().success());
    let high = auth.stopped_high().unwrap();
    assert_eq!(high, 1);
    let bytes = fs::read(&path).unwrap();
    for _ in 0..2 {
        if clear {
            let guard = prepare_downgrade().unwrap();
            assert!(prepare_downgrade().is_err(), "a second writer cannot enter");
            drop(guard);
        } else {
            assert!(prepare_downgrade().is_err());
        }
    }
    // Stopping is permanent even after a further daemon restart. Neither
    // the administrative high water nor existing records may be cleared.
    let mut table = Table::new();
    let restored = crate::scoped::recovery::restore(&mut table, Some((&cfg, &pin)), |_, _| false);
    assert!(restored.authority.is_none());
    assert!(table.is_scoped(original["task"]["aid"].as_u64().unwrap() as u32));
    assert_eq!(restored.reconciliation.active, 0);
    assert_eq!(restored.reconciliation.pending == 0, clear);
    assert!(table.scoped_view().read().unwrap().rows().next().is_none());
    let reopened = Authority::open(&cfg, &pin).unwrap();
    assert_eq!(reopened.stopped_high().unwrap(), high);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(marker_count(&log), executions);
    assert_eq!(instances(), expected_instances);
    println!("A52-PASS case={case} before={before} after={expected} executions={executions} retries=2 high={high} downgrade={} foreign_socket=preserved",if clear {"allowed"} else {"denied"});
}
