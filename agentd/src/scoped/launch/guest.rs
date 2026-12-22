//! Run only in a disposable, diskless Linux guest. See tests/fixtures/scoped_guest.py.
use super::parent::{run, Run, Stop};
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
        wire::{Limits, Request},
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
            fs::{chown, DirBuilderExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::Command,
    sync::{mpsc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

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
    pid: u32,
    n: usize,
    stop: Stop,
    fault: Option<Phase>,
    asset: bool,
    revoke: bool,
) {
    let root = Path::new("/root").join(format!("case-{n}"));
    let mkdir = |name: &str| {
        let p = root.join(name);
        DirBuilder::new().mode(0o700).create(&p).unwrap();
        p
    };
    mkdir("");
    let cfg = Config {
        version: 1,
        socket_dir: mkdir("socket"),
        state_dir: mkdir("state"),
        template_dir: mkdir("templates"),
        max_connections: 4,
        max_per_principal: 1,
        request_timeout_ms: 15000,
        audit_max_bytes: 1048576,
    };
    let pin = mkdir("authority");
    let work = mkdir("work");
    chown(mkdir("work/ws"), Some(2001), Some(2002)).unwrap();
    let dir = mkdir("journal");
    let stage = File::open(mkdir("stage")).unwrap();
    let log = File::options()
        .append(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("log"))
        .unwrap();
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
        principal: "service".into(),
        scope: "area".into(),
        epoch: 1,
        template_id: "probe".into(),
        workspace_id: "ws".into(),
        worker_uid: 2001,
        worker_gid: 2002,
        manifest_sha256: sha256_hex(&raw),
    };
    let peer = capture_process(pid, 1001, "test-unit").unwrap();
    assert_eq!(peer.cgroup, "/test-service");
    let cred = PeerCred {
        pid,
        uid: 1001,
        gid: 1002,
    };
    let grant = GrantRecord {
        principal: "service".into(),
        scope: "area".into(),
        epoch: 1,
        uid: cred.uid,
        expires_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 60000,
        service_instance: peer.clone(),
        actions: vec!["spawn".into()],
        template_ids: vec!["probe".into()],
        limits,
    };
    let probe = Authority::provision_probe(&cfg, &pin, &[], grant, approval.clone(), &raw).unwrap();
    let request = Request::Spawn {
        version: 1,
        request_id: format!("r{n}"),
        template_id: "probe".into(),
        workspace_id: "ws".into(),
        run_ms: 120,
        limits: None,
    };
    let deadline =
        Instant::now() + Duration::from_millis(if stop == Stop::Expire { 1500 } else { 15000 });
    let ctx = probe.context(&peer, cred).unwrap();
    let files = files::prepare(&cfg, &pin, &work, &ctx, &approval, &request).unwrap();
    let (_entry, mut watch) = observe_entry(&files);
    let marker = format!("{:032x}", n + 1);
    let pre =
        resources::preflight(files, (2001, 2002), &marker, &File::open(TREE).unwrap()).unwrap();
    let leaf = Path::new(TREE).join(pre.leaf_name());
    assert!(!leaf.try_exists().unwrap());
    if let Some(phase) = fault {
        fail_commit(phase, Fault::FileSync);
    }
    let manager = revoke.then(|| Authority::open(&cfg, &pin).unwrap());
    let result = run(Run {
        table,
        probe,
        peer: &peer,
        cred,
        request: &request,
        pre,
        log: &log,
        stage: &stage,
        dir: &dir,
        deadline,
        stop,
        revoke: manager.as_ref(),
    });
    eprintln!("case {n} {stop:?} {fault:?} asset={asset} revoke={revoke} {result:?}");
    let success = stop == Stop::None && fault.is_none() && !revoke;
    let executed = success || fault == Some(Phase::Started);
    assert_eq!(result.is_ok(), success);
    assert!(!leaf.try_exists().unwrap());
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
    let output = fs::read_to_string(root.join("log")).unwrap();
    if executed {
        assert_eq!(
            output,
            format!("marker={marker} uid=2001 gid=2002 groups=0 no_new_privs=1 seccomp=2\n")
        );
    } else {
        assert!(output.is_empty());
    }
    if fault == Some(Phase::Prepared) {
        assert!(!dir.join("state").try_exists().unwrap());
        println!("A42 case={n} no_prepared opens=0 no_leaf=true");
        return;
    }
    let state: Value = serde_json::from_slice(&fs::read(dir.join("state")).unwrap()).unwrap();
    let last = match (stop, fault) {
        (Stop::Join, _) | (_, Some(Phase::Bound)) => "Prepared",
        (Stop::ServiceExit, _) | (_, Some(Phase::Started)) => "Launching",
        _ if success => "Started",
        _ => "Bound",
    };
    assert_eq!(state["phase"], last);
    assert_eq!(state["task"]["instance_id"], marker);
    let phases = ["Prepared", "Bound", "Launching", "Started"];
    let audit = state["audit"].as_array().unwrap();
    assert_eq!(
        audit.len(),
        phases.iter().position(|&p| p == last).unwrap() + 1
    );
    for (a, p) in audit.iter().zip(phases) {
        assert_eq!(a["phase"], p);
    }
    if let Ok((task, status)) = result {
        assert_eq!(status, 0);
        assert_eq!(state["task"], json!(task));
    }
    let t = table.lock().unwrap();
    assert!(t.is_scoped(state["task"]["aid"].as_u64().unwrap() as u32));
    assert!(t.agents.is_empty() && t.runtime_snapshot().entries.is_empty());
    drop(t);
    println!("A42 case={n} durable={last} opens={opens} leaf_removed=true");
}

#[test]
#[ignore = "disposable A4.2 Linux guest only, requires private writable cgroup2"]
fn isolated_probe_guest() {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_GUEST").as_deref(),
        Ok("1")
    );
    assert!(fs::read_to_string("/proc/cmdline")
        .unwrap()
        .split_ascii_whitespace()
        .any(|s| s == "rongos.a42=1"));
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let service_dir = Path::new("/sys/fs/cgroup/test-service");
    fs::create_dir(service_dir).unwrap();
    let service = Command::new("/bin/busybox")
        .args(["sleep", "180"])
        .env_clear()
        .gid(1002)
        .uid(1001)
        .spawn()
        .unwrap();
    fs::write(service_dir.join("cgroup.procs"), service.id().to_string()).unwrap();
    assert_eq!(
        fs::read_link(format!("/proc/{}/exe", service.id())).unwrap(),
        Path::new("/bin/busybox")
    );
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
        // Last case ends the service after Launching and before the send.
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
            attempt(table, service.id(), i, stop, fault, asset, revoke);
        }
        drop(tx);
        reaper.join().unwrap()
    });
    // All but the Prepared failure fork. The same reaper collects the service.
    let children = cases.len() - 1;
    assert_eq!(reaped, children + 1);
    assert!(!Path::new(&format!("/proc/{}", service.id()))
        .try_exists()
        .unwrap());
    fs::remove_dir(service_dir).unwrap();
    println!("A42-PROBE-PASS cases={} reaped={reaped}", cases.len());
}
