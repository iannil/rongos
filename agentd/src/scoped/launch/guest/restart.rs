//! Independent launcher, unprivileged client and restarted daemon, guest only.
use super::*;
use crate::scoped::wire::{decode_request, decode_response, encode_request, MAX_PACKET_BYTES};
use std::{
    io::{self, Write},
    os::{
        fd::OwnedFd,
        unix::net::{UnixDatagram, UnixStream},
    },
    process::Stdio,
};

mod crash;
const SOCKET: &str = "/svc/alpha.sock";
const CONF: &str = "/root/case-51/config";
const PIN: &str = "/root/case-51/authority";
const WAIT: Duration = Duration::from_secs(20);

fn command(role: &str) -> Command {
    let mut cmd = Command::new("/guest-test");
    cmd.args([
        "--ignored",
        "--nocapture",
        "--exact",
        "scoped::launch::guest::isolated_probe_guest",
    ])
    .env_clear()
    .env("RONGOS_TEST_SCOPED_GUEST", "1")
    .env("A51_TEST_ROLE", role);
    cmd
}
fn receive(control: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut prefix = [0; 4];
    control.read_exact(&mut prefix)?;
    let size = u32::from_le_bytes(prefix) as usize;
    assert!(size <= MAX_PACKET_BYTES - 4);
    let mut buf = vec![0; size + 4];
    buf[..4].copy_from_slice(&prefix);
    control.read_exact(&mut buf[4..])?;
    Ok(buf)
}
fn client() {
    assert_eq!(unsafe { libc::geteuid() }, 1001);
    // The parent passes a private control stream as stdin, never the grant store.
    let mut control = unsafe { UnixStream::from_raw_fd(0) };
    control.write_all(b"R").unwrap();
    while let Ok(packet) = receive(&mut control) {
        decode_request(&packet).unwrap();
        let socket = unsafe {
            let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0);
            let sock = UnixDatagram::from_raw_fd(fd);
            let mut addr: libc::sockaddr_un = std::mem::zeroed();
            addr.sun_family = libc::AF_UNIX as _;
            std::ptr::copy_nonoverlapping(
                SOCKET.as_ptr(),
                addr.sun_path.as_mut_ptr().cast(),
                SOCKET.len(),
            );
            assert_eq!(
                libc::connect(
                    fd,
                    std::ptr::addr_of!(addr).cast(),
                    size_of::<libc::sockaddr_un>() as _
                ),
                0,
                "connect error {:?}, endpoint {:?}",
                io::Error::last_os_error(),
                fs::metadata(SOCKET)
            );
            sock
        };
        socket.set_read_timeout(Some(WAIT)).unwrap();
        assert_eq!(socket.send(&packet).unwrap(), packet.len());
        let mut response = vec![0; MAX_PACKET_BYTES];
        let len = socket.recv(&mut response).unwrap();
        assert!(len > 0);
        control.write_all(&response[..len]).unwrap();
    }
}
fn until(mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < WAIT);
        thread::sleep(Duration::from_millis(5));
    }
}
fn admin<T>(mut op: impl FnMut() -> io::Result<T>) -> T {
    let until = Instant::now() + WAIT;
    loop {
        match op() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                thread::sleep(Duration::from_millis(5))
            }
            result => return result.unwrap(),
        }
    }
}
fn admin_list() {
    let mut stream = UnixStream::connect("/root/admin").unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    abi::write_msg(&mut stream, &abi::Request::List).unwrap();
    assert!(
        matches!(abi::read_msg(&mut stream).unwrap(),abi::Response::List(tasks) if tasks.is_empty())
    );
}
fn run(late: bool) {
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
    let mut owner = command("owner")
        .env("A51_SERVICE", peer.id().to_string())
        .spawn()
        .unwrap();
    assert!(owner.wait().unwrap().success());
    let reply: Response = decode_response(&fs::read("/root/created").unwrap()).unwrap();
    let Response::Spawned { task, .. } = reply else {
        panic!("missing creation proof")
    };
    let records = Path::new("/root/case-51/records").join(&task.instance_id);
    let state = fs::read(records.join("journal/state")).unwrap();
    let saved: Value = serde_json::from_slice(&state).unwrap();
    assert_eq!(saved["phase"], "Started");
    let task_wall = saved["wall_deadline_ms"].as_u64().unwrap();
    let original = saved["request_wall_ms"].as_u64().unwrap_or(task_wall);
    assert!(original + 4000 < task_wall, "the request deadline was lost");
    let worker = saved["child"]["pid"].as_u64().unwrap() as u32;
    assert!(crate::runtime::pid_alive(worker));
    // An unconfigured restart must exclude both the recorded aid and another
    // legacy aid pointing at the same live PID. Use the actual legacy reader.
    let legacy = Path::new("/root/agentd-runtime.json");
    let ordinary = |aid| crate::runtime::RuntimeEntry {
        aid,
        parent: 0,
        name: "collision".into(),
        state: abi::AgentState::Running,
        quota: abi::Quota::default(),
        pid: worker,
        cgroup: None,
        args: vec![],
        bundle_path: "/unused".into(),
        privileged: false,
        labels: Default::default(),
        ro_mounts: vec![],
    };
    crate::runtime::save_runtime(
        legacy,
        &crate::runtime::RuntimeSnapshot {
            next_aid: 3,
            entries: vec![ordinary(task.aid), ordinary(task.aid + 1)],
        },
    )
    .unwrap();
    let mut no_config = command("daemon").spawn().unwrap();
    until(|| UnixStream::connect("/root/admin").is_ok());
    admin_list();
    assert!(!Path::new(SOCKET).exists());
    no_config.kill().unwrap();
    no_config.wait().unwrap();
    assert!(Path::new("/root/admin").exists());
    fs::remove_file(legacy).unwrap();
    // Empty legacy state still has to advance past the durable scoped aid.
    let mut table = Table::new();
    let protected = crate::scoped::recovery::restore(&mut table, None, |_, _| false);
    assert!(protected.sweep && protected.authority.is_none());
    assert!(table.is_scoped(task.aid));
    assert!(table.alloc_aid().unwrap() > task.aid);
    assert!(table.runtime_snapshot().entries.is_empty());
    assert!(table.scoped_view().read().unwrap().rows().next().is_none());
    println!("A51 disabled=reserved legacy=empty high_water=advanced");
    let cfg: Config = toml::from_str(&fs::read_to_string(CONF).unwrap()).unwrap();
    let isolated = |conflict: bool| {
        let mut table = Table::new();
        let result =
            crate::scoped::recovery::restore(&mut table, Some((&cfg, Path::new(PIN))), |_, _| {
                conflict
            });
        assert!(result.sweep && result.authority.is_some());
        assert!(table.is_scoped(task.aid));
        assert!(table.scoped_view().read().unwrap().rows().next().is_none());
        assert!(crate::runtime::pid_alive(worker));
    };
    isolated(true);
    let mut changed = saved.clone();
    changed["child"]["start_ticks"] = json!(1);
    fs::write(
        records.join("journal/state"),
        serde_json::to_vec(&changed).unwrap(),
    )
    .unwrap();
    isolated(false);
    fs::write(records.join("journal/state"), &state).unwrap();
    println!("A51 conflicting_legacy=excluded changed_record=isolated worker=untouched");
    if late {
        // Let the original request deadline elapse while the worker is still
        // inside its longer task allowance. No process is stopped or replaced.
        let after = UNIX_EPOCH + Duration::from_millis(original + 100);
        thread::sleep(after.duration_since(SystemTime::now()).unwrap());
        assert!(crate::runtime::pid_alive(worker));
        isolated(true); // Even overdue, a conflicting instance receives no signal.
    }
    let mut daemon = command("daemon")
        .env("RONGOS_SCOPED_CONFIG", CONF)
        .env("RONGOS_SCOPED_AUTHORITY_DIR", PIN)
        .spawn()
        .unwrap();
    until(|| {
        assert!(daemon.try_wait().unwrap().is_none());
        fs::metadata(SOCKET).is_ok_and(|m| m.permissions().mode() & 0o7777 == 0o020)
    });
    admin_list();
    let mut rpc = |request: &Request| {
        control
            .write_all(&encode_request(request).unwrap())
            .unwrap();
        decode_response(&receive(&mut control).unwrap()).unwrap()
    };
    let list = Request::List {
        version: 1,
        request_id: "list".into(),
    };
    let info = Request::Info {
        version: 1,
        request_id: "info".into(),
        aid: task.aid,
        instance_id: task.instance_id.clone(),
    };
    let logs = Request::Logs {
        version: 1,
        request_id: "logs".into(),
        aid: task.aid,
        instance_id: task.instance_id.clone(),
        tail_lines: 1,
    };
    if late {
        assert!(matches!(rpc(&list),Response::List{tasks,..} if tasks.is_empty()));
        assert!(matches!(
            rpc(&info),
            Response::Error {
                code: abi::EPERM,
                ..
            }
        ));
        let cutoff = Instant::now() + Duration::from_millis(1000);
        until(|| {
            assert!(
                Instant::now() < cutoff,
                "verified overdue worker left running"
            );
            !crate::runtime::pid_alive(worker)
        });
        assert!(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
                < task_wall as u128
        );
        assert_eq!(state, fs::read(records.join("journal/state")).unwrap());
        daemon.kill().unwrap();
        daemon.wait().unwrap();
        drop(control);
        assert!(peer.wait().unwrap().success());
        println!("A51-LATE-PASS verified_overdue=terminated conflict=untouched query=denied");
        return;
    }
    let result = rpc(&list);
    assert!(
        matches!(&result,Response::List{tasks,..} if tasks.len()==1 && tasks[0].task==task && tasks[0].state==TaskState::Running),
        "{result:?}"
    );
    assert!(matches!(rpc(&info),Response::Info{task:t,state:TaskState::Running,..} if t==task));
    assert!(matches!(rpc(&logs),Response::Logs{text,..} if text.contains(&task.instance_id)));
    let wrong = Request::Info {
        version: 1,
        request_id: "bad".into(),
        aid: task.aid,
        instance_id: "wrong".into(),
    };
    let create = Request::Spawn {
        version: 1,
        request_id: "same-request".into(),
        template_id: "probe".into(),
        workspace_id: "ws".into(),
        run_ms: 100,
        limits: None,
    };
    for req in [wrong, create] {
        assert!(matches!(
            rpc(&req),
            Response::Error {
                code: abi::EPERM,
                ..
            }
        ));
    }
    assert_eq!(state, fs::read(records.join("journal/state")).unwrap());
    assert!(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            < original as u128
    );
    println!("A51 restarted=live list=1 info=running logs=matched wrong_instance=denied spawn=denied deadline=original");
    // A stopped disposable probe cannot finish its own sleep. Only signal the
    // pidfd after independently matching the persisted live process instance.
    use crate::scoped::transport::process;
    use std::os::fd::AsFd;
    let pinned = process::pin(worker).unwrap();
    let (identity, who) =
        process::snapshot(pinned.as_fd(), worker, 2001, &task.instance_id).unwrap();
    assert_eq!(who.gid, 2002);
    assert_eq!(saved["child"]["start_ticks"], identity.start_ticks);
    assert_eq!(saved["child"]["boot_id"], identity.boot_id);
    assert_eq!(saved["child"]["cgroup"], identity.cgroup);
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pinned.as_raw_fd(),
                libc::SIGSTOP,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        },
        0
    );
    until(|| {
        fs::read_to_string(format!("/proc/{worker}/status"))
            .unwrap()
            .lines()
            .any(|line| line.starts_with("State:") && line.contains("stopped"))
    });
    println!("A51 pinned_worker=stopped_before_deadline");
    fs::write("/root/case-51/templates/probe/asset", b"changed").unwrap();
    assert!(matches!(rpc(&list),Response::List{tasks,..} if tasks.is_empty()));
    assert!(matches!(
        rpc(&logs),
        Response::Error {
            code: abi::EPERM,
            ..
        }
    ));
    println!("A51 changed_asset=isolated");
    let auth = admin(|| Authority::open(&cfg, Path::new(PIN)));
    admin(|| auth.revoke("alpha", 1));
    until(|| !Path::new(SOCKET).exists());
    admin_list();
    // Retiring a service must not grant a fresh worker budget. With run_ms
    // equal to the full wall budget, exec overhead puts natural exit later.
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    assert!(crate::runtime::pid_alive(worker));
    until(|| {
        assert!(
            now() < original + 1000,
            "restored deadline was not enforced"
        );
        !crate::runtime::pid_alive(worker)
    });
    let ended = now();
    assert!(
        ended >= original && ended - original < 500,
        "exit {ended}, original {original}"
    );
    assert_eq!(state, fs::read(records.join("journal/state")).unwrap());
    println!("A51 original_deadline_ms={original} observed_exit_ms={ended} unverified_exit_not_fabricated=true");
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    drop(control);
    assert!(peer.wait().unwrap().success());
    // Damage the disposable discovery record only after all processes are gone.
    fs::write("/var/lib/rongos/agentd-recovery/state", b"bad").unwrap();
    let mut quarantined = Table::new();
    let result = crate::scoped::recovery::restore(&mut quarantined, None, |_, _| false);
    assert!(!result.sweep && result.authority.is_none());
    assert_eq!(quarantined.alloc_aid(), None);
    assert!(!quarantined.ordinary_log(99, (1, 2)));
    println!("A51 damaged_catalog=quarantined");
    println!("A51-RECOVERY-PASS revoke=retired ordinary=available");
}

pub(super) fn role(role: &str) {
    if role == "client" {
        return client();
    }
    assert_eq!(unsafe { libc::geteuid() }, 0);
    if let Some(point) = role.strip_prefix("exercise-") {
        return crash::exercise(point);
    }
    if let Some(point) = role.strip_prefix("crash-") {
        return crash::owner(point);
    }
    if let Some(kind) = role.strip_prefix("a6-") {
        return super::a6_dispatch(kind);
    }
    match role {
        "restart" => run(false),
        "late" => run(true),
        "owner" => {
            let cred = PeerCred {
                pid: std::env::var("A51_SERVICE").unwrap().parse().unwrap(),
                uid: 1001,
                gid: 1002,
            };
            attempt(
                &Mutex::new(Table::new()),
                &[cred; 2],
                51,
                Stop::None,
                None,
                true,
                false,
            );
            panic!("launcher did not deliver");
        }
        "daemon" => crate::serve(Path::new("/root/admin"), Path::new("/root/proc"), false).unwrap(),
        _ => panic!("unknown guest role"),
    }
}
