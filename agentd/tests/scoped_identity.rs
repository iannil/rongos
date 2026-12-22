#![cfg(target_os = "linux")]

use agentd::scoped::{
    authority::Authority, config::Config, identity::GrantRecord, transport::capture_process,
    wire::Limits,
};
use std::{
    ffi::CString,
    fs::{self, DirBuilder, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[path = "scoped_identity/client.rs"]
mod client;

const WAIT: Duration = Duration::from_secs(5);
struct Root(PathBuf);
impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let end = Instant::now() + WAIT;
    while !ready() {
        assert!(Instant::now() < end, "timeout waiting for {what}");
        sleep(Duration::from_millis(10));
    }
}
fn admin<T>(mut op: impl FnMut() -> io::Result<T>) -> T {
    let end = Instant::now() + WAIT;
    loop {
        match op() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                sleep(Duration::from_millis(5))
            }
            result => return result.unwrap(),
        }
    }
}
struct Service(Process, UnixStream);
impl Service {
    fn start(path: &Path, uid: u32, gid: u32) -> Self {
        let (parent, child) = UnixStream::pair().unwrap();
        parent.set_read_timeout(Some(WAIT)).unwrap();
        parent.set_write_timeout(Some(WAIT)).unwrap();
        let process = Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .env("TEST_ENDPOINT", path)
            .env("RONGOS_TEST_SCOPED_CONTAINER", "1")
            .args(["--ignored", "--exact", "scoped_identity", "--nocapture"])
            .stdin(Stdio::from(OwnedFd::from(child)))
            .stdout(Stdio::null())
            .uid(uid)
            .gid(gid)
            .spawn()
            .unwrap();
        let mut service = Self(Process(process), parent);
        service.ack("client startup");
        service
    }
    fn ack(&mut self, op: &str) {
        let mut byte = [0];
        self.1
            .read_exact(&mut byte)
            .unwrap_or_else(|e| panic!("{op}: {e}"));
        assert_eq!(byte, [1]);
    }
    fn check(&mut self, daemon: &Process, op: &str) {
        writeln!(self.1, "{} {op}", daemon.0.id()).unwrap();
        self.ack(op);
    }
    fn saturated(&mut self, daemon: &Process) {
        // An extra idle peer must be released, not retained until the idle timeout.
        self.check(daemon, "unready");
        self.queue_paused(daemon, "queue-busy", Duration::ZERO);
        self.ack("EAGAIN and EOF");
    }
    fn queue_paused(&mut self, daemon: &Process, op: &str, delay: Duration) {
        // Stop only our unreaped agentd child. Process::drop kills and waits if
        // any assertion fails. WSTOPPED does not consume an exit status.
        let pid = daemon.0.id();
        assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGSTOP) }, 0);
        until("test agentd stopped", || unsafe {
            let mut info = std::mem::zeroed::<libc::siginfo_t>();
            let rc = libc::waitid(libc::P_PID, pid, &mut info, libc::WSTOPPED | libc::WNOHANG);
            assert_eq!(rc, 0);
            info.si_pid() == pid as i32 && info.si_status() == libc::SIGSTOP
        });
        self.check(daemon, op); // ack after peer verification and full send
        sleep(delay);
        assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGCONT) }, 0);
    }
    fn record(&self, principal: &str, uid: u32) -> GrantRecord {
        GrantRecord {
            principal: principal.into(),
            uid,
            epoch: 0,
            scope: principal.into(),
            expires_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
                + 60000,
            service_instance: capture_process(self.0 .0.id(), uid, &format!("unit-{principal}"))
                .unwrap(),
            actions: vec!["list".into(), "info".into()],
            template_ids: vec![],
            limits: Limits {
                cpu_ms: 50,
                mem_bytes: 67108864,
                pids_max: 1,
                wall_ms: 1000,
            },
        }
    }
}
fn legacy(root: &Path) {
    management_list(&root.join("private/admin"));
}
fn management_list(sock: &Path) {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    abi::write_msg(&mut stream, &abi::Request::List).unwrap();
    assert!(matches!(abi::read_msg(&mut stream).unwrap(), abi::Response::List(v) if v.is_empty()));
}
fn start(root: &Path, unavailable: bool) -> Process {
    start_with_pin(root, unavailable, &root.join("pin"))
}
fn start_with_pin(root: &Path, unavailable: bool, pin: &Path) -> Process {
    start_with_stderr(
        root,
        unavailable,
        pin,
        File::create(root.join("private/err")).unwrap().into(),
    )
}
fn start_with_stderr(root: &Path, unavailable: bool, pin: &Path, stderr: Stdio) -> Process {
    let sock = root.join("private/admin");
    let daemon = start_at(root, &sock, pin, stderr);
    if unavailable {
        wait_unavailable(root);
    }
    daemon
}
fn wait_unavailable(root: &Path) {
    until("unavailable diagnostic", || {
        fs::read_to_string(root.join("private/err"))
            .unwrap()
            .contains("agentd: scoped: listener unavailable")
    });
    assert_eq!(fs::read_dir(root.join("s")).unwrap().count(), 0);
}
fn launch(root: &Path, sock: &Path, pin: &Path, stderr: Stdio) -> Process {
    Process(
        daemon_command(root, sock)
            .env("RONGOS_SCOPED_AUTHORITY_DIR", pin)
            .stderr(stderr)
            .spawn()
            .unwrap(),
    )
}
fn daemon_command(root: &Path, sock: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentd"));
    command
        .env_clear()
        .env("RONGOS_SOCK", sock)
        .env("RONGOS_PROC_DIR", root.join("private/proc"))
        .env("RONGOS_RUNTIME_STATE", root.join("private/runtime"))
        .env("RONGOS_GATEWAY_SOCK", root.join("private/gateway"))
        .env("RONGOS_CGROUP", "off")
        .env("RONGOS_SCOPED_CONFIG", root.join("config"));
    command
}
fn start_at(root: &Path, sock: &Path, pin: &Path, stderr: Stdio) -> Process {
    let mut daemon = launch(root, sock, pin, stderr);
    until("management socket", || {
        assert!(daemon.0.try_wait().unwrap().is_none());
        UnixStream::connect(sock).is_ok()
    });
    management_list(sock);
    daemon
}

fn sized_socket(dir: &Path, bytes: usize) -> PathBuf {
    let padding = bytes - dir.as_os_str().len() - "管".len() - 2; // two separators
    let path = dir.join("x".repeat(padding)).join("管");
    assert_eq!(path.as_os_str().len(), bytes);
    path
}

fn watch_publications(dir: &Path) -> File {
    let path = CString::new(dir.as_os_str().as_bytes()).unwrap();
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    assert!(fd >= 0, "inotify_init1: {}", io::Error::last_os_error());
    // SAFETY: inotify_init1 returned a fresh descriptor owned by this File.
    let watch = unsafe { File::from_raw_fd(fd) };
    let mask = libc::IN_CREATE | libc::IN_MOVED_TO;
    let wd = unsafe { libc::inotify_add_watch(watch.as_raw_fd(), path.as_ptr(), mask) };
    assert!(wd >= 0, "inotify_add_watch: {}", io::Error::last_os_error());
    watch
}

fn has_events(mut watch: File) -> bool {
    // Only an empty queue is clean. Overflow or watch loss also fails the refusal check.
    match watch.read(&mut [0; 4096]) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
        Ok(n) if n > 0 => true,
        result => panic!("inotify read: {result:?}"),
    }
}

fn reject_management_paths(dir: &Path) {
    let pin = dir.join("pin");
    let sockets = dir.join("s");
    let control = watch_publications(&sockets);
    let marker = sockets.join("marker");
    fs::write(&marker, b"").unwrap();
    fs::remove_file(&marker).unwrap();
    assert!(has_events(control), "missed transient marker");
    eprintln!("inotify: detected transient marker after removal");

    let reject = |sock: &Path, reason: &str| {
        let occupied = sock.exists();
        let watch = watch_publications(&sockets);
        let mut child = launch(dir, sock, &pin, Stdio::piped());
        until("management path refusal", || {
            assert_eq!(
                sock.exists(),
                occupied,
                "management entry changed: {sock:?}"
            );
            child.0.try_wait().unwrap().is_some_and(|s| !s.success())
        });
        let err = io::read_to_string(child.0.stderr.take().unwrap()).unwrap();
        assert!(err.contains(reason), "{sock:?}: {err}");
        assert!(!has_events(watch), "scoped directory event for {sock:?}");
        assert_eq!(fs::read_dir(dir.join("s")).unwrap().count(), 0);
    };
    for name in ["state", "templates", "pin", "s"] {
        let protected = dir.join(name);
        let alias = dir.join(format!("link-{name}"));
        std::os::unix::fs::symlink(&protected, &alias).unwrap();
        for base in [&protected, &alias] {
            let count = fs::read_dir(&protected).unwrap().count();
            reject(&base.join("missing/nested/admin"), "AddrInUse");
            assert!(!protected.join("missing").exists(), "M-1 {base:?}");
            assert_eq!(fs::read_dir(&protected).unwrap().count(), count);
        }
        eprintln!("M-1 {name}: direct and aliased parents unchanged");
    }

    reject(&dir.join("link-state/new/../../admin"), "InvalidInput");
    assert!(!dir.join("state/new").exists());
    for bytes in [108, 136] {
        let base = dir.join(format!("long{bytes}"));
        reject(&sized_socket(&base, bytes), "InvalidInput");
        assert!(!base.exists());
    }
    // An extra slash names the same stale socket, but no longer fits sun_path.
    let stale = sized_socket(&dir.join("ok"), 107);
    let held = File::options()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(&stale)
        .unwrap();
    reject(Path::new(&format!("/{}", stale.display())), "InvalidInput");
    assert_eq!(held.metadata().unwrap().nlink(), 2);
    let old = sized_socket(&dir.join("old"), 108);
    let parent = old.parent().unwrap();
    fs::create_dir_all(parent).unwrap();
    fs::write(&old, b"keep").unwrap();
    let inode = old.metadata().unwrap().ino();
    reject(&old, "InvalidInput");
    assert_eq!(old.metadata().unwrap().ino(), inode);
    assert_eq!(fs::read(&old).unwrap(), b"keep");
    assert_eq!(fs::read_dir(parent).unwrap().count(), 1);
    for path in ["tail/admin/", "tail/admin/.", "tail/../admin"] {
        reject(&dir.join(path), "InvalidInput");
        assert!(!dir.join("tail").exists());
    }
    eprintln!("I-1 Linux 108/136 bytes, existing file and ambiguous paths refused cleanly");
}

#[test]
#[ignore = "requires the opted-in disposable Linux container and real kernel credentials"]
fn scoped_identity() {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(Path::new("/.dockerenv").exists());
    if let Some(path) = std::env::var_os("TEST_ENDPOINT") {
        assert_ne!(unsafe { libc::geteuid() }, 0);
        return client::run(Path::new(&path));
    }
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = PathBuf::from(format!("/run/sc-{}-{nonce:x}", std::process::id()));
    DirBuilder::new().mode(0o755).create(&base).unwrap();
    let root = Root(base);
    let dir = &root.0;
    for name in ["s", "private", "state", "templates", "pin"] {
        DirBuilder::new()
            .mode(if name == "s" { 0o755 } else { 0o700 })
            .create(dir.join(name))
            .unwrap();
    }
    let cfg = Config {
        version: 1,
        socket_dir: dir.join("s"),
        state_dir: dir.join("state"),
        template_dir: dir.join("templates"),
        max_connections: 3,
        max_per_principal: 2,
        request_timeout_ms: 1200,
        audit_max_bytes: 1048576,
    };
    fs::write(dir.join("config"), toml::to_string(&cfg).unwrap()).unwrap();
    // Valid configuration protects templates even without a pin or usable authority.
    let protected = dir.join("templates/probe");
    fs::create_dir(&protected).unwrap();
    fs::write(
        protected.join("manifest.toml"),
        "name='probe'\nentry='worker'\n",
    )
    .unwrap();
    fs::write(protected.join("worker"), b"").unwrap();
    let sock = dir.join("private/admin");
    for pin in [None, Some(dir.join("pin"))] {
        let mut command = daemon_command(dir, &sock);
        if let Some(pin) = pin {
            command.env("RONGOS_SCOPED_AUTHORITY_DIR", pin);
        }
        let _daemon = Process(command.stderr(Stdio::null()).spawn().unwrap());
        until("management without authority", || {
            UnixStream::connect(&sock).is_ok()
        });
        management_list(&sock);
        let mut stream = UnixStream::connect(&sock).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        abi::write_msg(
            &mut stream,
            &abi::Request::Spawn(abi::AgentSpec {
                bundle_path: protected.to_str().unwrap().into(),
                parent: 999,
                ..Default::default()
            }),
        )
        .unwrap();
        assert!(matches!(
            abi::read_msg(&mut stream).unwrap(),
            abi::Response::Err {
                code: abi::EINVAL,
                ..
            }
        ));
    }
    eprintln!("A3.2b protected template rejected without pin or authority");
    drop(start(dir, true)); // no implicit provision
    let authority = Authority::provision(&cfg, &dir.join("pin"), 43000, &[]).unwrap();
    drop(start(dir, true)); // no implicit grants
    let max_path = sized_socket(&dir.join("ok"), 107);
    // Management List can finish while the scoped thread is updating its pin.
    // Wait for that thread's empty-grants outcome before killing this daemon.
    let err = File::create(dir.join("private/err")).unwrap();
    let daemon = start_at(dir, &max_path, &dir.join("pin"), err.into());
    wait_unavailable(dir);
    drop(daemon);
    eprintln!("I-1 Linux 107 bytes: List OK");

    let refuse = |occupied: &Path, config: &Path| {
        let before = occupied.symlink_metadata().unwrap();
        let mut conflict = Process(
            Command::new(env!("CARGO_BIN_EXE_agentd"))
                .env_clear()
                .env("RONGOS_CGROUP", "off")
                .env("RONGOS_PROC_DIR", dir.join("private/proc"))
                .env("RONGOS_SOCK", occupied)
                .env("RONGOS_SCOPED_CONFIG", config)
                .env("RONGOS_SCOPED_AUTHORITY_DIR", dir.join("pin"))
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        until("management collision refusal", || {
            let m = occupied.symlink_metadata().unwrap();
            assert_eq!((m.dev(), m.ino()), (before.dev(), before.ino()));
            conflict.0.try_wait().unwrap().is_some_and(|s| !s.success())
        });
    };
    // Management startup must not unlink the preflighted config or a scoped file.
    let sentinel = dir.join("s/a.sock");
    fs::write(&sentinel, b"occupied").unwrap();
    let bad = dir.join("broken.toml");
    fs::write(&bad, b"version = [").unwrap();
    std::os::unix::fs::symlink(dir, dir.join("alias")).unwrap();
    for (config, occupied) in [
        (dir.join("config"), sentinel.clone()),
        (dir.join("config"), dir.join("config")),
        (bad.clone(), bad.clone()),
        (bad.clone(), dir.join("alias/broken.toml")),
        (bad, sentinel.clone()),
    ] {
        let original = fs::read(&occupied).unwrap();
        refuse(&occupied, &config);
        assert_eq!(fs::read(&occupied).unwrap(), original);
    }
    fs::remove_file(sentinel).unwrap();
    let pa = dir.join("s/a.sock");
    let pb = dir.join("s/b.sock");
    let mut a = Service::start(&pa, 43101, 43102);
    let mut b = Service::start(&pb, 43201, 43202);
    let record = a.record("a", 43101);
    let first = authority.issue(record.clone()).unwrap();
    let second = authority.issue(b.record("b", 43201)).unwrap();
    // Neither live grant may publish a listener on management failure.
    reject_management_paths(dir);
    // Pause a dedicated daemon before connecting. The complete List is still
    // in the kernel queue when the request budget runs out.
    let paused = start(dir, false);
    until("queue listeners", || pa.exists() && pb.exists());
    a.queue_paused(
        &paused,
        "queue-list",
        Duration::from_millis(cfg.request_timeout_ms + 100),
    );
    a.check(&paused, "expired");
    b.check(&paused, "list");
    a.check(&paused, "list");
    drop(paused);
    // SIGKILL left real seqpacket inodes. Bad TOML and directory preflight
    // failures must not turn them into management sockets.
    refuse(&pa, &dir.join("broken.toml"));
    let missing = dir.join("missing-dir.toml");
    let mut invalid = cfg.clone();
    invalid.state_dir = dir.join("missing-state");
    fs::write(&missing, toml::to_string(&invalid).unwrap()).unwrap();
    refuse(&pb, &missing);
    fs::remove_file(&pa).unwrap();
    fs::remove_file(&pb).unwrap();
    let management = dir.join("private/admin");
    let independent = start_with_pin(dir, true, Path::new("/"));
    refuse(&management, &dir.join("config"));
    legacy(dir);
    assert!(!pa.exists() && !pb.exists());
    drop(independent);
    // Same management name, different inode. Even an inactive stream is unknown.
    let saved = dir.join("private/saved");
    fs::rename(&management, &saved).unwrap();
    let unknown = std::os::unix::net::UnixListener::bind(&management).unwrap();
    refuse(&management, &dir.join("broken.toml"));
    drop(unknown);
    refuse(&management, &dir.join("config"));
    assert!(!pa.exists() && !pb.exists());
    fs::remove_file(&management).unwrap();
    fs::rename(saved, &management).unwrap();
    // Unconfigured legacy startup still rebinds without additional files.
    let plain = dir.join("plain");
    fs::create_dir(&plain).unwrap();
    let socket = plain.join("sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    let legacy_only = Process(
        Command::new(env!("CARGO_BIN_EXE_agentd"))
            .env_clear()
            .env("RONGOS_CGROUP", "off")
            .env("RONGOS_PROC_DIR", dir.join("private/proc"))
            .env("RONGOS_SOCK", &socket)
            .spawn()
            .unwrap(),
    );
    until("unconfigured rebind", || {
        UnixStream::connect(&socket).is_ok()
    });
    assert_eq!(fs::read_dir(plain).unwrap().count(), 1);
    drop(legacy_only);
    // An invalid authority path must not prevent re-binding the old admin socket.
    drop(start_with_pin(dir, true, Path::new("/")));
    let daemon = start(dir, false);
    until("both scoped listeners", || pa.exists() && pb.exists());
    let lock = File::open(dir.join("pin/writer.lock")).unwrap();
    until("exclusive manager lock", || lock.try_lock().is_ok());
    a.check(&daemon, "busy");
    legacy(dir);
    drop(lock);
    a.check(&daemon, "list");
    b.check(&daemon, "list");
    for op in ["info", "logs", "spawn", "malformed"] {
        a.check(&daemon, op);
    }
    for uid in [43101, 43301] {
        Service::start(&pa, uid, 43102).check(&daemon, "rejected");
    }
    // The budget begins at the last observed empty queue. A successful
    // round trip forces that observation after this timestamp, before hold.
    let idle = Instant::now();
    a.check(&daemon, "list");
    a.check(&daemon, "hold");
    a.check(&daemon, "hold");
    a.saturated(&daemon);
    b.check(&daemon, "list");
    b.check(&daemon, "hold");
    b.saturated(&daemon);
    assert!(idle.elapsed() < Duration::from_millis(cfg.request_timeout_ms));
    legacy(dir);
    a.check(&daemon, "expired");
    assert!(idle.elapsed() >= Duration::from_millis(cfg.request_timeout_ms));
    b.check(&daemon, "expired");
    a.check(&daemon, "list");
    let connected = Instant::now();
    a.check(&daemon, "hold");
    b.check(&daemon, "list");
    admin(|| authority.revoke("a", first));
    let renewed = admin(|| authority.issue(record.clone()));
    assert!(renewed > first);
    a.check(&daemon, "revoked");
    until("retired original listener", || !pa.exists());
    assert!(connected.elapsed() < Duration::from_millis(cfg.request_timeout_ms));
    a.check(&daemon, "gone");
    b.check(&daemon, "list");
    let bytes = fs::read(dir.join("state/state")).unwrap();
    let state: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let audit = state["audit"].as_array().unwrap();
    for (name, epoch, op, instance) in [
        ("a", first, "list", None),
        ("b", second, "list", None),
        ("a", first, "info", Some("target")),
        ("a", first, "logs", Some("target")),
        ("a", first, "spawn", None),
    ] {
        let found = audit.iter().any(|row| {
            row["principal"] == name
                && row["epoch"] == epoch
                && row["action"] == op
                && row["request_id"] == op
                && row["allowed"] == (op == "list")
                && row["instance"].as_str() == instance
        });
        assert!(found, "missing audit for {name} {op}");
    }
    assert!(audit.iter().all(|row| row["epoch"] != renewed));
    drop(b);
    until("exited service listener cleanup", || !pb.exists());
    legacy(dir);
    drop(daemon);
    // A new daemon can publish a new epoch. B's dead process cannot be adopted.
    admin(|| authority.revoke("a", renewed));
    let mut restricted = record;
    restricted.actions = vec!["info".into()];
    let epoch = authority.issue(restricted).unwrap();
    let daemon = start(dir, false);
    until("new scoped listener", || pa.exists());
    a.check(&daemon, "no-list");
    let diagnostic = fs::read_to_string(dir.join("private/err")).unwrap();
    assert_eq!(
        diagnostic
            .lines()
            .filter(|l| l.contains("scoped:"))
            .collect::<Vec<_>>(),
        ["agentd: scoped: listener unavailable"]
    );
    assert!(!pb.exists());
    drop(daemon);
    fs::remove_file(&pa).unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let daemon = start_with_stderr(dir, false, &dir.join("pin"), writer.into());
    until("partial startup with broken stderr", || pa.exists());
    a.check(&daemon, "no-list");
    admin(|| authority.revoke("a", epoch));
    until("final revocation", || !pa.exists());
    drop(daemon);
    // A expires while an authenticated connection is idle. B stays healthy.
    let mut b = Service::start(&pb, 43201, 43202);
    admin(|| authority.revoke("b", second));
    let b_epoch = authority.issue(b.record("b", 43201)).unwrap();
    let mut short = a.record("a", 43101);
    short.expires_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 700;
    let expires = UNIX_EPOCH + Duration::from_millis(short.expires_ms);
    let short_epoch = authority.issue(short).unwrap();
    let daemon = start(dir, false);
    until("short-lived grant", || pa.exists() && pb.exists());
    a.check(&daemon, "list");
    let held = Instant::now();
    a.check(&daemon, "hold");
    b.check(&daemon, "list");
    sleep(expires.duration_since(SystemTime::now()).unwrap());
    until("natural retirement", || !pa.exists());
    a.check(&daemon, "revoked");
    a.check(&daemon, "gone");
    assert!(held.elapsed() < Duration::from_millis(cfg.request_timeout_ms));
    b.check(&daemon, "list");
    admin(|| authority.revoke("b", b_epoch));
    until("B retired", || !pb.exists());
    drop(daemon);
    admin(|| authority.revoke("a", short_epoch));
    let active = a.record("a", 43101);
    admin(|| authority.issue(active.clone()));
    // Corrupt only the disposable fixture after shutdown, never a live update.
    fs::write(dir.join("pin/state"), b"invalid").unwrap();
    drop(start(dir, true));
}
