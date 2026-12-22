use std::fs::{self, File};
use std::os::unix::{fs::DirBuilderExt, net::UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Root(PathBuf);

impl Root {
    fn new(parent: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = Path::new(parent).join(format!("sc-{}-{nonce:x}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("cleanup {:?}: {e}", self.0);
        }
    }
}

struct Agent {
    child: Child,
    root: Root,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() && self.root.0.join("err").exists() {
            eprintln!("agentd stderr: {}", self.stderr());
        }
    }
}

impl Agent {
    fn start(config: Option<&Path>, arg: Option<&str>, broken_stderr: bool) -> Self {
        let root = Root::new("/tmp");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentd"));
        cmd.env_clear()
            .env("RONGOS_SOCK", root.0.join("sock"))
            .env("RONGOS_PROC_DIR", root.0.join("proc"))
            .env("RONGOS_RUNTIME_STATE", root.0.join("runtime.json"))
            .env("RONGOS_GATEWAY_SOCK", root.0.join("gw"))
            .env("RONGOS_CGROUP", "off")
            .args(arg)
            .stdout(File::create(root.0.join("out")).unwrap());
        if broken_stderr {
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader); // The very first diagnostic must encounter EPIPE, even before spawn returns.
            cmd.stderr(writer);
        } else {
            cmd.stderr(File::create(root.0.join("err")).unwrap());
        }
        if let Some(path) = config {
            cmd.env("RONGOS_SCOPED_CONFIG", path);
        }
        Self {
            child: cmd.spawn().unwrap(),
            root,
        }
    }

    fn stderr(&self) -> String {
        fs::read_to_string(self.root.0.join("err"))
            .unwrap_or_else(|e| format!("stderr read failed: {e}"))
    }

    fn check_legacy(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let sock = self.root.0.join("sock");
        let mut stream = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("agentd exited before List: {status}");
            }
            match UnixStream::connect(&sock) {
                Ok(s) => break s,
                Err(e) => assert!(Instant::now() < deadline, "socket timeout: {e}"),
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let timeout = Some(Duration::from_secs(2));
        stream.set_read_timeout(timeout).unwrap();
        stream.set_write_timeout(timeout).unwrap();
        abi::write_msg(&mut stream, &abi::Request::List).unwrap();
        assert!(matches!(
            abi::read_msg::<abi::Response>(&mut stream).unwrap(),
            abi::Response::List(_)
        ));
    }
}

fn check_startup(config: Option<&Path>, expected: Option<&str>) {
    let mut agent = Agent::start(config, None, false);
    agent.check_legacy();
    let stderr = agent.stderr();
    assert!(!stderr.contains("never-print"));
    if let Some(path) = config.filter(|p| !p.as_os_str().is_empty()) {
        assert!(!stderr.contains(path.to_str().unwrap()));
    }
    let scoped: Vec<_> = stderr
        .lines()
        .filter(|line| line.contains("scoped:"))
        .collect();
    let want: Vec<_> = expected
        .map(|reason| format!("agentd: scoped: {reason}"))
        .into_iter()
        .collect();
    assert_eq!(scoped, want, "config {config:?}");
}

#[test]
fn scoped_startup_preserves_management() {
    for flag in ["--version", "-V"] {
        let mut agent = Agent::start(Some(Path::new("")), Some(flag), false);
        let deadline = Instant::now() + Duration::from_secs(5);
        while agent.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "{flag} timeout");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(agent.child.wait().unwrap().success());
        assert_eq!(
            fs::read_to_string(agent.root.0.join("out")).unwrap(),
            concat!("rongos-agentd ", env!("CARGO_PKG_VERSION"), "\n")
        );
        assert!(agent.stderr().is_empty());
    }
    check_startup(None, None);
    let root = Root::new("/tmp");
    let missing = root.0.join("missing.toml");
    for (path, linux_error) in [
        (Path::new(""), "invalid path"),
        (Path::new("relative.toml"), "invalid path"),
        (&missing, "untrusted or unavailable path"),
    ] {
        check_startup(
            Some(path),
            Some(if cfg!(target_os = "linux") {
                linux_error
            } else {
                "unsupported platform"
            }),
        );
    }
    assert!(!missing.exists());
    #[cfg(not(target_os = "linux"))]
    {
        fs::write(&missing, "version = 1").unwrap();
        check_startup(Some(&missing), Some("unsupported platform"));
    }
    #[cfg(target_os = "linux")]
    if std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref() == Ok("1") {
        linux_paths();
    }
    Agent::start(Some(Path::new("")), None, true).check_legacy();
}

// Opt in only inside the disposable offline Docker fixture. No host accounts are needed.
#[cfg(target_os = "linux")]
fn linux_paths() {
    use std::os::unix::fs::{chown, symlink, MetadataExt, PermissionsExt};
    assert!(Path::new("/.dockerenv").exists());
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let root = Root::new("/root");
    let base = &root.0;
    let socket = base.join("socket");
    let state = base.join("state");
    let templates = base.join("templates");
    let parent = base.join("conf");
    for dir in [&socket, &state, &templates, &parent] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let file = parent.join("scoped.toml");
    let valid = format!(
        r#"version = 1
socket_dir = "{0}/socket"
state_dir = "{0}/state"
template_dir = "{0}/templates"
max_connections = 32
max_per_principal = 4
request_timeout_ms = 3000
audit_max_bytes = 10485760
"#,
        base.display()
    );
    {
        eprintln!("Linux valid configuration with empty socket directory");
        let empty_case = parent.join("empty-socket-dir.toml");
        fs::write(&empty_case, &valid).unwrap();
        assert_eq!(fs::read_dir(&socket).unwrap().count(), 0);
        let mut agent = Agent::start(Some(&empty_case), None, false);
        agent.check_legacy();
        assert_eq!(fs::read_dir(&socket).unwrap().count(), 0);
        assert!(agent.child.try_wait().unwrap().is_none());
        assert!(agent
            .stderr()
            .lines()
            .any(|line| line == "agentd: scoped: listener unavailable"));
    }
    let sentinel = socket.join("agentd.sock");
    fs::write(&sentinel, "preserve").unwrap();
    let ino = fs::metadata(&sentinel).unwrap().ino();
    let check = |path: &Path, reason: &str| {
        eprintln!("Linux fixture {path:?} expects {reason}");
        check_startup(Some(path), Some(reason));
        assert_eq!(fs::read_dir(&socket).unwrap().count(), 1);
        assert_eq!(fs::symlink_metadata(&sentinel).unwrap().ino(), ino);
        assert_eq!(fs::read(&sentinel).unwrap(), b"preserve");
        assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&templates).unwrap().count(), 0);
    };
    let reject = |path: &Path| check(path, "untrusted or unavailable path");
    reject(&file);
    assert!(!file.exists());
    fs::write(&file, &valid).unwrap();
    check(&file, "listener unavailable");
    eprintln!("Linux valid configuration with closed stderr reader");
    Agent::start(Some(&file), None, true).check_legacy();
    check(&parent.join("./scoped.toml"), "invalid path");
    symlink(&parent, base.join("alias")).unwrap();
    reject(&base.join("alias/scoped.toml"));
    symlink(&file, base.join("link")).unwrap();
    reject(&base.join("link"));
    reject(&parent);
    let fifo = base.join("fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    reject(&fifo);
    fs::hard_link(&file, base.join("hard")).unwrap();
    reject(&file);
    fs::remove_file(base.join("hard")).unwrap();
    for (path, mode) in [
        (&parent, 0o770),
        (&file, 0o602),
        (&socket, 0o777),
        (&state, 0o710),
        (&templates, 0o720),
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        reject(&file);
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, mode);
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    for path in [&file, &parent, &templates] {
        chown(path, Some(65534), None).unwrap();
        reject(&file);
        assert_eq!(fs::metadata(path).unwrap().uid(), 65534);
        chown(path, Some(0), None).unwrap();
    }
    symlink(&templates, base.join("redirect")).unwrap();
    for dir in ["missing", "redirect", "conf/scoped.toml"] {
        fs::write(&file, valid.replace("/templates", &format!("/{dir}"))).unwrap();
        reject(&file);
    }
    assert!(!base.join("missing").exists());
    for bad in [
        valid.replace("/state", "//state"),
        format!("{valid}secret = 'never-print'\n"),
    ] {
        fs::write(&file, &bad).unwrap();
        check(&file, "invalid configuration");
        assert_eq!(fs::read_to_string(&file).unwrap(), bad);
    }
    let mut bytes = valid.into_bytes();
    bytes.resize(65536, b' ');
    fs::write(&file, &bytes).unwrap();
    check(&file, "listener unavailable");
    bytes.push(b' ');
    fs::write(&file, &bytes).unwrap();
    check(&file, "configuration too large");
    eprintln!("Linux scoped path fixtures completed");
}
