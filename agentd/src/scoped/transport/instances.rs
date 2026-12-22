use super::deadline;
use crate::scoped::{
    identity::{Grant, GrantRecord, Policy},
    transport::{capture_process, send_packet, try_recv_packet, Listener},
    wire::Limits,
};
use std::{
    fs::{self, File, Permissions},
    io::{ErrorKind, Read, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
};

const UID: u32 = 43101;
const GID: u32 = 43102;

fn require_container() {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(std::path::Path::new("/.dockerenv").exists());
    assert_eq!(unsafe { libc::geteuid() }, 0);
}

// A pipe handshake keeps the process alive across publication, connect and
// verification. The client sends before accept, exercising inherited PASSCRED.
struct Service(Child);
impl Service {
    fn start(gid: u32) -> Self {
        let child = Command::new("python3")
            .args([
                "-I",
                "-c",
                r#"
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(5)
print('R', end='', flush=True)
for path in sys.stdin:
    try:
        s.connect(path.strip())
    except PermissionError:
        print('D', end='', flush=True)
        break
    s.send(b'query')
    print('C', end='', flush=True)
    try:
        reply = s.recv(65536)
    except ConnectionResetError:
        reply = b''
    if reply:
        assert reply == b'x' * 65536
    print('A' if reply else 'X', end='', flush=True)
    break
"#,
            ])
            .uid(UID)
            .gid(gid)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut service = Service(child);
        service.expect(b'R');
        service
    }
    fn expect(&mut self, byte: u8) {
        let mut data = [0];
        self.0
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut data)
            .unwrap();
        assert_eq!(data, [byte]);
    }
    fn connect(&mut self, dir: &Dir, byte: u8) {
        writeln!(self.0.stdin.as_mut().unwrap(), "{}", dir.path().display()).unwrap();
        self.expect(byte);
    }
    fn record(&self) -> GrantRecord {
        GrantRecord {
            principal: "service".into(),
            uid: UID,
            epoch: 1,
            expires_ms: 9999,
            scope: "local".into(),
            actions: vec!["list".into()],
            template_ids: vec![],
            service_instance: capture_process(self.0.id(), UID, "launcher-1").unwrap(),
            limits: Limits {
                cpu_ms: 50,
                mem_bytes: 67108864,
                pids_max: 1,
                wall_ms: 1000,
            },
        }
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn grant(r: &GrantRecord) -> Grant {
    Policy::new(0, 1000, &[], &[])
        .unwrap()
        .validate_current(std::slice::from_ref(r), Some(10))
        .unwrap()
        .remove(0)
}
struct Dir(PathBuf, File);
impl Dir {
    fn new(name: &str) -> Self {
        let path = PathBuf::from(format!("/opt/transport-{}-{name}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o711)).unwrap();
        let dir = File::open(&path).unwrap();
        Self(path, dir)
    }
    fn path(&self) -> PathBuf {
        self.0.join("service.sock")
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
#[ignore = "requires opted-in disposable Linux container root"]
fn capture_requires_real_unprivileged_instance() {
    require_container();
    let s = Service::start(GID);
    let id = s.record().service_instance;
    assert_eq!(id.pid, s.0.id());
    assert_eq!(
        id.boot_id,
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim()
    );
    assert_eq!(id.unit_instance, "launcher-1");
    assert_eq!(
        format!("0::/{}\n", &id.cgroup[1..]),
        fs::read_to_string(format!("/proc/{}/cgroup", id.pid)).unwrap()
    );
    assert_ne!(id.cgroup, "/");
    let stat = fs::read_to_string(format!("/proc/{}/stat", id.pid)).unwrap();
    assert_eq!(
        id.start_ticks,
        stat.split_whitespace()
            .nth(21)
            .unwrap()
            .parse::<u64>()
            .unwrap()
    );
    assert!(capture_process(id.pid, UID + 1, "launcher-1").is_err());
    assert!(capture_process(id.pid, UID, "").is_err());
    assert!(capture_process(std::process::id(), 0, "root").is_err());
    drop(s);
    assert!(capture_process(id.pid, UID, "launcher-1").is_err());
}

fn flags(fd: &impl AsFd) {
    let raw = fd.as_fd().as_raw_fd();
    unsafe {
        assert_eq!(libc::fcntl(raw, libc::F_GETFD), libc::FD_CLOEXEC);
        assert_ne!(libc::fcntl(raw, libc::F_GETFL) & libc::O_NONBLOCK, 0);
    }
}

#[test]
#[ignore = "requires opted-in disposable Linux container root"]
fn current_process_only_and_recheck_at_delivery() {
    require_container();
    let dir = Dir::new("live");
    let mut s = Service::start(GID);
    let r = s.record();
    for field in ["boot", "start", "group"] {
        let mut other = r.clone();
        match field {
            "boot" => other.service_instance.boot_id = "other".into(),
            "start" => other.service_instance.start_ticks += 1,
            _ => other.service_instance.cgroup = "/other".into(),
        }
        assert!(Listener::bind(&dir.1, &grant(&other)).is_err());
        assert!(!dir.path().exists());
    }
    let g = grant(&r);
    let listener = Listener::bind(&dir.1, &g).unwrap();
    flags(&listener);
    let meta = fs::symlink_metadata(dir.path()).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(
        (meta.uid(), meta.gid(), meta.mode() & 0o7777),
        (0, GID, 0o020)
    );
    assert_eq!(
        listener.accept().err().unwrap().kind(),
        ErrorKind::WouldBlock
    );
    Service::start(GID + 1).connect(&dir, b'D');
    let mut impostor = Service::start(GID);
    impostor.connect(&dir, b'C');
    assert_eq!(
        listener.accept().err().unwrap().kind(),
        ErrorKind::PermissionDenied
    );
    impostor.expect(b'X');
    assert!(impostor.0.wait().unwrap().success());
    s.connect(&dir, b'C');
    let conn = listener.accept().unwrap();
    flags(&conn);
    let (query, peer) = try_recv_packet(conn.as_fd(), deadline()).unwrap();
    assert_eq!(query, b"query");
    assert_eq!(peer, conn.cred());
    assert_eq!((peer.pid, peer.uid, peer.gid), (s.0.id(), UID, GID));
    assert_eq!(conn.identity(), &r.service_instance);
    conn.verify(&g).unwrap();
    let mut other = r.clone();
    other.epoch += 1;
    assert!(conn.verify(&grant(&other)).is_err());
    other = r.clone();
    other.service_instance.unit_instance = "different".into();
    assert!(conn.verify(&grant(&other)).is_err());
    conn.verify(&grant(&r)).unwrap();
    send_packet(conn.as_fd(), &vec![b'x'; 65536], deadline()).unwrap();
    s.expect(b'A');
    assert!(s.0.wait().unwrap().success());
    assert!(conn.verify(&g).is_err());
    drop(listener);
    assert!(!dir.path().exists());
}

#[test]
#[ignore = "requires opted-in disposable Linux container root"]
fn occupied_replaced_and_modified_paths_are_preserved() {
    require_container();
    let s = Service::start(GID);
    let g = grant(&s.record());
    let dir = Dir::new("paths");
    let path = dir.path();
    fs::write(&path, b"existing").unwrap();
    assert!(Listener::bind(&dir.1, &g).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"existing");
    fs::remove_file(&path).unwrap();
    fs::set_permissions(&dir.0, Permissions::from_mode(0o777)).unwrap();
    assert!(Listener::bind(&dir.1, &g).is_err());
    fs::set_permissions(&dir.0, Permissions::from_mode(0o711)).unwrap();
    let first = Listener::bind(&dir.1, &g).unwrap();
    assert!(Listener::bind(&dir.1, &g).is_err());
    fs::rename(&path, dir.0.join("old")).unwrap();
    let replacement = Listener::bind(&dir.1, &g).unwrap();
    drop(first);
    assert!(path.exists());
    fs::set_permissions(&path, Permissions::from_mode(0o200)).unwrap();
    drop(replacement);
    assert!(path.exists());
    assert!(Listener::bind(&dir.1, &g).is_err());
}
