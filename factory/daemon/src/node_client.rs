//! Local UDS only. The cursor is stable across transport retries. Before the
//! cursor arrives, the factory resumes the node's single outstanding inspection.
use super::*;
use std::io::{BufRead, Read};
use std::time::Duration;

pub(super) fn work(node: &str, args: &[&str]) -> Result<Value, String> {
    let mut cursor = match args {
        [] | ["--loop"] => None,
        [task, attempt] => Some((
            (*task).to_owned(),
            attempt.parse::<u64>().map_err(|_| USAGE)?,
        )),
        _ => return Err(USAGE.into()),
    };
    let continuous = args == ["--loop"];
    let mut secret = String::new();
    std::io::stdin()
        .lock()
        .take(67)
        .read_line(&mut secret)
        .map_err(|_| "cannot read node credential")?;
    let token = secret.trim_end_matches(['\r', '\n']);
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid node credential".into());
    }
    // Resolve the legacy fallback once, not on every poll or transport retry.
    let endpoint = Endpoint::pin().map_err(|_| "untrusted or unavailable factory endpoint")?;
    let mut failures = 0;
    loop {
        let req = Request::NodeWork {
            node_id: node.into(),
            token: token.into(),
            cursor: cursor.clone(),
        };
        let reply = match endpoint.exchange(&req) {
            Ok(resp) => {
                failures = 0;
                resp
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err("local factory identity changed".into());
            }
            Err(_) if failures < 3 => {
                failures += 1;
                std::thread::sleep(Duration::from_millis(200 * failures));
                continue;
            }
            Err(_) => return Err(format!("local factory unavailable, last cursor {cursor:?}")),
        };
        match reply {
            Response::InspectionRunning { task_id, attempt } => {
                cursor = Some((task_id, attempt));
                std::thread::sleep(Duration::from_millis(100));
            }
            Response::InspectionIdle if continuous => std::thread::sleep(Duration::from_secs(1)),
            Response::TaskResult { .. } if continuous => {
                println!(
                    "{}",
                    serde_json::to_string(&reply).map_err(|e| e.to_string())?
                );
                cursor = None;
            }
            Response::InspectionIdle | Response::TaskResult { .. } | Response::Err { .. } => {
                return serde_json::to_value(reply).map_err(|e| e.to_string());
            }
            _ => return Err("unexpected local factory response".into()),
        }
    }
}

use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;

// The configured service UID must control the socket directory. Pin the
// listening socket inode too: two factories may intentionally run as one UID.
struct Endpoint {
    path: PathBuf,
    uid: u32,
    dev: u64,
    ino: u64,
}

impl Endpoint {
    fn pin() -> io::Result<Self> {
        let path = PathBuf::from(factory_sock_path());
        let metadata = path.symlink_metadata()?;
        let uid = metadata.uid();
        let parent = path.parent().ok_or(io::ErrorKind::PermissionDenied)?;
        let dir = if parent.as_os_str().is_empty() {
            std::env::current_dir()?
        } else {
            parent.canonicalize()?
        };
        for component in dir.ancestors() {
            let m = component.symlink_metadata()?;
            let sticky_root = component != dir && m.uid() == 0 && m.mode() & 0o1000 != 0;
            if !m.is_dir()
                || (m.uid() != 0 && m.uid() != uid)
                || (m.mode() & 0o022 != 0 && !sticky_root)
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        if !metadata.file_type().is_socket() || (uid != 0 && uid != unsafe { libc::geteuid() }) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            path,
            uid,
            dev: metadata.dev(),
            ino: metadata.ino(),
        })
    }

    fn check(&self) -> io::Result<()> {
        let metadata = self.path.symlink_metadata()?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != self.uid
            || metadata.dev() != self.dev
            || metadata.ino() != self.ino
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn exchange(&self, req: &Request) -> io::Result<Response> {
        self.check()?;
        let mut stream = UnixStream::connect(&self.path)?;
        if factoryd::cred::peer_caller(&stream).map(|p| p.uid) != Some(self.uid) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.check()?;
        let timeout = Some(Duration::from_secs(5));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        write_msg(&mut stream, req)?;
        read_msg(&mut stream)
    }
}
