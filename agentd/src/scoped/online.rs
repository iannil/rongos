//! One Linux worker owns the socket fds and borrows the daemon’s scoped rows.
use super::{
    authority::{Authority, Query},
    config::{directories, preflight, Config},
    identity::Grant,
    owned::ScopedView,
    transport::{send_packet, try_recv_packet, Connection, Listener},
    wire::{decode_request, encode_response, Request, Response},
};
use std::{
    fs::{self, File},
    io::{self, ErrorKind, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{SocketAddr, UnixListener},
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[cfg(test)]
pub(super) mod publication;

const SWEEP: Duration = Duration::from_millis(50);

struct Service {
    grant: Grant,
    listener: Listener,
    empty_at: Instant,
    clients: Vec<Client>,
}
struct Client {
    connection: Connection,
    deadline: Instant,
}

fn unavailable() {
    let _ = writeln!(io::stderr(), "agentd: scoped: listener unavailable");
}

pub(crate) struct Pending(Config, Option<PathBuf>);

impl Pending {
    pub(crate) fn source(&self) -> Option<(&Config, &Path)> {
        self.1.as_deref().map(|pin| (&self.0, pin))
    }
    pub(crate) fn template_dir(&self) -> &Path {
        &self.0.template_dir
    }
}

/// Resolve conflicts and bind management before any scoped publication. Even
/// an unreadable config must not enable the legacy unconditional unlink.
pub(crate) fn bind_management(
    sock: &Path,
    config: Option<&Path>,
) -> io::Result<(UnixListener, File, Option<Pending>)> {
    // Clients use this exact pathname, not the shorter private fd path. Path
    // components alone would silently discard a trailing slash or dot.
    SocketAddr::from_pathname(sock)?;
    let raw = sock.as_os_str().as_encoded_bytes();
    if raw.ends_with(b"/") || raw.ends_with(b"/.") || raw.split(|&b| b == b'/').any(|p| p == b"..")
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let cfg = preflight(config.map(Path::as_os_str)).unwrap_or_else(|reason| {
        let _ = writeln!(io::stderr(), "agentd: scoped: {reason}");
        None
    });
    let pin = std::env::var_os("RONGOS_SCOPED_AUTHORITY_DIR").map(PathBuf::from);
    let name = sock
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(ErrorKind::InvalidInput)?;
    let parent = sock
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let private = format!(".agentd-{name}");
    let check = |root: &Path| -> io::Result<()> {
        let Some(cfg) = &cfg else { return Ok(()) };
        // A bogus pin path (e.g. `/`) cannot reserve the management tree.
        let collision = config.is_some_and(|p| root.join(name) == p)
            || [&cfg.socket_dir, &cfg.state_dir, &cfg.template_dir]
                .iter()
                .any(|path| root.starts_with(path) || path.starts_with(root.join(&private)))
            || pin.as_ref().is_some_and(|path| {
                (root.starts_with(path) || path.starts_with(root.join(&private)))
                    && directories(cfg, path).is_ok()
            });
        if collision {
            unavailable();
            return Err(ErrorKind::AddrInUse.into());
        }
        Ok(())
    };
    if cfg.is_some() {
        prepare_parent(parent, check)?;
    } else {
        fs::create_dir_all(parent)?;
    }
    let dir = open_dir(parent)?;
    check(&fd_path(&dir).read_link()?)?;
    let (listener, lock) = bind_owned(&dir, name, &private)?;
    // A valid template root remains reserved even if the listener cannot start.
    let pending = cfg.map(|cfg| Pending(cfg, pin));
    Ok((listener, lock, pending))
}

/// Resolve existing aliases before creating anything. Only normal, absent
/// components may follow the pinned ancestor, so none can redirect a mkdir.
fn prepare_parent(parent: &Path, check: impl Fn(&Path) -> io::Result<()>) -> io::Result<()> {
    let path = std::path::absolute(parent)?;
    let mut ancestor = path.as_path();
    while let Err(e) = ancestor.symlink_metadata() {
        if e.kind() != ErrorKind::NotFound {
            return Err(e);
        }
        ancestor = ancestor.parent().ok_or(e)?;
    }
    if ancestor == path {
        return Ok(());
    }
    let missing = path.strip_prefix(ancestor).unwrap();
    let mut dir = open_dir(&ancestor.canonicalize()?)?;
    check(&fd_path(&dir).read_link()?.join(missing))?;
    for name in missing {
        let child = fd_path(&dir).join(name);
        fs::create_dir(&child)?;
        dir = open_dir(&child)?;
    }
    Ok(())
}

fn fd_path(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn open_dir(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let m = file.metadata()?;
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

/// Keep a private hard link to the actual management socket. Its inode cannot
/// be recycled while the proof exists. Only the manager may mutate this tree,
/// and every configured daemon holds the directory flock until shutdown.
fn bind_owned(dir: &File, name: &str, private: &str) -> io::Result<(UnixListener, File)> {
    let public = fd_path(dir).join(name);
    let guard = fd_path(dir).join(private);
    if public
        .symlink_metadata()
        .is_err_and(|e| e.kind() == ErrorKind::NotFound)
    {
        match fs::DirBuilder::new().mode(0o700).create(&guard) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
            result => result?,
        }
    }
    let lock = open_dir(&guard).map_err(|_| ErrorKind::AddrInUse)?;
    if lock.metadata()?.mode() & 0o7777 != 0o700 {
        return Err(ErrorKind::AddrInUse.into());
    }
    lock.try_lock().map_err(|_| ErrorKind::AddrInUse)?;
    let proof = fd_path(&lock).join("socket");
    match (public.symlink_metadata(), proof.symlink_metadata()) {
        (Err(a), Err(b)) if a.kind() == ErrorKind::NotFound && b.kind() == ErrorKind::NotFound => {
            ()
        }
        (Ok(a), Ok(b))
            if a.file_type().is_socket()
                && a.nlink() == 2
                && a.uid() == lock.metadata()?.uid()
                && (a.dev(), a.ino()) == (b.dev(), b.ino()) =>
        {
            fs::remove_file(&public)?;
            fs::remove_file(&proof)?;
        }
        _ => return Err(ErrorKind::AddrInUse.into()),
    }
    let listener = UnixListener::bind(&proof)?;
    fs::set_permissions(&proof, fs::Permissions::from_mode(0o666))?;
    fs::hard_link(&proof, &public)?;
    Ok((listener, lock))
}

pub(crate) fn start(Pending(cfg, _): Pending, authority: Option<Authority>, table: ScopedView) {
    let Some(authority) = authority else {
        return unavailable();
    };
    let worker = std::thread::Builder::new()
        .name("scoped".into())
        .spawn(move || match run(cfg, authority, table) {
            Ok(()) => (),
            Err(e) => {
                eprintln!("agentd: scoped: listener run failed: {e}");
                unavailable();
            }
        });
    if worker.is_err() {
        unavailable();
    }
}

fn run(cfg: Config, authority: Authority, table: ScopedView) -> io::Result<()> {
    let (mut services, expected) = authority.with_current(|dir, grants| {
        let expected = grants.len();
        let services = grants
            .into_iter()
            .filter_map(|grant| {
                let empty_at = Instant::now();
                let listener = Listener::bind(dir, &grant).ok()?;
                Some(Service {
                    grant,
                    listener,
                    empty_at,
                    clients: Vec::new(),
                })
            })
            .collect::<Vec<_>>();
        (services, expected)
    })?;
    if services.is_empty() {
        return Err(ErrorKind::NotFound.into());
    }
    if services.len() < expected {
        unavailable();
    }
    let timeout = Duration::from_millis(cfg.request_timeout_ms);
    let mut sweep = Instant::now();
    let mut poll = Vec::new();
    while !services.is_empty() {
        if Instant::now() >= sweep {
            match authority.current() {
                Ok(current) => services.retain(|s| {
                    current.iter().any(|g| **g == *s.grant) && s.listener.verify().is_ok()
                }),
                Err(e) if e.kind() == ErrorKind::WouldBlock => (),
                Err(e) => return Err(e),
            }
            sweep = Instant::now() + SWEEP;
        }
        poll.clear();
        let mut next = sweep;
        let mut total = 0;
        for s in &services {
            poll.push(readable(&s.listener));
            for client in &s.clients {
                poll.push(readable(&client.connection));
                next = next.min(client.deadline);
            }
            total += s.clients.len();
        }
        // Sample before the syscall, never after wakeup or handling another
        // service. Even a 1 ms budget needs sub-millisecond idle observations.
        let before = Instant::now();
        let left = next.saturating_duration_since(before).min(timeout / 8);
        let wait = libc::timespec {
            tv_sec: 0,
            tv_nsec: left.as_nanos() as _,
        };
        // SAFETY: each descriptor is borrowed from the live services above.
        if unsafe { libc::ppoll(poll.as_mut_ptr(), poll.len() as _, &wait, std::ptr::null()) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        // After a long deschedule, resample idle peers before dropping a
        // stale backlog. A ready queue keeps its earlier bound across polls.
        if before.elapsed() >= timeout / 2 {
            continue;
        }
        // Same order as above. Only append after consuming this service's events.
        let mut events = poll.iter();
        for s in &mut services {
            let incoming = events.next().unwrap().revents;
            s.clients.retain(|client| {
                let ready = events.next().unwrap().revents != 0;
                if Instant::now() < client.deadline
                    && (!ready || client.pending(&authority, &table, &s.grant, false))
                {
                    return true;
                }
                total -= 1;
                false
            });
            // One accept per ready principal per round. A full service gets
            // only a transient rejection slot, never another waiting client.
            if incoming == 0 {
                s.empty_at = before;
                continue;
            }
            // A connection may have waited since the last proven empty queue.
            let deadline = s.empty_at + timeout;
            if Instant::now() >= deadline {
                if let Some(empty) = s.listener.drain_expired() {
                    s.empty_at = empty;
                }
                continue;
            }
            let busy = total >= cfg.max_connections as usize
                || s.clients.len() >= cfg.max_per_principal as usize;
            let Ok(connection) = s.listener.accept() else {
                continue;
            };
            let client = Client {
                connection,
                deadline,
            };
            if busy {
                client.pending(&authority, &table, &s.grant, true);
            } else {
                s.clients.push(client);
                total += 1;
            }
        }
    }
    Ok(())
}

fn readable(fd: &impl AsFd) -> libc::pollfd {
    libc::pollfd {
        fd: fd.as_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}

impl Client {
    /// Keep only a connection still waiting for its first packet.
    fn pending(
        &self,
        authority: &Authority,
        table: &ScopedView,
        grant: &Grant,
        busy: bool,
    ) -> bool {
        let packet = match try_recv_packet(self.connection.as_fd(), self.deadline) {
            Ok((packet, cred)) if cred == self.connection.cred() => packet,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return !busy,
            _ => return false,
        };
        let Ok(request) = decode_request(&packet) else {
            return false;
        };
        let _ = self.respond(authority, table, grant, request, busy);
        false
    }

    fn respond(
        &self,
        authority: &Authority,
        table: &ScopedView,
        grant: &Grant,
        request: Request,
        busy: bool,
    ) -> io::Result<()> {
        let request_id = match &request {
            Request::List { request_id, .. }
            | Request::Info { request_id, .. }
            | Request::Logs { request_id, .. }
            | Request::Spawn { request_id, .. } => request_id.clone(),
        };
        let conn = &self.connection;
        let error = |code| {
            let bytes = encode(Response::Error {
                version: 1,
                request_id,
                code,
            })?;
            send_packet(conn.as_fd(), &bytes, self.deadline)
        };
        if busy {
            return error(abi::EAGAIN);
        }
        conn.verify(grant)?;
        match authority.is_current(grant) {
            Ok(true) => (),
            Ok(false) => return Ok(()),
            Err(e) if e.kind() == ErrorKind::WouldBlock => return error(abi::EAGAIN),
            Err(_) => return error(abi::EIO),
        }
        let q = Query {
            original: grant,
            uid: conn.cred().uid,
            peer: conn.identity(),
            request,
        };
        // Once final verification starts, never turn its failure or a failed
        // send into a second attempt or an observable log error.
        let mut final_check = false;
        let table = match table.read() {
            Ok(guard) => guard,
            Err(code) => return error(code),
        };
        let result = authority.decide_and_send(
            &table,
            q,
            self.deadline,
            |g| {
                final_check = true;
                conn.verify(g)
            },
            |bytes| send_packet(conn.as_fd(), bytes, self.deadline),
        );
        match result {
            Ok(true) => Ok(()),
            Ok(false) => error(abi::EPERM),
            Err(e) if final_check => Err(e),
            Err(e) if e.kind() == ErrorKind::WouldBlock => error(abi::EAGAIN),
            Err(_) => error(abi::EIO),
        }
    }
}

fn encode(response: Response) -> io::Result<Vec<u8>> {
    encode_response(&response).map_err(|_| ErrorKind::InvalidData.into())
}
