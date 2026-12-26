use super::*;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u16,
    request_id: [u8; 16],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    version: u16,
    request_id: [u8; 16],
    scope: String,
    generation: u64,
    period: String,
    sample: Sample,
}

pub(super) fn peer_uid(s: &UnixStream) -> Result<u32> {
    #[cfg(target_os = "linux")]
    {
        crate::cred::peer_cred(s)
            .map(|(_, uid)| uid)
            .ok_or(Error::Invalid)
    }
    #[cfg(target_os = "macos")]
    {
        let (mut uid, mut gid) = (0, 0);
        require(unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } == 0)?;
        Ok(uid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = s;
        Err(Error::Invalid)
    }
}

// Fail fast on full listen queues; never start a blocking connect before the deadline.
fn connect(path: &Path) -> io::Result<UnixStream> {
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let bytes = path.as_os_str().as_bytes();
    if bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    addr.sun_family = libc::AF_UNIX as _;
    for (dst, &byte) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = byte as _;
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the newly allocated fd is transferred exactly once. addr is a
    // zero-initialized Unix address with a validated, NUL-terminated pathname.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    stream.set_nonblocking(true)?;
    if unsafe {
        libc::connect(
            fd,
            std::ptr::addr_of!(addr).cast(),
            std::mem::size_of_val(&addr) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    Ok(stream)
}

struct Frame(UnixStream, Instant, u32);
impl Frame {
    fn remaining(&self) -> io::Result<Duration> {
        self.1
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
    // Darwin can reject setsockopt(SO_RCVTIMEO) once the peer has closed,
    // even with unread data still queued. Poll a nonblocking fd instead.
    fn wait(&self, events: libc::c_short) -> io::Result<()> {
        let mut p = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events,
            revents: 0,
        };
        let timeout = self.remaining()?.as_millis().clamp(1, i32::MAX as u128) as i32;
        match unsafe { libc::poll(&mut p, 1, timeout) } {
            -1 => Err(io::Error::last_os_error()),
            0 => Err(io::ErrorKind::TimedOut.into()),
            _ => self.remaining().map(|_| ()),
        }
    }
    fn send(&mut self, value: &impl Serialize) -> Result<()> {
        let body = serde_json::to_vec(value)?;
        require(body.len() <= self.2 as usize)?;
        self.write_all(&(body.len() as u32).to_le_bytes())?;
        self.write_all(&body)?;
        self.0.shutdown(std::net::Shutdown::Write)?;
        self.remaining()?;
        Ok(())
    }
    fn receive<T: serde::de::DeserializeOwned>(&mut self) -> Result<T> {
        let mut header = [0; 4];
        self.read_exact(&mut header)?;
        let n = u32::from_le_bytes(header);
        require(n != 0 && n <= self.2)?;
        let mut raw = vec![0; n as usize];
        self.read_exact(&mut raw)?;
        require(
            self.read(&mut [0])? == 0
                && raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{'),
        )?;
        // Derived structs also accept positional arrays and absent Option
        // fields. Reject both before decoding the original (duplicate-aware) bytes.
        let shape: serde_json::Value = serde_json::from_slice(&raw)?;
        if let Some(sample) = shape.get("sample") {
            let proofs = sample
                .get("accounts")
                .and_then(|v| v.as_object())
                .ok_or(Error::Invalid)?;
            require(proofs.values().all(|p| p.get("settled_seq").is_some()))?;
        }
        let value = serde_json::from_slice(&raw)?;
        self.remaining()?;
        Ok(value)
    }
}
impl Read for Frame {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.wait(libc::POLLIN)?;
        self.0.read(buf)
    }
}
impl Write for Frame {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.wait(libc::POLLOUT)?;
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn endpoint(c: &ClientConfig) -> Result<(u64, u64)> {
    protected(&c.socket, c.gateway_uid)?;
    let meta = fs::symlink_metadata(&c.socket)?;
    require(
        meta.file_type().is_socket() && meta.uid() == c.gateway_uid && meta.mode() & 0o007 == 0,
    )?;
    Ok((meta.dev(), meta.ino()))
}

pub(super) fn exchange(c: &ClientConfig, deadline: Instant) -> Result<Sample> {
    let identity = endpoint(c)?;
    let mut frame = Frame(connect(&c.socket)?, deadline, c.max_frame);
    require(peer_uid(&frame.0)? == c.gateway_uid && endpoint(c)? == identity)?;
    let mut request_id = [0; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut request_id)?;
    frame.send(&Request {
        version: 1,
        request_id,
    })?;
    let r: Response = frame.receive()?;
    require(
        r.version == 1
            && r.request_id == request_id
            && r.scope == c.scope
            && r.generation == c.generation
            && r.period == c.period
            && endpoint(c)? == identity,
    )?;
    Ok(r.sample)
}

// A backwards step, or wall/monotonic divergence of a full TTL, stops
// publication for this writer session. A new request cannot reset the clock.
struct Clock {
    origin: Instant,
    initial: u64,
    previous: Option<u64>,
}
impl Clock {
    fn new(ms: u64, origin: Instant) -> Self {
        Self {
            origin,
            initial: ms,
            previous: Some(ms),
        }
    }
    fn observe(&mut self, ms: u64, at: Instant, ttl: u64) -> Result<()> {
        let previous = self.previous.take().ok_or(Error::Stale)?;
        let elapsed = at
            .checked_duration_since(self.origin)
            .ok_or(Error::Stale)?
            .as_millis();
        if ms < previous || elapsed.abs_diff(u128::from(ms - self.initial)) >= u128::from(ttl) {
            return Err(Error::Stale);
        }
        self.previous = Some(ms);
        Ok(())
    }
}

pub(super) struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    config: ClientConfig,
    identity: (u64, u64),
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if endpoint(&self.config).ok() == Some(self.identity) {
            let _ = fs::remove_file(&self.config.socket);
        }
    }
}
impl Server {
    pub(super) fn start(ledger: Arc<Mutex<Ledger>>, authority: Authority) -> Result<Self> {
        let grant = authority.current()?;
        let config = grant.client.clone();
        protected(&config.socket, config.gateway_uid)?;
        let path = &config.socket;
        if path.try_exists()? {
            endpoint(&config)?;
            // Only a proven stale socket may be removed, never a full queue.
            require(
                matches!(connect(path), Err(e) if e.kind() == io::ErrorKind::ConnectionRefused),
            )?;
            fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if config.reader_uid == config.gateway_uid {
                0o600
            } else {
                0o660
            }),
        )?;
        let identity = endpoint(&config)?;
        let mut clock = Clock::new(now()?, Instant::now());
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        // Deliberately one reader at a time, with a separate bounded accept queue;
        // no reader can consume gateway inference permits or hold its lock on I/O.
        listener.set_nonblocking(true)?;
        let thread = std::thread::Builder::new()
            .name("usage".into())
            .spawn(move || {
                let mut poll = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                while !stopping.load(Ordering::Acquire) {
                    if unsafe { libc::poll(&mut poll, 1, 25) } <= 0 {
                        continue;
                    }
                    let Ok((s, _)) = listener.accept() else {
                        continue;
                    };
                    let _ = serve(s, &ledger, &authority, &grant, identity, &mut clock);
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
            config,
            identity,
        })
    }
}

fn serve(
    s: UnixStream,
    ledger: &Mutex<Ledger>,
    authority: &Authority,
    initial: &ServerConfig,
    identity: (u64, u64),
    clock: &mut Clock,
) -> Result<()> {
    let c = &initial.client;
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(c.timeout_ms))
        .ok_or(Error::Invalid)?;
    s.set_nonblocking(true)?;
    require(peer_uid(&s)? == c.reader_uid)?;
    let mut frame = Frame(s, deadline, c.max_frame);
    let req: Request = frame.receive()?;
    require(req.version == 1)?;
    let grant = authority.current()?;
    require(&grant.client == c && grant.registrar_uid == initial.registrar_uid)?;
    let (sample, sampled_ms) = {
        let ledger = ledger.try_lock().map_err(|_| Error::Unavailable)?;
        meter::project(&ledger, &grant)?
    };
    clock.observe(sampled_ms, Instant::now(), c.ttl_ms)?;
    require(endpoint(c)? == identity && authority.current()? == grant)?;
    frame.send(&Response {
        version: 1,
        request_id: req.request_id,
        scope: c.scope.clone(),
        generation: c.generation,
        period: c.period.clone(),
        sample,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn heartbeat_refuses_rollback_or_frozen_clock_until_reconciliation() {
        let start = Instant::now();
        let mut clock = Clock::new(1000, start);
        assert!(clock.observe(1000, start, 100).is_ok());
        assert!(clock
            .observe(1010, start + Duration::from_millis(10), 100)
            .is_ok());
        assert!(clock
            .observe(1009, start + Duration::from_millis(12), 100)
            .is_err());
        assert!(clock
            .observe(1013, start + Duration::from_millis(13), 100)
            .is_err());
        let mut clock = Clock::new(1000, start);
        assert!(clock
            .observe(1000, start + Duration::from_millis(200), 100)
            .is_err());
    }
}
