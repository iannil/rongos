//! Only a successful negotiated registration can create a replayable exit.
//! Live handles are not evidence. Only waitpid, definitive launch failure
//! or an explicit DEEP terminal transition may enqueue a receipt.
use abi::{Aid, ExitReceipt, GatewayLifecycle, GatewayRequest, GatewayResponse};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Duration;

#[path = "registration.rs"]
mod registration;
use registration::Registry;

#[derive(Clone)]
enum Binding {
    Legacy,
    Managed(ExitReceipt),
    Offline,
}

pub(super) struct ExitQueue {
    accounts: PathBuf,
    registry: Mutex<Registry>,
    dir: PathBuf,
    live: Mutex<HashMap<Aid, Binding>>,
    // Definitive startup rejections have no zombie to retain on failed sync.
    // Volatile until store succeeds; never reconstruct from missing processes.
    unstaged: Arc<Mutex<Vec<ExitReceipt>>>,
    wake: OnceLock<mpsc::SyncSender<()>>,
}

impl ExitQueue {
    pub fn new(runtime: &Path) -> Self {
        // The service's runtime snapshot is on tmpfs. Keep its exits alongside
        // persistent checkpoints. Isolated runtimes use their own sibling file tree.
        let dir = match runtime.to_str() {
            Some("/run/rongos/agentd-runtime.json" | "/proc/fs/agentd-runtime.json") => {
                Path::new(crate::checkpoint::CHECKPOINT_ROOT).join(".gateway-exits")
            }
            _ => {
                let base = runtime
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .canonicalize()
                    .ok();
                base.as_deref()
                    .and_then(|p| runtime.file_name().map(|f| p.join(f)))
                    .unwrap_or_else(|| runtime.to_owned())
                    .with_extension("exits")
            }
        };
        let queue = Self {
            accounts: dir.with_extension("registrations"),
            registry: Mutex::default(),
            dir,
            live: Mutex::default(),
            unstaged: Arc::default(),
            wake: OnceLock::new(),
        };
        if queue.dir.try_exists().unwrap_or(true) {
            queue.kick();
        }
        queue
    }

    pub fn recover(&self, floor: Aid, logs: Option<&Path>) -> io::Result<Aid> {
        let mut state = Registry::load(&self.accounts)?;
        state.next_aid = state.next_aid.max(floor).max(registration::log_floor(logs));
        let next = state.next_aid;
        *self.registry.lock().unwrap() = state;
        Ok(next)
    }

    // Allocation can race, so a later completion must not rewind the floor.
    pub fn reserve(&self, aid: Aid) -> io::Result<()> {
        let mut state = self.registry.lock().unwrap();
        state.next_aid = state.next_aid.max(aid.saturating_add(1));
        state.save(&self.accounts)
    }

    pub fn adopt(
        &self,
        aid: Aid,
        parent: Aid,
        declared: u64,
        labels: BTreeMap<String, String>,
        identity: String,
    ) {
        let state = self.registry.lock().unwrap();
        if let Some(saved) = state.offline.get(&aid) {
            if saved == &identity && !labels.contains_key(abi::REQUIRE_METERED_REGISTRATION) {
                self.live.lock().unwrap().insert(aid, Binding::Offline);
            }
            return;
        }
        if let Some((saved, receipt)) = state.active.get(&aid) {
            if saved == &identity {
                self.live
                    .lock()
                    .unwrap()
                    .insert(aid, Binding::Managed(receipt.clone()));
            } else {
                eprintln!("agentd: rejected changed registration aid={aid}");
            }
            return;
        }
        if state.metered {
            return;
        }
        drop(state);
        // Keep legacy idempotent adoption, but never mint a replacement for
        // a lost managed receipt on a previously enrolled installation.
        if self.reserve(aid).is_ok() {
            let _ = self.register(aid, parent, declared, labels, identity);
        }
    }

    pub fn registered(&self, aid: Aid) -> bool {
        matches!(
            self.live.lock().unwrap().get(&aid),
            Some(Binding::Managed(_) | Binding::Legacy)
        )
    }

    pub fn can_resume(&self, aid: Aid, required: bool) -> bool {
        let binding = self.live.lock().unwrap().get(&aid).cloned();
        match binding {
            Some(Binding::Managed(r)) => {
                let uid = r.gateway_uid;
                matches!(
                    exchange(&GatewayLifecycle::VerifyRegistration(r), Some(uid)),
                    Ok(GatewayResponse::Ok)
                )
            }
            Some(Binding::Offline) => !required, // still barred from all gateway consumption
            Some(Binding::Legacy) | None => {
                let state = self.registry.lock().unwrap();
                !required && !state.metered && !state.offline.contains_key(&aid)
            }
        }
    }

    pub fn register(
        &self,
        aid: Aid,
        parent: Aid,
        declared: u64,
        labels: BTreeMap<String, String>,
        identity: String,
    ) -> io::Result<()> {
        let required = labels.contains_key(abi::REQUIRE_METERED_REGISTRATION);
        // Only a missing listener may degrade. Errors after connect, malformed
        // replies and explicit refusals must not fall through to offline launch.
        let stream = match connect() {
            Ok(stream) => stream,
            Err(e)
                if !required
                    && matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) =>
            {
                let mut state = self.registry.lock().unwrap();
                state.offline.insert(aid, identity);
                state.save(&self.accounts)?;
                self.live.lock().unwrap().insert(aid, Binding::Offline);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let req = GatewayLifecycle::Register {
            aid,
            parent,
            declared,
            labels,
            exit_receipt: true,
        };
        let reply = connected_exchange(stream, &req, None);
        let mut state = self.registry.lock().unwrap();
        match reply {
            Ok(GatewayResponse::Registered(r)) if r.aid == aid => {
                state.metered = true;
                state.active.insert(aid, (identity, r.clone()));
                self.live.lock().unwrap().insert(aid, Binding::Managed(r));
                if let Err(e) = state.save(&self.accounts) {
                    drop(state);
                    // No process has started. Do not strand this new account.
                    self.launch_failed(aid);
                    return Err(e);
                }
            }
            Ok(GatewayResponse::Ok) if !state.metered && !required => {
                self.live.lock().unwrap().insert(aid, Binding::Legacy);
            }
            _ => {
                // An explicit refusal (including duplicate AID) or ambiguous
                // acknowledgement is never permission to consume an old balance.
                // A transport error alone must not permanently turn an old
                // deployment into a managed one.
                if !state.metered
                    && matches!(
                        reply,
                        Ok(GatewayResponse::Err { .. } | GatewayResponse::Registered(_))
                    )
                {
                    state.metered = true;
                    state.save(&self.accounts)?;
                }
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        Ok(())
    }

    fn retire(&self, aid: Aid) {
        let mut state = self.registry.lock().unwrap();
        if state.active.remove(&aid).is_some() || state.offline.remove(&aid).is_some() {
            if let Err(e) = state.save(&self.accounts) {
                eprintln!("agentd: stale registration aid={aid}: {e}");
            }
        }
    }

    pub fn forget(&self, aid: Aid) {
        self.live.lock().unwrap().remove(&aid);
        self.retire(aid);
    }

    pub fn exited(&self, aid: Aid) -> io::Result<()> {
        self.terminal(aid, GatewayRequest::AgentExited { aid })
    }

    fn terminal(&self, aid: Aid, legacy: GatewayRequest) -> io::Result<()> {
        // Wait/expiry have already claimed the terminal transition. Do not
        // hold the publication lock over file sync or a slow legacy reply.
        let binding = self.live.lock().unwrap().get(&aid).cloned();
        match binding {
            Some(Binding::Managed(receipt)) => {
                store(&self.dir, &receipt)?;
                self.kick();
            }
            Some(Binding::Legacy) => super::gw_notify(legacy),
            Some(Binding::Offline) => (), // no account was opened, never close a namesake
            None => return Ok(()),
        }
        self.live.lock().unwrap().remove(&aid);
        self.retire(aid);
        Ok(())
    }

    pub fn launch_failed(&self, aid: Aid) {
        self.confirmed(aid, GatewayRequest::AgentExited { aid });
    }

    pub fn deep_killed(&self, aid: Aid) {
        self.confirmed(aid, GatewayRequest::Unregister { aid });
    }

    fn confirmed(&self, aid: Aid, legacy: GatewayRequest) {
        if let Err(e) = self.terminal(aid, legacy) {
            eprintln!("agentd: confirmed terminal aid={aid}, retrying exit sync: {e}");
            let binding = self.live.lock().unwrap().remove(&aid);
            if let Some(Binding::Managed(receipt)) = binding {
                self.unstaged.lock().unwrap().push(receipt);
                self.kick();
            }
        }
    }

    fn kick(&self) {
        let tx = self.wake.get_or_init(|| {
            let dir = self.dir.clone();
            let unstaged = self.unstaged.clone();
            let (tx, rx) = mpsc::sync_channel(1);
            std::thread::spawn(move || {
                while rx.recv().is_ok() {
                    let mut delay = Duration::from_millis(200);
                    while let Err(e) = drain(&dir, &unstaged) {
                        eprintln!("agentd: gateway exit pending: {e}");
                        match rx.recv_timeout(delay) {
                            Err(mpsc::RecvTimeoutError::Disconnected) => return,
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                delay = (delay * 2).min(Duration::from_secs(30))
                            }
                            Ok(()) => delay = Duration::from_millis(200),
                        }
                    }
                }
            });
            tx
        });
        let _ = tx.try_send(());
    }
}

pub(super) fn exchange(
    msg: &impl serde::Serialize,
    expected: Option<u32>,
) -> io::Result<GatewayResponse> {
    connected_exchange(connect()?, msg, expected)
}

fn connect() -> io::Result<UnixStream> {
    let socket = abi::gateway_sock_path();
    if socket.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    UnixStream::connect(socket)
}

fn connected_exchange(
    mut s: UnixStream,
    msg: &impl serde::Serialize,
    expected: Option<u32>,
) -> io::Result<GatewayResponse> {
    let peer = crate::auth::peer_cred(&s).map(|p| p.uid);
    if expected.is_some() && peer != expected {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let deadline = Some(Duration::from_secs(2));
    s.set_write_timeout(deadline)?;
    s.set_read_timeout(deadline)?;
    abi::write_msg(&mut s, msg)?;
    let response = abi::read_msg(&mut s)?;
    if let GatewayResponse::Registered(r) = &response {
        if peer != Some(r.gateway_uid)
            || r.instance == 0
            || r.epoch == 0
            || r.generation == 0
            || r.period.trim().is_empty()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(response)
}

fn private_dir(dir: &Path, create: bool) -> io::Result<()> {
    let uid = crate::auth::self_uid();
    let parent = dir.parent().ok_or(io::ErrorKind::InvalidInput)?;
    if !dir.is_absolute() || parent.canonicalize()?.as_os_str() != parent.as_os_str() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    for p in parent.ancestors() {
        let m = fs::symlink_metadata(p)?;
        if !m.is_dir()
            || (m.uid() != 0 && m.uid() != uid)
            || (m.mode() & 0o022 != 0 && !(m.uid() == 0 && m.mode() & 0o1000 != 0))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    if create && !dir.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        File::open(parent)?.sync_all()?;
    }
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn store(dir: &Path, receipt: &ExitReceipt) -> io::Result<()> {
    private_dir(dir, true)?;
    let bytes = serde_json::to_vec(receipt)?;
    let path = dir
        .join(abi::sha256::sha256_hex(&bytes))
        .with_extension("json");
    write_private(&path, &bytes)
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let tmp = path.with_extension("tmp");
    let mut file = File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(tmp, path)?;
    File::open(dir)?.sync_all()
}

fn read_private(path: &Path) -> io::Result<Vec<u8>> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != crate::auth::self_uid()
        || m.mode() & 0o077 != 0
        || m.len() > abi::MAX_FRAME_BYTES as u64
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut bytes = Vec::new();
    file.take(abi::MAX_FRAME_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn send(path: &Path) -> io::Result<()> {
    let bytes = read_private(path)?;
    if path.file_stem().and_then(|s| s.to_str()) != Some(&abi::sha256::sha256_hex(&bytes)) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let receipt: ExitReceipt = serde_json::from_slice(&bytes)?;
    let uid = receipt.gateway_uid;
    match exchange(&GatewayLifecycle::AgentExitedBound(receipt), Some(uid))? {
        GatewayResponse::Ok => fs::remove_file(path),
        _ => Err(io::Error::other("exit not acknowledged")),
    }
}

fn drain(dir: &Path, unstaged: &Mutex<Vec<ExitReceipt>>) -> io::Result<()> {
    let mut result = Ok(());
    // One bad write must not starve already durable exits. No table or live
    // registration locks are held across retries or gateway communication.
    let batch = std::mem::take(&mut *unstaged.lock().unwrap());
    for receipt in batch {
        if let Err(e) = store(dir, &receipt) {
            unstaged.lock().unwrap().push(receipt);
            result = Err(e);
        }
    }
    private_dir(dir, false)?;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|s| s == "json") {
            if let Err(e) = send(&path) {
                result = Err(e);
            }
        }
    }
    File::open(dir)?.sync_all()?;
    result
}
