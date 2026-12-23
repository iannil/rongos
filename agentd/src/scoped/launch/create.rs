//! Offline creation for a single approved service, worker and exclusive workspace.
//! The manager consumes the provisioned capability. It cannot be reopened from disk.
use super::{
    parent::{run, Run},
    require,
};
use crate::{
    auth::PeerCred,
    scoped::{
        authority::Probe,
        config::private_directory,
        identity::ProcessIdentity,
        journal::{fingerprint, Saved},
        owned::MAX_TASKS_PER_PRINCIPAL,
        replay::Book,
        store::Writer,
        template::{self, files, resources},
        wire::{Request, Response},
    },
    table::Table,
};
use std::{
    fs::{self, DirBuilder, File},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};

/// Peer identity and credentials are supplied by the trusted launcher, not the wire.
#[derive(Clone, Copy)]
pub(super) struct Call<'a> {
    pub peer: &'a ProcessIdentity,
    pub cred: PeerCred,
    pub request: &'a Request,
    pub deadline: Instant,
    #[cfg(test)]
    pub stop: super::parent::Stop,
    #[cfg(test)]
    pub revoke: Option<&'a crate::scoped::authority::Authority>,
    #[cfg(test)]
    pub on_lookup: Option<&'a (dyn Fn() + Sync)>,
    #[cfg(test)]
    pub observe: Option<&'a (dyn Fn(&resources::Preflight) + Sync)>,
    /// The offline launcher leaves before the reap grace; the daemon's
    /// restore derives ownership from durable state and kernel evidence.
    #[cfg(test)]
    pub handoff: bool,
}

type ResultRef = Arc<Mutex<Saved>>;
pub(super) struct Manager<'a> {
    probe: Arc<Probe>,
    table: &'a Mutex<Table>,
    path: &'a Path,
    root: File,
    writer: Writer,
    registration: crate::scoped::recovery::Registration,
    work: &'a Path,
    parent: File,
    book: Mutex<Book<ResultRef>>,
}

fn private(path: &Path) -> io::Result<File> {
    private_directory(path).map_err(|_| io::ErrorKind::PermissionDenied.into())
}

fn marker() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    // No path-based fallback, including on short reads or unavailable entropy.
    let n = unsafe { libc::syscall(libc::SYS_getrandom, bytes.as_mut_ptr(), bytes.len(), 0) };
    require(n == bytes.len() as libc::c_long)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

#[cfg_attr(
    not(test),
    allow(dead_code, reason = "offline probe only until recovery is supported")
)]
impl<'a> Manager<'a> {
    /// All roots and the delegated cgroup are independent system inputs. Require a
    /// fresh private directory, already durably installed by its owner.
    pub(super) fn new(
        probe: Probe,
        table: &'a Mutex<Table>,
        path: &'a Path,
        work: &'a Path,
        parent: File,
        capacity: usize,
    ) -> io::Result<Self> {
        let (cfg, pin) = probe.roots();
        require(
            (1..=MAX_TASKS_PER_PRINCIPAL).contains(&capacity)
                && [
                    pin,
                    &cfg.socket_dir,
                    &cfg.template_dir,
                    &cfg.state_dir,
                    work,
                ]
                .iter()
                .all(|p| !path.starts_with(p) && !p.starts_with(path)),
        )?;
        let root = private(path)?;
        require(fs::read_dir(path)?.next().is_none())?;
        let writer = Writer::acquire(root.try_clone()?, 0, true)?;
        let registration = crate::scoped::recovery::Registration::enroll(cfg, pin, path)?;
        Ok(Self {
            registration,
            probe: Arc::new(probe),
            table,
            path,
            root,
            writer,
            work,
            parent,
            book: Mutex::new(Book::new(capacity)),
        })
    }

    fn check_root(&self) -> io::Result<()> {
        self.writer.lock_id()?;
        let actual = private(self.path)?.metadata()?;
        let pinned = self.root.metadata()?;
        require((actual.dev(), actual.ino()) == (pinned.dev(), pinned.ino()))
    }

    fn prepare(&self, call: Call<'_>) -> Result<resources::Preflight, u16> {
        let probe = &self.probe;
        let (cfg, pin) = probe.roots();
        let ctx = probe
            .owner_context(call.peer, call.cred, call.deadline)
            .map_err(|e| match e.kind() {
                io::ErrorKind::WouldBlock => abi::EAGAIN,
                io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied => abi::EPERM,
                _ => abi::EIO,
            })?;
        let a = probe.approval();
        let files = files::prepare(cfg, pin, self.work, &ctx, a, call.request).map_err(|e| {
            match e {
                template::Error::Denied => abi::EPERM,
                template::Error::InvalidRequest => abi::EINVAL,
                _ => abi::EIO,
            }
        })?;
        resources::preflight(
            files,
            (a.worker_uid, a.worker_gid),
            &marker().map_err(|_| abi::EIO)?,
            &self.parent,
        )
        .map_err(|_| abi::EIO)
    }

    /// Only this reservation's owner reaches the filesystem and fork. A lost
    /// reply never rolls back a published result. `send` must be nonblocking.
    pub(super) fn submit(
        &self,
        call: Call<'_>,
        send: impl FnOnce(Response) -> io::Result<()>,
    ) -> Result<(), u16> {
        let Call {
            peer,
            cred,
            request,
            deadline,
            ..
        } = call;
        let Request::Spawn { request_id, .. } = request else {
            return Err(abi::EINVAL);
        };
        let grant = self.probe.grant();
        let key = (grant.principal.clone(), grant.epoch, request_id.clone());
        let digest = fingerprint(request, self.probe.approval()).map_err(|_| abi::EINVAL)?;
        let lock = || self.book.lock().map_err(|_| abi::EIO);
        let previous = self.probe.with_spawn(peer, cred, request, deadline, || {
            #[cfg(test)]
            if let Some(hook) = call.on_lookup {
                hook();
            }
            lock()?.reserve_or_replay(&key, &digest).map(|v| v.cloned())
        })??;
        let deliver = |saved: &ResultRef| {
            // Serialize delivery with Exited. Never send a previously copied
            // success after a terminal write has failed and poisoned the result.
            let receipt = saved.lock().map_err(|_| abi::EIO)?;
            let Ok(response) = self.check_root().and_then(|_| receipt.response()) else {
                lock()?.seal();
                return Err(abi::EIO);
            };
            self.probe
                .with_spawn(peer, cred, request, deadline, || send(response))?
                .map_err(|_| abi::EIO)
        };
        if let Some(saved) = previous {
            return deliver(&saved);
        }
        let pre = match self.prepare(call) {
            Ok(pre) => pre,
            Err(code) => {
                // Neither an aid nor any per-request resource exists yet.
                lock()?.cancel(&key)?;
                return Err(code);
            }
        };
        #[cfg(test)]
        if let Some(observe) = call.observe {
            observe(&pre);
        }
        let mut delivery = None;
        let result = (|| {
            self.check_root()?;
            let base = self.path.join(&pre.profile().argv[1]);
            let dir = base.join("journal");
            let staging = base.join("stage");
            for p in [&base, &dir, &staging] {
                DirBuilder::new().mode(0o700).create(p)?;
            }
            let stage = private(&staging)?;
            let log = File::options()
                .append(true)
                .create_new(true)
                .mode(0o600)
                .open(base.join("log"))?;
            log.sync_all()?;
            private(&base)?.sync_all()?;
            self.root.sync_all()?;
            self.check_root()?;
            let input = Run {
                table: self.table,
                probe: &self.probe,
                registration: &self.registration,
                peer,
                cred,
                request,
                pre,
                log: &log,
                stage: &stage,
                dir: &dir,
                deadline,
                #[cfg(test)]
                stop: call.stop,
                #[cfg(test)]
                revoke: call.revoke,
                #[cfg(test)]
                handoff: call.handoff,
            };
            run(input, |saved| {
                self.book
                    .lock()
                    .map_err(|_| io::ErrorKind::Other)?
                    .publish(&key, Arc::clone(&saved))
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                delivery = Some(deliver(&saved));
                Ok(())
            })
        })();
        let mut book = lock()?;
        if result.is_err() || book.finish(&key).is_err() {
            // No rollback of a reservation after intent may have reached disk.
            book.seal();
            return Err(abi::EIO);
        }
        delivery.ok_or(abi::EIO)?
    }
}
