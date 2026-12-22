//! Trusted Linux manager only. Provision once in two distinct, private, durable
//! roots. Protect the authority history independently. A joint rollback cannot
//! be detected here. Missing, pending or invalid state requires reconciliation.
//! Never provision on restart. All writers must use this API and local flock.
//! If media failure prevents durable fencing, the lock lasts only until exit
//! or exec. The operator must quarantine the roots and reconcile before restart.
//! The launcher owns the unit/cgroup mapping and supplies real process records.
//! The pinned Store is the sole source of these records, including on restart.
#[cfg(test)]
mod tests;

use super::{
    config::{directories, Config},
    identity::{authorize, Grant, GrantRecord, Policy, ProcessIdentity},
    owned::OwnedTable,
    query::{project, Projection},
    store::{Decision, Pin, Store, Writer},
    wire::{Request, TaskRef},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Instant,
};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid scoped authority state")
}
fn digest(value: &impl Serialize) -> io::Result<String> {
    Ok(abi::sha256::sha256_hex(&serde_json::to_vec(value)?))
}

#[derive(Clone, Copy)]
struct Clock {
    wall: u64,
    boot: u64,
}
impl Clock {
    fn read() -> io::Result<Self> {
        // Sample BOOTTIME first so time spent sampling cannot extend a grant.
        Ok(Self {
            boot: Self::millis(libc::CLOCK_BOOTTIME)?,
            wall: Self::millis(libc::CLOCK_REALTIME)?,
        })
    }
    fn millis(id: libc::clockid_t) -> io::Result<u64> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: ts is writable. Both clocks must be available.
        if unsafe { libc::clock_gettime(id, &mut ts) } != 0 {
            return Err(io::Error::last_os_error());
        }
        u64::try_from(ts.tv_sec)
            .ok()
            .and_then(|s| s.checked_mul(1000))
            .and_then(|ms| ms.checked_add(ts.tv_nsec as u64 / 1_000_000))
            .ok_or_else(invalid)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    binding: String,
    worker_uid: u32,
    reserved: Vec<u32>,
}
impl Settings {
    fn policy(&self) -> io::Result<Policy> {
        Policy::new(0, self.worker_uid, &self.reserved, &[]).map_err(|_| invalid())
    }
}

// Only the Store pin binds the grant contents. Epoch deadlines survive agentd
// restarts and cannot be reset by reconnecting or by moving wall time back.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    settings: Settings,
    pin: Pin,
    boot_floor: u64,
    deadlines: BTreeMap<u64, u64>,
}
impl History {
    fn clock(&self) -> io::Result<Clock> {
        let now = Clock::read()?;
        if now.boot < self.boot_floor {
            return Err(invalid());
        }
        Ok(now)
    }
    fn live(&self, epoch: u64, now: Clock) -> bool {
        self.deadlines
            .get(&epoch)
            .is_some_and(|end| now.boot < *end)
    }
    fn publish(&self, writer: &Writer) -> io::Result<()> {
        // A checksum detects damage to the independent record, not its rollback.
        writer.commit(&serde_json::to_vec(&(self, digest(self)?))?)?;
        writer.finish_handoff()
    }
}

pub struct Authority {
    config: Config,
    path: PathBuf,
    settings_digest: String,
}

/// The listener and authenticated connection supply all identity fields.
pub(super) struct Query<'a> {
    pub original: &'a Grant,
    pub peer: &'a ProcessIdentity,
    pub uid: u32,
    pub request: Request,
}

struct Locked {
    writer: Writer,
    state: File,
    socket: File,
    capacity: u64,
    history: History,
}

fn acquire(cfg: &Config, path: &Path, first: bool) -> io::Result<(Writer, File, File, String)> {
    let files = directories(cfg, path).map_err(|_| invalid())?;
    let mut ids = Vec::new();
    for file in &files {
        let m = file.metadata()?;
        let id = (m.dev(), m.ino());
        if ids.contains(&id) {
            return Err(invalid());
        }
        ids.push(id);
    }
    let [dir, state, socket, _] = files;
    let writer = Writer::acquire(dir, 0, first)?;
    let binding = digest(&("authority-v1", cfg, path, ids, writer.lock_id()?))?;
    Ok((writer, state, socket, binding))
}

impl Locked {
    fn read(cfg: &Config, path: &Path) -> io::Result<Self> {
        let (writer, state, socket, binding) = acquire(cfg, path, false)?;
        let bytes = writer.read()?;
        let (history, checksum): (History, String) = serde_json::from_slice(&bytes)?;
        if history.settings.binding != binding
            || digest(&history)? != checksum
            || serde_json::to_vec(&(&history, checksum))? != bytes
        {
            return Err(invalid());
        }
        Ok(Self {
            writer,
            state,
            socket,
            capacity: cfg.audit_max_bytes,
            history,
        })
    }

    fn update<T>(
        &mut self,
        op: impl FnOnce(&mut Store, &mut History, Clock) -> io::Result<T>,
    ) -> io::Result<T> {
        let h = &mut self.history;
        let now = h.clock()?;
        let mut store = Store::recover_after(
            self.state.try_clone()?,
            h.settings.policy()?,
            self.capacity,
            h.pin.clone(),
            || {
                self.writer.begin_handoff()?;
                Ok(now.wall)
            },
        )?;
        // Do not short-circuit a rejected operation. It may have advanced the pin.
        let result = op(&mut store, h, now);
        let Some(pin) = store.pin() else {
            return Err(result.err().unwrap_or_else(invalid));
        };
        h.pin = pin;
        h.boot_floor = now.boot;
        h.publish(&self.writer)?;
        result
    }
}

impl Authority {
    /// First installation only. The root daemon, worker and additional reserved
    /// UIDs cannot be service UIDs. No templates are approved at this stage.
    pub fn provision(
        cfg: &Config,
        path: &Path,
        worker_uid: u32,
        reserved: &[u32],
    ) -> io::Result<Self> {
        Policy::new(0, worker_uid, reserved, &[]).map_err(|_| invalid())?;
        let (writer, state, _, binding) = acquire(cfg, path, true)?;
        let settings = Settings {
            binding,
            worker_uid,
            reserved: reserved.to_vec(),
        };
        writer.begin_handoff()?;
        let now = Clock::read()?;
        let store = Store::initialize(
            state,
            settings.policy()?,
            cfg.audit_max_bytes,
            Some(now.wall),
        )?;
        let history = History {
            settings,
            pin: store.pin().ok_or_else(invalid)?,
            boot_floor: now.boot,
            deadlines: BTreeMap::new(),
        };
        history.publish(&writer)?;
        Ok(Self {
            config: cfg.clone(),
            path: path.into(),
            settings_digest: digest(&history.settings)?,
        })
    }

    /// Same configuration and protected directories on agentd restart. No
    /// implicit initialization, renewal, template approval or process adoption.
    pub fn open(cfg: &Config, path: &Path) -> io::Result<Self> {
        let mut locked = Locked::read(cfg, path)?;
        locked.update(|_, _, _| Ok(()))?;
        Ok(Self {
            config: cfg.clone(),
            path: path.into(),
            settings_digest: digest(&locked.history.settings)?,
        })
    }

    fn lock(&self) -> io::Result<Locked> {
        let locked = Locked::read(&self.config, &self.path)?;
        if self.settings_digest != digest(&locked.history.settings)? {
            return Err(invalid());
        }
        Ok(locked)
    }

    /// Launcher input only. Store allocates the epoch. A running listener never
    /// follows a replacement epoch. New grants need listener startup again.
    pub fn issue(&self, record: GrantRecord) -> io::Result<u64> {
        self.lock()?.update(|store, h, now| {
            let end = record
                .expires_ms
                .checked_sub(now.wall)
                .and_then(|ms| now.boot.checked_add(ms))
                .ok_or_else(invalid)?;
            let epoch = store.issue(record, Some(now.wall))?;
            h.deadlines.insert(epoch, end);
            Ok(epoch)
        })
    }

    pub fn revoke(&self, principal: &str, expected_epoch: u64) -> io::Result<()> {
        self.lock()?.update(|store, h, now| {
            store.revoke(principal, expected_epoch, Some(now.wall))?;
            h.deadlines.remove(&expected_epoch);
            Ok(())
        })
    }
}

impl Authority {
    /// Publish only in the directory whose identity was checked under this lock.
    pub(super) fn with_current<T>(
        &self,
        use_grants: impl FnOnce(&File, Vec<Grant>) -> T,
    ) -> io::Result<T> {
        let locked = self.lock()?;
        let h = &locked.history;
        let now = h.clock()?;
        let mut grants = Store::inspect(
            locked.state,
            h.settings.policy()?,
            locked.capacity,
            h.pin.clone(),
            now.wall,
        )?;
        grants.retain(|g| h.live(g.epoch, now));
        Ok(use_grants(&locked.socket, grants))
    }

    /// Listener discovery only. Do not use a returned snapshot as admission.
    pub(crate) fn current(&self) -> io::Result<Vec<Grant>> {
        self.with_current(|_, grants| grants)
    }

    pub(crate) fn is_current(&self, original: &Grant) -> io::Result<bool> {
        Ok(self.current()?.iter().any(|g| **g == **original))
    }

    /// After peer verification and is_current, project outside the writer lock.
    /// Keep the same table borrowed through the single nonblocking send. True
    /// means a frame was delivered (including an authorized resource error).
    pub(super) fn decide_and_send(
        &self,
        table: &OwnedTable,
        query: Query<'_>,
        deadline: Instant,
        verify: impl FnOnce(&Grant) -> io::Result<()>,
        send: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<bool> {
        let Query {
            original,
            peer,
            uid,
            request,
        } = query;
        let start = Clock::read()?;
        let projection = if Instant::now() < deadline {
            Some(project(table, &request, original, uid, start.wall).map_err(|_| invalid())?)
        } else {
            None
        };
        let (request_id, action, target, template) = match request {
            Request::List { request_id, .. } => (request_id, "list", None, None),
            Request::Info {
                request_id,
                aid,
                instance_id,
                ..
            } => (request_id, "info", Some(TaskRef { aid, instance_id }), None),
            Request::Logs {
                request_id,
                aid,
                instance_id,
                ..
            } => (request_id, "logs", Some(TaskRef { aid, instance_id }), None),
            Request::Spawn {
                request_id,
                template_id,
                ..
            } => (request_id, "spawn", None, Some(template_id)),
        };
        let q = Decision {
            request_id: &request_id,
            principal: &original.principal,
            expected_epoch: original.epoch,
            peer,
            uid,
            action,
            target: target.as_ref(),
            template_id: template.as_deref(),
        };
        let mut locked = self.lock()?;
        let authorized = locked.update(|store, h, now| {
            let current = store
                .grants(now.wall)?
                .into_iter()
                .find(|g| **g == **original)
                .filter(|g| {
                    now.wall >= start.wall
                        && now.boot >= start.boot
                        && h.live(g.epoch, now)
                        && Instant::now() < deadline
                });
            let eligible =
                current.is_some() && matches!(projection, Some(Projection::Candidate(_)));
            let allowed = store.decide_if(q, Some(now.wall), eligible)?;
            let Some(grant) = current else {
                return Ok(None);
            };
            let bytes = match projection {
                Some(Projection::Candidate(bytes)) if allowed => bytes,
                // EIO is audited as a failed read, but is itself private.
                // Store::grants already excluded revoked and expired records.
                Some(Projection::IoError(bytes))
                    if action == "logs"
                        && authorize(&grant, peer, uid, now.wall, 0)
                        && grant.allows(action, q.template_id) =>
                {
                    bytes
                }
                _ => return Ok(None),
            };
            Ok(Some((grant, now.wall, bytes)))
        })?;
        let Some((grant, floor, bytes)) = authorized else {
            return Ok(false);
        };
        verify(&grant)?;
        let now = locked.history.clock()?;
        if now.wall < floor
            || now.wall >= grant.expires_ms
            || !locked.history.live(grant.epoch, now)
            || Instant::now() >= deadline
        {
            return Ok(false);
        }
        send(&bytes)?;
        Ok(true)
    }
}
