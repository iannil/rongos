//! Trusted Linux manager only. Provision once in two distinct, private, durable
//! roots. Protect the authority history independently. A joint rollback cannot
//! be detected here. Missing, pending or invalid state requires reconciliation.
//! Never provision on restart. All writers must use this API and local flock.
//! If media failure prevents durable fencing, the lock lasts only until exit
//! or exec. The operator must quarantine the roots and reconcile before restart.
//! The launcher owns the unit/cgroup mapping and supplies real process records.
//! The pinned Store is the sole source of these records, including on restart.
#[cfg(test)]
mod freeze_tests;
#[cfg(test)]
mod replay_tests;
#[cfg(test)]
mod stop_tests;
#[cfg(test)]
mod tests;

use super::{
    config::{directories, Config},
    identity::{authorize, Grant, GrantRecord, Policy, ProcessIdentity},
    owned::OwnedTable,
    query::{project, Projection},
    store::{Decision, Pin, Store, Writer},
    template::{self, Approval},
    wire::{Request, TaskRef},
};
use crate::auth::PeerCred;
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

#[cfg(test)]
thread_local! {
    static WALL_SAMPLES: std::cell::RefCell<std::collections::VecDeque<u64>> = const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
    static PIN_FAULT: std::cell::Cell<Option<super::store::Fault>> = const { std::cell::Cell::new(None) };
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
        #[cfg(test)]
        if id == libc::CLOCK_REALTIME {
            if let Some(wall) = WALL_SAMPLES.with_borrow_mut(|q| q.pop_front()) {
                return Ok(wall);
            }
        }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    probe: Option<String>,
}
impl Settings {
    fn policy(&self) -> io::Result<Policy> {
        let templates: &[&str] = if self.probe.is_some() {
            &["probe"]
        } else {
            &[]
        };
        Policy::new(0, self.worker_uid, &self.reserved, templates).map_err(|_| invalid())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Downgrade {
    Stopping,
    Stopped(u64),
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
    // Omit until the first explicit freeze to preserve the original checksum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    frozen_through: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    downgrade: Option<Downgrade>,
}
impl History {
    fn frozen(&self, epoch: u64) -> bool {
        self.frozen_through.is_some_and(|high| epoch <= high)
    }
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
    fn bytes(&self) -> io::Result<Vec<u8>> {
        // A checksum detects damage to the independent record, not its rollback.
        Ok(serde_json::to_vec(&(self, digest(self)?))?)
    }
    fn publish(&self, writer: &Writer) -> io::Result<()> {
        #[cfg(test)]
        if let Some(fault) = PIN_FAULT.take() {
            super::store::fail_next(fault);
        }
        writer.commit(&self.bytes()?)?;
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
    let ids = directory_ids(&files)?;
    let [dir, state, socket, _] = files;
    let writer = Writer::acquire(dir, 0, first)?;
    let binding = digest(&("authority-v1", cfg, path, ids, writer.lock_id()?))?;
    Ok((writer, state, socket, binding))
}

fn directory_ids(files: &[File; 4]) -> io::Result<Vec<(u64, u64)>> {
    let mut ids = Vec::new();
    for file in files {
        let m = file.metadata()?;
        let id = (m.dev(), m.ino());
        if ids.contains(&id) {
            return Err(invalid());
        }
        ids.push(id);
    }
    Ok(ids)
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

    fn stopped_high(&self) -> io::Result<u64> {
        let h = &self.history;
        let Some(Downgrade::Stopped(high)) = h.downgrade else {
            return Err(invalid());
        };
        if !h.deadlines.is_empty()
            || h.frozen_through.is_some_and(|old| old > high)
            || Store::revoked_high(
                self.state.try_clone()?,
                h.settings.policy()?,
                self.capacity,
                h.pin.clone(),
                h.clock()?.wall,
            )? != high
        {
            return Err(invalid());
        }
        Ok(high)
    }

    fn current(&self, now: Clock) -> io::Result<Vec<Grant>> {
        let h = &self.history;
        let mut grants = Store::inspect(
            self.state.try_clone()?,
            h.settings.policy()?,
            self.capacity,
            h.pin.clone(),
            now.wall,
        )?;
        grants.retain(|g| h.live(g.epoch, now));
        Ok(grants)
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

    // Recheck both durable records and directory identities after handoff.
    // Keep the Store writer alongside the authority lock through delivery.
    fn recheck(&self, authority: &Authority) -> io::Result<Writer> {
        let cfg = &authority.config;
        let path = &authority.path;
        let files = directories(cfg, path).map_err(|_| invalid())?;
        let ids = directory_ids(&files)?;
        let binding = digest(&("authority-v1", cfg, path, ids, self.writer.lock_id()?))?;
        let state = Writer::acquire(self.state.try_clone()?, 0, false)?;
        if binding != self.history.settings.binding
            || self.writer.read()? != self.history.bytes()?
            || abi::sha256::sha256_hex(&state.read()?) != self.history.pin.digest
        {
            return Err(invalid());
        }
        Ok(state)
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
        Self::install(cfg, path, worker_uid, reserved, None)
    }

    fn install(
        cfg: &Config,
        path: &Path,
        worker_uid: u32,
        reserved: &[u32],
        probe: Option<String>,
    ) -> io::Result<Self> {
        Policy::new(0, worker_uid, reserved, &[]).map_err(|_| invalid())?;
        let (writer, state, _, binding) = acquire(cfg, path, true)?;
        let settings = Settings {
            binding,
            worker_uid,
            reserved: reserved.to_vec(),
            probe,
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
            frozen_through: None,
            downgrade: None,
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

    // Every request, publication and issuance (including on old handles) must
    // check the independent fence under the same lock as final delivery.
    fn lock(&self) -> io::Result<Locked> {
        let locked = self.management_lock()?;
        if locked.history.downgrade.is_some() {
            return Err(invalid());
        }
        Ok(locked)
    }

    fn management_lock(&self) -> io::Result<Locked> {
        let locked = Locked::read(&self.config, &self.path)?;
        if self.settings_digest != digest(&locked.history.settings)? {
            return Err(invalid());
        }
        Ok(locked)
    }

    /// Publish the one-way fence before even attempting to acquire the Store.
    /// Keep the authority flock through revocation and confirmation.
    pub(in crate::scoped) fn stop_for_downgrade(&self) -> io::Result<u64> {
        let mut locked = self.management_lock()?;
        if locked.history.downgrade.is_none() {
            locked.writer.begin_handoff()?;
            locked.history.downgrade = Some(Downgrade::Stopping);
            locked.history.publish(&locked.writer)?;
        }
        if matches!(locked.history.downgrade, Some(Downgrade::Stopping)) {
            locked.update(|store, h, now| {
                let high = store.revoke_all(now.wall)?;
                if h.frozen_through.is_some_and(|old| old > high) {
                    return Err(invalid());
                }
                h.deadlines.clear();
                // Confirmation and the post-revocation Pin publish atomically.
                h.downgrade = Some(Downgrade::Stopped(high));
                Ok(())
            })?;
        }
        locked.stopped_high()
    }

    /// Read-only evidence for this authority. Task reconciliation is separate.
    pub(in crate::scoped) fn stopped_high(&self) -> io::Result<u64> {
        self.management_lock()?.stopped_high()
    }

    /// Startup still needs to freeze before reconciliation during a stop.
    /// This cannot clear the fence or substitute for stopped_high().
    pub(in crate::scoped) fn freeze_for_restart(&self) -> io::Result<u64> {
        self.management_lock()?.update(|store, h, now| {
            let high = store.high(now.wall)?;
            if h.frozen_through.is_some_and(|old| old > high) {
                return Err(invalid());
            }
            h.frozen_through = Some(high);
            Ok(high)
        })
    }

    /// Recovery evidence only. The caller still verifies service and task identity.
    pub(in crate::scoped) fn restored_grant(
        &self,
        epoch: u64,
        grant_sha256: &str,
        grant_boot_deadline_ms: u64,
    ) -> io::Result<Grant> {
        let mut locked = self.lock()?;
        let (grant, floor) = locked.update(|store, h, now| {
            if !h.frozen(epoch)
                || !h.live(epoch, now)
                || h.deadlines.get(&epoch) != Some(&grant_boot_deadline_ms)
            {
                return Err(invalid());
            }
            let grant = store
                .grants(now.wall)?
                .into_iter()
                .find(|g| g.epoch == epoch)
                .ok_or_else(invalid)?;
            if grant.digest()? != grant_sha256 {
                return Err(invalid());
            }
            Ok((grant, now.wall))
        })?;
        let _state = locked.recheck(self)?;
        let now = locked.history.clock()?;
        if now.wall < floor || now.wall >= grant.expires_ms || !locked.history.live(epoch, now) {
            return Err(invalid());
        }
        Ok(grant)
    }

    /// Launcher input only. Store allocates the epoch. A running listener never
    /// follows a replacement epoch. New grants need listener startup again.
    pub fn issue(&self, record: GrantRecord) -> io::Result<u64> {
        self.issue_bound(record, None)
    }

    fn issue_bound(&self, record: GrantRecord, approval: Option<&str>) -> io::Result<u64> {
        let _admission = super::recovery::admit()?;
        self.lock()?.update(|store, h, now| {
            if h.settings.probe.as_deref() != approval {
                return Err(invalid());
            }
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
        let _admission = super::recovery::admit()?;
        let locked = self.lock()?;
        let grants = locked.current(locked.history.clock()?)?;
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
        let _admission = super::recovery::admit()?;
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
                        && (!h.frozen(g.epoch)
                            || super::recovery::restored_action(action, &g.actions))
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
        let _state = locked.recheck(self)?;
        // Reading both durable records also consumes the restored task's budget.
        if !super::recovery::still_current(table, &grant, &bytes, target.as_ref()) {
            return Ok(false);
        }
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

/// Single-use offline capability. Authority::open only recovers management access.
pub(crate) struct Probe {
    authority: Authority,
    grant: Grant,
    approval: Approval,
    manifest: Vec<u8>,
    end: u64,
}

fn approval_digest(record: &GrantRecord, a: &Approval) -> io::Result<String> {
    digest(&(
        "probe-v1",
        record,
        &a.principal,
        &a.scope,
        a.epoch,
        &a.template_id,
        &a.workspace_id,
        &a.manifest_sha256,
        a.worker_uid,
        a.worker_gid,
    ))
}

impl Authority {
    /// Disposable roots only. The root manager independently approves the static
    /// probe, exclusive worker and first service. Never infer approval from a plan.
    #[cfg_attr(not(test), allow(dead_code, reason = "offline probe manager only"))]
    pub(crate) fn provision_probe(
        cfg: &Config,
        path: &Path,
        reserved: &[u32],
        record: GrantRecord,
        approval: Approval,
        manifest: &[u8],
    ) -> io::Result<Probe> {
        let a = &approval;
        if unsafe { libc::geteuid() } != 0
            || a.template_id != "probe"
            || a.epoch != 1
            || record.epoch != 1
            || a.scope != record.scope
            || a.principal != record.principal
            || !super::wire::valid_id(&a.workspace_id)
            || [0, u32::MAX].contains(&a.worker_gid)
            || record.template_ids != ["probe"]
            || !record.actions.iter().any(|s| s == "spawn")
            || manifest.len() > template::MAX_MANIFEST_BYTES
            || abi::sha256::sha256_hex(manifest) != a.manifest_sha256
            || serde_json::from_slice::<serde_json::Value>(manifest)?["workspace_id"]
                != a.workspace_id
        {
            return Err(invalid());
        }
        let seal = approval_digest(&record, a)?;
        let authority = Self::install(cfg, path, a.worker_uid, reserved, Some(seal.clone()))?;
        let epoch = authority.issue_bound(record.clone(), Some(&seal))?;
        let grant = authority
            .current()?
            .into_iter()
            .find(|g| **g == record)
            .ok_or_else(invalid)?;
        let end = *authority
            .lock()?
            .history
            .deadlines
            .get(&epoch)
            .ok_or_else(invalid)?;
        Ok(Probe {
            authority,
            grant,
            approval,
            manifest: manifest.to_vec(),
            end,
        })
    }
}

impl Probe {
    pub(in crate::scoped) fn approval(&self) -> &Approval {
        &self.approval
    }

    pub(in crate::scoped) fn grant(&self) -> &Grant {
        &self.grant
    }

    pub(in crate::scoped) fn roots(&self) -> (&Config, &Path) {
        (&self.authority.config, &self.authority.path)
    }

    fn live(&self, h: &History, now: Clock, floor: Clock, deadline: Instant) -> bool {
        (unsafe { libc::geteuid() }) == 0
            && Instant::now() < deadline
            && now.wall >= floor.wall
            && now.boot >= floor.boot
            && now.wall < self.grant.expires_ms
            && now.boot < self.end
            && !h.frozen(self.grant.epoch)
            && h.deadlines.get(&self.grant.epoch) == Some(&self.end)
    }

    fn approved(&self, store: &mut Store, h: &History, now: Clock) -> io::Result<bool> {
        let g = self.grant();
        Ok(
            h.settings.probe.as_ref() == Some(&approval_digest(g, self.approval())?)
                && store
                    .grants(now.wall)?
                    .iter()
                    .any(|current| **current == **g),
        )
    }

    /// Call separately for lookup and nonblocking delivery. Never launch or do
    /// table or journal I/O in the callback, which holds the revoke lock.
    pub(in crate::scoped) fn with_spawn<T>(
        &self,
        peer: &ProcessIdentity,
        cred: PeerCred,
        request: &Request,
        deadline: Instant,
        action: impl FnOnce() -> T,
    ) -> Result<T, u16> {
        use super::transport::process::Instance;
        let mut pinned = None;
        let verify = || {
            if pinned.is_none() {
                pinned = Some(Instance::open(self.grant())?);
            }
            let instance = pinned.as_ref().ok_or_else(invalid)?;
            instance.verify()?;
            Ok(instance.cred)
        };
        self.with_spawn_verified(peer, cred, request, deadline, verify, action)
    }

    fn with_spawn_verified<T>(
        &self,
        peer: &ProcessIdentity,
        cred: PeerCred,
        request: &Request,
        deadline: Instant,
        mut verify: impl FnMut() -> io::Result<PeerCred>,
        action: impl FnOnce() -> T,
    ) -> Result<T, u16> {
        let Request::Spawn {
            request_id,
            template_id,
            ..
        } = request
        else {
            return Err(abi::EINVAL);
        };
        super::wire::encode_request(request).map_err(|_| abi::EINVAL)?;
        let storage = |e: io::Error| match e.kind() {
            io::ErrorKind::WouldBlock => abi::EAGAIN,
            _ => abi::EIO,
        };
        let g = self.grant();
        let q = Decision {
            request_id,
            principal: &g.principal,
            expected_epoch: g.epoch,
            peer,
            uid: cred.uid,
            action: "spawn",
            template_id: Some(template_id),
            target: None,
        };
        let start = Clock::read().map_err(storage)?;
        let _admission = super::recovery::admit().map_err(storage)?;
        let mut locked = self.authority.lock().map_err(storage)?;
        let floor = locked
            .update(|store, h, now| {
                let check = if self.live(h, now, start, deadline)
                    && self.approved(store, h, now)?
                    && verify().ok() == Some(cred)
                {
                    let ctx = template::Context {
                        grant: g,
                        peer,
                        cred,
                        revoked_through: 0,
                        now_ms: now.wall,
                        boot_ms: now.boot,
                        grant_boot_deadline_ms: self.end,
                    };
                    // Validate input bounds without imposing the original task's
                    // run deadline on a retry of an already saved result.
                    template::preflight(&ctx, self.approval(), request, &self.manifest).map_err(
                        |error| match error {
                            template::Error::Denied => abi::EPERM,
                            template::Error::InvalidRequest => abi::EINVAL,
                            template::Error::InvalidManifest | template::Error::Overflow => {
                                abi::EIO
                            }
                        },
                    )
                } else {
                    Err(abi::EPERM)
                };
                let eligible = check.is_ok() && Instant::now() < deadline;
                Ok(if store.decide_if(q, Some(now.wall), eligible)? {
                    Ok(now)
                } else {
                    Err(check.err().unwrap_or(abi::EPERM))
                })
            })
            .map_err(storage)??;
        let before = locked.history.clock().map_err(storage)?;
        let state = locked.recheck(&self.authority).map_err(storage)?;
        if self.live(&locked.history, before, floor, deadline) && verify().ok() == Some(cred) {
            let now = locked.history.clock().map_err(storage)?;
            if self.live(&locked.history, now, before, deadline) {
                return Ok(action());
            }
        }
        // Audit the late denial under the same revoke lock. update reacquires
        // the Store writer and checks the published Pin before appending.
        drop(state);
        locked
            .update(|store, _, now| store.decide_if(q, Some(now.wall), false))
            .map_err(storage)?;
        Err(abi::EPERM)
    }

    /// Only the reservation owner waits, and only for a read or an unacquired
    /// lock. Never retry an update, a journal transition or a release callback.
    fn wait_for_writer<T>(
        deadline: Instant,
        mut acquire: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            match acquire() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                result => return result,
            }
        }
    }

    pub(in crate::scoped) fn owner_context<'a>(
        &'a self,
        peer: &'a ProcessIdentity,
        cred: PeerCred,
        deadline: Instant,
    ) -> io::Result<template::Context<'a>> {
        Self::wait_for_writer(deadline, || self.context(peer, cred))
    }

    pub(crate) fn context<'a>(
        &'a self,
        peer: &'a ProcessIdentity,
        cred: PeerCred,
    ) -> io::Result<template::Context<'a>> {
        let _admission = super::recovery::admit()?;
        let locked = self.authority.lock()?;
        let now = locked.history.clock()?;
        if locked.history.frozen(self.grant.epoch)
            || !locked.current(now)?.iter().any(|g| **g == *self.grant)
            || !authorize(&self.grant, peer, cred.uid, now.wall, 0)
            || cred.pid != peer.pid
        {
            return Err(invalid());
        }
        // Only epoch 1 can exist here. current excludes revoked records.
        Ok(template::Context {
            grant: &self.grant,
            peer,
            cred,
            revoked_through: 0,
            now_ms: now.wall,
            boot_ms: now.boot,
            grant_boot_deadline_ms: self.end,
        })
    }

    pub(super) fn check_plan(&self, input: &super::journal::Input<'_>) -> io::Result<&Grant> {
        let cfg = &self.authority.config;
        let roots = [
            &self.authority.path,
            &cfg.state_dir,
            &cfg.socket_dir,
            &cfg.template_dir,
        ];
        if roots
            .iter()
            .any(|root| input.dir.starts_with(root) || root.starts_with(input.dir))
        {
            return Err(invalid());
        }
        let dir = super::config::private_directory(input.dir)
            .map_err(|_| invalid())?
            .metadata()?;
        let files = directories(cfg, &self.authority.path).map_err(|_| invalid())?;
        if directory_ids(&files)?.contains(&(dir.dev(), dir.ino())) {
            return Err(invalid());
        }
        let p = input.plan;
        let ctx = template::Context {
            grant: &self.grant,
            peer: input.peer,
            cred: input.cred,
            revoked_through: 0,
            now_ms: p.now_ms,
            boot_ms: p.boot_ms,
            grant_boot_deadline_ms: self.end,
        };
        // Recompute omitted limits as well, from the independently approved bytes.
        let expected = template::preflight(&ctx, &self.approval, input.request, &self.manifest)
            .map_err(|_| invalid())?;
        if p.approval != expected.approval
            || p.request_id != expected.request_id
            || p.run_ms != expected.run_ms
            || p.limits != expected.limits
            || p.entry_sha256 != expected.entry_sha256
            || p.asset_sha256 != expected.asset_sha256
            || p.wall_deadline_ms != expected.wall_deadline_ms
            || p.boot_deadline_ms != expected.boot_deadline_ms
            || p.grant_boot_deadline_ms != self.end
            || p.grant_expires_ms != self.grant.expires_ms
        {
            return Err(invalid());
        }
        Ok(&self.grant)
    }

    /// Admission and release share the revoke lock. The commit falls between
    /// the independent Pin handoff and the last live checks.
    pub(super) fn authorized(
        &self,
        record: &super::journal::CreateRecord,
        deadline: Instant,
        mut verify: impl FnMut(&Grant) -> io::Result<()>,
        journal: &mut super::journal::Journal,
        deliver: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let g = &self.grant;
        let mut locked = Self::wait_for_writer(deadline, || self.authority.lock())?;
        let phase_floor = Clock {
            wall: record.wall_floor()?,
            boot: record.boot_ms,
        };
        // Carry the last accepted sample forward through update, Pin handoff
        // and the final check. A subsequent clock recovery cannot undo a denial.
        let live = |h: &History, now: Clock, floor: Clock| {
            self.live(h, now, floor, deadline)
                && now.wall < record.wall_deadline_ms
                && now.boot < record.boot_deadline_ms
        };
        let floor = locked.update(|store, h, now| {
            let eligible = live(h, now, phase_floor)
                && self.approved(store, h, now)?
                && verify(g).is_ok()
                && Instant::now() < deadline;
            let q = Decision {
                request_id: &record.key.2,
                principal: &g.principal,
                expected_epoch: g.epoch,
                peer: &g.service_instance,
                uid: g.uid,
                action: "spawn",
                template_id: Some(&self.approval.template_id),
                target: Some(&record.task),
            };
            if !store.decide_if(q, Some(now.wall), eligible)? {
                return Err(invalid());
            }
            Ok(now)
        })?;
        // Verification, audit and Pin I/O all consume the original budget.
        let before = locked.history.clock()?;
        if !live(&locked.history, before, floor) {
            return Err(invalid());
        }
        journal.save(record)?;
        // save() updates the catalog itself. Reacquire only after it returns,
        // then keep this guard through the final release, not just verification.
        let _admission = Self::wait_for_writer(deadline, super::recovery::admit)?;
        verify(g)?;
        let _state = locked.recheck(&self.authority)?;
        journal.check(record)?;
        let now = locked.history.clock()?;
        if !live(&locked.history, now, before) {
            return Err(invalid());
        }
        deliver()
    }
}
