//! Single system writer. The manager must durably track the last successful Pin
//! independently of this directory, including after denials and recovery.
//! A rejected issue or revoke can still commit a newer clock floor. Read and
//! hand off the latest pin even when the operation returns an error. Before each
//! call the manager must durably mark the handoff pending outside this directory
//! to prevent automatic reuse of the old pin. If setting or syncing the local
//! marker fails, the old pin may still open the unchanged snapshot. Reconcile
//! any missing pin or interrupted handoff before resuming. Never derive a
//! recovery pin from the files being checked or retry initialization.
//! A decision is only a per-call identity/action check. The caller must still
//! check target ownership, limits, restart restrictions and monotonic deadlines,
//! and serialize final rechecks and delivery/launch with revocation.
mod disk;
#[cfg(target_os = "linux")]
pub(super) use disk::Writer;
#[cfg(all(test, target_os = "linux"))]
pub(super) use disk::{fail_clear_and_rearm, fail_next, Fault};
#[cfg(test)]
mod tests;

use super::identity::{authorize, GrantRecord, Policy, ProcessIdentity};
use super::wire::{valid_id, TaskRef};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs::File, io};

const MAX_BYTES: u64 = 16 * 1024 * 1024;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid scoped store state")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub revision: u64,
    pub digest: String,
}

/// Only the manager supplies principal, connection epoch, verified peer and UID.
#[derive(Clone, Copy)]
pub struct Decision<'a> {
    pub request_id: &'a str,
    pub principal: &'a str,
    pub expected_epoch: u64,
    pub peer: &'a ProcessIdentity,
    pub uid: u32,
    pub action: &'a str,
    pub template_id: Option<&'a str>,
    pub target: Option<&'a TaskRef>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    record: GrantRecord,
    digest: String,
    issued_ms: u64,
    revoked_through: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    format: u8,
    revision: u64,
    high: u64,
    last_ms: u64,
    entries: Vec<Entry>,
    audit: Vec<Audit>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    request_id: Option<String>,
    principal: Option<String>,
    epoch: u64,
    instance: Option<String>,
    action: Option<String>,
    time_ms: Option<u64>,
    allowed: bool,
    reason: Reason,
}
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Reason {
    Ok,
    Clock,
    Invalid,
    Missing,
    Identity,
    Action,
}

fn clock(now: Option<u64>, floor: u64) -> io::Result<u64> {
    now.filter(|&t| t != 0 && t != u64::MAX && t >= floor)
        .ok_or_else(invalid)
}

#[cfg(target_os = "linux")]
pub(super) fn probe_instance(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn known_action(action: &str) -> bool {
    matches!(action, "list" | "info" | "logs" | "spawn")
}

impl Snapshot {
    #[cfg(target_os = "linux")]
    fn all_revoked(&self) -> bool {
        self.entries
            .iter()
            .all(|e| e.revoked_through == e.record.epoch)
    }

    fn current(&self) -> Vec<GrantRecord> {
        self.entries
            .iter()
            .filter(|e| e.record.epoch > e.revoked_through && e.record.expires_ms > self.last_ms)
            .map(|e| e.record.clone())
            .collect()
    }

    fn check_audit(&self) -> io::Result<()> {
        let mut floor = 1;
        for a in &self.audit {
            floor = clock(a.time_ms, floor)?;
            if floor > self.last_ms
                || a.reason == Reason::Clock
                || a.allowed != (a.reason == Reason::Ok)
                || !a.request_id.as_deref().is_none_or(valid_id)
                || !a.principal.as_deref().is_none_or(valid_id)
                || !a.instance.as_deref().is_none_or(valid_id)
                || !a.action.as_deref().is_none_or(known_action)
                || (a.allowed
                    && (a.request_id.is_none()
                        || a.principal.is_none()
                        || a.epoch == 0
                        || a.epoch > self.high
                        || a.action.is_none()
                        || match a.action.as_deref() {
                            #[cfg(target_os = "linux")]
                            Some("spawn") => {
                                a.instance.as_deref().is_some_and(|id| !probe_instance(id))
                            }
                            action => {
                                matches!(action, Some("info" | "logs")) != a.instance.is_some()
                            }
                        }))
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
    fn validate(&self, policy: &Policy, capacity: u64) -> io::Result<()> {
        if self.format != 1
            || self.revision == 0
            || self.high >= self.revision
            || self.revision == u64::MAX
            || self.entries.len() > 1024
            || self.high
                != self
                    .entries
                    .iter()
                    .map(|e| e.record.epoch)
                    .max()
                    .unwrap_or(0)
            || serde_json::to_vec(&self.audit)?.len() as u64 > capacity
        {
            return Err(invalid());
        }
        clock(Some(self.last_ms), 1)?;
        let mut names = HashSet::new();
        let mut epochs = HashSet::new();
        let mut uids = HashSet::new();
        for e in &self.entries {
            let r = &e.record;
            r.validate_history().map_err(|_| invalid())?;
            if !names.insert(&r.principal)
                || !epochs.insert(r.epoch)
                || e.revoked_through > r.epoch
                || e.issued_ms == 0
                || e.issued_ms >= r.expires_ms
                || e.issued_ms > self.last_ms
                || e.digest != r.digest()?
                || r.template_ids.len() > 1024
            {
                return Err(invalid());
            }
            if e.revoked_through < r.epoch {
                if !uids.insert(r.uid)
                    || (e.revoked_through != 0 && !epochs.insert(e.revoked_through))
                {
                    return Err(invalid());
                }
                // Recheck policy at recorded issuance even for expired history.
                // This temporary check never supplies a request grant.
                policy
                    .validate_current(std::slice::from_ref(r), Some(e.issued_ms))
                    .map_err(|_| invalid())?;
            }
        }
        Ok(())
    }
}

pub struct Store {
    writer: disk::Writer,
    policy: Policy,
    capacity: u64,
    pin: Option<Pin>,
}
impl Store {
    /// First provisioning only. Never call this to repair a failed recovery.
    pub fn initialize(
        dir: File,
        policy: Policy,
        audit_max_bytes: u64,
        now_ms: Option<u64>,
    ) -> io::Result<Self> {
        Self::open(dir, policy, audit_max_bytes, now_ms, None, 0)
    }
    pub fn recover(
        dir: File,
        policy: Policy,
        audit_max_bytes: u64,
        now_ms: Option<u64>,
        pin: Pin,
    ) -> io::Result<Self> {
        Self::open(dir, policy, audit_max_bytes, now_ms, Some(pin), 0)
    }
    fn open(
        dir: File,
        policy: Policy,
        capacity: u64,
        now: Option<u64>,
        pin: Option<Pin>,
        owner: u32,
    ) -> io::Result<Self> {
        let now = clock(now, 1)?;
        let mut store = Self::acquire(dir, policy, capacity, pin, owner)?;
        if store.pin.is_some() {
            store.restore(now)?;
        } else {
            store.save(Snapshot {
                format: 1,
                revision: 0,
                high: 0,
                last_ms: now,
                entries: vec![],
                audit: vec![],
            })?;
        }
        Ok(store)
    }
    fn acquire(
        dir: File,
        policy: Policy,
        capacity: u64,
        pin: Option<Pin>,
        owner: u32,
    ) -> io::Result<Self> {
        if !(4096..=1073741824).contains(&capacity) {
            return Err(invalid());
        }
        let writer = disk::Writer::acquire(dir, owner, pin.is_none())?;
        Ok(Self {
            writer,
            policy,
            capacity,
            pin,
        })
    }
    fn restore(&mut self, now: u64) -> io::Result<()> {
        let mut state = self.checked(now)?;
        if now > state.last_ms {
            state.last_ms = now;
            self.save(state)?;
        }
        Ok(())
    }
    /// Lock conflicts precede the external handoff. Do not read or advance
    /// the snapshot until the manager has durably marked it pending.
    #[cfg(target_os = "linux")]
    pub(super) fn recover_after(
        dir: File,
        policy: Policy,
        capacity: u64,
        pin: Pin,
        begin: impl FnOnce() -> io::Result<u64>,
    ) -> io::Result<Self> {
        let mut store = Self::acquire(dir, policy, capacity, Some(pin), 0)?;
        store.restore(begin()?)?;
        Ok(store)
    }
    fn checked(&mut self, now: u64) -> io::Result<Snapshot> {
        let state = self.load()?;
        state.validate(&self.policy, self.capacity)?;
        state.check_audit()?;
        clock(Some(now), state.last_ms)?;
        Ok(state)
    }
    /// Includes revoked and expired epochs. Never infer this from current grants.
    #[cfg(target_os = "linux")]
    pub(super) fn high(&mut self, now: u64) -> io::Result<u64> {
        Ok(self.checked(now)?.high)
    }
    /// One commit under the authority handoff, including every expired epoch.
    #[cfg(target_os = "linux")]
    pub(super) fn revoke_all(&mut self, now: u64) -> io::Result<u64> {
        let mut state = self.checked(now)?;
        let high = state.high;
        if !state.all_revoked() {
            for entry in &mut state.entries {
                entry.revoked_through = entry.record.epoch;
            }
            state.last_ms = now;
            self.save(state)?;
        }
        Ok(high)
    }

    /// An empty set of current grants is insufficient: expired entries still
    /// require explicit revocation. Do not advance the clock or the Pin here.
    #[cfg(target_os = "linux")]
    pub(super) fn revoked_high(
        dir: File,
        policy: Policy,
        capacity: u64,
        pin: Pin,
        now: u64,
    ) -> io::Result<u64> {
        let mut store = Self::acquire(dir, policy, capacity, Some(pin), 0)?;
        let state = store.checked(now)?;
        if !state.all_revoked() {
            return Err(invalid());
        }
        Ok(state.high)
    }

    /// Read-only polling under the manager lock. Never advances the durable floor.
    #[cfg(target_os = "linux")]
    pub(super) fn inspect(
        dir: File,
        policy: Policy,
        capacity: u64,
        pin: Pin,
        now: u64,
    ) -> io::Result<Vec<super::identity::Grant>> {
        let mut store = Self::acquire(dir, policy, capacity, Some(pin), 0)?;
        store.grants(now)
    }
    #[cfg(target_os = "linux")]
    pub(super) fn grants(&mut self, now: u64) -> io::Result<Vec<super::identity::Grant>> {
        let mut state = self.checked(now)?;
        state.last_ms = now;
        let records = state.current();
        if records.is_empty() {
            return Ok(vec![]);
        }
        self.policy
            .validate_current(&records, Some(now))
            .map_err(|_| invalid())
    }
    /// Persist after every call, including rejected issue/revoke. None means stop and reconcile.
    pub fn pin(&self) -> Option<Pin> {
        self.pin.clone()
    }
    fn load(&mut self) -> io::Result<Snapshot> {
        let expected = self.pin.take().ok_or_else(invalid)?;
        let bytes = self.writer.read()?;
        // Verify before decoding. A live pin covers exactly the validated bytes.
        if abi::sha256::sha256_hex(&bytes) != expected.digest {
            return Err(invalid());
        }
        let state: Snapshot = serde_json::from_slice(&bytes)?;
        if state.revision != expected.revision {
            return Err(invalid());
        }
        self.pin = Some(expected);
        Ok(state)
    }
    fn management<T>(
        &mut self,
        now: Option<u64>,
        prepare: impl FnOnce(&Snapshot, &Policy) -> io::Result<T>,
    ) -> io::Result<(Snapshot, T)> {
        let mut state = self.load()?;
        let previous = state.last_ms;
        let Ok(t) = clock(now, previous) else {
            self.pin = None;
            self.writer.pending(true)?;
            return Err(invalid());
        };
        state.last_ms = t;
        // Preparation borrows the snapshot immutably. On rejection only the
        // clock and revision can advance, never the grant or revocation state.
        match prepare(&state, &self.policy) {
            Ok(change) => Ok((state, change)),
            Err(error) => {
                if t > previous {
                    self.save(state)?;
                }
                Err(error)
            }
        }
    }
    fn save(&mut self, mut state: Snapshot) -> io::Result<()> {
        self.pin = None;
        self.writer.pending(true)?;
        state.revision = state.revision.checked_add(1).ok_or_else(invalid)?;
        state.validate(&self.policy, self.capacity)?;
        let bytes = serde_json::to_vec(&state)?;
        self.writer.commit(&bytes)?;
        if state
            .audit
            .last()
            .is_some_and(|a| a.reason == Reason::Clock)
        {
            // The denial is durable, but the writer stays fenced for reconciliation.
            return Err(invalid());
        }
        self.writer.pending(false)?;
        self.pin = Some(Pin {
            revision: state.revision,
            digest: abi::sha256::sha256_hex(&bytes),
        });
        Ok(())
    }
    /// Ignores the caller's epoch. Replacement requires explicit revocation.
    pub fn issue(&mut self, mut record: GrantRecord, now_ms: Option<u64>) -> io::Result<u64> {
        let (mut state, entry) = self.management(now_ms, |state, policy| {
            let now = state.last_ms;
            if record.template_ids.len() > 1024 || record.actions.len() > 4 {
                return Err(invalid());
            }
            let epoch = state.high.checked_add(1).ok_or_else(invalid)?;
            record.epoch = epoch;
            record.validate_history().map_err(|_| invalid())?;
            let mut revoked_through = 0;
            for e in &state.entries {
                // Expiration alone never frees a principal or its UID for reuse.
                if e.record.epoch > e.revoked_through
                    && (e.record.principal == record.principal || e.record.uid == record.uid)
                {
                    return Err(invalid());
                }
                if e.record.principal == record.principal {
                    revoked_through = e.revoked_through;
                }
            }
            let mut records = state.current();
            records.push(record.clone());
            policy
                .validate_current(&records, Some(now))
                .map_err(|_| invalid())?;
            Ok(Entry {
                digest: record.digest()?,
                record,
                issued_ms: now,
                revoked_through,
            })
        })?;
        let epoch = entry.record.epoch;
        state
            .entries
            .retain(|e| e.record.principal != entry.record.principal);
        state.entries.push(entry);
        state.high = epoch;
        self.save(state)?;
        Ok(epoch)
    }
    pub fn revoke(
        &mut self,
        principal: &str,
        expected_epoch: u64,
        now_ms: Option<u64>,
    ) -> io::Result<()> {
        let (mut state, index) = self.management(now_ms, |state, _| {
            state
                .entries
                .iter()
                .position(|e| {
                    e.record.principal == principal
                        && e.record.epoch == expected_epoch
                        && e.revoked_through < expected_epoch
                })
                .ok_or_else(invalid)
        })?;
        state.entries[index].revoked_through = expected_epoch;
        self.save(state)
    }
    /// Both outcomes require a durable audit. An error is always fail-closed.
    pub fn decide(&mut self, q: Decision<'_>, now_ms: Option<u64>) -> io::Result<bool> {
        // Only the internal admission path supplies a server-assigned spawn target.
        self.decide_if(q, now_ms, q.action != "spawn" || q.target.is_none())
    }
    /// An additional runtime restriction can only narrow the audited decision.
    pub(super) fn decide_if(
        &mut self,
        q: Decision<'_>,
        now_ms: Option<u64>,
        eligible: bool,
    ) -> io::Result<bool> {
        let mut state = self.load()?;
        let now = clock(now_ms, state.last_ms).ok();
        let reason = if let Some(t) = now {
            state.last_ms = t;
            match q.check(&state, &self.policy) {
                Reason::Ok if !eligible => Reason::Action,
                reason => reason,
            }
        } else {
            Reason::Clock
        };
        let allowed = reason == Reason::Ok;
        let id = |s: &str| valid_id(s).then(|| s.to_owned());
        state.audit.push(Audit {
            request_id: id(q.request_id),
            principal: id(q.principal),
            epoch: q.expected_epoch,
            instance: q.target.and_then(|t| id(&t.instance_id)),
            action: known_action(q.action).then(|| q.action.to_owned()),
            time_ms: now,
            allowed,
            reason,
        });
        #[cfg(all(test, target_os = "linux"))]
        if allowed {
            // Recovery may already have written the clock floor.
            disk::arm_allowed_decision_write();
        }
        self.save(state)?;
        Ok(allowed)
    }
}

impl Decision<'_> {
    fn check(&self, state: &Snapshot, policy: &Policy) -> Reason {
        let now = state.last_ms;
        let shape = match (self.action, self.target) {
            ("list" | "spawn", None) => true,
            #[cfg(target_os = "linux")]
            ("spawn", Some(t)) => t.aid != 0 && probe_instance(&t.instance_id),
            ("info" | "logs", Some(t)) => t.aid != 0 && valid_id(&t.instance_id),
            _ => false,
        };
        if !shape || !valid_id(self.request_id) || !valid_id(self.principal) {
            return Reason::Invalid;
        }
        let Some(entry) = state
            .entries
            .iter()
            .find(|e| e.record.principal == self.principal)
        else {
            return Reason::Missing;
        };
        if entry.record.epoch != self.expected_epoch
            || entry.record.expires_ms <= now
            || entry.revoked_through >= self.expected_epoch
        {
            return Reason::Identity;
        }
        let Ok(grants) = policy.validate_current(&state.current(), Some(now)) else {
            return Reason::Identity;
        };
        let Some(grant) = grants.iter().find(|g| g.principal == self.principal) else {
            return Reason::Missing;
        };
        if !authorize(grant, self.peer, self.uid, now, entry.revoked_through) {
            Reason::Identity
        } else if !grant.allows(self.action, self.template_id) {
            Reason::Action
        } else {
            Reason::Ok
        }
    }
}
