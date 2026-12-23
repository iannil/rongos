//! Reconcile only under the inventory, manager and per-record locks, in that
//! order. No path from this module may launch a worker or signal a numeric PID.
use super::{
    catalog::{self, private, Inventory, Root, Seal},
    startup::open_log,
    Reconciliation, Record,
};
use crate::scoped::{
    authority::Authority,
    journal::{valid_wait_status, Cleanup, Phase},
    store::{probe_instance, Writer},
    template::resources,
    wire::{self, Response, TaskRef},
};
use abi::sha256::sha256_hex;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Finding {
    Pending,
    Conflict,
    Started,
    Terminal,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn require(ok: bool) -> io::Result<()> {
    ok.then_some(()).ok_or_else(invalid)
}

/// Validate the canonical on-disk bytes against the independent seal. Stored
/// responses and cleanup proofs are part of that same authenticated identity.
fn read(root: &Root, seal: &Seal) -> io::Result<(Writer, Record)> {
    let base = root.path.join(&seal.task.instance_id);
    let writer = Writer::acquire(private(&base.join("journal"))?, 0, false)?;
    let bytes = writer.read()?;
    require(bytes.len() <= 64 * 1024 && sha256_hex(&bytes) == seal.digest)?;
    let r: Record = serde_json::from_slice(&bytes)?;
    require(
        serde_json::to_vec(&r)? == bytes
            && r.task == seal.task
            && r.log_id == seal.log
            && r.task.aid != 0
            && probe_instance(&r.task.instance_id)
            && r.key.1 != 0
            && wire::valid_id(&r.key.0)
            && wire::valid_id(&r.key.2)
            && r.service.valid()
            && r.child
                .as_ref()
                .filter(|_| r.cleanup.is_none())
                .map(|c| c.pid)
                == seal.pid,
    )?;
    open_log(&base, r.log_id)?;
    validate(&r)?;
    Ok((writer, r))
}

pub(super) fn validate(r: &Record) -> io::Result<()> {
    use Phase::*;
    require(
        matches!(r.format, 3 | 4)
            && (r.format == 4) == r.group.is_some()
            && (r.format == 4 || r.wait_status.is_none()),
    )?;
    let expected: &[Phase] = match r.phase {
        Prepared => &[Prepared],
        Bound => &[Prepared, Bound],
        Launching => &[Prepared, Bound, Launching],
        Started => &[Prepared, Bound, Launching, Started],
        Exited => &[Prepared, Bound, Launching, Started, Exited],
        Failed if r.child.is_some() => &[Prepared, Bound, Failed],
        Failed => &[Prepared, Failed],
    };
    require(r.audit.len() == expected.len())?;
    let mut time = r.wall_ms;
    for (a, phase) in r.audit.iter().zip(expected) {
        require(a.phase == *phase && a.time_ms >= time)?;
        time = a.time_ms;
    }
    require(
        time <= u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| invalid())?
                .as_millis(),
        )
        .map_err(|_| invalid())?,
    )?;
    if let Some((path, parent)) = &r.group {
        require(
            parent.1 != 0
                && path.ends_with(&format!("/task-{}", r.task.instance_id))
                && r.child.as_ref().is_none_or(|c| c.cgroup == *path),
        )?;
    }
    if let Some(c) = &r.child {
        require(
            c.pid > 1
                && c.pid <= i32::MAX as u32
                && c.pid != r.service.pid
                && c.start_ticks != 0
                && c.boot_id == r.service.boot_id
                && c.cgroup_id.1 != 0,
        )?;
    }
    let success = Some(Response::Spawned {
        version: 1,
        request_id: r.key.2.clone(),
        task: r.task.clone(),
    });
    match r.phase {
        Prepared | Bound | Launching => require(
            (r.phase == Prepared) == r.child.is_none()
                && r.cleanup.is_none()
                && r.response.is_none()
                && r.wait_status.is_none(),
        ),
        Started => require(
            r.child.is_some()
                && r.cleanup.is_none()
                && r.response == success
                && r.wait_status.is_none_or(valid_wait_status),
        ),
        Exited => require(
            r.child.is_some()
                && r.response == success
                && match r.cleanup {
                    Some(Cleanup::Reaped{status}) => valid_wait_status(status) && (r.format==3 || Some(status)==r.wait_status),
                    // The adopting daemon settles exits it watched on the
                    // pinned descriptor: honest absence, never a status.
                    Some(Cleanup::Observed) => r.format == 4 && r.wait_status.is_none(),
                    _ => false,
                },
        ),
        Failed => require(
            r.wait_status.is_none()
                && r.response
                    == Some(Response::Error {
                        version: 1,
                        request_id: r.key.2.clone(),
                        code: abi::EIO,
                    })
                && match r.cleanup {
                    Some(Cleanup::NoFork) => r.child.is_none(),
                    Some(Cleanup::Reaped { status }) => status == 125 << 8,
                    Some(Cleanup::Unreleased) => r.format == 4,
                    Some(Cleanup::Observed) => false,
                    None => false,
                },
        ),
    }
}

fn gone(pid: u32) -> io::Result<()> {
    // Unlike authentication we must distinguish ESRCH from an unavailable
    // pidfd interface, permissions or descriptor exhaustion. Never send signals.
    require((2..=i32::MAX as u32).contains(&pid))?;
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as i32, 0u32) };
    if raw < 0 {
        return require(io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // An unreadable pidfd, including a live reused PID, proves nothing.
    require(unsafe { libc::poll(&mut poll, 1, 0) } == 1 && poll.revents & libc::POLLIN != 0)
}

fn classify(root: &Root, seal: &Seal) -> io::Result<(Finding, Option<(Writer, Record)>)> {
    let (writer, mut r) = read(root, seal)?;
    match r.phase {
        Phase::Launching => return Ok((Finding::Pending, None)),
        // A live child stays a pending candidate: adoption is the daemon's
        // view, not a terminal fact. Only a provably dead child on the same
        // boot falls through to the independent resource proof below, where
        // an exit without a waitpid value settles as observed instead of
        // staying pending forever.
        Phase::Started if r.wait_status.is_none() => {
            let Some(c) = &r.child else {
                return Ok((Finding::Started, None));
            };
            // A format-3 record has no durable cgroup proof to reconcile
            // against; it stays an adoption candidate, never Pending.
            if r.group.is_none() {
                return Ok((Finding::Started, None));
            }
            let boot = match fs::read_to_string("/proc/sys/kernel/random/boot_id") {
                Ok(boot) => boot,
                Err(_) => return Ok((Finding::Started, None)),
            };
            if boot.trim_end() != c.boot_id || gone(c.pid).is_err() {
                return Ok((Finding::Started, None));
            }
        }
        Phase::Exited | Phase::Failed => {
            // Reuse of a retired name must never authorize removal of a new leaf.
            let (path, parent) = r.group.as_ref().ok_or_else(invalid)?;
            resources::reconcile_empty(path, *parent, None, &r.task.instance_id)?;
            return Ok((Finding::Terminal, None));
        }
        _ => (),
    }
    // The owner is gone and the catalog excludes any later release. A missing
    // PID is never evidence of success. Require independent resource proof too.
    let (path, parent) = r.group.as_ref().ok_or_else(invalid)?;
    let leaf = r.child.as_ref().map(|c| c.cgroup_id);
    if let Some(c) = &r.child {
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        require(boot.trim_end() == c.boot_id)?;
        gone(c.pid)?;
    }
    resources::reconcile_empty(path, *parent, leaf, &r.task.instance_id)?;
    match r.phase {
        Phase::Prepared | Phase::Bound => r.finish_unreleased()?,
        Phase::Started if r.wait_status.is_none() => r.finish_observed()?,
        Phase::Started => r.finish_reaped()?,
        _ => return Err(invalid()),
    }
    validate(&r)?;
    Ok((Finding::Terminal, Some((writer, r))))
}

fn settle(
    index: &Writer,
    inventory: &mut Inventory,
    key: &str,
    name: &str,
    conflict: bool,
) -> io::Result<Finding> {
    let root = &inventory.roots[key];
    let seal = &root.tasks[name];
    let (finding, transition) = if conflict {
        (Finding::Conflict, None)
    } else {
        classify(root, seal).unwrap_or((Finding::Pending, None))
    };
    if transition.is_none() && seal.observed == Some(finding) {
        return Ok(finding);
    }
    inventory.verify(index)?;
    let seal = inventory
        .roots
        .get_mut(key)
        .and_then(|root| root.tasks.get_mut(name))
        .ok_or_else(invalid)?;
    seal.observed = Some(finding);
    if let Some((journal, record)) = transition {
        let bytes = serde_json::to_vec(&record)?;
        require(sha256_hex(&journal.read()?) == seal.digest)?;
        journal.begin_handoff()?;
        seal.digest = sha256_hex(&bytes);
        seal.pid = None;
        inventory.save(index)?;
        journal.commit(&bytes)?;
        journal.finish_handoff()?;
        require(journal.read()? == bytes)?;
    } else {
        inventory.save(index)?;
    }
    Ok(finding)
}

/// Caller holds the manager's records lock. A missing manager lock is never
/// treated as an empty inventory. Only a matching final record counts as clear.
pub(super) fn scan(
    index: &Writer,
    inventory: &mut Inventory,
    key: &str,
    conflicts: impl Fn(&TaskRef, Option<u32>) -> bool,
) -> io::Result<Reconciliation> {
    let root = &inventory.roots[key];
    root.check()?;
    let mut counts = Reconciliation::default();
    let mut missing: HashSet<_> = root.tasks.keys().cloned().collect();
    for entry in fs::read_dir(&root.path)? {
        let e = entry?;
        if e.file_name() == "writer.lock" {
            continue;
        }
        if !e.file_type()?.is_dir() || !missing.remove(e.file_name().to_str().ok_or_else(invalid)?)
        {
            counts.pending += 1;
        }
    }
    let names: Vec<_> = root.tasks.keys().cloned().collect();
    for name in names {
        let seal = &inventory.roots[key].tasks[&name];
        let conflict = missing.contains(&name) || conflicts(&seal.task, seal.pid);
        match settle(index, inventory, key, &name, conflict)? {
            Finding::Terminal => counts.terminal += 1,
            Finding::Conflict | Finding::Pending | Finding::Started => counts.pending += 1,
        }
    }
    Ok(counts)
}

/// A caller must hold this guard through the local binary transition. Dropping
/// it does not erase the stop decision, original seals, high waters or audits.
#[must_use]
pub struct DowngradeGuard {
    _inventory: Writer,
    _managers: Vec<Writer>,
}

/// System administrator operation for the enrolled A4 namespaces. Never
/// unlinks a socket by name. The owning listener verifies its pinned inode on
/// retirement. Any residue, including an unrelated endpoint, requires review.
pub fn prepare_downgrade() -> io::Result<DowngradeGuard> {
    require(unsafe { libc::geteuid() } == 0)?;
    let (index, mut inventory) = catalog::stop()?;
    let mut counts = Reconciliation::default();
    let mut guards = Vec::new();
    let mut authorities = Vec::new();
    let mut failure = None;
    for (key, root) in &inventory.roots {
        // Fence every independently valid authority even when one root is
        // unavailable. A partial pass never permits a downgrade.
        let stop = || -> io::Result<_> {
            root.check()?;
            let auth = Authority::open(&root.cfg, &root.pin)?;
            let high = auth.stop_for_downgrade()?;
            require(inventory.revoked.get(key).is_none_or(|old| *old == high))?;
            Ok((auth, high))
        };
        match stop() {
            Ok((auth, high)) => {
                inventory.revoked.insert(key.clone(), high);
                authorities.push((key.clone(), auth));
            }
            Err(err) => {
                failure = Some(err);
            }
        }
    }
    inventory.save(&index)?;
    if let Some(err) = failure {
        return Err(err);
    }
    require(inventory.revoked.len() == inventory.roots.len())?;
    counts.sealed = true;
    let mut ids = HashSet::new();
    let mut instances = HashSet::new();
    let mut logs = HashSet::new();
    for (key, auth) in authorities {
        let root = &inventory.roots[&key];
        guards.push(Writer::acquire(private(&root.path)?, 0, false)?);
        for (name, seal) in &root.tasks {
            require(
                probe_instance(name)
                    && seal.observed != Some(Finding::Conflict)
                    && *name == seal.task.instance_id
                    && ids.insert(seal.task.aid)
                    && instances.insert(name.clone())
                    && logs.insert(seal.log),
            )?;
        }
        let result = scan(&index, &mut inventory, &key, |_, _| false)?;
        counts.pending += result.pending;
        counts.terminal += result.terminal;
        let root = &inventory.roots[&key];
        require(auth.stopped_high()? == inventory.revoked[&key])?;
        require(fs::read_dir(&root.cfg.socket_dir)?.next().is_none())?;
    }
    inventory.verify(&index)?;
    if !counts.permits_downgrade() {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(DowngradeGuard {
        _inventory: index,
        _managers: guards,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_live_process_at_a_retired_numeric_pid_is_never_exit_evidence() {
        // A real live pidfd, deliberately presented as a numeric slot from
        // an earlier generation. No signal or waitpid is involved.
        assert!(gone(std::process::id()).is_err());
        for pid in [0, 1, u32::MAX] {
            assert!(gone(pid).is_err());
        }
    }
}
