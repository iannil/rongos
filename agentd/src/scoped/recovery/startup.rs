//! The exclusion pass is independent of the configured listener and always
//! precedes legacy adoption. Only attested Started records can become visible.
use super::{
    budget,
    catalog::{self, private, Root, Seal},
    live::Live,
    Record,
};
use crate::{
    scoped::{
        authority::Authority,
        config::Config,
        identity::Grant,
        journal::Phase,
        owned::{OwnedTable, OwnedTask},
        store::{probe_instance, Writer},
        transport::process::Instance,
        wire::{self, Response, TaskRef, TaskState},
    },
    table::Table,
};
use std::{
    fs::{self, File},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn require(ok: bool) -> io::Result<()> {
    ok.then_some(()).ok_or_else(invalid)
}
fn clocks() -> io::Result<[u64; 2]> {
    let ms = |id| {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        require(unsafe { libc::clock_gettime(id, &mut t) } == 0)?;
        u64::try_from(t.tv_sec)
            .ok()
            .and_then(|s| s.checked_mul(1000))
            .and_then(|ms| ms.checked_add(t.tv_nsec as u64 / 1_000_000))
            .ok_or_else(invalid)
    };
    Ok([ms(libc::CLOCK_REALTIME)?, ms(libc::CLOCK_BOOTTIME)?])
}

impl Record {
    fn validate_started(&self, seal: &Seal, grant: &Grant) -> io::Result<()> {
        let c = self.child.as_ref().ok_or_else(invalid)?;
        require(
            matches!(self.format, 3 | 4)
                && self.wait_status.is_none()
                && self.request_wall_ms > self.wall_ms
                && self.request_boot_ms > self.boot_ms
                && self.phase == Phase::Started
                && self.cleanup.is_none()
                && self.task == seal.task
                && self.log_id == seal.log
                && Some(c.pid) == seal.pid
                && self.service == grant.service_instance
                && c.boot_id == self.service.boot_id
                && c.pid != self.service.pid
                && c.start_ticks > 0
                && c.cgroup_id.1 != 0
                && c.cgroup
                    .ends_with(&format!("/task-{}", self.task.instance_id))
                && self.key.0 == grant.principal
                && self.key.1 == grant.epoch
                && self.uid == grant.uid
                && self.scope == grant.scope
                && self.grant_expires_ms == grant.expires_ms
                && self.template_id == "probe"
                && grant.template_ids.contains(&self.template_id)
                && self.worker_uid != 0
                && self.worker_gid != 0
                && self.worker_uid != self.uid
                && self.limits.pids_max == 1
                && crate::scoped::template::bounded(&self.limits, &grant.limits)
                && self.wall_ms.checked_add(self.limits.wall_ms) == Some(self.wall_deadline_ms)
                && self.boot_ms.checked_add(self.limits.wall_ms) == Some(self.boot_deadline_ms)
                && self.response.as_ref()
                    == Some(&Response::Spawned {
                        version: 1,
                        request_id: self.key.2.clone(),
                        task: self.task.clone(),
                    }),
        )?;
        let phases = [
            Phase::Prepared,
            Phase::Bound,
            Phase::Launching,
            Phase::Started,
        ];
        require(self.audit.len() == phases.len())?;
        let mut floor = self.wall_ms;
        for (entry, phase) in self.audit.iter().zip(phases) {
            require(entry.phase == phase && entry.time_ms >= floor)?;
            floor = entry.time_ms;
        }
        Ok(())
    }
}

pub(in crate::scoped) struct Evidence {
    live: Live,
    invalidated: Arc<AtomicBool>,
    service: Instance,
    journal: Writer,
    path: PathBuf,
    digest: String,
    log_id: (u64, u64),
    grant: String,
    floor: Mutex<[u64; 2]>,
    task_end: [u64; 2],
}
impl Evidence {
    fn remaining(&self) -> io::Result<u64> {
        let mut floor = self.floor.lock().map_err(|_| invalid())?;
        let now = clocks()?;
        let left = budget(*floor, self.task_end, now).ok_or_else(invalid)?;
        *floor = now;
        Ok(left)
    }
    // A fresh duration is never assigned. The pidfd was opened before the
    // start-tick, boot, executable, log and membership checks, and cannot be
    // retargeted by PID reuse. Never fall back to a numerical PID.
    fn arm(&self) -> io::Result<()> {
        let fd = self.live.pidfd().try_clone_to_owned()?;
        let end = self.task_end;
        let mut floor = *self.floor.lock().map_err(|_| invalid())?;
        let invalidated = Arc::clone(&self.invalidated);
        let start = Instant::now();
        let now = clocks()?;
        require(now[0] >= floor[0] && now[1] >= floor[1])?;
        // Identity was verified before arming. Past the original cutoff the
        // same pidfd is due immediately, but cannot enter the read-only view.
        let limit = budget(floor, end, now).unwrap_or(0);
        let deadline = start
            .checked_add(Duration::from_millis(limit))
            .ok_or_else(invalid)?;
        std::thread::Builder::new()
            .name("scoped-deadline".into())
            .spawn(move || {
                let mut poll = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                loop {
                    // A rollback disables projection. The verified process remains
                    // subject to the earlier of its original deadlines regardless.
                    let mut left = deadline.saturating_duration_since(Instant::now());
                    if let Ok(now) = clocks() {
                        for i in 0..2 {
                            if now[i] < floor[i] {
                                invalidated.store(true, Ordering::Release);
                            }
                            floor[i] = floor[i].max(now[i]);
                            left = left.min(Duration::from_millis(end[i].saturating_sub(now[i])));
                        }
                    } else {
                        invalidated.store(true, Ordering::Release);
                    }
                    if left.is_zero() {
                        invalidated.store(true, Ordering::Release);
                        // The descriptor is the original verified process, never a PID lookup.
                        let rc = unsafe {
                            libc::syscall(
                                libc::SYS_pidfd_send_signal,
                                fd.as_raw_fd(),
                                libc::SIGKILL,
                                std::ptr::null::<libc::siginfo_t>(),
                                0,
                            )
                        };
                        if rc < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
                        {
                            use std::io::Write;
                            let _ = writeln!(
                                io::stderr(),
                                "agentd: scoped: deadline enforcement failed"
                            );
                        }
                        return;
                    }
                    let result =
                        unsafe { libc::poll(&mut poll, 1, left.as_millis().clamp(1, 100) as i32) };
                    if result > 0 && poll.revents & libc::POLLIN != 0 {
                        return;
                    }
                    if result != 0
                        && !(result < 0
                            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted)
                    {
                        invalidated.store(true, Ordering::Release);
                        std::thread::sleep(left.min(Duration::from_millis(50)));
                    }
                }
            })?;
        Ok(())
    }
    fn verify_identity(&self, grant: &Grant) -> io::Result<()> {
        require(self.grant == grant.digest()?)?;
        self.live.verify()?;
        let current = private(&self.path.join("journal"))?;
        let held = self.journal.lock_id()?;
        let m = fs::symlink_metadata(self.path.join("journal/writer.lock"))?;
        require(m.is_file() && held == (m.dev(), m.ino()) && current.metadata()?.nlink() > 0)?;
        require(abi::sha256::sha256_hex(&self.journal.read()?) == self.digest)?;
        open_log(&self.path, self.log_id)?;
        self.service.verify()
    }
    fn verify(&self, grant: &Grant) -> io::Result<()> {
        self.remaining()?;
        self.verify_identity(grant)?;
        self.remaining().map(|_| ())
    }
}

pub(super) fn open_log(base: &Path, id: (u64, u64)) -> io::Result<File> {
    let dir = private(base)?;
    let log = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}/log", dir.as_raw_fd()))?;
    let m = log.metadata()?;
    require(
        m.is_file()
            && m.uid() == 0
            && m.gid() == 0
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o600
            && (m.dev(), m.ino()) == id,
    )?;
    Ok(log)
}

fn candidate(root: &Root, seal: &Seal, auth: &Authority) -> io::Result<OwnedTask> {
    let path = root.path.join(&seal.task.instance_id);
    let journal = Writer::acquire(private(&path.join("journal"))?, 0, false)?;
    let bytes = journal.read()?;
    require(bytes.len() <= 64 * 1024 && abi::sha256::sha256_hex(&bytes) == seal.digest)?;
    let r: Record = serde_json::from_slice(&bytes)?;
    require(serde_json::to_vec(&r)? == bytes && r.phase == Phase::Started)?;
    let grant = auth.restored_grant(r.key.1, &r.grant_sha256, r.grant_boot_deadline_ms)?;
    r.validate_started(seal, &grant)?;
    let service = Instance::open(&grant)?;
    let log = open_log(&path, r.log_id)?;
    let live = Live::open(&r, &root.cfg, &grant)?;
    let evidence = Arc::new(Evidence {
        live,
        invalidated: Arc::new(AtomicBool::new(false)),
        service,
        journal,
        path,
        digest: seal.digest.clone(),
        log_id: r.log_id,
        grant: r.grant_sha256.clone(),
        floor: Mutex::new([r.wall_floor()?, r.boot_ms]),
        task_end: super::earliest(
            [r.wall_deadline_ms, r.boot_deadline_ms],
            [r.grant_expires_ms, r.grant_boot_deadline_ms],
            [r.request_wall_ms, r.request_boot_ms],
        ),
    });
    evidence.verify_identity(&grant)?;
    evidence.arm()?;
    evidence.remaining()?;
    let mut row = OwnedTask::new(
        &grant,
        r.task,
        TaskState::Running,
        r.template_id,
        r.limits,
        Some(log),
        clocks()?[0],
    )
    .map_err(|_| invalid())?;
    row.evidence = Some(evidence);
    Ok(row)
}

pub(in crate::scoped) fn visible(row: &OwnedTask, grant: &Grant) -> bool {
    row.evidence.as_ref().is_none_or(|e| {
        if e.invalidated.load(Ordering::Acquire) {
            return false;
        }
        if e.verify(grant).is_err() {
            e.invalidated.store(true, Ordering::Release);
            return false;
        }
        !e.invalidated.load(Ordering::Acquire)
    })
}

/// Check only the instances in the actual projected reply after audit I/O.
pub(in crate::scoped) fn still_current(
    table: &OwnedTable,
    grant: &Grant,
    bytes: &[u8],
    target: Option<&TaskRef>,
) -> bool {
    let valid = |task: &TaskRef| {
        table
            .lookup(task.aid, &task.instance_id)
            .is_some_and(|row| visible(row, grant))
    };
    if let Some(task) = target {
        return valid(task);
    }
    if !table.rows().any(|row| row.evidence.is_some()) {
        return true;
    }
    matches!(wire::decode_response(bytes),Ok(Response::List{tasks,..}) if tasks.iter().all(|row|valid(&row.task)))
}

/// Acquire and freeze even if the corresponding service has no tasks. Failure
/// to verify the query side never removes an exclusion from the ordinary side.
fn freeze(cfg: &Config, pin: &Path) -> io::Result<Authority> {
    let authority = Authority::open(cfg, pin)?;
    authority.freeze_for_restart()?;
    Ok(authority)
}

pub(crate) struct Startup {
    pub authority: Option<Authority>,
    pub sweep: bool,
    pub templates: Vec<PathBuf>,
    pub reconciliation: super::Reconciliation,
}

pub(crate) fn restore(
    table: &mut Table,
    configured: Option<(&Config, &Path)>,
    conflicts: impl Fn(&TaskRef, Option<u32>) -> bool,
) -> Startup {
    let mut outcome = Startup {
        authority: None,
        sweep: true,
        templates: Vec::new(),
        reconciliation: Default::default(),
    };
    let mut inventory = catalog::load().unwrap_or_else(|_| {
        outcome.sweep = false;
        outcome.reconciliation.pending = 1;
        None
    });
    let mut matched = false;
    let roots = inventory
        .as_ref()
        .map(|(_, i)| i.roots.clone())
        .unwrap_or_default();
    for root in roots.values() {
        outcome.templates.push(root.cfg.template_dir.clone());
        for (name, seal) in &root.tasks {
            if name != &seal.task.instance_id
                || !probe_instance(name)
                || table
                    .protect_scoped(&seal.task, seal.log, seal.pid)
                    .is_err()
            {
                outcome.sweep = false;
            }
        }
    }
    if !outcome.sweep {
        use std::io::Write;
        let _ = writeln!(
            io::stderr(),
            "agentd: scoped: recovery inventory unavailable or conflicting, adoption disabled"
        );
        table.quarantine_recovery();
    }
    for (key, root) in roots {
        let selected = configured.is_some_and(|(cfg, pin)| {
            pin == root.pin && serde_json::to_vec(cfg).ok() == serde_json::to_vec(&root.cfg).ok()
        });
        matched |= selected;
        let stopping = inventory
            .as_ref()
            .is_some_and(|(_, i)| i.stopping.is_some());
        let authority = freeze(&root.cfg, &root.pin).and_then(|auth| {
            // Resume a stop interrupted between its global fence and the last
            // individual revocation. This never reopens a listener.
            if stopping {
                auth.stop_for_downgrade()?;
            }
            Ok(auth)
        });
        let Ok(auth) = authority else {
            outcome.reconciliation.pending += root.tasks.len().max(1);
            continue;
        };
        if !outcome.sweep || root.check().is_err() {
            outcome.reconciliation.pending += root.tasks.len().max(1);
            continue;
        }
        let Ok(_records) = private(&root.path).and_then(|d| Writer::acquire(d, 0, false)) else {
            outcome.reconciliation.pending += root.tasks.len().max(1);
            continue;
        };
        let Some((index, inventory)) = inventory.as_mut() else {
            continue;
        };
        let Ok(counts) = super::reconcile::scan(index, inventory, &key, &conflicts) else {
            outcome.reconciliation.pending += root.tasks.len().max(1);
            outcome.authority = None;
            outcome.sweep = false;
            table.quarantine_recovery();
            return outcome;
        };
        outcome.reconciliation.terminal += counts.terminal;
        outcome.reconciliation.pending += counts.pending;
        if !selected || inventory.stopping.is_some() {
            continue;
        }
        let updated = &inventory.roots[&key];
        for seal in updated
            .tasks
            .values()
            .filter(|s| s.observed == Some(super::reconcile::Finding::Started))
        {
            if let Ok(row) = candidate(updated, seal, &auth) {
                if table.publish_restored(row).is_err() {
                    return outcome;
                }
                outcome.reconciliation.pending -= 1;
                outcome.reconciliation.active += 1;
            }
        }
        outcome.authority = Some(auth);
    }
    if let Some((cfg, pin)) = configured {
        if !matched
            && !inventory
                .as_ref()
                .is_some_and(|(_, i)| i.stopping.is_some())
        {
            let auth = freeze(cfg, pin);
            if outcome.sweep {
                outcome.authority = auth.ok();
            }
        }
    }
    outcome
}
