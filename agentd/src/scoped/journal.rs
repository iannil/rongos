//! Single fresh, exclusive journal per offline probe. Never recover a launch
//! capability from bytes. Any error consumes it, including ambiguous sync errors.
//! The parent retains reservations and reconciles uncertain outcomes separately.
use super::{
    authority::Probe,
    config::private_directory,
    identity::{Grant, ProcessIdentity},
    launch::require,
    store::{probe_instance, Writer},
    template::{Approval, Plan},
    wire::{self, Limits, Request, Response, TaskRef},
};
use crate::auth::PeerCred;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid probe transaction")
}

/// Bind the validated, length-prefixed canonical request to the entire approval.
/// An exhaustive pattern keeps new approval fields from silently going unhashed.
pub(in crate::scoped) fn fingerprint(request: &Request, approval: &Approval) -> io::Result<String> {
    if !matches!(request, Request::Spawn { .. }) {
        return Err(invalid());
    }
    let mut bytes = wire::encode_request(request).map_err(|_| invalid())?;
    let Approval {
        principal,
        scope,
        epoch,
        template_id,
        workspace_id,
        manifest_sha256,
        worker_uid,
        worker_gid,
    } = approval;
    serde_json::to_writer(
        &mut bytes,
        &(
            principal,
            scope,
            epoch,
            template_id,
            workspace_id,
            manifest_sha256,
            worker_uid,
            worker_gid,
        ),
    )?;
    Ok(abi::sha256::sha256_hex(&bytes))
}

/// All fields come from the trusted parent. Keep the original deadline and
/// kernel credentials, the pinned A4.1 inputs and exclusive log throughout.
pub(crate) struct Input<'a> {
    pub plan: &'a Plan,
    pub peer: &'a ProcessIdentity,
    pub cred: PeerCred,
    pub request: &'a Request,
    pub task: TaskRef,
    pub deadline: Instant,
    pub log: &'a File,
    pub dir: &'a Path,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Child {
    pub pid: u32,
    pub start_ticks: u64,
    pub boot_id: String,
    pub cgroup: String,
    pub cgroup_id: (u64, u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum Phase {
    Prepared,
    Bound,
    Launching,
    Started,
    Failed,
    Exited,
}

/// Present only after the parent confirms cleanup. Status is the raw waitpid value.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind")]
pub(super) enum Cleanup {
    NoFork,
    Unreleased,
    Reaped { status: i32 },
    /// The adopting daemon observed the exit on the pinned descriptor and
    /// reclaimed the empty leaf. It is not the parent, so no waitpid status
    /// exists and none may be fabricated.
    Observed,
}

type CreateKey = (String, u64, String);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Audit {
    pub(super) phase: Phase,
    pub(super) time_ms: u64,
}

// Each phase timestamp is a completed transition in the enclosing record's
// principal, epoch, request and instance. No raw parameters or log contents.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateRecord {
    pub(super) format: u8,
    pub(super) key: CreateKey,
    pub(super) input_sha256: String,
    pub(super) grant_sha256: String,
    pub(super) uid: u32,
    pub(super) scope: String,
    pub(super) service: ProcessIdentity,
    pub(super) task: TaskRef,
    pub(super) template_id: String,
    pub(super) manifest_sha256: String,
    pub(super) entry_sha256: String,
    pub(super) asset_sha256: Option<String>,
    pub(super) workspace_id: String,
    pub(super) worker_uid: u32,
    pub(super) worker_gid: u32,
    pub(super) limits: Limits,
    pub(super) wall_ms: u64,
    pub(super) boot_ms: u64,
    pub(super) request_wall_ms: u64,
    pub(super) request_boot_ms: u64,
    pub(super) wall_deadline_ms: u64,
    pub(super) boot_deadline_ms: u64,
    pub(super) grant_expires_ms: u64,
    pub(super) grant_boot_deadline_ms: u64,
    pub(super) log_id: (u64, u64),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) group: Option<(String, (u64, u64))>,
    pub(super) child: Option<Child>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) wait_status: Option<i32>,
    pub(super) response: Option<Response>,
    pub(super) cleanup: Option<Cleanup>,
    pub(super) phase: Phase,
    pub(super) audit: Vec<Audit>,
}

/// Linux waitpid reports an exit code in the high byte, or a signal and
/// optional core bit in the low byte. Stops and continuations are not exits.
pub(in crate::scoped) fn valid_wait_status(status: i32) -> bool {
    (u16::try_from(status).is_ok() && status & 0xff == 0)
        || (u8::try_from(status).is_ok()
            && (1..=libc::SIGRTMAX()).contains(&libc::WTERMSIG(status)))
}

impl CreateRecord {
    fn check_group(&self) -> io::Result<()> {
        // recovery_group and reconcile_empty verify the delegated parent on
        // disk. Compare its original path here without normalizing aliases.
        let (path, (dev, ino)) = self.group.as_ref().ok_or_else(invalid)?;
        let (parent, leaf) = path
            .strip_prefix('/')
            .and_then(|s| s.rsplit_once('/'))
            .ok_or_else(invalid)?;
        if self.format != 4
            || *ino == 0
            || parent
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            || !probe_instance(&self.task.instance_id)
            || leaf.strip_prefix("task-") != Some(self.task.instance_id.as_str())
            || self.child.as_ref().is_some_and(|c| {
                c.cgroup != *path
                    || c.cgroup_id.0 != *dev
                    || c.cgroup_id.1 == 0
                    || c.cgroup_id.1 == *ino
            })
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Recovery has verified resource absence and excluded any release. A
    /// blocked child may have existed, so neither NoFork nor a status is known.
    pub(in crate::scoped) fn finish_unreleased(&mut self) -> io::Result<()> {
        self.check_group()?;
        let phases: &[Phase] = match (self.phase, &self.child) {
            (Phase::Prepared, None) => &[Phase::Prepared],
            (Phase::Bound, Some(_)) => &[Phase::Prepared, Phase::Bound],
            _ => return Err(invalid()),
        };
        if self.cleanup.is_some()
            || self.response.is_some()
            || self.wait_status.is_some()
            || !self
                .audit
                .iter()
                .map(|a| a.phase)
                .eq(phases.iter().copied())
        {
            return Err(invalid());
        }
        self.advance(Phase::Failed)?;
        self.cleanup = Some(Cleanup::Unreleased);
        self.response = Some(Response::Error {
            version: 1,
            request_id: self.key.2.clone(),
            code: abi::EIO,
        });
        Ok(())
    }

    fn check_started(&self) -> io::Result<()> {
        self.check_group()?;
        if self.phase != Phase::Started
            || self.child.is_none()
            || self.cleanup.is_some()
            || !self.audit.iter().map(|a| a.phase).eq([
                Phase::Prepared,
                Phase::Bound,
                Phase::Launching,
                Phase::Started,
            ])
            || !matches!(&self.response, Some(Response::Spawned {version: 1, request_id, task})
                if request_id == &self.key.2 && task == &self.task)
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Called only once the original leaf is confirmed removed.
    pub(in crate::scoped) fn finish_reaped(&mut self) -> io::Result<()> {
        self.check_started()?;
        let status = self
            .wait_status
            .filter(|s| valid_wait_status(*s))
            .ok_or_else(invalid)?;
        self.advance(Phase::Exited)?;
        self.cleanup = Some(Cleanup::Reaped { status });
        Ok(())
    }

    /// The same proof standard as `finish_reaped`, minus the waitpid value:
    /// the adopting daemon watched the pinned child exit and proved the leaf
    /// empty. Being unrelated to the child, it records the exit without a
    /// status instead of inventing one.
    pub(in crate::scoped) fn finish_observed(&mut self) -> io::Result<()> {
        self.check_started()?;
        require(self.wait_status.is_none())?;
        self.advance(Phase::Exited)?;
        self.cleanup = Some(Cleanup::Observed);
        Ok(())
    }

    /// The latest phase was sampled before taking the authority lock. A later
    /// wall clock must not regress even if it still exceeds preflight time.
    pub(super) fn wall_floor(&self) -> io::Result<u64> {
        self.audit
            .last()
            .filter(|a| a.phase == self.phase)
            .map(|a| a.time_ms.max(self.wall_ms))
            .ok_or_else(invalid)
    }

    fn advance(&mut self, phase: Phase) -> io::Result<()> {
        match (self.phase, phase) {
            (Phase::Prepared, Phase::Prepared) if self.audit.is_empty() => {}
            (Phase::Prepared, Phase::Bound)
            | (Phase::Bound, Phase::Launching)
            | (Phase::Launching, Phase::Started)
            | (Phase::Prepared | Phase::Bound, Phase::Failed)
            | (Phase::Started, Phase::Exited) => {}
            _ => return Err(invalid()),
        }
        let time_ms = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| invalid())?
                .as_millis(),
        )
        .map_err(|_| invalid())?;
        if time_ms < self.wall_ms || self.audit.last().is_some_and(|a| a.time_ms > time_ms) {
            return Err(invalid());
        }
        self.phase = phase;
        self.audit.push(Audit { phase, time_ms });
        Ok(())
    }
}

fn log_id(file: &File) -> io::Result<(u64, u64)> {
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o7777 != 0o600 {
        return Err(invalid());
    }
    Ok((m.dev(), m.ino()))
}

pub(super) struct Journal {
    path: PathBuf,
    dir: File,
    writer: Writer,
    log: File,
    previous: Option<Vec<u8>>,
    registration: Option<super::recovery::Registration>,
}
impl Journal {
    fn fresh(path: &Path, log: &File) -> io::Result<Self> {
        let dir = private_directory(path).map_err(|_| invalid())?;
        if fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?
            .next()
            .is_some()
        {
            return Err(invalid());
        }
        let writer = Writer::acquire(dir.try_clone()?, 0, true)?;
        Ok(Self {
            path: path.into(),
            dir,
            writer,
            log: log.try_clone()?,
            previous: None,
            registration: None,
        })
    }
    pub(super) fn check(&self, record: &CreateRecord) -> io::Result<()> {
        let current = private_directory(&self.path)
            .map_err(|_| invalid())?
            .metadata()?;
        let pinned = self.dir.metadata()?;
        if (current.dev(), current.ino()) != (pinned.dev(), pinned.ino())
            || log_id(&self.log)? != record.log_id
        {
            return Err(invalid());
        }
        self.writer.lock_id()?;
        for entry in fs::read_dir(format!("/proc/self/fd/{}", self.dir.as_raw_fd()))? {
            let name = entry?.file_name();
            if name != "writer.lock" && !(name == "state" && self.previous.is_some()) {
                return Err(invalid());
            }
        }
        if let Some(bytes) = &self.previous {
            if self.writer.read()? != *bytes {
                return Err(invalid());
            }
        }
        Ok(())
    }
    pub(super) fn save(&mut self, record: &CreateRecord) -> io::Result<()> {
        self.check(record)?;
        let bytes = serde_json::to_vec(record)?;
        self.writer.begin_handoff()?;
        // Seal the exclusion first. A crash between the two commits may leave
        // an unpublishable intent, never a durable child missing from discovery.
        if let Some(registration) = &self.registration {
            registration.record(record, self.previous.as_deref(), &bytes)?;
        }
        #[cfg(test)]
        if let Some((phase, fault)) = FAIL.get() {
            if phase == record.phase {
                FAIL.set(None);
                super::store::fail_next(fault);
            }
        }
        self.writer.commit(&bytes)?;
        self.writer.finish_handoff()?;
        self.previous = Some(bytes);
        self.check(record)
    }
}

struct Active {
    probe: Arc<Probe>,
    record: CreateRecord,
    journal: Journal,
    deadline: Instant,
}

pub(crate) struct Transaction(Option<Active>);
pub(crate) struct Released(Active);

/// A result holds the journal lock, never the authority to release a child.
pub(in crate::scoped) struct Saved(Option<(CreateRecord, Journal)>);

impl Active {
    fn save_result(mut self, response: Response) -> io::Result<Saved> {
        self.record.response = Some(response);
        self.journal.save(&self.record)?;
        Ok(Saved(Some((self.record, self.journal))))
    }
}

impl Probe {
    #[cfg(test)]
    pub(crate) fn prepare(
        self,
        input: Input<'_>,
        verify: impl FnMut(&Grant) -> io::Result<()>,
    ) -> io::Result<Transaction> {
        Arc::new(self).prepare_shared(None, None, input, verify)
    }

    /// Verify the same real service by pidfd before and after the commit. The
    /// caller may only create resources and fork after successful return.
    pub(in crate::scoped) fn prepare_shared(
        self: &Arc<Self>,
        registration: Option<super::recovery::Registration>,
        group: Option<(String, (u64, u64))>,
        input: Input<'_>,
        verify: impl FnMut(&Grant) -> io::Result<()>,
    ) -> io::Result<Transaction> {
        let g = self.check_plan(&input)?;
        if input.task.aid == 0 || !probe_instance(&input.task.instance_id) {
            return Err(invalid());
        }
        let p = input.plan;
        let a = &p.approval;
        // Sample both clocks BEFORE taking the remaining request budget. The
        // persisted endpoints may be slightly earlier, never a fresh timeout.
        let wall = super::launch::millis(libc::CLOCK_REALTIME).ok_or_else(invalid)?;
        let boot = super::launch::millis(libc::CLOCK_BOOTTIME).ok_or_else(invalid)?;
        let left = u64::try_from(
            input
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis(),
        )
        .map_err(|_| invalid())?;
        let mut record = CreateRecord {
            format: if group.is_some() { 4 } else { 3 },
            group,
            wait_status: None,
            request_wall_ms: wall.checked_add(left).ok_or_else(invalid)?,
            request_boot_ms: boot.checked_add(left).ok_or_else(invalid)?,
            key: (g.principal.clone(), g.epoch, p.request_id.clone()),
            input_sha256: fingerprint(input.request, a)?,
            grant_sha256: g.digest()?,
            uid: g.uid,
            scope: g.scope.clone(),
            service: input.peer.clone(),
            task: input.task,
            template_id: a.template_id.clone(),
            manifest_sha256: a.manifest_sha256.clone(),
            entry_sha256: p.entry_sha256.clone(),
            asset_sha256: p.asset_sha256.clone(),
            workspace_id: a.workspace_id.clone(),
            worker_uid: a.worker_uid,
            worker_gid: a.worker_gid,
            limits: p.limits.clone(),
            wall_ms: p.now_ms,
            boot_ms: p.boot_ms,
            wall_deadline_ms: p.wall_deadline_ms,
            boot_deadline_ms: p.boot_deadline_ms,
            grant_expires_ms: p.grant_expires_ms,
            grant_boot_deadline_ms: p.grant_boot_deadline_ms,
            log_id: log_id(input.log)?,
            child: None,
            response: None,
            cleanup: None,
            phase: Phase::Prepared,
            audit: vec![],
        };
        #[cfg(not(test))]
        if registration.is_none() {
            return Err(invalid());
        }
        if registration.is_some() || record.group.is_some() {
            record.check_group()?;
        }
        record.advance(Phase::Prepared)?;
        let mut journal = Journal::fresh(input.dir, input.log)?;
        journal.registration = registration;
        self.authorized(&record, input.deadline, verify, &mut journal, || Ok(()))?;
        Ok(Transaction(Some(Active {
            probe: Arc::clone(self),
            record,
            journal,
            deadline: input.deadline,
        })))
    }
}

impl Transaction {
    /// The parent has verified the blocked process, actual leaf and membership.
    pub(crate) fn bind(&mut self, child: Child) -> io::Result<()> {
        let mut t = self.0.take().ok_or_else(invalid)?;
        let r = &mut t.record;
        let identity = ProcessIdentity {
            boot_id: child.boot_id.clone(),
            pid: child.pid,
            start_ticks: child.start_ticks,
            unit_instance: r.task.instance_id.clone(),
            cgroup: child.cgroup.clone(),
        };
        if !identity.valid()
            || child.pid == r.service.pid
            || child.boot_id != r.service.boot_id
            || child.cgroup_id.1 == 0
            || !child
                .cgroup
                .ends_with(&format!("/task-{}", r.task.instance_id))
        {
            return Err(invalid());
        }
        r.child = Some(child);
        if r.group.is_some() {
            r.check_group()?;
        }
        r.advance(Phase::Bound)?;
        t.journal.save(r)?;
        self.0 = Some(t);
        Ok(())
    }

    /// The parent must first prove cleanup and either no fork or a reaped
    /// pre-exec refusal. Any bind error or release attempt consumed this handle.
    pub(in crate::scoped) fn failed(self, code: u16, status: Option<i32>) -> io::Result<Saved> {
        let mut t = self.0.ok_or_else(invalid)?;
        if code != abi::EIO {
            return Err(invalid());
        }
        let cleanup = match status {
            None if t.record.phase == Phase::Prepared => Cleanup::NoFork,
            // Exact Linux waitpid encoding of _exit(125) in launch::child.
            Some(status) if status == 125 << 8 => Cleanup::Reaped { status },
            _ => return Err(invalid()),
        };
        t.record.advance(Phase::Failed)?;
        t.record.cleanup = Some(cleanup);
        let request_id = t.record.key.2.clone();
        t.save_result(Response::Error {
            version: 1,
            request_id,
            code,
        })
    }

    /// Recheck the real peer, child, pinned inputs, membership and isolation on
    /// both sides of Launching. Send exactly one nonblocking barrier signal.
    pub(crate) fn release(
        &mut self,
        mut verify: impl FnMut(&Grant, &Child) -> io::Result<()>,
        send: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<Released> {
        let mut t = self.0.take().ok_or_else(invalid)?;
        t.record.advance(Phase::Launching)?;
        let child = t.record.child.as_ref().ok_or_else(invalid)?;
        t.probe.authorized(
            &t.record,
            t.deadline,
            |g| verify(g, child),
            &mut t.journal,
            send,
        )?;
        Ok(Released(t))
    }
}

impl Released {
    #[cfg(test)]
    pub(crate) fn confirm(
        self,
        receive: impl FnOnce() -> io::Result<(TaskRef, Child)>,
    ) -> io::Result<TaskRef> {
        match self.confirm_saved(receive)?.response()? {
            Response::Spawned { task, .. } => Ok(task),
            _ => Err(invalid()),
        }
    }

    /// Outside the authority lock. Only the trusted parent's dedicated post-exec
    /// ready receiver may attest the instance. EOF and timeout are errors.
    pub(in crate::scoped) fn confirm_saved(
        self,
        receive: impl FnOnce() -> io::Result<(TaskRef, Child)>,
    ) -> io::Result<Saved> {
        let mut t = self.0;
        let (task, child) = receive()?;
        if task != t.record.task || Some(&child) != t.record.child.as_ref() {
            return Err(invalid());
        }
        t.record.advance(Phase::Started)?;
        let request_id = t.record.key.2.clone();
        t.save_result(Response::Spawned {
            version: 1,
            request_id,
            task,
        })
    }
}

impl Saved {
    /// Consume the sole reaper receipt before cleanup. A failed sync fences
    /// the result even if the new bytes became visible on disk.
    pub(in crate::scoped) fn save_wait_status(&mut self, status: i32) -> io::Result<()> {
        let (mut record, mut journal) = self.0.take().ok_or_else(invalid)?;
        record.check_started()?;
        if record.wait_status.is_some() || !valid_wait_status(status) {
            return Err(invalid());
        }
        record.wait_status = Some(status);
        journal.save(&record)?;
        self.0 = Some((record, journal));
        Ok(())
    }

    /// Only after cleanup. Never turn a failed receipt commit into Exited.
    pub(in crate::scoped) fn exited(&mut self, status: i32) -> io::Result<()> {
        let (mut record, mut journal) = self.0.take().ok_or_else(invalid)?;
        if record.wait_status == Some(status) {
            record.finish_reaped()?;
        } else {
            // Only the legacy synthetic fixtures have no group or receipt step.
            #[cfg(not(test))]
            return Err(invalid());
            #[cfg(test)]
            {
                if record.format != 3
                    || record.group.is_some()
                    || record.wait_status.is_some()
                    || !valid_wait_status(status)
                {
                    return Err(invalid());
                }
                record.advance(Phase::Exited)?;
                record.cleanup = Some(Cleanup::Reaped { status });
            }
        }
        journal.save(&record)?;
        self.0 = Some((record, journal));
        Ok(())
    }

    /// Caller separately reauthorizes the current request before reading.
    pub(in crate::scoped) fn response(&self) -> io::Result<Response> {
        let (record, journal) = self.0.as_ref().ok_or_else(invalid)?;
        journal.check(record)?;
        record.response.clone().ok_or_else(invalid)
    }
}

#[cfg(test)]
thread_local! {static FAIL:std::cell::Cell<Option<(Phase,super::store::Fault)>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
pub(super) fn fail_commit(phase: Phase, fault: super::store::Fault) {
    FAIL.set(Some((phase, fault)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn prepared() -> Value {
        json!({
            "format": 4, "key": ["service", 1, "req"], "input_sha256": "a".repeat(64),
            "grant_sha256": "b".repeat(64), "uid": 1001, "scope": "area",
            "service": {"pid": 42, "start_ticks": 9, "boot_id": "boot",
                        "unit_instance": "unit", "cgroup": "/service"},
            "task": {"aid": 4, "instance_id": "ab".repeat(16)}, "template_id": "probe",
            "manifest_sha256": "c".repeat(64), "entry_sha256": "d".repeat(64),
            "asset_sha256": null, "workspace_id": "area", "worker_uid": 2000, "worker_gid": 2002,
            "limits": {"cpu_ms": 50, "mem_bytes": 67108864, "pids_max": 1, "wall_ms": 1000},
            "wall_ms": 10, "boot_ms": 2, "request_wall_ms": 500, "request_boot_ms": 492,
            "wall_deadline_ms": 1010, "boot_deadline_ms": 1002, "grant_expires_ms": 2000,
            "grant_boot_deadline_ms": 1992, "log_id": [8, 9], "child": null,
            "group": [format!("/scoped/task-{}", "ab".repeat(16)), [7, 10]],
            "response": null, "cleanup": null, "phase": "Prepared",
            "audit": [{"phase": "Prepared", "time_ms": 11}]
        })
    }

    fn bound() -> Value {
        let mut data = prepared();
        data["child"] = json!({"pid": 55, "start_ticks": 77, "boot_id": "boot",
                              "cgroup": data["group"][0], "cgroup_id": [7, 11]});
        data["phase"] = json!("Bound");
        data["audit"]
            .as_array_mut()
            .unwrap()
            .push(json!({"phase":"Bound", "time_ms":12}));
        data
    }

    fn started() -> Value {
        let mut data = bound();
        data["phase"] = json!("Started");
        data["audit"].as_array_mut().unwrap().extend([
            json!({"phase":"Launching", "time_ms":13}),
            json!({"phase":"Started", "time_ms":14}),
        ]);
        data["response"] =
            json!({"result":"spawned", "version":1, "request_id":"req", "task":data["task"]});
        data
    }

    #[test]
    fn durable_group_roundtrips_without_changing_legacy_records() {
        let mut data = prepared();
        for format in [4, 3] {
            if format == 3 {
                data["format"] = json!(3);
                data.as_object_mut().unwrap().remove("group");
            }
            let record: CreateRecord = serde_json::from_value(data.clone()).unwrap();
            assert_eq!(serde_json::to_value(record).unwrap(), data);
        }
    }

    #[test]
    fn group_binds_exact_delegated_path_and_independent_parent() {
        for (parent, valid) in [
            ("/managed/scoped", true),
            ("/workers", true),
            ("/managed//scoped", false),
            ("/managed/./scoped", false),
            ("/managed/../scoped", false),
            ("managed", false),
            ("", false),
            ("/managed/", false),
        ] {
            let mut data = bound();
            let path = json!(format!("{parent}/task-{}", "ab".repeat(16)));
            data["group"][0] = path.clone();
            data["child"]["cgroup"] = path;
            let mut r: CreateRecord = serde_json::from_value(data).unwrap();
            assert_eq!(r.finish_unreleased().is_ok(), valid, "{parent}");
        }
        for id in [[7, 11], [8, 10], [7, 0]] {
            let mut data = bound();
            data["group"][1] = json!(id);
            let mut r: CreateRecord = serde_json::from_value(data).unwrap();
            assert!(r.finish_unreleased().is_err());
        }
    }

    #[test]
    fn unreleased_is_audited_without_inventing_a_wait_status() {
        for data in [prepared(), bound()] {
            let mut r: CreateRecord = serde_json::from_value(data.clone()).unwrap();
            r.finish_unreleased().unwrap();
            let after = serde_json::to_value(&r).unwrap();
            assert_eq!(after["phase"], "Failed");
            assert_eq!(
                after["audit"].as_array().unwrap().last().unwrap()["phase"],
                "Failed"
            );
            assert_eq!(
                after["response"],
                json!({"result":"error","version":1,"request_id":"req","code":abi::EIO})
            );
            assert_eq!(after["cleanup"], json!({"kind":"Unreleased"}));
            assert!(after.get("wait_status").is_none());
            assert_eq!(after["child"], data["child"]);
            assert!(r.finish_unreleased().is_err());
        }
        for (key, value) in [
            ("phase", json!("Launching")),
            ("wait_status", json!(0)),
            ("response", started()["response"].clone()),
            ("cleanup", json!({"kind":"NoFork"})),
            ("audit", started()["audit"].clone()),
            ("child", Value::Null),
        ] {
            let mut data = bound();
            data[key] = value;
            let mut r: CreateRecord = serde_json::from_value(data.clone()).unwrap();
            assert!(r.finish_unreleased().is_err(), "{key}");
            assert_eq!(serde_json::to_value(r).unwrap(), data);
        }
    }

    #[test]
    fn reaped_requires_exact_started_response_and_terminal_wait_encoding() {
        for status in [
            0,
            255 << 8,
            libc::SIGKILL,
            libc::SIGSEGV | 0x80,
            libc::SIGRTMAX(),
        ] {
            let mut data = started();
            data["wait_status"] = json!(status);
            let mut r: CreateRecord = serde_json::from_value(data.clone()).unwrap();
            assert!(r.finish_unreleased().is_err());
            r.finish_reaped().unwrap();
            let after = serde_json::to_value(&r).unwrap();
            assert_eq!(after["phase"], "Exited");
            assert_eq!(after["audit"][4]["phase"], "Exited");
            assert_eq!(after["response"], data["response"]);
            assert_eq!(after["wait_status"], status);
            assert_eq!(after["cleanup"], json!({"kind":"Reaped", "status":status}));
            assert!(r.finish_reaped().is_err());
        }
        for status in [
            -1,
            0x80,
            0x101,
            0x137f,
            0xffff,
            0x10000,
            libc::SIGRTMAX() + 1,
        ] {
            assert!(!valid_wait_status(status));
        }
        let mut missing: CreateRecord = serde_json::from_value(started()).unwrap();
        assert!(missing.finish_reaped().is_err());
        for (pointer, value) in [
            ("/phase", json!("Launching")),
            ("/wait_status", json!(0xffff)),
            ("/response/request_id", json!("other")),
            ("/response/version", json!(2)),
            ("/response/task/aid", json!(5)),
            ("/response/task/instance_id", json!("cd".repeat(16))),
            ("/response", Value::Null),
            ("/cleanup", json!({"kind":"NoFork"})),
            ("/child", Value::Null),
            ("/group/0", json!("/other")),
            ("/format", json!(3)),
        ] {
            let mut data = started();
            data["wait_status"] = json!(0);
            *data.pointer_mut(pointer).unwrap() = value;
            let mut r: CreateRecord = serde_json::from_value(data.clone()).unwrap();
            assert!(r.finish_reaped().is_err(), "{pointer}");
            assert_eq!(serde_json::to_value(r).unwrap(), data);
        }
    }

    #[test]
    #[ignore = "disposable Linux container root only"]
    fn wait_commit_precedes_cleanup_and_fences_failed_or_duplicate_writes() {
        use super::super::store::Fault;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let root = Path::new("/root").join(std::thread::current().name().unwrap());
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let log = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("log"))
            .unwrap();
        for case in [
            "success",
            "duplicate",
            "invalid",
            "wait_fault",
            "exit_fault",
            "mismatch",
        ] {
            let path = root.join(case);
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            let mut r: CreateRecord = serde_json::from_value(started()).unwrap();
            r.log_id = log_id(&log).unwrap();
            let mut journal = Journal::fresh(&path, &log).unwrap();
            journal.save(&r).unwrap();
            let mut saved = Saved(Some((r, journal)));
            let state =
                || serde_json::from_slice::<Value>(&fs::read(path.join("state")).unwrap()).unwrap();
            if case == "wait_fault" {
                fail_commit(Phase::Started, Fault::FileSync);
            } else if case == "exit_fault" {
                fail_commit(Phase::Exited, Fault::FileSync);
            }
            if matches!(case, "wait_fault" | "invalid") {
                assert!(saved
                    .save_wait_status(if case == "invalid" { 0x137f } else { 9 })
                    .is_err());
                assert!(state().get("wait_status").is_none());
            } else {
                saved.save_wait_status(9).unwrap();
                let pending = state();
                assert_eq!(pending["phase"], "Started");
                assert_eq!(pending["wait_status"], 9);
                assert_eq!(pending["audit"].as_array().unwrap().len(), 4);
                assert!(pending["cleanup"].is_null());
                match case {
                    "success" => {
                        saved.exited(9).unwrap();
                        assert_eq!(state()["phase"], "Exited");
                        assert_eq!(state()["wait_status"], 9);
                        continue;
                    }
                    "mismatch" => assert!(saved.exited(0).is_err()),
                    "duplicate" => assert!(saved.save_wait_status(9).is_err()),
                    _ => assert!(saved.exited(9).is_err()),
                }
                assert_eq!(state(), pending);
            }
            assert!(saved.exited(9).is_err());
            assert!(saved.response().is_err());
            assert_eq!(state()["phase"], "Started");
        }
        fs::remove_dir_all(root).unwrap();
    }
}
