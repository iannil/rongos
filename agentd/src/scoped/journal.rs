//! Single fresh, exclusive journal per offline probe. Never recover a launch
//! capability from bytes. Any error consumes it, including ambiguous sync errors.
//! The parent retains reservations and reconciles uncertain outcomes separately.
use super::{
    authority::Probe,
    config::private_directory,
    identity::{Grant, ProcessIdentity},
    store::{probe_instance, Writer},
    template::{Approval, Plan},
    wire::{self, Limits, Request, Response, TaskRef},
};
use crate::auth::PeerCred;
use serde::Serialize;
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Child {
    pub pid: u32,
    pub start_ticks: u64,
    pub boot_id: String,
    pub cgroup: String,
    pub cgroup_id: (u64, u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(super) enum Phase {
    Prepared,
    Bound,
    Launching,
    Started,
    Failed,
    Exited,
}

/// Present only after the parent confirms cleanup. Status is the raw waitpid value.
#[derive(Serialize)]
#[serde(tag = "kind")]
enum Cleanup {
    NoFork,
    Reaped { status: i32 },
}

type CreateKey = (String, u64, String);

#[derive(Serialize)]
struct Audit {
    phase: Phase,
    time_ms: u64,
}

// Each phase timestamp is a completed transition in the enclosing record's
// principal, epoch, request and instance. No raw parameters or log contents.
#[derive(Serialize)]
pub(super) struct CreateRecord {
    format: u8,
    pub(super) key: CreateKey,
    input_sha256: String,
    grant_sha256: String,
    uid: u32,
    scope: String,
    service: ProcessIdentity,
    pub(super) task: TaskRef,
    template_id: String,
    manifest_sha256: String,
    entry_sha256: String,
    asset_sha256: Option<String>,
    workspace_id: String,
    worker_uid: u32,
    worker_gid: u32,
    limits: Limits,
    pub(super) wall_ms: u64,
    pub(super) boot_ms: u64,
    pub(super) wall_deadline_ms: u64,
    pub(super) boot_deadline_ms: u64,
    grant_expires_ms: u64,
    grant_boot_deadline_ms: u64,
    log_id: (u64, u64),
    child: Option<Child>,
    response: Option<Response>,
    cleanup: Option<Cleanup>,
    phase: Phase,
    audit: Vec<Audit>,
}

impl CreateRecord {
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
        Arc::new(self).prepare_shared(input, verify)
    }

    /// Verify the same real service by pidfd before and after the commit. The
    /// caller may only create resources and fork after successful return.
    pub(in crate::scoped) fn prepare_shared(
        self: &Arc<Self>,
        input: Input<'_>,
        verify: impl FnMut(&Grant) -> io::Result<()>,
    ) -> io::Result<Transaction> {
        let g = self.check_plan(&input)?;
        if input.task.aid == 0 || !probe_instance(&input.task.instance_id) {
            return Err(invalid());
        }
        let p = input.plan;
        let a = &p.approval;
        let mut record = CreateRecord {
            format: 2,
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
        record.advance(Phase::Prepared)?;
        let mut journal = Journal::fresh(input.dir, input.log)?;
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
        r.advance(Phase::Bound)?;
        r.child = Some(child);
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
    /// Only after the parent consumes the matching reaper event and cleans up.
    /// Take first: even a late sync failure permanently fences this result.
    pub(in crate::scoped) fn exited(&mut self, status: i32) -> io::Result<()> {
        let (mut record, mut journal) = self.0.take().ok_or_else(invalid)?;
        // Linux waitpid: exit code in the high byte, or signal and core bit
        // in the low byte. Reject stops, continuations and malformed values.
        let normal = u16::try_from(status).is_ok() && status & 0xff == 0;
        let signaled = u8::try_from(status).is_ok()
            && (1..=libc::SIGRTMAX()).contains(&libc::WTERMSIG(status));
        if !normal && !signaled {
            return Err(invalid());
        }
        record.advance(Phase::Exited)?;
        record.cleanup = Some(Cleanup::Reaped { status });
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
