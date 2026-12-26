//! Local UDS drives a single, read-only Worker operation. The scheduler owns the
//! cursor and the only commit path. No workspace, bundle or command comes from a node.
use super::*;
use factory_core::wal::InspectionOrigin;
use FactoryResponse as Reply;

use factory_core::runtime::with_control_deadline;
use std::time::{Duration, Instant};

const RPC_BUDGET: Duration = Duration::from_secs(2);

pub(super) struct Running {
    attempt: u64,
    aid: Aid,
    dispatch: String,
    expected: String,
}

/// A poll is read-only and can give up the service lock. Never trust this
/// captured authorization on return: all of it is checked again at commit.
pub struct Pending {
    uid: u32,
    actor: String,
    role: ActorRole,
    node: String,
    token: String,
    task_id: String,
    attempt: u64,
    aid: Aid,
    dispatch: String,
    deadline: Instant,
}

pub(super) enum Observation {
    Running,
    Unknown,
    Failed(&'static str),
    Finished(String),
}

impl Pending {
    pub(super) fn observe(&self, runtime: &dyn RuntimeClient) -> Observation {
        with_control_deadline(self.deadline, || {
            let Ok(info) = runtime.info(self.aid) else {
                return Observation::Unknown;
            };
            if info.aid != self.aid || info.labels.get("rongos.task") != Some(&self.dispatch) {
                return Observation::Unknown;
            }
            let Some(exit) = info.exit else {
                return Observation::Running;
            };
            if info.state != abi::AgentState::Zombie
                || exit.code != Some(0)
                || exit.signal.is_some()
                || exit.reason != abi::ExitReason::Normal
            {
                return Observation::Failed("inspection Worker failed");
            }
            let output = match runtime.logs(self.aid, 2) {
                Ok(output) => output,
                Err(e) if wait_error_is_transient(&e) => return Observation::Unknown,
                Err(_) => return Observation::Failed("inspection output unavailable"),
            };
            // The AID may have been reaped or reused during a slow log read.
            if runtime.info(self.aid).as_ref() != Ok(&info) {
                return Observation::Unknown;
            }
            Observation::Finished(output)
        })
    }
}

fn unconfirmed() -> Reply {
    Reply::Err {
        code: abi::EAGAIN,
        message: "inspection runtime unconfirmed".into(),
    }
}

fn denied(message: &str) -> Reply {
    Reply::Err {
        code: abi::EPERM,
        message: message.into(),
    }
}

// Equal content gets equal ordinals within one inspection. Even the original
// content digests are unnecessary in argv. Compute the expected report separately.
fn projection(snapshot: &SnapshotManifest) -> Result<(String, String), Reply> {
    let mut groups = BTreeMap::new();
    let mut unique_bytes = 0;
    let mut input = Vec::new();
    for entry in &snapshot.entries {
        let next = groups.len();
        let id = groups.entry(&entry.sha256).or_insert_with(|| {
            unique_bytes += entry.size;
            next
        });
        input.push((*id, entry.size));
    }
    let files = input.len();
    let bytes = snapshot.total_bytes;
    let redundant = bytes
        .checked_sub(unique_bytes)
        .ok_or_else(|| denied("snapshot size mismatch"))?;
    let duplicates = files - groups.len();
    let input = serde_json::to_string(&input).map_err(|_| denied("invalid inspection input"))?;
    if input.len() > 32 * 1024 {
        return Err(denied("inspection input too large"));
    }
    Ok((input, format!("snapshot-v1 files={files} bytes={bytes} duplicates={duplicates} redundant_bytes={redundant}")))
}

impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    pub(super) fn audit_node_error(
        &mut self,
        actor: &str,
        role: ActorRole,
        id: &str,
        resp: Reply,
    ) -> Reply {
        if let Reply::Err { code, message } = &resp {
            // Only fixed local diagnostics are safe. Scheduler/IO errors can
            // include user input, private paths or identifiers from another scope.
            let reason = if message.is_ascii()
                && message.len() <= 80
                && message
                    .bytes()
                    .all(|b| b.is_ascii_alphabetic() || b == b' ')
            {
                message.as_str()
            } else {
                "scheduler refused inspection"
            };
            if let Err(message) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::ToolManage,
                target: format!("inspection:{id}"),
                allowed: false,
                reason: format!("{reason} ({code})"),
            }) {
                return Reply::Err {
                    code: abi::EIO,
                    message,
                };
            }
        }
        resp
    }

    pub(super) fn submit_inspection(&mut self, mut task: TaskRecord) -> Reply {
        if !is_safe_id(&task.task_id, 64)
            || !is_safe_id(&task.line, 48)
            || self.tasks.contains_key(&task.task_id)
            || task.state != TaskState::Queued
            || !task.sandbox_required
            || !Path::new(&task.workspace).is_absolute()
        {
            return denied("invalid or duplicate inspection");
        }
        let Some(origin) = self.inspection_origin(&task.space_id) else {
            return denied("inspection requires a bound space");
        };
        let Ok(ws) = self.validate_workspace(&task.workspace) else {
            return denied("inspection workspace outside root");
        };
        let Some(path) = ws.to_str() else {
            return denied("invalid inspection path");
        };
        task.workspace = path.into();
        let Ok(snapshot) = self.workspace_snapshot(&task.workspace) else {
            return denied("invalid inspection snapshot");
        };
        if let Err(e) = projection(&snapshot) {
            return e;
        }
        match self.scheduler_commit(&FactoryWalOp::InspectionSubmit {
            task,
            root_digest: snapshot.root_digest,
            origin: Some(origin),
        }) {
            Ok(()) => Reply::Ok,
            Err(e) => e,
        }
    }

    fn inspection_origin(&self, space: &str) -> Option<InspectionOrigin> {
        match self.memberships.organization_of(&self.spaces, space) {
            Ok(Some(org)) => Some(InspectionOrigin::Organization(org)),
            Ok(None)
                if !self.memberships_configured && self.memberships.organizations().is_empty() =>
            {
                Some(InspectionOrigin::Local)
            }
            _ => None,
        }
    }

    pub(super) fn inspection_visible(&self, actor: &str, task: &TaskRecord) -> bool {
        let Some(origin) = self
            .inspections
            .get(&task.task_id)
            .and_then(|a| a.origin.as_ref())
        else {
            return false;
        };
        self.inspection_origin(&task.space_id).as_ref() == Some(origin)
            && self
                .scope_check_space(actor, &task.space_id, now_secs())
                .is_ok()
    }

    pub(super) fn inspection_access(
        &self,
        (actor, _role): (&str, ActorRole),
        task: &TaskRecord,
    ) -> Result<(), Reply> {
        if !self.inspection_visible(actor, task) {
            return Err(denied("inspection outside caller scope"));
        }
        self.inspection_team(task)
    }

    fn inspection_team(&self, task: &TaskRecord) -> Result<(), Reply> {
        let team = self
            .teams
            .get(&task.team)
            .ok_or_else(|| denied("inspection team unavailable"))?;
        if !team.spaces.contains(&task.space_id)
            || !team.lines.contains(&task.line)
            || self.spaces.department_of(&task.space_id).as_ref().ok() != Some(&team.department)
        {
            return Err(denied("inspection team no longer authorized"));
        }
        Ok(())
    }

    pub(super) fn inspection_snapshot(&self, task: &TaskRecord) -> Result<SnapshotManifest, Reply> {
        let ws = self
            .validate_workspace(&task.workspace)
            .map_err(|_| denied("inspection workspace outside root"))?;
        if ws != Path::new(&task.workspace) {
            return Err(denied("inspection workspace changed"));
        }
        let snapshot = create_workspace_snapshot(&ws, SNAPSHOT_MAX_TOTAL_BYTES)
            .map_err(|_| denied("invalid inspection snapshot"))?;
        if self.inspections.get(&task.task_id).map(|a| &a.root_digest)
            != Some(&snapshot.root_digest)
        {
            return Err(denied("inspection snapshot changed"));
        }
        Ok(snapshot)
    }

    pub(super) fn expire_inspections_for(&mut self, node: &str) -> Result<(), Reply> {
        let pending: Vec<_> = self
            .leases
            .iter()
            .filter(|l| {
                l.node_id == node
                    && l.state == LeaseState::Held
                    && self.inspections.contains_key(&l.task_id)
            })
            .map(|l| FactoryWalOp::LeaseExpired {
                task_id: l.task_id.clone(),
                attempt: l.attempt,
            })
            .collect();
        for op in pending {
            self.scheduler_commit(&op)?;
        }
        Ok(())
    }

    // Never wait for a live Worker while holding the service lock. Check the
    // dispatch label before touching an aid that agentd might have recycled.
    pub(super) fn retire_inspections(&mut self) {
        with_control_deadline(Instant::now() + RPC_BUDGET, || {
            self.running_inspections.retain(|id, run| {
                if self.leases.iter().any(|l| {
                    l.task_id == *id && l.attempt == run.attempt && l.state == LeaseState::Held
                }) {
                    return true;
                }
                if let Ok(info) = self.runtime.info(run.aid) {
                    if info.labels.get("rongos.task") == Some(&run.dispatch) && info.exit.is_none()
                    {
                        let _ = self.runtime.kill_tree(run.aid);
                    }
                }
                false
            })
        });
    }

    pub(super) fn node_work(
        &mut self,
        uid: u32,
        actor: String,
        role: ActorRole,
        node: String,
        token: String,
        cursor: Option<(String, u64)>,
    ) -> Deferred<E> {
        let deadline = Instant::now() + RPC_BUDGET;
        let polling = cursor.is_some();
        let result = with_control_deadline(deadline, || {
            self.work_step(uid, (&actor, role), &node, &token, cursor)
        });
        let resp = match result {
            Ok(Reply::InspectionRunning { task_id, attempt }) if polling => {
                if let Some(run) = self
                    .running_inspections
                    .get(&task_id)
                    .filter(|r| r.attempt == attempt)
                {
                    return Deferred::Inspection(Pending {
                        uid,
                        actor,
                        role,
                        node,
                        token,
                        task_id,
                        attempt,
                        aid: run.aid,
                        dispatch: run.dispatch.clone(),
                        deadline,
                    });
                }
                unconfirmed()
            }
            Ok(resp) | Err(resp) => resp,
        };
        Deferred::Immediate(self.audit_node_error(&actor, role, &node, resp))
    }

    fn work_step(
        &mut self,
        uid: u32,
        caller: (&str, ActorRole),
        node: &str,
        token: &str,
        cursor: Option<(String, u64)>,
    ) -> Result<Reply, Reply> {
        let registered = self
            .resolve_node_credential(node, token)
            .map_err(|_| denied("invalid node credential"))?;
        if !registered.sandbox_active || registered.state == NodeState::Revoked {
            return Err(denied("inspection node inactive"));
        }
        self.scheduler_suspend_lost_nodes()?;
        if !self.last_heartbeat.contains_key(node) {
            // A recovered Held record has no trustworthy local aid binding.
            self.expire_inspections_for(node)?;
        }
        let beat = self.scheduler_node_heartbeat(node, token);
        if !matches!(beat, Reply::Ok) {
            return Err(beat);
        }
        self.scheduler_expire_leases(now_ms())?;
        if let Some((id, attempt)) = &cursor {
            if let Some(result) = self.task_results.get(id).filter(|r| {
                self.inspections
                    .get(id)
                    .and_then(|a| a.receipt_owner.as_ref())
                    == Some(&registered.token_sha256)
                    && r.node_id == node
                    && r.attempt == *attempt
            }) {
                self.inspection_access(
                    caller,
                    self.tasks.get(id).ok_or_else(|| denied("missing task"))?,
                )?;
                return Ok(Reply::TaskResult {
                    status: TaskResultStatus::Accepted,
                    result: result.clone(),
                });
            }
        }
        let current = self
            .leases
            .iter()
            .find(|l| {
                l.node_id == node
                    && l.state == LeaseState::Held
                    && self.inspections.contains_key(&l.task_id)
            })
            .cloned();
        if let Some(lease) = &current {
            let task = self
                .tasks
                .get(&lease.task_id)
                .ok_or_else(|| denied("missing task"))?;
            // Only a change to the team's authority can revoke another caller's lease.
            if let Err(e) = self.inspection_access(caller, task) {
                if self.inspection_team(task).is_err() {
                    self.expire_inspections_for(node)?;
                }
                return Err(e);
            }
        }
        if let Some((id, attempt)) = cursor {
            if !current.is_some_and(|l| l.task_id == id && l.attempt == attempt) {
                return Err(denied("stale inspection attempt"));
            }
            return Ok(Reply::InspectionRunning {
                task_id: id,
                attempt,
            });
        }
        // Losing a claim reply must not start a second Worker, even with spare capacity.
        if let Some(lease) = current {
            return Ok(Reply::InspectionRunning {
                task_id: lease.task_id,
                attempt: lease.attempt,
            });
        }
        let claim = self.scheduler_task_claim(node, token, Some(caller));
        let Reply::TaskClaim(Some(claim)) = claim else {
            return Ok(claim);
        };
        let task_id = claim.task.task_id.clone();
        let attempt = claim.attempt;
        match self.start_inspection(uid, caller, token, claim) {
            // A missing launch receipt cannot justify a second execution.
            Ok(None) => Err(unconfirmed()),
            Ok(Some(run)) => {
                self.running_inspections.insert(task_id.clone(), run);
                Ok(Reply::InspectionRunning { task_id, attempt })
            }
            Err(e) => {
                self.scheduler_commit(&FactoryWalOp::LeaseExpired { task_id, attempt })?;
                Err(e)
            }
        }
    }

    fn start_inspection(
        &mut self,
        uid: u32,
        caller: (&str, ActorRole),
        token: &str,
        claim: ClaimedTask,
    ) -> Result<Option<Running>, Reply> {
        let (input, expected) = projection(
            claim
                .snapshot
                .as_ref()
                .ok_or_else(|| denied("missing snapshot"))?,
        )?;
        let task = claim.task;
        let profile = profile_for(RoleKind::AiTest);
        let space = self
            .spaces
            .effective_quota(&task.space_id)
            .map_err(|_| denied("inspection space missing"))?;
        let mut quota = cap_quota(&space, &profile.default_quota);
        let dispatch =
            crate::auth::generate_token().map_err(|_| denied("inspection identity unavailable"))?;
        let labels = BTreeMap::from([
            ("rongos.space".into(), task.space_id),
            ("rongos.line".into(), task.line),
            ("rongos.task".into(), dispatch.clone()),
            ("rongos.role".into(), profile.role.as_label().into()),
            ("rongos.stage".into(), profile.stage.as_label().into()),
        ]);
        abi::validate_labels(&labels).map_err(|_| denied("invalid inspection labels"))?;
        quota.wall_ms = quota
            .wall_ms
            .min(10_000)
            .min(claim.expires_at_ms.saturating_sub(now_ms()));
        if quota.wall_ms == 0 {
            return Err(denied("stale inspection before launch"));
        }
        let mut spec = AgentSpec {
            bundle_path: self
                .worker_bundle_override
                .clone()
                .unwrap_or(profile.bundle_path),
            args: vec!["--inspect-snapshot-v1".into(), input],
            labels,
            quota,
            ..Default::default()
        };
        // A lease authorizes this attempt. Reserve its final quota after snapshot
        // validation, just before launch. Lease expiry cannot prove settlement.
        let identity = (
            format!("inspection:{}:{}", task.task_id, claim.attempt),
            dispatch.clone(),
        );
        let hold = self
            .reserve_spawn(&spec.labels["rongos.space"], quota, Some(identity))
            .map_err(|error| match error {
                Reply::Err { code, .. } => Reply::Err {
                    code,
                    message: "inspection quota unavailable".into(),
                },
                other => other,
            })?;
        let key = hold.as_deref();
        if let Err(resp) = self.recheck_inspection(
            uid,
            caller,
            &claim.node_id,
            token,
            &task.task_id,
            claim.attempt,
        ) {
            self.cancel_spawn(key)?;
            return Err(resp);
        }
        if !self.inspection_meter_fresh()
            || factory_core::runtime::control_deadline().is_some_and(|d| d <= Instant::now())
        {
            self.cancel_spawn(key)?;
            return Err(unconfirmed());
        }
        if hold.is_some() {
            spec.require_metered_registration();
        }
        let aid = match self.runtime.spawn_checked(&spec) {
            Ok(aid) => aid,
            Err(factory_core::runtime::SpawnFailure::Rejected(_)) => {
                self.cancel_spawn(key)?;
                return Err(denied("inspection Worker launch rejected"));
            }
            Err(factory_core::runtime::SpawnFailure::Unknown(_)) => {
                return Ok(None);
            }
        };
        if self.bind_spawn(key, aid, None).is_err() {
            let _ = self.runtime.kill_tree(aid);
            return Ok(None);
        }
        Ok(Some(Running {
            aid,
            dispatch,
            expected,
            attempt: claim.attempt,
        }))
    }

    fn recheck_inspection(
        &mut self,
        uid: u32,
        (actor, role): (&str, ActorRole),
        node: &str,
        token: &str,
        task: &str,
        attempt: u64,
    ) -> Result<(), Reply> {
        if self.is_halted() {
            return Err(unconfirmed());
        }
        if let Some(resp) = self.reload_actors_for(
            uid,
            &FactoryRequest::NodeWork {
                node_id: node.into(),
                token: String::new(),
                cursor: None,
            },
        ) {
            return Err(resp);
        }
        if !self
            .actors
            .resolve(uid)
            .is_some_and(|(name, current)| name == actor && current == role)
        {
            return Err(denied("inspection caller changed"));
        }
        if let Some(resp) = self.reload_memberships(actor, Some(role), None) {
            return Err(resp);
        }
        let record = self
            .resolve_node_credential(node, token)
            .map_err(|_| denied("invalid node credential"))?;
        let task = self.tasks.get(task).ok_or_else(|| denied("missing task"))?;
        self.inspection_access((actor, role), task)?;
        let now = now_ms();
        if !record.sandbox_active
            || record.state != NodeState::Active
            || !record.teams.contains(&task.team)
            || task.state != TaskState::Dispatched
            || !self.last_heartbeat.get(node).is_some_and(|last| {
                !should_suspend(*last, now, self.scheduler_heartbeat_timeout_ms)
            })
            || !self.leases.iter().any(|l| {
                l.state == LeaseState::Held
                    && l.task_id == task.task_id
                    && l.node_id == node
                    && l.attempt == attempt
                    && l.expires_at_ms > now
            })
        {
            return Err(denied("stale inspection attempt"));
        }
        Ok(())
    }

    pub(super) fn finish_inspection(&mut self, job: Pending, result: Observation) -> Reply {
        let response = with_control_deadline(job.deadline, || self.apply_observation(&job, result));
        self.audit_node_error(&job.actor, job.role, &job.node, response)
    }

    fn apply_observation(&mut self, job: &Pending, result: Observation) -> Reply {
        let id = &job.task_id;
        if let Err(resp) = self.recheck_inspection(
            job.uid,
            (&job.actor, job.role),
            &job.node,
            &job.token,
            id,
            job.attempt,
        ) {
            return resp;
        }
        let Some(run) = self
            .running_inspections
            .get(id)
            .filter(|r| r.attempt == job.attempt && r.aid == job.aid && r.dispatch == job.dispatch)
        else {
            return denied("stale inspection attempt");
        };
        if Instant::now() >= job.deadline {
            return unconfirmed();
        }
        let failure = match result {
            Observation::Unknown => return unconfirmed(),
            Observation::Running => {
                return Reply::InspectionRunning {
                    task_id: id.clone(),
                    attempt: job.attempt,
                }
            }
            Observation::Failed(reason) => reason,
            Observation::Finished(output) => {
                let summary = output.trim_end_matches('\n');
                if summary == run.expected {
                    return self.scheduler_task_result_submit(
                        &job.node,
                        &job.token,
                        id,
                        job.attempt,
                        &sha256_hex(summary.as_bytes()),
                        summary,
                        None,
                        true,
                    );
                }
                "invalid inspection output"
            }
        };
        // Only confirmed terminal failures can release this attempt, never an
        // uncertain transport response or an ambiguous settlement WAL commit.
        match self.scheduler_commit(&FactoryWalOp::LeaseExpired {
            task_id: id.clone(),
            attempt: job.attempt,
        }) {
            Ok(()) => denied(failure),
            Err(resp) => resp,
        }
    }
}
