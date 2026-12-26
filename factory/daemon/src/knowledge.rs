use super::*;
use kb::{Binding, Body, Change, Kind, Operation, Owner};
use std::io::Read;
const UNAVAILABLE: &str = "知识资源不可用";

// 只向门户投影当前读者的可用操作，提交时仍按原变更路径重新鉴权。
pub(super) fn actions(rows: &[kb::Version], actor: &str, role: ActorRole) -> serde_json::Value {
    let edit = authorize(role, Action::KnowledgeEdit).is_ok();
    let approve = authorize(role, Action::KnowledgeApprove).is_ok();
    let publish = authorize(role, Action::KnowledgePublish).is_ok();
    let versions: Vec<Vec<&str>> = rows
        .iter()
        .map(|v| {
            if v.active {
                return if publish { vec!["disable"] } else { vec![] };
            }
            if v.tested.is_none() {
                return if edit { vec!["test"] } else { vec![] };
            }
            if v.approved_by.is_none() {
                return if approve && v.edited_by != actor {
                    vec!["approve"]
                } else {
                    vec![]
                };
            }
            if !publish {
                return vec![];
            }
            let same = |x: &&kb::Version| x.id == v.id && x.kind == v.kind;
            let baseline = rows
                .iter()
                .filter(same)
                .find(|x| x.active || x.last_enabled)
                .or_else(|| rows.iter().filter(same).rfind(|x| x.enabled_by.is_some()));
            if baseline.is_some_and(|b| b.version > v.version) {
                if v.enabled_by.is_some() {
                    vec!["rollback"]
                } else {
                    vec![]
                }
            } else {
                vec!["enable"]
            }
        })
        .collect();
    serde_json::json!({"edit":edit,"versions":versions})
}

pub(super) fn workspace_files(
    workspace: &Path,
) -> Result<factory_core::snapshot::SnapshotManifest, String> {
    let files = factory_core::snapshot::create_workspace_snapshot(workspace, 16 * 1024 * 1024)
        .map_err(|_| "知识上下文工作区快照不可用")?;
    if files.entries.len() > 1024
        || serde_json::to_vec(&files).map_err(|_| UNAVAILABLE)?.len() > 256 * 1024
    {
        return Err("知识上下文文件清单超限".into());
    }
    Ok(files)
}

impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    pub(super) fn knowledge_owner(&self, space: &str) -> Option<Owner> {
        Some(Owner {
            organization: self
                .memberships
                .organization_of(&self.spaces, space)
                .ok()??,
            space_id: space.into(),
            project: self.spaces.project_of(space)?.into(),
        })
    }
    // 没有历史归属的存量对象沿用原有成员校验，不从新空间反推原项目。
    pub(super) fn ticket_owner_matches(&self, t: &Ticket) -> bool {
        self.knowledge
            .sources
            .get(&t.id)
            .is_none_or(|o| self.knowledge_owner(&t.space_id).as_ref() == Some(o))
    }
    pub(super) fn workflow_owner_matches(&self, w: &WorkItem) -> bool {
        self.knowledge
            .contexts
            .iter()
            .filter(|c| c.workflow_id.as_ref() == Some(&w.id))
            .filter_map(|c| c.owner.as_ref())
            .all(|o| self.knowledge_owner(&w.space_id).as_ref() == Some(o))
    }
    pub(super) fn original_owner_error(
        &self,
        req: &FactoryRequest,
    ) -> Option<(u16, String, String)> {
        use FactoryRequest::*;
        let space = match req {
            WorkflowGet { id }
            | WorkflowAdvance { id, .. }
            | WorkflowPauseForGate { id, .. }
            | WorkflowApproveGate { id }
            | WorkflowRejectGate { id, .. }
            | WorkflowRetryStage { id } => {
                let w = self.workflows.get(id)?;
                if self.workflow_owner_matches(w) {
                    return None;
                }
                &w.space_id
            }
            TicketTriage { id, .. }
            | TicketResolve { id, .. }
            | TicketClose { id }
            | TicketReject { id, .. }
            | TicketHistory { id }
            | TicketDelegate { id, .. }
            | TicketEscalateToWorkflow { ticket_id: id, .. } => {
                let t = self.tickets.get(id)?;
                if self.ticket_owner_matches(t) {
                    return None;
                }
                &t.space_id
            }
            _ => return None,
        };
        if self.spaces.get(space).is_none() {
            return Some((
                abi::ESRCH,
                format!("空间不存在: {space}"),
                format!("space:{space}"),
            ));
        }
        Some((
            abi::EPERM,
            "工单原始归属与当前空间不符".into(),
            "knowledge".into(),
        ))
    }
    pub(super) fn member_owner(&self, org: &str, space: &str, actor: &str) -> Option<Owner> {
        self.scope_check_space(actor, space, now_secs()).ok()?;
        self.knowledge_owner(space)
            .filter(|o| o.organization == org)
    }
    fn current_skill_source(&self, v: &kb::Version, require_resolved: bool) -> bool {
        if v.kind != Kind::Skill {
            return true;
        }
        v.binding
            .ticket
            .as_deref()
            .and_then(|id| self.tickets.get(id))
            .is_some_and(|t| {
                self.current_ticket(t)
                    && self.knowledge.sources.get(&t.id) == Some(&v.owner)
                    && (!require_resolved
                        || matches!(
                            t.status,
                            TicketStatus::Resolved { .. } | TicketStatus::Closed
                        ))
            })
    }
    pub(super) fn knowledge_list(
        &mut self,
        q: kb::Scope,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let Some(owner) = self.member_owner(&q.organization, &q.space_id, actor) else {
            return self.reject_code_with_audit(
                actor,
                role,
                Action::KnowledgeRead,
                "knowledge".into(),
                abi::EPERM,
                UNAVAILABLE.into(),
            );
        };
        FactoryResponse::KnowledgeVersions(
            self.knowledge
                .versions
                .iter()
                .filter(|v| v.owner == owner && self.current_skill_source(v, false))
                .cloned()
                .collect(),
        )
    }
    // 同时要求当前已加载的声明和磁盘注册表通过验证。reload 失败不能沿用失效内容。
    fn resource(
        &self,
        apps: &[EnabledApp],
        kind: Kind,
        app_id: &str,
        resource: &str,
        ticket: Option<String>,
    ) -> Result<(Binding, Vec<u8>), String> {
        let app = apps.iter().find(|a| a.id == app_id).ok_or(UNAVAILABLE)?;
        let r = self
            .app_resources
            .iter()
            .find(|r| {
                r.app_id == app_id
                    && r.kind == kind.label()
                    && r.id == resource
                    && r.version == app.version
            })
            .ok_or(UNAVAILABLE)?;
        let paths = match kind {
            Kind::Skill => &app.manifest.skills,
            Kind::Rule => &app.manifest.rules,
        };
        if !paths.contains(&r.path) {
            return Err(UNAVAILABLE.into());
        }
        let file = app.bundle_path.join(&r.path);
        let real = file.canonicalize().map_err(|_| UNAVAILABLE)?;
        if !real.starts_with(&app.bundle_path) || real != file || !real.is_file() {
            return Err(UNAVAILABLE.into());
        }
        let mut bytes = Vec::new();
        std::fs::File::open(real)
            .map_err(|_| UNAVAILABLE)?
            .take(4097)
            .read_to_end(&mut bytes)
            .map_err(|_| UNAVAILABLE)?;
        if bytes.len() > 4096 || r.digest != format!("sha256:{}", abi::sha256::sha256_hex(&bytes)) {
            return Err(UNAVAILABLE.into());
        }
        Ok((
            Binding {
                app_id: app.id.clone(),
                app_version: app.version.clone(),
                bundle_digest: app.digest.clone(),
                resource: r.id.clone(),
                digest: r.digest.clone(),
                ticket,
            },
            bytes,
        ))
    }
    fn knowledge_event(&self, c: Change, owner: Owner, actor: &str) -> Result<kb::Event, String> {
        let existing = self.knowledge.find(&owner, &c);
        let mut tested = None;
        let binding = if c.op == Operation::Disable {
            existing.ok_or(UNAVAILABLE)?.binding.clone()
        } else {
            let (app_id, resource, ticket) = match &c.op {
                Operation::Edit {
                    app_id,
                    resource,
                    ticket,
                } => (app_id, resource, ticket),
                _ => {
                    let b = &existing.ok_or(UNAVAILABLE)?.binding;
                    (&b.app_id, &b.resource, &b.ticket)
                }
            };
            let apps =
                AppDiscovery::load_registry(&self.app_registry_path).map_err(|_| UNAVAILABLE)?;
            let (binding, bytes) =
                self.resource(&apps, c.kind, app_id, resource, ticket.clone())?;
            if c.op == Operation::Test {
                let body = Body::test(c.kind, &bytes)?;
                if let Body::Rule(rule) = &body {
                    let plugin = self.tools.get_slot(&rule.slot).ok_or(UNAVAILABLE)?;
                    if !plugin
                        .methods
                        .iter()
                        .any(|m| rule.denies(&plugin.slot, &m.name))
                    {
                        return Err("规则测试失败，未声明目标方法".into());
                    }
                }
                tested = Some(body);
            }
            binding
        };
        Ok(kb::Event {
            input: c,
            owner,
            actor: actor.into(),
            binding,
            tested,
        })
    }
    pub(super) fn knowledge_change(
        &mut self,
        c: Change,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let action = c.op.action();
        let Some(owner) = self.member_owner(&c.organization, &c.space_id, actor) else {
            return self.reject_code_with_audit(
                actor,
                role,
                action,
                "knowledge".into(),
                abi::EPERM,
                UNAVAILABLE.into(),
            );
        };
        let mut snap = self.snapshot();
        let (event, changed) = match self
            .knowledge_event(c, owner, actor)
            .and_then(|e| snap.apply_knowledge(&e).map(|changed| (e, changed)))
        {
            Ok(v) => v,
            Err(e) => return self.reject_with_audit(actor, role, action, "knowledge".into(), e),
        };
        if !changed {
            return FactoryResponse::Ok;
        }
        let c = &event.input;
        let target = format!(
            "knowledge:{}:{}:{}:{}@{}",
            c.space_id,
            c.kind.label(),
            c.op.label(),
            c.id,
            c.version
        );
        let next = snap.knowledge.clone();
        if let Err(message) = self.wal_append(snap, &FactoryWalOp::Knowledge(Box::new(event))) {
            return FactoryResponse::Err {
                code: abi::EIO,
                message,
            };
        }
        self.knowledge = next;
        if let Err(message) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action,
            target,
            allowed: true,
            reason: "committed".into(),
        }) {
            return FactoryResponse::Err {
                code: abi::EIO,
                message,
            };
        }
        FactoryResponse::Ok
    }
}

pub(super) fn tool_pin(plugin: &ToolPlugin, metadata: Option<&AppPluginMetadata>) -> kb::ToolPin {
    let bytes = serde_json::to_vec(&(plugin, metadata)).expect("可序列化的工具声明");
    kb::ToolPin {
        id: plugin.id.clone(),
        version: plugin.version.clone(),
        digest: abi::sha256::sha256_hex(&bytes),
    }
}
pub(super) fn current_workflow(c: &kb::TaskContext, workflows: &WorkflowStore) -> bool {
    let Some(w) = c.workflow_id.as_deref().and_then(|id| workflows.get(id)) else {
        return false;
    };
    w.space_id == c.space_id
        && (w.author == c.actor || (w.author.is_empty() && c.files.is_none()))
        && w.current_stage == c.stage
        && !w.last_exit.is_some_and(|e| e.aid == c.aid)
        && matches!(w.status,WorkItemStatus::Running{aid}|WorkItemStatus::AwaitingApproval{aid,..} if aid==c.aid)
}
impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    pub(super) fn knowledge_history(
        &mut self,
        q: kb::History,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let Some(owner) = self
            .member_owner(&q.organization, &q.space_id, actor)
            .filter(|o| {
                self.knowledge.contexts.iter().any(|c| {
                    c.owner.as_ref() == Some(o) && c.workflow_id.as_ref() == Some(&q.workflow_id)
                }) && self
                    .workflows
                    .get(&q.workflow_id)
                    .is_some_and(|w| w.space_id == q.space_id)
            })
        else {
            return self.reject_code_with_audit(
                actor,
                role,
                Action::KnowledgeRead,
                "knowledge".into(),
                abi::EPERM,
                UNAVAILABLE.into(),
            );
        };
        // 兼容旧版一次性响应。过大的历史以追加顺序续读，每次都重新鉴权。
        let offset = q.offset.unwrap_or_default();
        let mut contexts = Vec::new();
        let mut bytes = 0;
        let mut next_offset = None;
        for c in self
            .knowledge
            .contexts
            .iter()
            .filter(|c| {
                c.owner.as_ref() == Some(&owner) && c.workflow_id.as_ref() == Some(&q.workflow_id)
            })
            .skip(offset)
        {
            bytes += serde_json::to_vec(c).expect("serializable context").len() + 1;
            if bytes > 8 * 1024 * 1024 {
                if contexts.is_empty() {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: "派发记录过大".into(),
                    };
                }
                next_offset = Some(offset + contexts.len());
                break;
            }
            contexts.push(c.clone());
        }
        if next_offset.is_some() || q.offset.is_some() {
            FactoryResponse::KnowledgePage {
                contexts,
                next_offset,
            }
        } else {
            FactoryResponse::KnowledgeContexts(contexts)
        }
    }
    fn verify_rule_history(&self, owner: &Owner) -> Result<(), String> {
        // 只核对冻结历史，不重新执行已停用或被替代的条款。包括同一归属下其他工单和已撤权派发。
        let pins = self
            .knowledge
            .contexts
            .iter()
            .filter(|c| c.owner.as_ref() == Some(owner))
            .flat_map(|c| &c.rules);
        for pin in pins {
            if !self.knowledge.versions.iter().any(|v| {
                &v.owner == owner
                    && v.kind == Kind::Rule
                    && v.id == pin.id
                    && v.version == pin.version
                    && v.binding.digest == pin.digest
                    && v.enabled_by.is_some()
                    && v.approved_by.is_some()
                    && matches!(v.tested, Some(Body::Rule(_)))
            }) {
                return Err(UNAVAILABLE.into());
            }
        }
        Ok(())
    }
    pub(super) fn verified_active(
        &self,
        owner: &Owner,
        rules_only: bool,
    ) -> Result<Vec<&kb::Version>, String> {
        self.verify_rule_history(owner)?;
        let rows: Vec<_> = self
            .knowledge
            .versions
            .iter()
            .filter(|v| v.active && &v.owner == owner && (!rules_only || v.kind == Kind::Rule))
            .filter(|v| self.current_skill_source(v, true))
            .collect();
        let required: Vec<_> = self
            .knowledge
            .mandatory
            .iter()
            .filter(|(o, _)| o == owner)
            .collect();
        if required.len() != rows.iter().filter(|v| v.kind == Kind::Rule).count()
            || required
                .iter()
                .any(|(_, p)| !rows.iter().any(|v| v.kind == Kind::Rule && v.pin() == *p))
        {
            return Err(UNAVAILABLE.into());
        }
        if rows.is_empty() {
            return Ok(rows);
        }
        let apps = AppDiscovery::load_registry(&self.app_registry_path).map_err(|_| UNAVAILABLE)?;
        for v in &rows {
            let b = &v.binding;
            let (binding, bytes) =
                self.resource(&apps, v.kind, &b.app_id, &b.resource, b.ticket.clone())?;
            if binding != *b
                || v.approved_by.is_none()
                || v.approved_by.as_deref() == Some(v.edited_by.as_str())
                || v.enabled_by.is_none()
                || v.tested.as_ref() != Some(&Body::test(v.kind, &bytes)?)
            {
                return Err(UNAVAILABLE.into());
            }
        }
        Ok(rows)
    }
    // 仅接受已通过 SO_PEERCRED 校验的 AID。失败时由工具授权点落拒绝审计。
    pub(super) fn task_rules(&mut self, aid: Aid) -> Option<Vec<(kb::Pin, kb::Rule)>> {
        let ctx = self.knowledge.task(aid)?;
        let scoped = !ctx.rules.is_empty()
            || ctx.files.is_some()
            || self
                .knowledge
                .mandatory
                .iter()
                .any(|(o, _)| o.space_id == ctx.space_id)
            || self
                .knowledge
                .versions
                .iter()
                .any(|v| v.active && v.kind == Kind::Rule && v.owner.space_id == ctx.space_id);
        // 普通有归属任务同样依赖实时目录。先重载，再校验当前归属和派发主体。
        if scoped || ctx.owner.is_some() {
            let actor = ctx.actor.clone();
            if self
                .reload_memberships(
                    &actor,
                    None,
                    Some(&(Action::KnowledgeRead, "knowledge".into())),
                )
                .is_some()
            {
                return None;
            }
        }
        let ctx = self.knowledge.task(aid)?;
        if self.knowledge_owner(&ctx.space_id) != ctx.owner
            || self.spaces.get(&ctx.space_id).is_none()
        {
            return None;
        }
        if ctx.workflow_id.is_some() && !current_workflow(ctx, &self.workflows) {
            return None;
        }
        let grant = self.proxy.grants.get(&aid)?;
        if grant.bound.iter().any(|(slot, p)| {
            ctx.tools.get(slot) != Some(&tool_pin(p, grant.bound_metadata.get(slot)))
        }) {
            return None;
        }
        if let Some(owner) = &ctx.owner {
            self.scope_check_space(&ctx.actor, &ctx.space_id, now_secs()).ok()?;
            if !scoped {
                self.verify_rule_history(owner).ok()?;
            }
        }
        if !scoped {
            return Some(vec![]);
        }
        // 存量无作者工单记录的是本次操作者，不能作为受管主体。
        if ctx
            .workflow_id
            .as_deref()
            .and_then(|id| self.workflows.get(id))
            .is_some_and(|w| w.author.is_empty())
        {
            return None;
        }
        let owner = ctx.owner.as_ref()?;
        self.verified_active(owner, true)
            .ok()?
            .into_iter()
            .map(|v| match v.tested.as_ref()? {
                Body::Rule(r) => Some((v.pin(), r.clone())),
                _ => None,
            })
            .collect()
    }
    pub(super) fn dispatch_context(
        &self,
        space: &str,
        actor: &str,
        workflow: Option<&str>,
        role: RoleKind,
        workspace: &Path,
        bound: &BTreeMap<String, ToolPlugin>,
        metadata: &BTreeMap<String, AppPluginMetadata>,
    ) -> Result<(kb::TaskContext, String), String> {
        let owner = self.knowledge_owner(space);
        let controlled = self.controlled_dir.is_some() && bound.contains_key("kb.docs");
        let legacy = workflow
            .and_then(|id| self.workflows.get(id))
            .is_some_and(|w| w.author.is_empty());
        if actor.is_empty()
            || actor.len() > 128
            || (legacy && controlled)
        {
            return Err(UNAVAILABLE.into());
        }
        if let Some(id) = workflow {
            if self.knowledge.contexts.iter().any(|c| {
                c.workflow_id.as_deref() == Some(id)
                    && (c.owner != owner || c.space_id != space || (!legacy && c.actor != actor))
            }) {
                return Err(UNAVAILABLE.into());
            }
        }
        let mut ctx = kb::TaskContext {
            dispatch_id: if owner.is_some() {
                auth::generate_token()?
            } else {
                String::new()
            },
            aid: 0,
            actor: actor.into(),
            owner: owner.clone(),
            space_id: space.into(),
            workflow_id: workflow.map(str::to_owned),
            role,
            stage: profile_for(role).stage,
            controlled,
            searches: vec![],
            discarded: vec![],
            skills: vec![],
            rules: vec![],
            files: None,
            tools: bound
                .iter()
                .map(|(slot, plugin)| (slot.clone(), tool_pin(plugin, metadata.get(slot))))
                .collect(),
        };
        let mut text = String::new();
        if let Some(owner) = owner {
            let active = self.verified_active(&owner, false)?;
            if !active.is_empty() || controlled {
                if legacy {
                    return Err(UNAVAILABLE.into());
                }
                self.scope_check_space(actor, space, now_secs())
                    .map_err(|_| UNAVAILABLE)?;
                let files = workspace_files(workspace)?;
                ctx.files = Some(files);
            }
            for v in active {
                match v.tested.as_ref() {
                    Some(Body::Skill(s)) if s.role == role => {
                        if ctx.skills.len() >= 16 {
                            return Err("技能数量超限".into());
                        }
                        let outcome = v.outcome.as_ref().ok_or(UNAVAILABLE)?.label();
                        text.push_str(&format!(
                            "\n[技能 {}@{}，来源工单{}] {}",
                            v.id,
                            v.version,
                            outcome,
                            s.render()
                        ));
                        ctx.skills.push(v.pin());
                    }
                    Some(Body::Rule(_)) => ctx.rules.push(v.pin()),
                    _ => {}
                }
            }
        } else if self
            .knowledge
            .mandatory
            .iter()
            .any(|(o, _)| o.space_id == space)
        {
            return Err(UNAVAILABLE.into());
        }
        Ok((ctx, text))
    }
}
