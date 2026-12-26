//! 16.2 授权与组织约束在对象解析时合并，拒绝不区分对象不存在或不可见。
use super::*;
use factory_core::metrics::operations::{
    Error, Observation, Reading, Report, ReportOptions, VerifiedUse, Window, DETAIL_LIMIT,
};
use factory_core::wal::operations::{Delay, ObservationInput, Resolve, Stamp};

pub const TTL_MS: u64 = 86_400_000;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Query {
    pub department: Option<String>,
    pub project: Option<String>,
    pub version: Option<String>,
    pub event_id: Option<String>,
    pub start_ms: Option<u64>,
    pub end_ms: Option<u64>,
    pub offset: usize,
    pub strata_offset: usize,
    pub history_offset: usize,
    pub missing_offset: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Live {
    pub retained: usize,
    pub missing: usize,
    pub missing_events: Vec<WorkflowEvent>,
    pub next_missing_offset: Option<usize>,
    /// 全局水位不向受限主体泄露。
    pub pruned: Option<bool>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventSource {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub event: WorkflowEvent,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Detail {
    pub source: EventSource,
    pub reading: Reading,
    pub stamp: Stamp,
    pub fresh: bool,
    pub delay: Option<Delay>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub actor: String,
    pub at_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Dashboard {
    /// 指定 event_id 时与 history 同页。由 WAL 中的原始填报与处置记录唯一派生，不回填轮转日志。
    pub receipts: BTreeMap<String, Receipt>,
    pub report: Report,
    /// 当前可见业务窗内的首个失效毫秒，分页不会缩小取值范围。
    pub expires_at_ms: Option<u64>,
    pub live: Live,
    pub events: Vec<Detail>,
    pub next_offset: Option<usize>,
    pub history: Vec<Detail>,
    pub next_history_offset: Option<usize>,
    pub reading_source: String,
    pub rejection_source: String,
}
fn next(offset: usize, count: usize) -> Option<usize> {
    let end = offset.saturating_add(DETAIL_LIMIT);
    (end < count).then_some(end)
}
impl Query {
    fn matches(&self, id: &str, dept: &str, project: &str, version: &str) -> bool {
        [(&self.event_id, id), (&self.department, dept), (&self.project, project), (&self.version, version)]
            .into_iter()
            .all(|(wanted, value)| wanted.as_deref().is_none_or(|s| s == value))
    }
}

impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    // 消费方只看到自己的净工时。来源详情经 trace 另查双侧权限。
    fn operations_uses(&self, scope: &Option<BTreeSet<String>>) -> BTreeMap<String, VerifiedUse> {
        self.feedback
            .uses
            .iter()
            .filter_map(|(id, credit)| {
                let input = &credit.record.input;
                let row = self.operations.book.history(&input.event_id).last()?;
                let event = &row.source.event;
                if !credit.projects_match(&self.spaces)
                    || !self.operations_space_visible(&None, &credit.usage.organization, &credit.source_space)
                    || !self.operations_visible(scope, event)
                    || event.organization != credit.usage.organization
                    || event.space_id != credit.usage.consumer_space_id
                    || row.reading.project != credit.consumer_project()
                {
                    return None;
                }
                Some((id.clone(), input.verified()?))
            })
            .collect()
    }

    pub(super) fn event_source(&self, id: &str) -> Option<&WorkflowEvent> {
        let seq = self.events.seq_of(id)?;
        self.events
            .get(seq)
            .or_else(|| {
                self.operations
                    .book
                    .history(id)
                    .first()
                    .filter(|o| o.source.seq == seq)
                    .map(|o| &o.source.event)
            })
            .filter(|e| e.event_id == id)
    }

    // 07 核对原空间与当前权限，不要求具备 16 的项目采样资格。前驱被裁剪后也走同一判定。
    pub(super) fn subscription_visible(
        &self,
        visible: &BTreeSet<String>,
        id: &str,
        source: Option<&WorkflowEvent>,
    ) -> bool {
        let allowed = |space: &str, organization: &str| {
            // 07 的模板组织可省略。仅未归档过的空间可沿用成员可见域，不能据空串认领重建空间。
            visible.contains(space)
                && if organization.is_empty() {
                    self.budgets.archived_department(space).is_none()
                } else {
                    matches!(self.memberships.organization_of(&self.spaces, space), Ok(Some(org)) if org == organization)
                }
        };
        if let Some(origin) = self.events.origin(id) {
            return allowed(&origin.space_id, &origin.organization)
                && origin.matches_tree(&self.spaces)
                && source.is_none_or(|e| e.space_id == origin.space_id && e.organization == origin.organization);
        }
        // 旧库须有原文或填报快照。未重建的空间沿用原可见域，重建后还须有冻结项目。
        let Some(e) = source else { return false };
        allowed(&e.space_id, &e.organization)
            && (self.budgets.archived_department(&e.space_id).is_none()
                || self.operations.event_project(&self.events, id).is_some_and(|project| {
                    self.spaces.project_of(&e.space_id) == Some(project)
                }))
    }

    // 运营明细中的前驱引用必须能回到保留的事件或已填报的来源快照。
    fn project_event(&self, scope: &Option<BTreeSet<String>>, event: &WorkflowEvent) -> WorkflowEvent {
        let mut projected = event.clone();
        projected.causal_id = projected
            .causal_id
            .filter(|id| self.event_source(id).is_some_and(|p| self.operations_visible(scope, p)));
        projected
    }

    fn live_coverage(&self, q: &Query, scope: &Option<BTreeSet<String>>) -> (Live, BTreeSet<String>) {
        // 07 无业务时刻，只比较当前仍保留的授权日志，不能从业务窗反推漏报。
        let book = &self.operations.book;
        let mut expected = BTreeSet::new();
        let mut missing = Vec::new();
        for seq in self.events.watermark().saturating_add(1)..=self.events.committed() {
            let Some(e) = self.events.get(seq) else { continue };
            let Some((dept, project, inst)) = self.visible_source(scope, e) else {
                continue;
            };
            if q.matches(&e.event_id, dept, project, &inst.template.version) {
                expected.insert(e.event_id.clone());
                if book.history(&e.event_id).is_empty() {
                    missing.push(e);
                }
            }
        }
        let live = Live {
            retained: expected.len(),
            missing: missing.len(),
            next_missing_offset: next(q.missing_offset, missing.len()),
            missing_events: missing
                .into_iter()
                .skip(q.missing_offset)
                .take(DETAIL_LIMIT)
                .map(|e| self.project_event(scope, e))
                .collect(),
            pruned: scope.is_none().then_some(self.events.watermark() > 0),
        };
        (live, expected)
    }

    fn observation_rejections(
        &self,
        retained: &BTreeSet<String>,
        timed: bool,
        selected: impl Fn(&Observation) -> bool,
    ) -> Option<Vec<Error>> {
        if self.operations.audit_gap {
            return None;
        }
        let mut errors = Vec::new();
        for a in &self.audits {
            // GovernanceCheck 可自填目标，但不能指定获准写入的角色及领域拒绝原因。
            if a.allowed
                || a.action != Action::ApproveOpsGate
                || !matches!(a.actor_role, Some(ActorRole::Admin | ActorRole::OpsEngineer))
            {
                continue;
            }
            let Some(id) = a.target.strip_prefix("observation:") else { continue };
            let reason = match a.reason.as_str() {
                "Conflict" => Error::Conflict,
                "RevisionGap" => Error::RevisionGap,
                "Identity" => Error::Identity,
                "InvalidReading" => Error::InvalidReading,
                "Scope" => Error::Scope,
                "MissingEvent" => Error::MissingEvent,
                _ => continue,
            };
            match self.operations.book.history(id).last() {
                Some(o) if selected(o) => errors.push(reason),
                None if retained.contains(id) => {
                    if timed {
                        return None;
                    }
                    errors.push(reason);
                }
                _ => {}
            }
        }
        Some(errors)
    }

    pub(super) fn operations_report(&self, q: Query, actor: &str, role: ActorRole) -> FactoryResponse {
        let Ok(scope) = self.list_scope(actor, role) else {
            return FactoryResponse::Err { code: abi::EPERM, message: "可见域不可用".into() };
        };
        let now = now_ms();
        let window = Window {
            start_ms: q.start_ms.unwrap_or(0),
            end_ms: q.end_ms.unwrap_or(u64::MAX),
            now_ms: now,
            ttl_ms: TTL_MS,
        };
        let book = &self.operations.book;
        let visible = |o: &Observation| {
            let r = &o.reading;
            let e = &o.source.event;
            q.matches(&e.event_id, &r.department, &r.project, &r.version)
                && self.visible_source(&scope, e).is_some_and(|(dept, project, inst)| {
                    dept == r.department && project == r.project && inst.template.version == r.version
                })
        };
        let selected =
            |o: &Observation| visible(o) && (window.start_ms..window.end_ms).contains(&o.reading.occurred_ms);
        let (live, expected) = self.live_coverage(&q, &scope);
        let timed = q.start_ms.is_some() || q.end_ms.is_some();
        let errors = self.observation_rejections(&expected, timed, selected);
        let opts = ReportOptions {
            expected: (!timed).then_some(&expected),
            rejections: errors.as_deref(),
            strata_offset: q.strata_offset,
        };
        let uses = self.operations_uses(&scope);
        let Ok(report) = book.report_with(window, visible, &uses, opts) else {
            return FactoryResponse::Err { code: abi::EINVAL, message: "业务时间窗无效".into() };
        };
        let detail = |o: &Observation| {
            let r = &o.reading;
            let stamp =
                self.operations.stamps.get(&r.event_id)?.get(r.revision.checked_sub(1)? as usize)?.clone();
            // 人工读数流以单个事件为单位，提交序号标识流、修订号为游标。只读游标不代表网关实耗。
            let fresh = r.sampled_ms.is_some_and(|ts| {
                factory_core::usage_cursor::fresh(None, (o.source.seq, r.revision.into(), ts), now, TTL_MS)
            }) && r.occurred_ms <= now;
            let delay = self.operations.delays.get(&r.event_id).filter(|d| d.revision <= r.revision).cloned();
            let source = EventSource {
                seq: scope.is_none().then_some(o.source.seq),
                event: self.project_event(&scope, &o.source.event),
            };
            Some(Detail { source, reading: r.clone(), stamp, fresh, delay })
        };
        let mut events = Vec::new();
        let mut expires_at_ms = None;
        let mut track_expiry = |r: &Reading| {
            // TTL 含上限。未来和已失效的读数不触发新定时器。
            if let Some(expiry) = r
                .sampled_ms
                .filter(|&t| t <= now)
                .and_then(|t| t.checked_add(TTL_MS + 1))
                .filter(|&t| t > now)
            {
                expires_at_ms = Some(expiry.min(expires_at_ms.unwrap_or(expiry)));
            }
        };
        for (index, observation) in book.latest().filter(|o| selected(o)).enumerate() {
            let r = &observation.reading;
            track_expiry(r);
            // 告警基于全量授权样本。候选旧读数按最早失效保守刷新，不在 daemon 复制各指标的判定规则。
            if report.revision_failure_exclusion_warning && !r.success && r.revision > 1 {
                for old in book.history(&r.event_id) {
                    if old.reading.revision < r.revision && old.reading.exclusion.is_none() {
                        track_expiry(&old.reading);
                    }
                }
            }
            if (q.offset..q.offset.saturating_add(DETAIL_LIMIT)).contains(&index) {
                events.extend(detail(observation));
            }
        }
        let revisions = q
            .event_id
            .as_deref()
            .map(|id| book.history(id))
            .filter(|rows| rows.last().is_some_and(selected))
            .unwrap_or_default();
        let history: Vec<_> =
            revisions.iter().skip(q.history_offset).take(DETAIL_LIMIT).filter_map(detail).collect();
        let mut receipts = BTreeMap::new();
        for detail in &history {
            let r = &detail.reading;
            // 历史页还直接展示 fresh，包括不参与失败告警的成功样本和人工排除项。
            if detail.fresh {
                track_expiry(r);
            }
            let key = format!("observation:{}:{}", r.event_id, r.revision);
            receipts.insert(key, Receipt { actor: detail.stamp.actor.clone(), at_ms: detail.stamp.at_ms });
            if let Some(delay) = detail.delay.as_ref().filter(|d| d.revision == r.revision) {
                if let Some(done) = &delay.resolution {
                    receipts.insert(
                        delay.reference.clone(),
                        Receipt { actor: done.actor.clone(), at_ms: done.at_ms },
                    );
                }
            }
        }
        FactoryResponse::Operations(Box::new(Dashboard {
            receipts,
            expires_at_ms,
            next_offset: next(q.offset, report.samples),
            report,
            live,
            events,
            history,
            next_history_offset: next(q.history_offset, revisions.len()),
            reading_source: "07 提交事件与实例版本，业务时间、质量、工时和 token 均为人工填报，非网关实测"
                .into(),
            rejection_source: "按保留的治理审计统计可见事件的填报拒绝，来源或归属时间不明时显示未知".into(),
        }))
    }

    pub(super) fn operations_visible(&self, scope: &Option<BTreeSet<String>>, e: &WorkflowEvent) -> bool {
        self.visible_source(scope, e).is_some()
    }

    fn visible_source(
        &self,
        scope: &Option<BTreeSet<String>>,
        e: &WorkflowEvent,
    ) -> Option<(&str, &str, &TemplateInstance)> {
        if !self.operations_space_visible(scope, &e.organization, &e.space_id) {
            return None;
        }
        self.operations.source(&self.events, e, &self.spaces, &self.template_instances)
    }

    pub(super) fn operations_space_visible(
        &self,
        scope: &Option<BTreeSet<String>>,
        organization: &str,
        space: &str,
    ) -> bool {
        scope.as_ref().is_none_or(|ids| ids.contains(space))
            && matches!(self.memberships.organization_of(&self.spaces,space),Ok(Some(org)) if org == organization)
    }

    fn observation_allowed(&self, actor: &str, role: ActorRole, id: &str) -> bool {
        let Ok(scope) = self.list_scope(actor, role) else { return false };
        self.event_source(id).is_some_and(|e| self.operations_visible(&scope, e))
    }

    pub(super) fn observation_record(
        &mut self,
        input: ObservationInput,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let action = Action::ApproveOpsGate;
        if !self.observation_allowed(actor, role, &input.event_id) {
            return self.reject_code_with_audit(
                actor,
                role,
                action,
                "operations:record".into(),
                abi::EPERM,
                "事件不可用".into(),
            );
        }
        let at_ms = now_ms();
        let mut snap = self.snapshot();
        let target = format!("observation:{}", input.event_id);
        match snap.record_observation(&input, actor, at_ms) {
            Err(err) => return self.reject_with_audit(actor, role, action, target, format!("{err:?}")),
            Ok(false) => return FactoryResponse::Ok,
            Ok(true) => {}
        }
        let receipt = format!("{target}:{}", input.revision);
        let op = FactoryWalOp::ObservationRecord { input, actor: actor.into(), at_ms };
        self.operations_commit(snap, op, actor, role, receipt)
    }

    pub(super) fn delay_resolve(&mut self, input: Resolve, actor: &str, role: ActorRole) -> FactoryResponse {
        let action = Action::ApproveOpsGate;
        let id = &input.event_id;
        if !self.observation_allowed(actor, role, id)
            || !self.operations.delays.get(id).is_some_and(|d| role == ActorRole::Admin || d.owner == actor)
        {
            return self.reject_code_with_audit(
                actor,
                role,
                action,
                "operations:resolve".into(),
                abi::EPERM,
                "待办不可用".into(),
            );
        }
        let at_ms = now_ms();
        let mut snap = self.snapshot();
        match snap.resolve_delay(&input, actor, at_ms) {
            Ok(false) => return FactoryResponse::Ok,
            Err(e) => return self.reject_with_audit(actor, role, action, format!("delay:{id}"), e),
            Ok(true) => {}
        }
        let receipt = format!("delay:{id}:{}", input.revision);
        let op = FactoryWalOp::DelayResolve { input, actor: actor.into(), at_ms };
        self.operations_commit(snap, op, actor, role, receipt)
    }

    fn operations_commit(
        &mut self,
        snap: FactoryStateSnapshot,
        op: FactoryWalOp,
        actor: &str,
        role: ActorRole,
        target: String,
    ) -> FactoryResponse {
        let state = snap.operations.clone();
        if let Err(message) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message };
        }
        self.operations = state;
        // begin_as 记录角色授权。这里仅为确实落盘的新增修订或处理结果记录一次业务回执。
        if let Err(message) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveOpsGate,
            target,
            allowed: true,
            reason: "committed".into(),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message };
        }
        FactoryResponse::Ok
    }
}
