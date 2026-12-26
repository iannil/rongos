//! 16.3 UDS 鉴权、持久化和证据查询。仅净工时进入 16.2，反查需要证据两侧权限。
use super::*;
use factory_core::wal::feedback::{Credit, Feedback, Proposal, ProposalKey};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trace {
    Ticket(String),
    Usage(String),
    Event(String),
    Proposal(ProposalKey),
    EventPage { event: String, after: ProposalKey },
    TicketPage { ticket: String, after: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Summary {
    pub target: ProposalKey,
    pub version: String,
    pub submitted_ms: u64,
    pub approved: Option<bool>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct History {
    pub uses: Vec<Credit>,
    pub proposals: Vec<Proposal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub summaries: Vec<Summary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<Trace>,
}

// 按紧凑 JSON 的实际字节（包括转义和分隔符）计量。保留旧的小结果结构。
const DETAIL_BYTES: usize = 512 * 1024;
const SUMMARY_BYTES: usize = 128 * 1024;
fn wire_bytes(row: &impl Serialize) -> usize {
    serde_json::to_vec(row).expect("可序列化的反馈记录").len()
}

pub(super) fn action(input: &Feedback) -> Action {
    match input {
        Feedback::Reuse(_) => Action::ApproveOpsGate,
        Feedback::Propose(_) => Action::WorkflowCreate,
        Feedback::Review(_) => Action::ApproveDesignGate,
    }
}

impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    fn feedback_allowed(&self, input: &Feedback, actor: &str, role: ActorRole) -> bool {
        let Ok(scope) = self.list_scope(actor, role) else { return false };
        let visible = |org: &str, space: &str| self.operations_space_visible(&scope, org, space);
        let event = |id: &str| {
            self.operations.book.history(id).last().is_some_and(|row| {
                self.operations_visible(&scope, &row.source.event)
                    && self.spaces.project_of(&row.source.event.space_id) == Some(&row.reading.project)
            })
        };
        match input {
            Feedback::Reuse(r) => {
                let Some(entry) = self.incidents.knowledge.get(&r.entry_id) else { return false };
                let Some(source) = self.incidents.incidents.get(&entry.incident_id) else { return false };
                let Some(usage) = self.market.usage(&r.usage_id) else { return false };
                let Some(version) = self.market.version(&usage.component_id, &usage.version) else {
                    return false;
                };
                let Some(run) = self.builds.runs.get(&r.run_id) else { return false };
                let anchored = match self.feedback.uses.get(&r.usage_id) {
                    Some(c) => c.projects_match(&self.spaces),
                    None => self.market.verified_projects(&self.spaces, usage).is_some(),
                };
                anchored
                    && event(&r.event_id)
                    && visible(&source.organization, &source.space_id)
                    && visible(&usage.organization, &usage.consumer_space_id)
                    && visible(&version.organization, &version.space_id)
                    && visible(&run.organization, &run.space_id)
            }
            Feedback::Propose(p) => {
                let t = &p.next;
                visible(&t.organization, &t.space_id)
                    && self
                        .templates
                        .get(&t.id, &p.baseline_version)
                        .is_some_and(|b| visible(&b.organization, &b.space_id))
                    && p.before.iter().chain(&p.after).all(|s| event(&s.event_id))
            }
            Feedback::Review(r) => {
                let Some(p) = self.feedback.proposals.get(&r.target.encoded()) else { return false };
                authorize(role, Action::WorkflowCreate).is_ok()
                    && p.project_matches(&self.spaces)
                    && visible(&p.baseline.organization, &p.baseline.space_id)
            }
        }
    }

    pub(super) fn feedback_write(
        &mut self,
        input: Feedback,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let action = action(&input);
        if !self.feedback_allowed(&input, actor, role) {
            return self.reject_code_with_audit(
                actor,
                role,
                action,
                "operations:feedback".into(),
                abi::EPERM,
                "证据或提案不可用".into(),
            );
        }
        let at_ms = now_ms();
        let mut snap = self.snapshot();
        match snap.apply_feedback(&input, actor, at_ms) {
            Ok(false) => return FactoryResponse::Ok,
            Err(e) => return self.reject_with_audit(actor, role, action, "operations:feedback".into(), e),
            Ok(true) => {}
        }
        let target = match &input {
            Feedback::Reuse(r) => format!("reuse:{}", r.usage_id),
            Feedback::Propose(p) => {
                format!("propose:{}", p.target(&self.spaces).expect("已核对提案归属").encoded())
            }
            Feedback::Review(r) => format!("review:{}", r.target.encoded()),
        };
        let templates = matches!(&input, Feedback::Review(r) if r.approve).then(|| snap.templates.clone());
        let ledger = snap.feedback.clone();
        let op = FactoryWalOp::Feedback { input, actor: actor.into(), at_ms };
        if let Err(message) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message };
        }
        self.feedback = ledger;
        if let Some(store) = templates {
            self.templates = store;
        }
        if let Err(message) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action,
            target,
            allowed: true,
            reason: "committed".into(),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message };
        }
        FactoryResponse::Ok
    }

    pub(super) fn feedback_trace(&self, filter: Trace, actor: &str, role: ActorRole) -> FactoryResponse {
        let Ok(scope) = self.list_scope(actor, role) else {
            return FactoryResponse::Err { code: abi::EPERM, message: "可见域不可用".into() };
        };
        let visible = |org: &str, space: &str| self.operations_space_visible(&scope, org, space);
        let mut page = History::default();
        let mut bytes = 0;
        for (key, c) in &self.feedback.uses {
            let u = &c.usage;
            let matched = match &filter {
                Trace::Ticket(id) => id == &c.ticket_id,
                Trace::TicketPage { ticket, after } => ticket == &c.ticket_id && key > after,
                Trace::Usage(id) => id == &u.usage_id,
                Trace::Event(id) => id == &c.record.input.event_id,
                // 每个受益事件至多绑定一条消费。续查只返回余下提案。
                _ => false,
            };
            if !matched
                || !c.projects_match(&self.spaces)
                || !visible(&u.organization, &c.source_space)
                || !visible(&u.organization, &u.consumer_space_id)
            {
                continue;
            }
            bytes += wire_bytes(c) + 1;
            if bytes > DETAIL_BYTES {
                if let Some(last) = page.uses.last() {
                    page.next = Some(Trace::TicketPage {
                        ticket: c.ticket_id.clone(),
                        after: last.usage.usage_id.clone(),
                    });
                    break;
                }
            }
            page.uses.push(c.clone());
        }
        let can_read = |p: &Proposal| {
            p.project_matches(&self.spaces) && visible(&p.baseline.organization, &p.baseline.space_id)
        };
        match &filter {
            Trace::Proposal(key) => {
                if let Some(p) = self.feedback.proposals.get(&key.encoded()).filter(|p| can_read(p)) {
                    page.proposals.push(p.clone());
                }
            }
            Trace::Event(id) | Trace::EventPage { event: id, .. } => {
                let after = match &filter {
                    Trace::EventPage { after, .. } => Some(after.encoded()),
                    _ => None,
                };
                let matches = self.feedback.proposals.iter().filter(|(key, p)| {
                    let input = &p.submission.input;
                    after.as_ref().is_none_or(|a| *key > a)
                        && can_read(p)
                        && input.before.iter().chain(&input.after).any(|s| id == &s.event_id)
                });
                // 仅首屏试算是否能完整返回。大结果全程用摘要，按四元键继续，每页重新鉴权。
                if after.is_none()
                    && matches.clone().all(|(_, p)| {
                        bytes += wire_bytes(p) + 1;
                        bytes <= DETAIL_BYTES
                    })
                {
                    page.proposals.extend(matches.map(|(_, p)| p.clone()));
                } else {
                    let mut size = 0;
                    for (_, p) in matches {
                        let input = &p.submission.input;
                        let summary = Summary {
                            target: ProposalKey {
                                organization: p.baseline.organization.clone(),
                                project_id: p.project_id.clone(),
                                space_id: p.baseline.space_id.clone(),
                                proposal_id: input.proposal_id.clone(),
                            },
                            version: input.next.version.clone(),
                            submitted_ms: p.submission.at_ms,
                            approved: p.review.as_ref().map(|r| r.input.approve),
                        };
                        size += wire_bytes(&summary) + 1;
                        if size > SUMMARY_BYTES {
                            if let Some(last) = page.summaries.last() {
                                page.next =
                                    Some(Trace::EventPage { event: id.clone(), after: last.target.clone() });
                                break;
                            }
                        }
                        page.summaries.push(summary);
                    }
                }
            }
            _ => {}
        }
        let result = FactoryResponse::Feedback(page);
        if wire_bytes(&result) > abi::MAX_FRAME_BYTES {
            return FactoryResponse::Err {
                code: abi::EINVAL, message: "单条反馈详情超出帧上限".into()
            };
        }
        result
    }
}
