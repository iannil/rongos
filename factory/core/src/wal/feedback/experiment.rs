use super::{FactoryStateSnapshot, Signed, SpaceStore};
use crate::ids::is_safe_id;
use crate::workflow_template::WorkflowTemplate;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub event_id: String,
    pub revision: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Propose {
    pub proposal_id: String,
    pub baseline_version: String,
    pub next: WorkflowTemplate,
    pub reason: String,
    pub before: Vec<Sample>,
    pub after: Vec<Sample>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalKey {
    pub organization: String,
    pub project_id: String,
    pub space_id: String,
    pub proposal_id: String,
}

impl ProposalKey {
    // JSON 快照的 map 键必须为字符串。编码完整四元组，不按分隔符拼接。
    pub fn encoded(&self) -> String {
        serde_json::to_string(&[&self.organization, &self.project_id, &self.space_id, &self.proposal_id])
            .expect("字符串数组可序列化")
    }
}

impl Propose {
    pub fn target(&self, spaces: &SpaceStore) -> Option<ProposalKey> {
        Some(ProposalKey {
            organization: self.next.organization.clone(),
            project_id: spaces.project_of(&self.next.space_id)?.into(),
            space_id: self.next.space_id.clone(),
            proposal_id: self.proposal_id.clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub target: ProposalKey,
    pub approve: bool,
    pub comment: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    #[serde(flatten)]
    pub submission: Signed<Propose>,
    pub baseline: WorkflowTemplate,
    pub project_id: String,
    pub review: Option<Signed<Review>>,
}

impl Proposal {
    pub fn project_matches(&self, spaces: &SpaceStore) -> bool {
        spaces.project_of(&self.baseline.space_id) == Some(&self.project_id)
    }
}

impl FactoryStateSnapshot {
    // 样本引用锁定 16.2 不可变的历史修订，审批前再查一次当前版本和完整集合。
    // 按 07 提交顺序分组，同一实例的多次尝试不得跨组。不使用排除标记或成功筛选。
    fn comparison(&self, p: &Propose, base: &WorkflowTemplate) -> Option<()> {
        let first = self.observation(&p.before.first()?.event_id)?;
        let step = &first.source.event.step;
        let mut ids = BTreeSet::new();
        let mut before_tasks = BTreeSet::new();
        let mut last = 0;
        let mut before_end = 0;
        let mut failed = false;
        if p.after.is_empty() {
            return None;
        }
        for (i, sample) in p.before.iter().chain(&p.after).enumerate() {
            let row = self.observation(&sample.event_id)?;
            let e = &row.source.event;
            let r = &row.reading;
            if r.revision != sample.revision
                || r.sampled_ms.is_none()
                || &e.step != step
                || r.line != first.reading.line
                || r.complexity != first.reading.complexity
                || &self.template_instances.get(&e.workflow_id)?.template != base
                || !ids.insert(&sample.event_id)
            {
                return None;
            }
            if i < p.before.len() {
                before_tasks.insert(&e.workflow_id);
                last = last.max(row.source.seq);
                before_end = before_end.max(r.occurred_ms);
            } else if row.source.seq <= last
                || r.occurred_ms < before_end
                || before_tasks.contains(&e.workflow_id)
            {
                return None;
            }
            failed |= !r.success;
        }
        if !failed {
            return None;
        }
        // 缺读数时无法判定产线和复杂度，不能据此宣称同类样本完整。
        for (key, receipt) in self.events.receipts() {
            if key.organization != base.organization || &key.step != step {
                continue;
            }
            let Some(inst) = self.template_instances.get(&key.workflow_id) else { continue };
            if &inst.template != base {
                continue;
            }
            // 已知属于另一项目的同名空间不参与本组。归属不明仍不能证明样本完整。
            if self.operations.event_project(&self.events, &receipt.event_id)? != first.reading.project {
                continue;
            }
            let row = self.observation(&receipt.event_id)?;
            if row.reading.line == first.reading.line
                && row.reading.complexity == first.reading.complexity
                && !ids.contains(&receipt.event_id)
            {
                return None;
            }
        }
        Some(())
    }

    fn validate_change(&self, p: &Propose, base: &WorkflowTemplate) -> Result<(), String> {
        let next = &p.next;
        next.validate()?;
        if base.organization.is_empty()
            || base.organization != next.organization
            || base.space_id != next.space_id
            || base.id != next.id
            || base.version != p.baseline_version
            || self.templates.get(&next.id, &p.baseline_version) != Some(base)
            || self.templates.get(&next.id, &next.version).is_some()
            || (base.nodes == next.nodes && base.edges == next.edges)
        {
            return Err("模板范围、基准内容、新版本或变更无效".into());
        }
        self.comparison(p, base).ok_or_else(|| "对照样本不完整、不匹配或已变更".into())
    }

    pub(super) fn propose(&mut self, p: &Propose, actor: &str, at_ms: u64) -> Result<bool, String> {
        let target = p.target(&self.spaces).ok_or("缺少项目归属")?;
        let key = target.encoded();
        if let Some(old) = self.feedback.proposals.get(&key) {
            if !old.project_matches(&self.spaces) {
                return Err("提案项目归属已变更".into());
            }
            return old.submission.retry(p, actor);
        }
        if !is_safe_id(&p.proposal_id, 64) || p.reason.trim().is_empty() || p.reason.len() > 4096 {
            return Err("提案编号或原因无效".into());
        }
        let base = self.templates.get(&p.next.id, &p.baseline_version).ok_or("缺少基准模板")?;
        self.validate_change(p, base)?;
        let proposal = Proposal {
            submission: Signed { input: p.clone(), actor: actor.into(), at_ms },
            baseline: base.clone(),
            project_id: target.project_id,
            review: None,
        };
        self.feedback.proposals.insert(key, proposal);
        Ok(true)
    }

    pub(super) fn review(&mut self, r: &Review, actor: &str, at_ms: u64) -> Result<bool, String> {
        let key = r.target.encoded();
        let proposal = self.feedback.proposals.get(&key).ok_or("提案不可用")?;
        if !proposal.project_matches(&self.spaces) {
            return Err("提案项目归属已变更".into());
        }
        if let Some(old) = &proposal.review {
            return old.retry(r, actor);
        }
        if actor == proposal.submission.actor || r.comment.trim().is_empty() || r.comment.len() > 4096 {
            return Err("需要独立评审人和评审意见".into());
        }
        if r.approve {
            let p = &proposal.submission.input;
            self.validate_change(p, &proposal.baseline)?;
            self.templates.register(p.next.clone())?;
        }
        let proposal = self.feedback.proposals.get_mut(&key).expect("已核对提案");
        proposal.review = Some(Signed { input: r.clone(), actor: actor.into(), at_ms });
        Ok(true)
    }
}
