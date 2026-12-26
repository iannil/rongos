//! 16.2 只接受人工业务读数。组织、工单、版本及空间层次均从 07 的提交记录推导。
use super::FactoryStateSnapshot;
use crate::metrics::{
    operations::{Error, Observation, ObservationBook, Reading},
    Complexity,
};
use crate::space::{SpaceKind, SpaceStore};
use crate::workflow_event::{WorkflowEvent, WorkflowEventLog};
use crate::workflow_template::TemplateInstance;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationInput {
    pub event_id: String,
    pub revision: u32,
    pub line: String,
    pub complexity: Complexity,
    pub occurred_ms: u64,
    pub sampled_ms: Option<u64>,
    pub estimated_tokens: Option<u64>,
    pub actual_tokens: Option<u64>,
    pub success: bool,
    pub quality_passed: Option<bool>,
    pub defect_escaped: Option<bool>,
    pub release_stable: Option<bool>,
    pub rework_minutes: Option<u64>,
    pub reuse_id: Option<String>,
    pub exclusion: Option<String>,
    #[serde(default)]
    pub anomaly: bool,
    #[serde(default)]
    pub delayed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp {
    pub actor: String,
    pub at_ms: u64,
    pub delayed: bool,
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationsState {
    /// 检出拒绝审计缺失后只进不退，普通授权及日志轮转都不能恢复丢失的事实。
    #[serde(default)]
    pub audit_gap: bool,
    pub book: ObservationBook,
    pub delays: BTreeMap<String, Delay>,
    pub stamps: BTreeMap<String, Vec<Stamp>>,
}

impl OperationsState {
    // 旧日志只有已填报的读数能证明归属。两份证据同时存在时必须一致。
    pub fn event_project<'a>(&'a self, events: &'a WorkflowEventLog, id: &str) -> Option<&'a str> {
        let frozen = self.book.history(id).first().map(|o| o.reading.project.as_str());
        match (events.project(id), frozen) {
            (Some(a), Some(b)) if a != b => None,
            (project, reading) => project.or(reading),
        }
    }

    pub fn source<'a>(
        &self,
        events: &WorkflowEventLog,
        event: &WorkflowEvent,
        spaces: &'a SpaceStore,
        instances: &'a BTreeMap<String, TemplateInstance>,
    ) -> Option<(&'a str, &'a str, &'a TemplateInstance)> {
        let inst = instances.get(&event.workflow_id)?;
        let t = &inst.template;
        if t.space_id != event.space_id
            || t.organization != event.organization
            || !inst.nodes.contains_key(&event.step)
        {
            return None;
        }
        let path = spaces.lineage(&event.space_id).ok()?;
        let project = path.iter().find(|s| s.kind == SpaceKind::Project)?;
        (self.event_project(events, &event.event_id)? == project.id).then_some((
            &path.first()?.id,
            &project.id,
            inst,
        ))
    }
}

impl FactoryStateSnapshot {
    pub(super) fn observation(&self, id: &str) -> Option<&Observation> {
        let row = self.operations.book.history(id).last()?;
        let event = &row.source.event;
        let receipt = self.events.receipt_of(&event.key())?;
        let (_, project, inst) =
            self.operations.source(&self.events, event, &self.spaces, &self.template_instances)?;
        (event.event_id == id
            && row.reading.event_id == id
            && receipt.event_id == id
            && receipt.seq == row.source.seq
            && receipt.digest == event.digest
            && row.reading.project == project
            && row.reading.version == inst.template.version)
            .then_some(row)
    }

    pub fn resolve_delay(&mut self, input: &Resolve, actor: &str, at_ms: u64) -> Result<bool, String> {
        self.observation(&input.event_id).ok_or("待办来源不可用")?;
        self.operations.resolve(input, actor, at_ms)
    }

    /// live 预检和 WAL 重放使用同一份受信时刻。重投不改采样时间、填报人或回执。
    pub fn record_observation(
        &mut self,
        input: &ObservationInput,
        actor: &str,
        at_ms: u64,
    ) -> Result<bool, Error> {
        let id = &input.event_id;
        let state = &mut self.operations;
        let seq = self.events.seq_of(id).ok_or(Error::MissingEvent)?;
        let event = self
            .events
            .get(seq)
            .or_else(|| state.book.history(id).first().map(|o| &o.source.event))
            .ok_or(Error::MissingEvent)?;
        let (dept, project, inst) =
            state.source(&self.events, event, &self.spaces, &self.template_instances).ok_or(Error::Scope)?;
        let version = &inst.template.version;
        if input.occurred_ms > at_ms {
            return Err(Error::InvalidReading);
        }
        // 每个事件的永久提交序号标识一条填报流。允许保留过期读数供回溯，查询时再执行固定 TTL。
        // 原样重放由 book 校验，不以最新采样时刻拒绝历史重投。
        let history = state.book.history(id);
        // 16.3 核算后不能靠改填关联抹去收益或给同一受益事件换绑消费。旧修订仍可原样重投。
        if input.revision as usize > history.len() {
            if let Some(usage_id) = history.last().and_then(|row| row.reading.reuse_id.as_ref()) {
                if input.reuse_id.as_ref() != Some(usage_id)
                    && self.feedback.uses.get(usage_id).is_some_and(|c| &c.record.input.event_id == id)
                {
                    return Err(Error::Identity);
                }
            }
        }
        if let Some(ts) = input.sampled_ms.filter(|_| input.revision as usize > history.len()) {
            let last = history
                .iter()
                .rev()
                .find_map(|o| o.reading.sampled_ms.map(|t| (seq, u64::from(o.reading.revision), t)));
            if !crate::usage_cursor::fresh(last, (seq, u64::from(input.revision), ts), at_ms, u64::MAX) {
                return Err(Error::InvalidReading);
            }
        }
        let index = input.revision.checked_sub(1).ok_or(Error::RevisionGap)? as usize;
        if let Some(stamp) = state.stamps.get(id).and_then(|v| v.get(index)) {
            if input.delayed != stamp.delayed {
                return Err(Error::Conflict);
            }
        }
        let reading = Reading {
            event_id: id.clone(),
            revision: input.revision,
            department: dept.into(),
            project: project.into(),
            version: version.clone(),
            line: input.line.clone(),
            complexity: input.complexity,
            occurred_ms: input.occurred_ms,
            sampled_ms: input.sampled_ms,
            estimated_tokens: input.estimated_tokens,
            actual_tokens: input.actual_tokens,
            success: input.success,
            quality_passed: input.quality_passed,
            defect_escaped: input.defect_escaped,
            release_stable: input.release_stable,
            rework_minutes: input.rework_minutes,
            reuse_id: input.reuse_id.clone(),
            anomaly: input.anomaly,
            exclusion: input.exclusion.clone(),
            saved_minutes: None,
            review_minutes: None,
        };
        let added =
            state.book.record(&self.events, &inst.template.organization, &inst.template.space_id, reading)?;
        if added {
            if input.delayed {
                state.delays.entry(id.clone()).or_insert_with(|| Delay {
                    reference: format!("delay:{id}:{}", input.revision),
                    revision: input.revision,
                    owner: actor.into(),
                    resolution: None,
                });
            }
            state.stamps.entry(id.clone()).or_default().push(Stamp {
                actor: actor.into(),
                at_ms,
                delayed: input.delayed,
            });
        }
        Ok(added)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Delay {
    pub reference: String,
    pub revision: u32,
    pub owner: String,
    pub resolution: Option<Resolution>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resolution {
    pub actor: String,
    pub outcome: String,
    pub at_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolve {
    pub event_id: String,
    pub revision: u32,
    pub outcome: String,
}
impl OperationsState {
    pub fn resolve(&mut self, input: &Resolve, actor: &str, at_ms: u64) -> Result<bool, String> {
        let delay = self
            .delays
            .get_mut(&input.event_id)
            .filter(|d| d.revision == input.revision)
            .ok_or("待办不存在")?;
        if input.outcome.trim().is_empty() || input.outcome.len() > 1024 {
            return Err("处理结果无效".into());
        }
        if let Some(done) = &delay.resolution {
            return if done.actor == actor && done.outcome == input.outcome {
                Ok(false)
            } else {
                Err("处理回执冲突".into())
            };
        }
        delay.resolution = Some(Resolution { actor: actor.into(), outcome: input.outcome.clone(), at_ms });
        Ok(true)
    }
}
