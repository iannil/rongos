//! 运行侧三方协同工单闭环（A3）：
//! 用户 (EndUser) → 运维保障中心 (OpsCenter) → 研制单位 (DevUnit, 联动五态流水线) → 解决与用户验收闭环

use crate::membership::MembershipRecord;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TicketParty {
    EndUser,
    OpsCenter,
    DevUnit,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TicketStatus {
    Open,
    Triaged { ops_owner: String },
    EscalatedToDev { workflow_id: String },
    Resolved { resolution: String },
    Closed,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub id: String,
    pub space_id: String,
    pub reporter: String,
    pub reporter_party: TicketParty,
    pub title: String,
    pub detail: String,
    pub status: TicketStatus,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct TicketRecord {
    // 只保存认证上报人当时的成员凭据。旧数据和代录工单不从 reporter 补权。
    pub submitter: Option<MembershipRecord>,
    pub delegate: Option<MembershipRecord>,
    pub events: Vec<TicketEvent>,
    pub retired: bool,
    // 旧 ScopedTicket 无时刻和认证人，只有日志顺序能证明它在重建后开单。
    #[serde(default)]
    pub opened_after_archive: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TicketEvent {
    pub at_ms: u64,
    pub actor: String,
    pub step: TicketStep,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TicketStep {
    Opened,
    Triaged { ops_owner: String },
    Escalated { workflow_id: String },
    Resolved { resolution: String },
    Delegated { principal: Option<String> },
    Rejected { reason: String },
    Closed,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct TicketSla {
    pub triage_ms: Option<u64>,
    pub resolution_ms: Option<u64>,
    pub closure_ms: Option<u64>,
    // 没有正式时限策略，不推断达标或逾期。
    pub target_ms: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TicketHistory {
    pub ticket: Ticket,
    pub events: Vec<TicketEvent>,
    pub sla: TicketSla,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct TicketStore {
    pub tickets: BTreeMap<String, Ticket>,
    #[serde(default)]
    pub records: BTreeMap<String, TicketRecord>,
}

impl TicketStore {
    pub fn open(&mut self, ticket: Ticket) -> Result<(), String> {
        if ticket.id.is_empty() || ticket.id.len() > 64 {
            return Err(format!("非法工单 ID: {:?}", ticket.id));
        }
        if self.tickets.contains_key(&ticket.id) {
            return Err(format!("运行工单已存在: {}", ticket.id));
        }
        self.tickets.insert(ticket.id.clone(), ticket);
        Ok(())
    }

    pub(crate) fn open_recorded(
        &mut self,
        ticket: Ticket,
        submitter: Option<MembershipRecord>,
        actor: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        let id = ticket.id.clone();
        self.open(ticket)?;
        self.records.insert(
            id,
            TicketRecord {
                submitter,
                events: vec![TicketEvent {
                    actor: actor.into(),
                    at_ms,
                    step: TicketStep::Opened,
                }],
                ..Default::default()
            },
        );
        Ok(())
    }

    fn retire(record: &mut TicketRecord) {
        record.submitter = None;
        record.delegate = None;
        record.retired = true;
        record.opened_after_archive = false;
    }

    pub fn retire_space(&mut self, space_id: &str) {
        for (id, t) in &self.tickets {
            if t.space_id == space_id {
                Self::retire(self.records.entry(id.clone()).or_default());
            }
        }
    }

    // 老快照可能压缩掉了 SpaceArchive 的顺序。仅接受新版开单事件或旧 WAL 重放时
    // 已核实的本代开单；后来追加的解决、分诊事件不能证明开单代次。
    pub(crate) fn restore_archives(&mut self, budgets: &crate::budget::BudgetStore) {
        for (id, t) in &self.tickets {
            if budgets.archived_department(&t.space_id).is_some() {
                let record = self.records.entry(id.clone()).or_default();
                if !record.opened_after_archive
                    && !matches!(
                        record.events.first().map(|e| &e.step),
                        Some(TicketStep::Opened)
                    )
                {
                    Self::retire(record);
                }
            }
        }
    }

    pub fn retired(&self, id: &str) -> bool {
        self.records.get(id).is_some_and(|r| r.retired)
    }

    pub fn history(&self, id: &str) -> Option<TicketHistory> {
        let ticket = self.get(id)?.clone();
        let events = self
            .records
            .get(id)
            .map(|r| r.events.clone())
            .unwrap_or_default();
        let mut sla = TicketSla::default();
        // 历史快照的首事件可能是解决或关闭。没有真实开单时间则时长未知。
        if let Some(TicketEvent {
            at_ms: start,
            step: TicketStep::Opened,
            ..
        }) = events.first()
        {
            let elapsed = |e: &TicketEvent| e.at_ms.checked_sub(*start);
            sla.triage_ms = events
                .iter()
                .find(|e| matches!(e.step, TicketStep::Triaged { .. }))
                .and_then(elapsed);
            sla.resolution_ms = events
                .iter()
                .rev()
                .find(|e| matches!(e.step, TicketStep::Resolved { .. }))
                .and_then(elapsed);
            sla.closure_ms = events
                .iter()
                .find(|e| matches!(e.step, TicketStep::Closed))
                .and_then(elapsed);
        }
        Some(TicketHistory {
            ticket,
            events,
            sla,
        })
    }

    pub fn update(
        &mut self,
        id: &str,
        event: &TicketEvent,
        delegate: Option<&MembershipRecord>,
    ) -> Result<(), String> {
        use TicketStep::*;
        let t = self
            .get(id)
            .ok_or_else(|| format!("运行工单不存在: {id}"))?;
        match &event.step {
            Opened => return Err("不能重复开单".into()),
            Triaged { ops_owner } => {
                self.triage(id, ops_owner.clone())?;
            }
            Escalated { workflow_id } => {
                self.escalate(id, workflow_id.clone())?;
            }
            Resolved { resolution } => {
                self.resolve(id, resolution.clone())?;
            }
            Closed => {
                self.close(id)?;
            }
            Rejected { reason } => {
                if !matches!(t.status, TicketStatus::Resolved { .. }) || reason.trim().is_empty() {
                    return Err("仅已解决工单可拒收，须说明原因".into());
                }
                self.tickets.get_mut(id).unwrap().status = TicketStatus::Open;
            }
            Delegated { principal } => {
                if matches!(t.status, TicketStatus::Closed)
                    || delegate.map(|m| &m.principal) != principal.as_ref()
                {
                    return Err("工单已关闭或受托人无效".into());
                }
                let r = self
                    .records
                    .get_mut(id)
                    .filter(|r| {
                        r.submitter
                            .as_ref()
                            .is_some_and(|m| m.principal == event.actor)
                    })
                    .ok_or("无有效上报人")?;
                r.delegate = delegate.cloned();
            }
        }
        self.records
            .entry(id.into())
            .or_default()
            .events
            .push(event.clone());
        Ok(())
    }

    pub fn triage(&mut self, id: &str, ops_owner: String) -> Result<&Ticket, String> {
        let t = self
            .tickets
            .get_mut(id)
            .ok_or_else(|| format!("运行工单不存在: {id}"))?;
        if !matches!(t.status, TicketStatus::Open) {
            return Err(format!("仅 Open 工单可受理，当前 {:?}", t.status));
        }
        t.status = TicketStatus::Triaged { ops_owner };
        Ok(t)
    }

    pub fn escalate(&mut self, id: &str, workflow_id: String) -> Result<&Ticket, String> {
        let t = self
            .tickets
            .get_mut(id)
            .ok_or_else(|| format!("运行工单不存在: {id}"))?;
        if !matches!(t.status, TicketStatus::Open | TicketStatus::Triaged { .. }) {
            return Err(format!("当前状态不可升级至研制单位: {:?}", t.status));
        }
        t.status = TicketStatus::EscalatedToDev { workflow_id };
        Ok(t)
    }

    pub fn resolve(&mut self, id: &str, resolution: String) -> Result<&Ticket, String> {
        let t = self
            .tickets
            .get_mut(id)
            .ok_or_else(|| format!("运行工单不存在: {id}"))?;
        if matches!(t.status, TicketStatus::Closed) {
            return Err("已关闭工单不可重复解决".into());
        }
        t.status = TicketStatus::Resolved { resolution };
        Ok(t)
    }

    pub fn close(&mut self, id: &str) -> Result<&Ticket, String> {
        let t = self
            .tickets
            .get_mut(id)
            .ok_or_else(|| format!("运行工单不存在: {id}"))?;
        if !matches!(t.status, TicketStatus::Resolved { .. }) {
            return Err(format!("仅 Resolved 工单可关闭验收，当前 {:?}", t.status));
        }
        t.status = TicketStatus::Closed;
        Ok(t)
    }

    pub fn get(&self, id: &str) -> Option<&Ticket> {
        self.tickets.get(id)
    }

    pub fn list(&self) -> Vec<&Ticket> {
        self.tickets.values().collect()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let body = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
    }

    pub fn load(path: &Path) -> std::io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(std::io::Error::other),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tri_party_ticket_lifecycle() {
        let mut store = TicketStore::default();
        store
            .open(Ticket {
                id: "ops-001".into(),
                space_id: "rel-v0.4".into(),
                reporter: "customer-a".into(),
                reporter_party: TicketParty::EndUser,
                title: "边缘节点偶发超时".into(),
                detail: "ARM64 负载高时心跳延迟".into(),
                status: TicketStatus::Open,
            })
            .unwrap();
        store.triage("ops-001", "ops-alice".into()).unwrap();
        store.escalate("ops-001", "wf-fix-001".into()).unwrap();
        store
            .resolve("ops-001", "v0.4.1 已修复并发布".into())
            .unwrap();
        let closed = store.close("ops-001").unwrap();
        assert_eq!(closed.status, TicketStatus::Closed);
    }
}
