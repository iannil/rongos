//! 运行侧三方协同工单闭环（A3）：
//! 用户 (EndUser) → 运维保障中心 (OpsCenter) → 研制单位 (DevUnit, 联动五态流水线) → 解决与用户验收闭环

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
pub struct TicketStore {
    pub tickets: BTreeMap<String, Ticket>,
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
        store.resolve("ops-001", "v0.4.1 已修复并发布".into()).unwrap();
        let closed = store.close("ops-001").unwrap();
        assert_eq!(closed.status, TicketStatus::Closed);
    }
}
