//! 体制规制底座（A3）：RBAC 角色权限裁决与合规审计流水

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActorRole {
    Admin,
    Architect,
    Developer,
    OpsEngineer,
    EndUser,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    SpaceManage,
    ToolManage,
    TokenManage,
    WorkflowCreate,
    WorkflowAdvance,
    ApproveDesignGate,
    ApproveOpsGate,
    RejectGate,
    AssetPromote,
    TicketOpen,
    TicketTriage,
    TicketEscalate,
    TicketResolve,
    MetricsRead,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GovernanceAudit {
    pub actor: String,
    /// None 表示未认证的调用方（未登记的 uid、认证失败的 HTTP 请求）。
    pub actor_role: Option<ActorRole>,
    pub action: Action,
    pub target: String,
    pub allowed: bool,
    pub reason: String,
}

/// 体制规制集中权限裁决（最小权限原则）
pub fn authorize(role: ActorRole, action: Action) -> Result<(), String> {
    let ok = match role {
        ActorRole::Admin => true,
        ActorRole::Architect => matches!(
            action,
            Action::WorkflowCreate
                | Action::WorkflowAdvance
                | Action::ApproveDesignGate
                | Action::RejectGate
                | Action::AssetPromote
                | Action::MetricsRead
        ),
        ActorRole::Developer => matches!(
            action,
            Action::WorkflowCreate
                | Action::WorkflowAdvance
                | Action::TicketResolve
                | Action::MetricsRead
        ),
        ActorRole::OpsEngineer => matches!(
            action,
            Action::ApproveOpsGate
                | Action::RejectGate
                | Action::TicketTriage
                | Action::TicketEscalate
                | Action::TicketResolve
                | Action::MetricsRead
        ),
        ActorRole::EndUser => matches!(action, Action::TicketOpen | Action::MetricsRead),
    };
    if ok {
        Ok(())
    } else {
        Err(format!("规制拦截: 角色 {:?} 无权执行 {:?}", role, action))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rbac_enforces_separation_of_duties() {
        assert!(authorize(ActorRole::Admin, Action::SpaceManage).is_ok());
        assert!(authorize(ActorRole::Architect, Action::ApproveDesignGate).is_ok());
        assert!(authorize(ActorRole::Architect, Action::ApproveOpsGate).is_err());
        assert!(authorize(ActorRole::Developer, Action::ApproveDesignGate).is_err());
        assert!(authorize(ActorRole::Developer, Action::AssetPromote).is_err());
        assert!(authorize(ActorRole::OpsEngineer, Action::ApproveOpsGate).is_ok());
        assert!(authorize(ActorRole::EndUser, Action::TicketOpen).is_ok());
        assert!(authorize(ActorRole::EndUser, Action::WorkflowCreate).is_err());
        assert!(authorize(ActorRole::Admin, Action::TokenManage).is_ok());
        assert!(authorize(ActorRole::Developer, Action::TokenManage).is_err());
    }
}
