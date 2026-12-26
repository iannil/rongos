//! 体制规制底座（A3）：RBAC 角色权限裁决与合规审计流水

use serde::{Deserialize, Serialize};

/// 05.3 归档标签：会签与撤权审计的检索类别，逐字写入 `GovernanceAudit.reason`
/// 开头（如 `independent-qa: ...`），证据脚本按字面检索审计 JSONL。
/// - `independent-qa`：独立 QA 岗位会签成功
/// - `self-or-foreign`：自签、跨项目或跨主体越权被拒
/// - `revoked`：岗位变化、身份源注销，或恢复备份低于撤销水位被丢弃
pub const AUDIT_LABEL_INDEPENDENT_QA: &str = "independent-qa";
pub const AUDIT_LABEL_SELF_OR_FOREIGN: &str = "self-or-foreign";
pub const AUDIT_LABEL_REVOKED: &str = "revoked";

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
    KnowledgeRead,
    KnowledgeEdit,
    KnowledgeApprove,
    KnowledgePublish,
    SpaceManage,
    ToolManage,
    TokenManage,
    WorkflowCreate,
    WorkflowAdvance,
    /// 06.1 对照原文确认本项目单条需求，成员关系由服务端复核。
    RequirementItemConfirm,
    ApproveDesignGate,
    ApproveOpsGate,
    RejectGate,
    AssetPromote,
    TicketOpen,
    TicketTriage,
    TicketEscalate,
    TicketResolve,
    TicketAccept,
    MetricsRead,
    /// 成员关系与身份源治理（撤权、注销；仅 Admin）
    MembershipManage,
    /// 13.3 修复版本用户复核（EndUser/Admin）
    IncidentReview,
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
            Action::KnowledgeRead
                | Action::KnowledgeEdit
                | Action::KnowledgeApprove
                | Action::WorkflowCreate
                | Action::WorkflowAdvance
                | Action::RequirementItemConfirm
                | Action::ApproveDesignGate
                | Action::RejectGate
                | Action::AssetPromote
                | Action::MetricsRead
        ),
        ActorRole::Developer => matches!(
            action,
            Action::KnowledgeRead
                | Action::KnowledgeEdit
                | Action::WorkflowCreate
                | Action::WorkflowAdvance
                | Action::RequirementItemConfirm
                | Action::TicketResolve
                | Action::MetricsRead
        ),
        ActorRole::OpsEngineer => matches!(
            action,
            Action::KnowledgeRead
                | Action::KnowledgePublish
                | Action::ApproveOpsGate
                | Action::RejectGate
                | Action::TicketTriage
                | Action::TicketEscalate
                | Action::TicketResolve
                | Action::MetricsRead
        ),
        // 05.3 保留 EndUser 的 MetricsRead 可达性：全部只读目录（空间/工单/资产/审计/绩效）
        // 统一经 MetricsRead，并在派发层按成员可见域过滤（无成员关系即空集），写动作各自受
        // RBAC 约束；收紧动作级可达性会连带剥夺工单提交方的只读目录能力，故保留并在过滤层收口。
        ActorRole::EndUser => {
            matches!(action, Action::TicketOpen | Action::TicketAccept | Action::MetricsRead | Action::IncidentReview | Action::RequirementItemConfirm)
        }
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
        assert!(authorize(ActorRole::Admin, Action::MembershipManage).is_ok());
        assert!(authorize(ActorRole::Architect, Action::MembershipManage).is_err());
    }

    #[test]
    fn incident_review_reaches_end_user_and_admin_only() {
        assert!(authorize(ActorRole::Admin, Action::IncidentReview).is_ok());
        assert!(authorize(ActorRole::EndUser, Action::IncidentReview).is_ok());
        assert!(authorize(ActorRole::Developer, Action::IncidentReview).is_err());
        assert!(authorize(ActorRole::OpsEngineer, Action::IncidentReview).is_err());
        assert!(authorize(ActorRole::Architect, Action::IncidentReview).is_err());
        // 既有动作边界不变
        assert!(authorize(ActorRole::EndUser, Action::WorkflowCreate).is_err());
        assert!(authorize(ActorRole::Developer, Action::TicketOpen).is_err());
    }
}
