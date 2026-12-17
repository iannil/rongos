//! 五态枚举与六类 AI 助手角色模板（AI 需求 / 设计 / 编码 / 测试 / 运维 / 观测）

use abi::Quota;
use serde::{Deserialize, Serialize};

/// 研制侧五态（严格对应总厂设计目标图）
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    ProjectMgmt,
    ArchDesign,
    DevBuild,
    QualityVerify,
    OpsMaintain,
}

impl Stage {
    pub fn as_label(self) -> &'static str {
        match self {
            Stage::ProjectMgmt => "pm",
            Stage::ArchDesign => "arch",
            Stage::DevBuild => "dev",
            Stage::QualityVerify => "qa",
            Stage::OpsMaintain => "ops",
        }
    }
}

/// 贯穿五态的六类 AI 助手
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum RoleKind {
    AiReq,
    AiDesign,
    AiCode,
    AiTest,
    AiOps,
    AiObserve,
}

impl RoleKind {
    pub fn as_label(self) -> &'static str {
        match self {
            RoleKind::AiReq => "ai-req",
            RoleKind::AiDesign => "ai-design",
            RoleKind::AiCode => "ai-code",
            RoleKind::AiTest => "ai-test",
            RoleKind::AiOps => "ai-ops",
            RoleKind::AiObserve => "ai-observe",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RoleProfile {
    pub role: RoleKind,
    pub stage: Stage,
    pub bundle_path: String,
    pub default_quota: Quota,
    pub allowed_slots: Vec<String>,
    pub allow_exec: bool,
    pub requires_approval: bool,
}

pub fn profile_for(role: RoleKind) -> RoleProfile {
    match role {
        RoleKind::AiReq => RoleProfile {
            role,
            stage: Stage::ProjectMgmt,
            bundle_path: "/var/lib/rongos/bundles/worker".into(),
            default_quota: Quota {
                cpu_ms: 500,
                mem_bytes: 256 * 1024 * 1024,
                wall_ms: 120_000,
                tokens: 20_000,
                pids_max: 16,
                disk_bytes: 16 * 1024 * 1024,
            },
            allowed_slots: vec!["pm.issue".into(), "kb.docs".into(), "metrics.query".into()],
            allow_exec: false,
            requires_approval: false,
        },
        RoleKind::AiDesign => RoleProfile {
            role,
            stage: Stage::ArchDesign,
            bundle_path: "/var/lib/rongos/bundles/worker".into(),
            default_quota: Quota {
                cpu_ms: 1000,
                mem_bytes: 512 * 1024 * 1024,
                wall_ms: 180_000,
                tokens: 40_000,
                pids_max: 16,
                disk_bytes: 32 * 1024 * 1024,
            },
            allowed_slots: vec![
                "arch.model".into(),
                "kb.docs".into(),
                "repo.component".into(),
                "scm.git".into(),
            ],
            allow_exec: false,
            requires_approval: true,
        },
        RoleKind::AiCode => RoleProfile {
            role,
            stage: Stage::DevBuild,
            bundle_path: "/var/lib/rongos/bundles/worker".into(),
            default_quota: Quota {
                cpu_ms: 2000,
                mem_bytes: 1024 * 1024 * 1024,
                wall_ms: 300_000,
                tokens: 80_000,
                pids_max: 64,
                disk_bytes: 128 * 1024 * 1024,
            },
            allowed_slots: vec![
                "scm.git".into(),
                "sec.scan".into(),
                "ci.build".into(),
                "repo.component".into(),
            ],
            allow_exec: true,
            requires_approval: false,
        },
        RoleKind::AiTest => RoleProfile {
            role,
            stage: Stage::QualityVerify,
            bundle_path: "/var/lib/rongos/bundles/worker".into(),
            default_quota: Quota {
                cpu_ms: 2000,
                mem_bytes: 1024 * 1024 * 1024,
                wall_ms: 300_000,
                tokens: 40_000,
                pids_max: 64,
                disk_bytes: 64 * 1024 * 1024,
            },
            allowed_slots: vec!["qa.test".into(), "qa.perf".into(), "scm.git".into()],
            allow_exec: true,
            requires_approval: false,
        },
        RoleKind::AiOps => RoleProfile {
            role,
            stage: Stage::OpsMaintain,
            bundle_path: "/var/lib/rongos/bundles/worker".into(),
            default_quota: Quota {
                cpu_ms: 1000,
                mem_bytes: 512 * 1024 * 1024,
                wall_ms: 180_000,
                tokens: 30_000,
                pids_max: 32,
                disk_bytes: 32 * 1024 * 1024,
            },
            allowed_slots: vec!["ops.deploy".into(), "ops.govern".into(), "obs.telemetry".into()],
            allow_exec: false,
            requires_approval: true,
        },
        RoleKind::AiObserve => RoleProfile {
            role,
            stage: Stage::OpsMaintain,
            bundle_path: "/var/lib/rongos/bundles/worker".into(),
            default_quota: Quota {
                cpu_ms: 500,
                mem_bytes: 256 * 1024 * 1024,
                wall_ms: 120_000,
                tokens: 20_000,
                pids_max: 16,
                disk_bytes: 16 * 1024 * 1024,
            },
            allowed_slots: vec!["obs.telemetry".into(), "metrics.query".into(), "kb.docs".into()],
            allow_exec: false,
            requires_approval: false,
        },
    }
}

pub fn builtin_profiles() -> Vec<RoleProfile> {
    vec![
        profile_for(RoleKind::AiReq),
        profile_for(RoleKind::AiDesign),
        profile_for(RoleKind::AiCode),
        profile_for(RoleKind::AiTest),
        profile_for(RoleKind::AiOps),
        profile_for(RoleKind::AiObserve),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_roles_have_least_privilege_defaults() {
        let all = builtin_profiles();
        assert_eq!(all.len(), 6);
        assert!(!profile_for(RoleKind::AiReq).allow_exec);
        assert!(!profile_for(RoleKind::AiObserve).allow_exec);
        assert!(profile_for(RoleKind::AiCode).allow_exec);
        assert!(profile_for(RoleKind::AiOps).requires_approval);
        assert!(profile_for(RoleKind::AiDesign).requires_approval);
    }
}
