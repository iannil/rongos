//! 总厂五态工作流引擎（A2）：
//! 项目管理态 (AiReq) → 架构设计态 (AiDesign, 门禁) → 开发构建态 (AiCode)
//! → 质量验证态 (AiTest) → 运行维护态 (AiOps, 门禁) → Completed
//!
//! 门禁挂起与底座 `agentd` 的 `DEEP` 深度挂起联动：等待人工审批期间释放进程算力，
//! 审批通过后 `resume` 或推进下一态，驳回则 `kill_tree` 级联清理。

use crate::roles::{RoleKind, Stage};
use abi::{Aid, ExitReason};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkItemStatus {
    Pending,
    Running { aid: Aid },
    AwaitingApproval { aid: Aid, gate_reason: String },
    Completed,
    Rejected { reason: String },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ArtifactRef {
    pub name: String,
    pub path: String,
    pub kind: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StageEvent {
    pub stage: Stage,
    pub action: String,
    pub detail: String,
    #[serde(default)]
    pub ts_ms: u64,
}

/// 阶段 Agent 的退出记录（按 aid 绑定：aid 与当前阶段不符时视为没有记录）
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentExit {
    pub aid: Aid,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub reason: ExitReason,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WorkItem {
    pub id: String,
    pub space_id: String,
    pub title: String,
    pub description: String,
    pub workspace: String,
    /// 产线标识：总厂 "main" 或分厂 "embedded" / "component"
    pub line: String,
    pub current_stage: Stage,
    pub status: WorkItemStatus,
    /// 提交人（05.2 独立签署）：创建该工单的认证主体；空串表示存量工单（无提交人），
    /// 独立签署按无作者处理（may_sign 恒假）
    #[serde(default)]
    pub author: String,
    /// 当前阶段 Agent 的退出状态
    #[serde(default)]
    pub last_exit: Option<AgentExit>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub completed_at_ms: Option<u64>,
    #[serde(default)]
    pub artifacts: BTreeMap<String, Vec<ArtifactRef>>,
    #[serde(default)]
    pub history: Vec<StageEvent>,
}

/// 五态顺序映射：返回本态默认主责 AI 助手
pub fn primary_role_for_stage(stage: Stage) -> RoleKind {
    match stage {
        Stage::ProjectMgmt => RoleKind::AiReq,
        Stage::ArchDesign => RoleKind::AiDesign,
        Stage::DevBuild => RoleKind::AiCode,
        Stage::QualityVerify => RoleKind::AiTest,
        Stage::OpsMaintain => RoleKind::AiOps,
    }
}

/// 返回五态流水线的下一阶段；OpsMaintain 之后返回 None（表示可收口 Completed）
pub fn next_stage(stage: Stage) -> Option<Stage> {
    match stage {
        Stage::ProjectMgmt => Some(Stage::ArchDesign),
        Stage::ArchDesign => Some(Stage::DevBuild),
        Stage::DevBuild => Some(Stage::QualityVerify),
        Stage::QualityVerify => Some(Stage::OpsMaintain),
        Stage::OpsMaintain => None,
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkflowStore {
    pub items: BTreeMap<String, WorkItem>,
}

impl WorkflowStore {
    pub fn create(&mut self, item: WorkItem) -> Result<(), String> {
        if item.id.is_empty() || item.id.len() > 64 {
            return Err(format!("非法工单 ID: {:?}", item.id));
        }
        if self.items.contains_key(&item.id) {
            return Err(format!("工单已存在: {}", item.id));
        }
        self.items.insert(item.id.clone(), item);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&WorkItem> {
        self.items.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut WorkItem> {
        self.items.get_mut(id)
    }

    pub fn list(&self) -> Vec<&WorkItem> {
        self.items.values().collect()
    }

    pub fn record_artifact(&mut self, id: &str, stage: Stage, artifact: ArtifactRef) -> Result<(), String> {
        let item = self
            .items
            .get_mut(id)
            .ok_or_else(|| format!("工单不存在: {id}"))?;
        item.artifacts
            .entry(stage.as_label().to_string())
            .or_default()
            .push(artifact);
        Ok(())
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
    fn five_stage_progression_order_and_persistence() {
        let mut st = Some(Stage::ProjectMgmt);
        let mut order = Vec::new();
        while let Some(s) = st {
            order.push((s, primary_role_for_stage(s)));
            st = next_stage(s);
        }
        assert_eq!(
            order,
            vec![
                (Stage::ProjectMgmt, RoleKind::AiReq),
                (Stage::ArchDesign, RoleKind::AiDesign),
                (Stage::DevBuild, RoleKind::AiCode),
                (Stage::QualityVerify, RoleKind::AiTest),
                (Stage::OpsMaintain, RoleKind::AiOps),
            ]
        );

        let dir = std::env::temp_dir().join(format!("rongos-wf-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("workflows.json");
        let mut store = WorkflowStore::default();
        store
            .create(WorkItem {
                id: "req-001".into(),
                space_id: "rel-v0.4".into(),
                title: "新增门禁能力".into(),
                description: "支持五态流转".into(),
                workspace: "/var/lib/rongos/workspaces/rel-v0.4".into(),
                line: "main".into(),
                current_stage: Stage::ProjectMgmt,
                status: WorkItemStatus::Pending,
                author: "req-owner".into(),
                created_at_ms: now_ms(),
                completed_at_ms: None,
                artifacts: BTreeMap::new(),
                history: vec![],
                last_exit: None,
            })
            .unwrap();
        store.save(&path).unwrap();
        assert_eq!(WorkflowStore::load(&path).unwrap(), store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn work_item_without_last_exit_deserialises_and_with_exit_round_trips() {
        let legacy = r#"{"id":"req-002","space_id":"s","title":"t","description":"d","workspace":"/w","line":"main","current_stage":"project_mgmt","status":{"running":{"aid":3}}}"#;
        let mut item: WorkItem = serde_json::from_str(legacy).unwrap();
        assert_eq!(item.last_exit, None, "旧状态文件没有 last_exit 时必须默认为 None");

        item.last_exit = Some(AgentExit { aid: 3, code: Some(0), signal: None, reason: ExitReason::Normal });
        let text = serde_json::to_string(&item).unwrap();
        assert_eq!(serde_json::from_str::<WorkItem>(&text).unwrap(), item);
    }
}
