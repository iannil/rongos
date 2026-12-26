//! 08.2 共享上下文、差异确认、隔离构建与测试执行（分册 08 产品接入第二步）。
//!
//! 领域：IDE 与 CLI 共享的上下文（关联工单/需求条目、源提交、上下文版本）与派发记录；
//! 从需求建的变更与差异；人工确认（确认人 ≠ 变更作者）与合入（关联提交、制品摘要与
//! 工单）；项目与隔离构建（只从已确认差异创建，并登记为 08.1 设计依赖）；规则检查、
//! 单元测试、集成测试与性能测试四类运行与报告；性能基线与回归判定；用例与验收条目
//! 追溯、覆盖率报告；失败定位到变更与用例、修复回归校验；暂停、恢复、回退与验收聚合。
//!
//! 归档标签（逐字写在 `GovernanceAudit.reason` 开头）：正常通过 `covered`；缺报告或
//! 报告已失效类拒绝 `missing-report`；失效后经重建/修复恢复 `rebuilt`。08.1 接口版本
//! 变更致失效沿用 `interface-invalidated`。
//!
//! 边界：不做真实 IDE/CLI/编译/测试执行/低码运行时对接——「执行构建」「运行测试」在
//! 本册是记录面与闸门口径（操作人/工具登记运行记录与报告引用）；真实执行器接入属专项
//! 规格。缺报告不能由进程成功退出补足。

use crate::change::diff_items;
use crate::design::{
    DependencyStatus, DependentKind, DependentRecord, DesignStore, InterfaceRef,
    AUDIT_LABEL_DESIGN_INVALIDATED,
};
use crate::ids::{is_safe_id, is_safe_rel_path, is_safe_version};
use crate::requirements::{RequirementItem, RequirementSetRecord, RequirementStore};
use crate::workflow::WorkflowStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 08.2 归档标签：正常通过（构建通过闸门，且此前没有失效记录）。
pub const AUDIT_LABEL_BUILD_COVERED: &str = "covered";
/// 08.2 归档标签：缺报告或报告已失效类拒绝。
pub const AUDIT_LABEL_BUILD_MISSING_REPORT: &str = "missing-report";
/// 08.2 归档标签：失效后经重建或修复回归恢复。
pub const AUDIT_LABEL_BUILD_REBUILT: &str = "rebuilt";
/// 08.2 审计标签（写路径）：共享上下文登记 / 派发 / 版本推进。
pub const AUDIT_LABEL_BUILD_CONTEXT: &str = "build-context";
/// 08.2 审计标签（写路径）：变更登记 / 修订。
pub const AUDIT_LABEL_BUILD_CHANGE: &str = "build-change";
/// 08.2 审计标签（写路径）：差异生成。
pub const AUDIT_LABEL_BUILD_DIFF: &str = "build-diff";
/// 08.2 审计标签（写路径）：人工确认 / 拒绝。
pub const AUDIT_LABEL_BUILD_CONFIRMATION: &str = "build-confirmation";
/// 08.2 审计标签（写路径）：合入。
pub const AUDIT_LABEL_BUILD_MERGE: &str = "build-merge";
/// 08.2 审计标签（写路径）：项目登记。
pub const AUDIT_LABEL_BUILD_PROJECT: &str = "build-project";
/// 08.2 审计标签（写路径）：隔离构建创建 / 执行 / 未通过。
pub const AUDIT_LABEL_BUILD_ISOLATED: &str = "isolated-build";
/// 08.2 审计标签（写路径）：构建通过闸门与一般校验失败。
pub const AUDIT_LABEL_BUILD_GATE: &str = "build-gate";
/// 08.2 审计标签（写路径）：低码预览登记。
pub const AUDIT_LABEL_BUILD_PREVIEW: &str = "build-preview";
/// 08.2 审计标签（写路径）：测试运行与报告登记。
pub const AUDIT_LABEL_BUILD_RUN: &str = "test-run";
/// 08.2 审计标签（写路径）：性能基线登记。
pub const AUDIT_LABEL_BUILD_BASELINE: &str = "performance-baseline";
/// 08.2 审计标签（写路径）：用例登记 / 复核。
pub const AUDIT_LABEL_BUILD_CASE: &str = "test-case";
/// 08.2 审计标签（查询路径）：覆盖率报告。
pub const AUDIT_LABEL_BUILD_COVERAGE: &str = "build-coverage";
/// 08.2 审计标签（查询路径）：失败定位。
pub const AUDIT_LABEL_BUILD_FAILURE: &str = "build-failure";
/// 08.2 审计标签（查询路径）：验收聚合与追溯。
pub const AUDIT_LABEL_BUILD_TRACE: &str = "build-trace";
/// 08.2 审计标签（写路径）：暂停 / 恢复 / 回退。
pub const AUDIT_LABEL_BUILD_STATE: &str = "build-state";

pub const MAX_BUILD_ID_BYTES: usize = 48;
pub const MAX_BUILD_VERSION_BYTES: usize = 32;
pub const MAX_BUILD_TEXT_BYTES: usize = 8192;
pub const MAX_BUILD_FIELD_BYTES: usize = 1024;
pub const MAX_BUILD_DIGEST_BYTES: usize = 4096;
pub const MAX_DIFF_FILES: usize = 512;
pub const MAX_DIFF_FILE_SEGMENTS: usize = 8;
pub const MAX_CASE_RESULTS_PER_RUN: usize = 4096;
pub const MAX_METRICS_PER_RUN: usize = 64;
/// 回归阈值上限（基点；10000 bps = 100%）。
pub const MAX_REGRESSION_BPS: u32 = 10_000;

fn check_text(what: &str, value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{what}不能为空"));
    }
    if value.len() > max {
        return Err(format!("{what}超过 {max} 字节上限"));
    }
    Ok(())
}

fn check_id(what: &str, value: &str) -> Result<(), String> {
    if !is_safe_id(value, MAX_BUILD_ID_BYTES) {
        return Err(format!(
            "{what}非法（须为小写字母数字与 . _ -，≤{MAX_BUILD_ID_BYTES} 字节）: {value:?}"
        ));
    }
    Ok(())
}

#[allow(dead_code)]
fn check_version(what: &str, value: &str) -> Result<(), String> {
    if !is_safe_version(value, MAX_BUILD_VERSION_BYTES) {
        return Err(format!(
            "{what}版本非法（须为字母数字与 . _ + -，≤{MAX_BUILD_VERSION_BYTES} 字节）: {value:?}"
        ));
    }
    Ok(())
}

/// 需求条目在其所属组织与空间内的最高修订：返回 `(需求集记录, 条目)`。
pub fn current_item<'a>(
    requirements: &'a RequirementStore,
    organization: &str,
    space_id: &str,
    item_id: &str,
) -> Option<(&'a RequirementSetRecord, &'a RequirementItem)> {
    requirements
        .sets
        .values()
        .filter(|set| {
            set.organization == organization
                && set.space_id == space_id
                && set.items.iter().any(|item| item.item_id == item_id)
        })
        .max_by_key(|set| set.rev)
        .and_then(|set| set.items.iter().find(|item| item.item_id == item_id).map(|item| (set, item)))
}

/// 变更的差异摘要（SHA-256 十六进制；规范化 JSON 不含时刻与人）。
pub fn diff_digest(
    change_id: &str,
    change_version: u64,
    context_id: &str,
    context_version: u64,
    files: &[String],
    summary: &str,
) -> String {
    #[derive(Serialize)]
    struct Normalized<'a> {
        change_id: &'a str,
        change_version: u64,
        context_id: &'a str,
        context_version: u64,
        files: &'a [String],
        summary: &'a str,
    }
    use sha2::{Digest as _, Sha256};
    let normalized = serde_json::to_string(&Normalized { change_id, change_version, context_id, context_version, files, summary })
        .expect("规范化差异摘要可序列化");
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    format!("{:x}", hasher.finalize())
}

// —— 共享上下文 ——

/// 上下文来源面：IDE 与 CLI 是同一上下文存储的两个来源面。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ContextSource {
    #[default]
    Ide,
    Cli,
}

impl ContextSource {
    pub fn as_label(self) -> &'static str {
        match self {
            ContextSource::Ide => "ide",
            ContextSource::Cli => "cli",
        }
    }
}

/// 上下文关联的工单：07 `WorkItem` 或 06 需求条目（登记时校验存在）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum WorkRef {
    WorkItem { id: String },
    RequirementItem { item_id: String },
}

impl WorkRef {
    pub fn key(&self) -> String {
        match self {
            WorkRef::WorkItem { id } => format!("work-item:{id}"),
            WorkRef::RequirementItem { item_id } => format!("requirement-item:{item_id}"),
        }
    }
}

/// 派发记录：派发人（= 认证调用方）、来源面与时刻。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ContextDispatch {
    pub by: String,
    pub source: ContextSource,
    pub at_ms: u64,
}

/// 上下文旧版本快照（每次实质变化 +1，旧版本留存）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ContextSnapshot {
    pub version: u64,
    pub source_commit: String,
    pub commit_digest: String,
    pub by: String,
    pub at_ms: u64,
    /// 该版本被回退到的目标版本（回退留痕）
    #[serde(default)]
    pub restored_from: Option<u64>,
}

/// 显式状态动作：暂停 / 恢复 / 回退（回退须带原因与目标版本）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum StateAction {
    Pause { reason: String },
    Resume { reason: String },
    Rollback { target_version: u64, reason: String },
}

impl StateAction {
    pub fn as_label(&self) -> &'static str {
        match self {
            StateAction::Pause { .. } => "pause",
            StateAction::Resume { .. } => "resume",
            StateAction::Rollback { .. } => "rollback",
        }
    }

    pub fn reason(&self) -> &str {
        match self {
            StateAction::Pause { reason } | StateAction::Resume { reason } | StateAction::Rollback { reason, .. } => reason,
        }
    }

    pub fn target_version(&self) -> Option<u64> {
        match self {
            StateAction::Rollback { target_version, .. } => Some(*target_version),
            _ => None,
        }
    }
}

/// 状态事件（暂停 / 恢复 / 回退留痕；历史全留存）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StateEvent {
    pub action: String,
    pub by: String,
    pub at_ms: u64,
    pub reason: String,
    #[serde(default)]
    pub target_version: Option<u64>,
}

/// 上下文 / 变更的显式生命周期状态。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LifecycleStatus {
    #[default]
    Active,
    Paused,
}

impl LifecycleStatus {
    pub fn as_label(self) -> &'static str {
        match self {
            LifecycleStatus::Active => "active",
            LifecycleStatus::Paused => "paused",
        }
    }
}

/// 共享上下文：关联工单、源提交与上下文版本；IDE 与 CLI 共用同一记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BuildContext {
    pub context_id: String,
    pub organization: String,
    pub space_id: String,
    pub work: WorkRef,
    pub source_commit: String,
    pub commit_digest: String,
    /// 当前版本（1 起；每次实质变化 +1）
    pub version: u64,
    pub status: LifecycleStatus,
    pub dispatches: Vec<ContextDispatch>,
    pub history: Vec<ContextSnapshot>,
    pub events: Vec<StateEvent>,
    pub created_by: String,
    pub at_ms: u64,
}

// —— 变更与差异 ——

/// 变更旧版本快照（修订 = 新提议提交；旧版本留存）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChangeSnapshot {
    pub version: u64,
    /// 补丁的上下文绑定。旧快照缺失时为 0，不能匹配从 1 起的现行上下文。
    #[serde(default)]
    pub context_version: u64,
    pub baseline_commit: String,
    pub proposed_commit: String,
    pub commit_digest: String,
    pub patch_digest: String,
    pub patch: String,
    pub by: String,
    pub at_ms: u64,
    /// 该版本被回退到的目标版本（回退留痕）
    #[serde(default)]
    pub restored_from: Option<u64>,
}

/// 变更记录：从需求建的变更（需求引用、设计候选引用、基线提交、提议提交与补丁）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CodeChange {
    pub change_id: String,
    pub organization: String,
    pub space_id: String,
    pub context_id: String,
    /// 登记/修订时钉住的上下文版本
    pub context_version: u64,
    pub requirement_items: Vec<String>,
    #[serde(default)]
    pub candidate_id: Option<String>,
    pub baseline_commit: String,
    pub proposed_commit: String,
    pub commit_digest: String,
    pub patch_digest: String,
    /// 补丁内容（数据面，opaque 文本）
    pub patch: String,
    pub version: u64,
    pub status: LifecycleStatus,
    pub history: Vec<ChangeSnapshot>,
    pub events: Vec<StateEvent>,
    /// 作者（= 登记/修订的认证调用方）
    pub author: String,
    pub at_ms: u64,
}

/// 差异状态：现行 / 被新差异取代 / 钉住的上下文或变更版本已变化。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DiffStatus {
    #[default]
    Current,
    Superseded,
    Stale,
}

impl DiffStatus {
    pub fn as_label(self) -> &'static str {
        match self {
            DiffStatus::Current => "current",
            DiffStatus::Superseded => "superseded",
            DiffStatus::Stale => "stale",
        }
    }
}

/// 差异记录：变化文件清单 + 差异摘要；由上下文版本与变更版本钉住。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChangeDiff {
    pub diff_id: String,
    pub organization: String,
    pub space_id: String,
    pub change_id: String,
    pub change_version: u64,
    pub context_id: String,
    pub context_version: u64,
    pub files: Vec<String>,
    pub summary: String,
    pub digest: String,
    pub status: DiffStatus,
    pub generated_by: String,
    pub at_ms: u64,
}

/// 人工确认结论。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ConfirmationDecision {
    #[default]
    Accepted,
    Rejected,
}

impl ConfirmationDecision {
    pub fn as_label(self) -> &'static str {
        match self {
            ConfirmationDecision::Accepted => "accepted",
            ConfirmationDecision::Rejected => "rejected",
        }
    }
}

/// 确认状态：有效 / 已失效（差异、上下文版本或变更版本变化后一律失效）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ConfirmationStatus {
    #[default]
    Valid,
    Invalidated,
}

/// 确认的一次失效留痕。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ConfirmationInvalidation {
    pub reason: String,
    pub by: String,
    pub at_ms: u64,
}

/// 人工确认记录：只对所绑定的这一份差异（差异摘要 + 上下文版本）有效。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChangeConfirmation {
    pub confirmation_id: String,
    pub organization: String,
    pub space_id: String,
    pub change_id: String,
    pub change_version: u64,
    pub diff_id: String,
    pub diff_digest: String,
    pub context_id: String,
    pub context_version: u64,
    pub decision: ConfirmationDecision,
    pub reason: String,
    pub by: String,
    pub at_ms: u64,
    pub status: ConfirmationStatus,
    pub invalidations: Vec<ConfirmationInvalidation>,
}

/// 合入记录：仅在有效「接受」确认后登记；关联提交、制品摘要与工单/任务。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MergeRecord {
    pub merge_id: String,
    pub organization: String,
    pub space_id: String,
    pub change_id: String,
    pub change_version: u64,
    pub diff_id: String,
    pub confirmation_id: String,
    pub context_id: String,
    pub context_version: u64,
    pub commit_id: String,
    pub commit_digest: String,
    pub artifact_digest: String,
    pub work: WorkRef,
    pub by: String,
    pub at_ms: u64,
}

// —— 项目、隔离构建与预览 ——

/// 项目记录（1.15 用户创建项目、绑定信息）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProjectRecord {
    pub project_id: String,
    pub organization: String,
    pub space_id: String,
    pub owner: String,
    pub name: String,
    /// 绑定信息（数据面，opaque）
    pub binding: String,
    pub at_ms: u64,
}

/// 构建状态：显式五态，不得静默通过。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum BuildStatus {
    #[default]
    Created,
    Executed,
    Passed,
    Failed,
    Invalidated,
}

impl BuildStatus {
    pub fn as_label(self) -> &'static str {
        match self {
            BuildStatus::Created => "created",
            BuildStatus::Executed => "executed",
            BuildStatus::Passed => "passed",
            BuildStatus::Failed => "failed",
            BuildStatus::Invalidated => "invalidated",
        }
    }
}

/// 构建的一次失效留痕（变更修订、上下文版本变化、差异被取代或 08.1 接口版本变更）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BuildInvalidation {
    pub reason: String,
    pub by: String,
    pub at_ms: u64,
}

/// 隔离构建记录：只从已确认差异创建；绑定的提交与制品摘要；登记为 08.1 设计依赖。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IsolatedBuild {
    pub build_id: String,
    pub organization: String,
    pub space_id: String,
    pub project_id: String,
    pub change_id: String,
    pub change_version: u64,
    pub diff_id: String,
    pub diff_digest: String,
    pub confirmation_id: String,
    pub context_id: String,
    pub context_version: u64,
    /// 隔离环境标识与环境摘要
    pub isolation_id: String,
    pub isolation_digest: String,
    pub commit_id: String,
    pub artifact_digest: String,
    pub interfaces: Vec<InterfaceRef>,
    pub status: BuildStatus,
    pub invalidations: Vec<BuildInvalidation>,
    /// 重建来源（同一变更先前被失效的构建 ID）
    #[serde(default)]
    pub rebuilt_from: Option<String>,
    #[serde(default)]
    pub executed_by: Option<String>,
    #[serde(default)]
    pub executed_at_ms: Option<u64>,
    #[serde(default)]
    pub failure_reason: Option<String>,
    pub created_by: String,
    pub at_ms: u64,
}

/// 隔离构建创建输入（空间由项目解析；变更版本、差异摘要与上下文由状态确定性解析）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IsolatedBuildInput {
    pub organization: String,
    pub build_id: String,
    pub project_id: String,
    pub change_id: String,
    pub diff_id: String,
    pub confirmation_id: String,
    pub context_version: u64,
    pub isolation_id: String,
    pub isolation_digest: String,
    pub commit_id: String,
    pub artifact_digest: String,
    pub interfaces: Vec<InterfaceRef>,
    pub by: String,
    pub at_ms: u64,
}

/// 低码预览记录：须引用已成功构建。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LowCodePreview {
    pub preview_id: String,
    pub organization: String,
    pub space_id: String,
    pub project_id: String,
    pub build_id: String,
    pub artifact_digest: String,
    /// 可访问面描述（数据面）
    pub surface: String,
    pub by: String,
    pub at_ms: u64,
}

// —— 运行、报告与性能基线 ——

/// 运行类别：规则检查 / 单元测试 / 集成测试 / 性能测试。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum RunKind {
    #[default]
    RuleCheck,
    UnitTest,
    IntegrationTest,
    PerformanceTest,
}

impl RunKind {
    pub const ALL: [RunKind; 4] =
        [RunKind::RuleCheck, RunKind::UnitTest, RunKind::IntegrationTest, RunKind::PerformanceTest];

    pub fn as_label(self) -> &'static str {
        match self {
            RunKind::RuleCheck => "rule-check",
            RunKind::UnitTest => "unit-test",
            RunKind::IntegrationTest => "integration-test",
            RunKind::PerformanceTest => "performance-test",
        }
    }

    /// 展示名（错误与审计里点名缺哪类报告）。
    pub fn name(self) -> &'static str {
        match self {
            RunKind::RuleCheck => "规则检查",
            RunKind::UnitTest => "单元测试",
            RunKind::IntegrationTest => "集成测试",
            RunKind::PerformanceTest => "性能测试",
        }
    }
}

/// 运行结论（记录面：不得以进程退出码替代）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RunOutcome {
    #[default]
    Passed,
    Failed,
}

impl RunOutcome {
    pub fn as_label(self) -> &'static str {
        match self {
            RunOutcome::Passed => "passed",
            RunOutcome::Failed => "failed",
        }
    }
}

/// 一条用例结果：通过 / 失败（失败须带原因引用）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CaseResult {
    pub case_id: String,
    pub passed: bool,
    #[serde(default)]
    pub reason: String,
}

/// 一项性能指标（指标名 / 值 / 单位）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PerfMetric {
    pub name: String,
    pub value: u64,
    pub unit: String,
}

/// 报告或运行的失效标记（构建失效后旧报告失效）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StaleMark {
    pub reason: String,
    pub by: String,
    pub at_ms: u64,
}

/// 测试报告（每次运行留存，不可覆盖；与构建绑定）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TestReport {
    pub report_id: String,
    pub organization: String,
    pub space_id: String,
    pub build_id: String,
    pub kind: RunKind,
    pub digest: String,
    pub summary: String,
    pub by: String,
    pub at_ms: u64,
    #[serde(default)]
    pub stale: Option<StaleMark>,
}

/// 测试运行记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TestRun {
    pub run_id: String,
    pub organization: String,
    pub space_id: String,
    pub build_id: String,
    pub kind: RunKind,
    pub outcome: RunOutcome,
    pub report_id: String,
    pub report_digest: String,
    pub case_results: Vec<CaseResult>,
    pub metrics: Vec<PerfMetric>,
    pub by: String,
    pub at_ms: u64,
    #[serde(default)]
    pub stale: Option<StaleMark>,
}

/// 运行登记输入（空间由构建解析；报告与运行同事务落档）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RunInput {
    pub run_id: String,
    pub organization: String,
    pub build_id: String,
    pub kind: RunKind,
    pub outcome: RunOutcome,
    pub report_id: String,
    pub report_digest: String,
    pub report_summary: String,
    pub case_results: Vec<CaseResult>,
    pub metrics: Vec<PerfMetric>,
    pub by: String,
    pub at_ms: u64,
}

/// 指标方向：数值越低越好（如延迟、内存）或越高越好（如吞吐）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RegressionDirection {
    #[default]
    LowerIsBetter,
    HigherIsBetter,
}

impl RegressionDirection {
    pub fn as_label(self) -> &'static str {
        match self {
            RegressionDirection::LowerIsBetter => "lower-is-better",
            RegressionDirection::HigherIsBetter => "higher-is-better",
        }
    }
}

/// 性能基线：指向同一项目先前通过的性能报告；阈值在登记时给出。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PerfBaseline {
    pub baseline_id: String,
    pub organization: String,
    pub space_id: String,
    pub project_id: String,
    pub metric: String,
    pub unit: String,
    pub baseline_value: u64,
    pub direction: RegressionDirection,
    /// 允许的最大回归（基点；10000 bps = 100%）
    pub max_regression_bps: u32,
    pub source_run_id: String,
    pub source_build_id: String,
    pub by: String,
    pub at_ms: u64,
}

/// 一项超阈值的性能回归（点名指标、回归幅度与基线）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RegressionFinding {
    pub metric: String,
    pub unit: String,
    pub value: u64,
    pub baseline_value: u64,
    pub baseline_id: String,
    pub source_run_id: String,
    pub direction: RegressionDirection,
    pub regression_bps: u64,
    pub max_regression_bps: u32,
    pub detail: String,
}

/// 构建通过闸门报告的一类报告条目。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GateReportEntry {
    pub kind: RunKind,
    pub run_id: String,
    pub report_id: String,
}

/// 构建通过闸门报告：归档标签、齐备的四类报告、回归与无基线指标。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BuildGateReport {
    pub build: IsolatedBuild,
    /// `covered`（正常通过）或 `rebuilt`（失效后重建通过）
    pub label: String,
    pub reports: Vec<GateReportEntry>,
    pub regressions: Vec<RegressionFinding>,
    pub unbaselined: Vec<String>,
}

// —— 用例、覆盖率、失败定位与验收 ——

/// 用例的一次需求绑定（复核改绑时旧绑定留存）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CaseBinding {
    pub set_id: String,
    pub rev: u64,
    pub item_id: String,
    #[serde(default)]
    pub acceptance: Option<String>,
    pub by: String,
    pub at_ms: u64,
}

/// 用例记录：关联需求条目/验收条目、预期与步骤摘要、所属项目/候选。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TestCaseRecord {
    pub case_id: String,
    pub organization: String,
    pub space_id: String,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub candidate_id: Option<String>,
    pub requirement_item_id: String,
    #[serde(default)]
    pub acceptance: Option<String>,
    /// 绑定的需求集与修订（登记时解析为当时最高修订）
    pub set_id: String,
    pub rev: u64,
    pub expected: String,
    pub steps: String,
    pub interfaces: Vec<InterfaceRef>,
    pub bindings: Vec<CaseBinding>,
    pub by: String,
    pub at_ms: u64,
}

/// 用例登记输入（需求集与修订由状态确定性解析）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CaseInput {
    pub case_id: String,
    pub organization: String,
    pub space_id: String,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub candidate_id: Option<String>,
    pub requirement_item_id: String,
    #[serde(default)]
    pub acceptance: Option<String>,
    pub expected: String,
    pub steps: String,
    pub interfaces: Vec<InterfaceRef>,
    pub by: String,
    pub at_ms: u64,
}

/// 用例复核状态：现行 / 需复核（需求条目修订后显式标记）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum CaseReviewState {
    Current,
    NeedsReview { reason: String },
}

/// 用例反向追溯到需求条目的单行视图。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CaseTrace {
    pub case_id: String,
    pub requirement_item_id: String,
    pub set_id: String,
    pub rev: u64,
    pub acceptance: Option<String>,
    pub review_state: CaseReviewState,
}

/// 覆盖率结果行：（构建, 用例, 需求条目, 是否通过）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CoverageResult {
    pub build_id: String,
    pub case_id: String,
    pub item_id: String,
    pub passed: bool,
}

/// 覆盖率缺口（逐项列出，不静默省略）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CoverageGap {
    pub item_id: String,
    pub reason: String,
    pub failed_cases: Vec<String>,
    pub needs_review_cases: Vec<String>,
    /// 08.1 依赖已失效的用例（接口版本变更致失效；其结果不计入覆盖，须重建后复核）。
    #[serde(default)]
    pub invalidated_cases: Vec<String>,
    pub acceptance_without_case: Vec<String>,
}

/// 覆盖率报告：与 `build_coverage::covered` 同口径。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CoverageReport {
    pub organization: String,
    pub space_id: String,
    pub build_id: String,
    pub required_items: Vec<String>,
    pub covered_items: Vec<String>,
    pub results: Vec<CoverageResult>,
    pub gaps: Vec<CoverageGap>,
    pub covered: bool,
}

/// 失败定位：未通过 run 的失败项逐条定位到变更（变更 ID/变更修订）与用例 ID。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FailureLocalization {
    pub run_id: String,
    pub kind: RunKind,
    pub report_id: String,
    pub case_id: Option<String>,
    pub reason: String,
    pub change_id: String,
    pub change_version: u64,
    pub diff_id: String,
    pub confirmation_id: String,
    pub context_id: String,
    pub context_version: u64,
}

/// 修复回归校验：先前失败用例是否全部转绿且无新增失败。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FixVerification {
    pub change_id: String,
    pub prior_build_id: String,
    pub new_build_id: String,
    pub prior_failed_cases: Vec<String>,
    pub still_failing: Vec<String>,
    pub new_failures: Vec<String>,
    pub unverified_kinds: Vec<RunKind>,
    /// 08.1 依赖已失效的用例（其结果不得作为「转绿」证据）。
    #[serde(default)]
    pub invalidated_cases: Vec<String>,
    pub passed: bool,
    pub label: String,
}

/// 验收聚合的一跳。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AcceptanceHop {
    pub stage: String,
    pub id: String,
    pub version: String,
    pub status: String,
    pub via: String,
}

/// 验收聚合的缺口（逐项列出）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AcceptanceGap {
    pub stage: String,
    pub subject: String,
    pub detail: String,
}

/// 验收记录：同一需求 → 候选方案 → 变更 → 构建 → 测试报告 → 验收结论。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AcceptanceReport {
    pub root: String,
    pub direction: String,
    pub organization: String,
    pub space_id: String,
    pub hops: Vec<AcceptanceHop>,
    pub gaps: Vec<AcceptanceGap>,
    pub conclusion: String,
}

// —— 状态存储 ——

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct BuildStore {
    pub contexts: BTreeMap<String, BuildContext>,
    /// 需求条目 ID 跨版稳定。登记时单独钉住需求集与版本，旧快照缺失时不得猜测。
    #[serde(default)]
    pub(crate) requirement_pins: crate::change::impact::RequirementPins,
    pub changes: BTreeMap<String, CodeChange>,
    pub diffs: BTreeMap<String, ChangeDiff>,
    pub confirmations: BTreeMap<String, ChangeConfirmation>,
    pub merges: BTreeMap<String, MergeRecord>,
    pub projects: BTreeMap<String, ProjectRecord>,
    pub builds: BTreeMap<String, IsolatedBuild>,
    pub previews: BTreeMap<String, LowCodePreview>,
    pub runs: BTreeMap<String, TestRun>,
    pub reports: BTreeMap<String, TestReport>,
    pub baselines: BTreeMap<String, PerfBaseline>,
    pub cases: BTreeMap<String, TestCaseRecord>,
}

/// 上下文版本闸门：携带版本必须等于当前版本；落后版本显式拒绝并点名上下文 ID、
/// 携带版本与当前版本（两处改动并发时不得静默覆盖）。
fn check_context_version(context: &BuildContext, carried: u64) -> Result<(), String> {
    if carried != context.version {
        return Err(format!(
            "上下文 {} 版本落后：携带版本 {carried}，当前版本 {}（须基于当前上下文版本重新生成差异并确认）",
            context.context_id, context.version
        ));
    }
    Ok(())
}

fn check_active(subject: &str, status: LifecycleStatus) -> Result<(), String> {
    if status == LifecycleStatus::Paused {
        return Err(format!("{subject} 已暂停，暂停期间拒绝后续操作（恢复后再试）"));
    }
    Ok(())
}

/// 关联工单/需求条目存在性校验（同空间）。
fn check_work_ref(
    requirements: &RequirementStore,
    workflows: &WorkflowStore,
    organization: &str,
    space_id: &str,
    work: &WorkRef,
) -> Result<(), String> {
    match work {
        WorkRef::WorkItem { id } => {
            check_id("关联工单 ID", id)?;
            let item = workflows
                .items
                .get(id)
                .ok_or_else(|| format!("上下文关联的工单 {id} 不存在"))?;
            if item.space_id != space_id {
                return Err(format!("上下文关联的工单 {id} 不在空间 {space_id} 内（实际 {}）", item.space_id));
            }
            Ok(())
        }
        WorkRef::RequirementItem { item_id } => {
            check_id("关联需求条目 ID", item_id)?;
            if current_item(requirements, organization, space_id, item_id).is_none() {
                return Err(format!(
                    "上下文关联的需求条目 {item_id} 在组织 {organization} 空间 {space_id} 内不存在"
                ));
            }
            Ok(())
        }
    }
}

/// 性能回归判定：超过阈值返回回归条目（点名指标、回归幅度与基线）。
fn regression_finding(metric: &PerfMetric, baseline: &PerfBaseline) -> Option<RegressionFinding> {
    let (delta, direction_note) = match baseline.direction {
        RegressionDirection::LowerIsBetter => (metric.value.checked_sub(baseline.baseline_value)?, "数值升高"),
        RegressionDirection::HigherIsBetter => (baseline.baseline_value.checked_sub(metric.value)?, "数值下降"),
    };
    let over = (delta as u128) * 10_000 > (baseline.baseline_value as u128) * (baseline.max_regression_bps as u128);
    if !over {
        return None;
    }
    let regression_bps = ((delta as u128) * 10_000 / (baseline.baseline_value as u128)) as u64;
    let detail = format!(
        "指标 {} {}：本次 {} {}，基线 {} {}（基线 {} 取自通过的性能报告 {}），回归 {regression_bps} bps 超过阈值 {} bps",
        metric.name,
        direction_note,
        metric.value,
        metric.unit,
        baseline.baseline_value,
        baseline.unit,
        baseline.baseline_id,
        baseline.source_run_id,
        baseline.max_regression_bps
    );
    Some(RegressionFinding {
        metric: metric.name.clone(),
        unit: metric.unit.clone(),
        value: metric.value,
        baseline_value: baseline.baseline_value,
        baseline_id: baseline.baseline_id.clone(),
        source_run_id: baseline.source_run_id.clone(),
        direction: baseline.direction,
        regression_bps,
        max_regression_bps: baseline.max_regression_bps,
        detail,
    })
}

/// 接口引用列表的展示串（`候选/接口@版本`，顿号分隔；空列表显式标注）。
fn interface_list(refs: &[InterfaceRef]) -> String {
    if refs.is_empty() {
        return "无".to_string();
    }
    refs.iter()
        .map(|reference| format!("{}/{}@{}", reference.candidate_id, reference.interface_id, reference.version))
        .collect::<Vec<_>>()
        .join("、")
}

/// 用例的 08.1 依赖是否仍然有效：失效用例的结果不得计入覆盖，也不得支撑闸门与修复
/// 校验（失效状态的单一事实源在 design.rs，08.2 不镜像）。
pub fn case_is_current(designs: &DesignStore, case_id: &str) -> Result<(), String> {
    designs
        .admit_dependent(DependentKind::Case, case_id)
        .map(|_| ())
        .map_err(|msg| format!("{AUDIT_LABEL_DESIGN_INVALIDATED}: {msg}"))
}

impl BuildStore {
    /// 旧快照可能已回退但沿用回退前的上下文。按最后一次变更动作重建绑定，
    /// 目标缺少版本证据时置 0，必须显式修订后才能登记或确认差异。
    pub(crate) fn restore_revision_bindings(&mut self) {
        for change in self.changes.values_mut() {
            if let Some(target) = change.history.last().and_then(|s| s.restored_from) {
                change.context_version = change.history.iter().find(|s| s.version == target)
                    .map_or(0, |s| s.context_version);
            }
            // 只在上下文本身从未推进时，才用登记基线修复旧修订留下的空值。
            if !self.contexts.get(&change.context_id).is_some_and(|ctx| ctx.version == 1) {
                continue;
            }
            let Some(first) = change.history.first().filter(|s| s.version == 1 && !s.baseline_commit.is_empty()) else {
                continue;
            };
            let baseline = first.baseline_commit.clone();
            if change.baseline_commit.is_empty() {
                change.baseline_commit.clone_from(&baseline);
            }
            for old in change.history.iter_mut().filter(|s| s.baseline_commit.is_empty()) {
                old.baseline_commit.clone_from(&baseline);
            }
        }
    }

    /// 旧 WAL 可能把未修订的补丁按新上下文登记为 Current。新操作从补丁本身核对绑定。
    pub fn check_patch_context(&self, change_id: &str) -> Result<&CodeChange, String> {
        let change = self.changes.get(change_id).ok_or_else(|| format!("变更不存在: {change_id}"))?;
        let context = self.contexts.get(&change.context_id)
            .ok_or_else(|| format!("变更 {change_id} 引用的上下文 {} 不存在", change.context_id))?;
        if change.change_id != change_id || change.context_id != context.context_id
            || change.organization != context.organization || change.space_id != context.space_id
            || change.context_version == 0
        {
            return Err(format!("变更 {change_id} 的补丁缺少有效上下文绑定，请先修订补丁"));
        }
        check_context_version(context, change.context_version)?;
        Ok(change)
    }

    /// 签署和使用已签决定须满足同一独立性约束。旧版允许差异生成人签自己生成的差异。
    pub fn check_diff_review(&self, change_id: &str, diff_id: &str, by: &str) -> Result<&ChangeDiff, String> {
        let change = self.check_patch_context(change_id)?;
        let diff = self.diffs.get(diff_id).ok_or_else(|| format!("差异不存在: {diff_id}"))?;
        if diff.diff_id != diff_id || diff.change_id != change_id || diff.change_version != change.version
            || diff.organization != change.organization || diff.space_id != change.space_id
            || diff.context_id != change.context_id || diff.context_version != change.context_version
            || diff.status != DiffStatus::Current
        {
            return Err(format!("差异 {diff_id} 已非变更 {change_id} 及其上下文的现行差异"));
        }
        if by.is_empty() || change.author.is_empty() || diff.generated_by.is_empty()
            || by == change.author || by == diff.generated_by
        {
            return Err(format!("确认人 {by} 须独立于补丁作者和差异 {diff_id} 的生成人"));
        }
        Ok(diff)
    }

    /// 创建构建和消费构建共用。Valid/Accepted 是历史结论，须重新核对签署的具体差异。
    pub fn check_confirmed_diff(
        &self, change_id: &str, diff_id: &str, confirmation_id: &str, context_version: u64,
    ) -> Result<&ChangeDiff, String> {
        let confirmation = self.confirmations.get(confirmation_id)
            .ok_or_else(|| format!("确认不存在: {confirmation_id}"))?;
        let diff = self.check_diff_review(change_id, diff_id, &confirmation.by)?;
        if confirmation.confirmation_id != confirmation_id || confirmation.status != ConfirmationStatus::Valid
            || confirmation.decision != ConfirmationDecision::Accepted
            || confirmation.organization != diff.organization || confirmation.space_id != diff.space_id
            || confirmation.change_id != change_id || confirmation.change_version != diff.change_version
            || confirmation.diff_id != diff_id || confirmation.diff_digest != diff.digest
            || confirmation.context_id != diff.context_id || confirmation.context_version != diff.context_version
            || context_version != diff.context_version
        {
            return Err(format!("确认 {confirmation_id} 未有效接受差异 {diff_id} 及其上下文版本，须重新确认"));
        }
        Ok(diff)
    }

    pub fn check_build_review(&self, build: &IsolatedBuild) -> Result<(), String> {
        let diff = self.check_confirmed_diff(
            &build.change_id, &build.diff_id, &build.confirmation_id, build.context_version,
        )?;
        Self::check_build_diff(build, diff)
    }

    fn check_build_diff(build: &IsolatedBuild, diff: &ChangeDiff) -> Result<(), String> {
        if build.organization != diff.organization || build.space_id != diff.space_id
            || build.context_id != diff.context_id || build.context_version != diff.context_version
            || build.change_version != diff.change_version || build.change_id != diff.change_id
            || build.diff_digest != diff.digest || diff.status != DiffStatus::Current
        {
            return Err(format!("构建 {} 的差异 {} 已非现行，须重新构建", build.build_id, build.diff_id));
        }
        Ok(())
    }

    /// 绑定现行性（不要求通过）：修复校验也须验证独立确认，重跑仍红的构建可列明失败用例。
    pub fn build_binding_current(&self, designs: &DesignStore, build: &IsolatedBuild) -> Result<(), String> {
        Self::check_build_dependency(designs, build)?;
        self.check_build_review(build)
    }

    fn check_build_dependency(designs: &DesignStore, build: &IsolatedBuild) -> Result<(), String> {
        if build.status == BuildStatus::Invalidated {
            return Err(format!(
                "构建 {} 已失效（{}），须重新构建",
                build.build_id,
                build.invalidations.last().map(|i| i.reason.as_str()).unwrap_or("失效原因未记录")
            ));
        }
        let dependent = designs
            .admit_dependent(DependentKind::Build, &build.build_id)
            .map_err(|msg| format!("{AUDIT_LABEL_DESIGN_INVALIDATED}: 构建 {}：{msg}", build.build_id))?;
        // I-1：08.1 依赖记录的接口声明必须与构建自身声明一致——08.2 登记依赖与构建接口同源，
        // 被改写/冒充的依赖记录不得支撑构建现行性（不采信依赖记录单方声明）。
        let declared = &dependent.interfaces;
        let same = declared.len() == build.interfaces.len()
            && declared.iter().all(|reference| build.interfaces.contains(reference))
            && build.interfaces.iter().all(|reference| declared.contains(reference));
        if !same {
            return Err(format!(
                "{AUDIT_LABEL_DESIGN_INVALIDATED}: 构建 {} 的 08.1 依赖声明接口（{}）与构建自身接口（{}）不一致——依赖记录不得冒充构建的依赖，须重新构建",
                build.build_id,
                interface_list(declared),
                interface_list(&build.interfaces)
            ));
        }
        Ok(())
    }

    // 通过、合入与预览的落账函数还用于重放旧 WAL。保留当时的判定，避免丢失历史。
    // 新写入由 daemon 在落账前另核补丁绑定与独立确认，读取现行结果走 build_binding_current。
    fn recorded_review(&self, build: &IsolatedBuild) -> Result<(), String> {
        let change = self
            .changes
            .get(&build.change_id)
            .ok_or_else(|| format!("构建 {} 引用的变更 {} 不存在", build.build_id, build.change_id))?;
        if change.version != build.change_version {
            return Err(format!(
                "构建 {} 绑定变更版本 {}，当前变更版本 {}，须重新构建",
                build.build_id, build.change_version, change.version
            ));
        }
        let diff = self
            .diffs
            .get(&build.diff_id)
            .ok_or_else(|| format!("构建 {} 引用的差异 {} 不存在", build.build_id, build.diff_id))?;
        Self::check_build_diff(build, diff)?;
        let confirmation = self
            .confirmations
            .get(&build.confirmation_id)
            .ok_or_else(|| format!("构建 {} 引用的确认 {} 不存在", build.build_id, build.confirmation_id))?;
        if confirmation.status != ConfirmationStatus::Valid
            || confirmation.decision != ConfirmationDecision::Accepted
        {
            return Err(format!(
                "构建 {} 的确认 {} 已失效或非接受结论，须重新确认并重建",
                build.build_id, build.confirmation_id
            ));
        }
        Ok(())
    }

    /// 消费已通过构建时须同时满足记录的通过条件与现行补丁、差异、确认绑定。
    pub fn build_is_current(&self, designs: &DesignStore, build: &IsolatedBuild) -> Result<(), String> {
        Self::check_passed(build)?;
        self.build_binding_current(designs, build)
    }

    /// 只有 WAL 解码旧产品行时才能提供 LegacyReplay。不能用快照年代或记录状态推断豁免。
    pub(crate) fn build_for_decision(
        &self,
        designs: &DesignStore,
        build: &IsolatedBuild,
        history: Option<&crate::wal::LegacyReplay>,
    ) -> Result<(), String> {
        match history {
            Some(_) => self.recorded_passed(designs, build),
            None => self.build_is_current(designs, build),
        }
    }

    fn recorded_passed(&self, designs: &DesignStore, build: &IsolatedBuild) -> Result<(), String> {
        Self::check_passed(build)?;
        Self::check_build_dependency(designs, build)?;
        self.recorded_review(build)
    }

    fn check_passed(build: &IsolatedBuild) -> Result<(), String> {
        if build.status != BuildStatus::Passed {
            return Err(format!(
                "构建 {} 状态为 {}，不是现行通过构建（消费方只接受已通过且未失效的构建）",
                build.build_id,
                build.status.as_label()
            ));
        }
        Ok(())
    }

    /// 同一构建的运行只追加，失效仍保留。因此任一新报告都会推进该水位。
    pub(crate) fn run_watermark(&self, build_id: &str) -> usize {
        self.runs.values().filter(|run| run.build_id == build_id).count()
    }

    /// 某构建当前有效的一类运行（最新一条；无则 None）。
    pub fn latest_run(&self, build_id: &str, kind: RunKind) -> Option<&TestRun> {
        self.runs
            .values()
            .filter(|run| run.build_id == build_id && run.kind == kind)
            .max_by(|a, b| (a.at_ms, a.run_id.as_str()).cmp(&(b.at_ms, b.run_id.as_str())))
    }

    /// 差异不再现行后：依赖它的确认与由确认派生的构建（及其运行与报告）显式失效。
    fn invalidate_after_diff_change(&mut self, reason: &str, by: &str, at_ms: u64) {
        let stale_diffs: BTreeSet<String> = self
            .diffs
            .values()
            .filter(|diff| diff.status != DiffStatus::Current)
            .map(|diff| diff.diff_id.clone())
            .collect();
        let mut invalidated: Vec<String> = Vec::new();
        for confirmation in self.confirmations.values_mut() {
            if confirmation.status == ConfirmationStatus::Valid && stale_diffs.contains(&confirmation.diff_id) {
                confirmation.status = ConfirmationStatus::Invalidated;
                confirmation.invalidations.push(ConfirmationInvalidation {
                    reason: reason.to_string(),
                    by: by.to_string(),
                    at_ms,
                });
                invalidated.push(confirmation.confirmation_id.clone());
            }
        }
        self.invalidate_builds(&invalidated, reason, by, at_ms);
    }

    /// 由已失效确认派生的构建一律失效；其运行与报告标记失效。豁免只覆盖「已合入的那一版」
    /// 的构建：变更修订后旧版本构建留作历史与追溯，但不得验证新版本的合入（须重建）。
    fn invalidate_builds(&mut self, confirmation_ids: &[String], reason: &str, by: &str, at_ms: u64) {
        let merged_versions: BTreeSet<(String, u64)> =
            self.merges.values().map(|m| (m.change_id.clone(), m.change_version)).collect();
        let mut build_ids: Vec<String> = Vec::new();
        for build in self.builds.values_mut() {
            if confirmation_ids.contains(&build.confirmation_id)
                && build.status != BuildStatus::Invalidated
                && !merged_versions.contains(&(build.change_id.clone(), build.change_version))
            {
                build.status = BuildStatus::Invalidated;
                build.invalidations.push(BuildInvalidation {
                    reason: reason.to_string(),
                    by: by.to_string(),
                    at_ms,
                });
                build_ids.push(build.build_id.clone());
            }
        }
        for run in self.runs.values_mut() {
            if build_ids.contains(&run.build_id) && run.stale.is_none() {
                run.stale = Some(StaleMark { reason: reason.to_string(), by: by.to_string(), at_ms });
            }
        }
        for report in self.reports.values_mut() {
            if build_ids.contains(&report.build_id) && report.stale.is_none() {
                report.stale = Some(StaleMark { reason: reason.to_string(), by: by.to_string(), at_ms });
            }
        }
    }

    /// 上下文版本变化后：钉住旧上下文版本的差异失效，依赖它们的确认与构建随之失效。
    fn invalidate_for_context_version(&mut self, context_id: &str, reason: &str, by: &str, at_ms: u64) {
        for diff in self.diffs.values_mut() {
            if diff.context_id == context_id && diff.status == DiffStatus::Current {
                diff.status = DiffStatus::Stale;
            }
        }
        self.invalidate_after_diff_change(reason, by, at_ms);
    }

    /// 变更版本变化后：该变更的差异失效，依赖它们的确认与构建随之失效。
    fn invalidate_for_change_version(&mut self, change_id: &str, reason: &str, by: &str, at_ms: u64) {
        for diff in self.diffs.values_mut() {
            if diff.change_id == change_id && diff.status == DiffStatus::Current {
                diff.status = DiffStatus::Stale;
            }
        }
        self.invalidate_after_diff_change(reason, by, at_ms);
    }

    // —— 共享上下文 ——

    /// 登记共享上下文：关联工单/需求条目须存在；登记须带至少一条派发记录。
    pub fn register_context(
        &mut self,
        requirements: &RequirementStore,
        workflows: &WorkflowStore,
        record: BuildContext,
    ) -> Result<(), String> {
        check_id("上下文 ID", &record.context_id)?;
        check_id("上下文所属组织", &record.organization)?;
        check_id("上下文所属空间", &record.space_id)?;
        check_text("上下文源提交", &record.source_commit, MAX_BUILD_FIELD_BYTES)?;
        check_text("上下文提交摘要", &record.commit_digest, MAX_BUILD_DIGEST_BYTES)?;
        check_text("上下文创建人", &record.created_by, MAX_BUILD_FIELD_BYTES)?;
        if record.version != 1 {
            return Err(format!("上下文 {} 登记时版本须为 1", record.context_id));
        }
        if record.status != LifecycleStatus::Active {
            return Err(format!("上下文 {} 登记时状态须为有效", record.context_id));
        }
        if !record.history.is_empty() || !record.events.is_empty() {
            return Err(format!("上下文 {} 登记时不得携带历史版本或状态事件", record.context_id));
        }
        if record.dispatches.is_empty() {
            return Err(format!("上下文 {} 登记须带至少一条派发记录（派发人、来源面、时刻）", record.context_id));
        }
        for dispatch in &record.dispatches {
            check_text("上下文派发人", &dispatch.by, MAX_BUILD_FIELD_BYTES)?;
        }
        if self.contexts.contains_key(&record.context_id) {
            return Err(format!("上下文 ID 已存在，拒绝重复登记: {}", record.context_id));
        }
        check_work_ref(requirements, workflows, &record.organization, &record.space_id, &record.work)?;
        self.contexts.insert(record.context_id.clone(), record);
        Ok(())
    }

    /// 派发记录：IDE 与 CLI 是同一上下文存储的两个来源面；派发不改上下文版本。
    pub fn dispatch_context(
        &mut self,
        organization: &str,
        context_id: &str,
        source: ContextSource,
        by: &str,
        at_ms: u64,
    ) -> Result<BuildContext, String> {
        check_text("派发人", by, MAX_BUILD_FIELD_BYTES)?;
        let context = self
            .contexts
            .get_mut(context_id)
            .ok_or_else(|| format!("上下文不存在: {context_id}"))?;
        if context.organization != organization {
            return Err(format!(
                "上下文 {context_id} 不属于组织 {organization}（实际 {}）",
                context.organization
            ));
        }
        context.dispatches.push(ContextDispatch { by: by.to_string(), source, at_ms });
        Ok(context.clone())
    }

    /// 源提交变化 = 实质变化：版本 +1，旧版本留存；钉住旧版本的差异、确认与构建失效。
    #[allow(clippy::too_many_arguments)]
    pub fn advance_context(
        &mut self,
        organization: &str,
        context_id: &str,
        context_version: u64,
        source_commit: &str,
        commit_digest: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<BuildContext, String> {
        check_text("上下文推进人", by, MAX_BUILD_FIELD_BYTES)?;
        check_text("上下文源提交", source_commit, MAX_BUILD_FIELD_BYTES)?;
        check_text("上下文提交摘要", commit_digest, MAX_BUILD_DIGEST_BYTES)?;
        let (old_version, unchanged) = {
            let context = self
                .contexts
                .get(context_id)
                .ok_or_else(|| format!("上下文不存在: {context_id}"))?;
            if context.organization != organization {
                return Err(format!(
                    "上下文 {context_id} 不属于组织 {organization}（实际 {}）",
                    context.organization
                ));
            }
            check_context_version(context, context_version)?;
            check_active(&format!("上下文 {context_id}"), context.status)?;
            (
                context.version,
                context.source_commit == source_commit && context.commit_digest == commit_digest,
            )
        };
        if unchanged {
            return Err(format!(
                "上下文 {context_id} 的源提交与提交摘要与当前版本 {old_version} 无实质差异，拒绝（版本号只为实质变化递增）"
            ));
        }
        let reason = format!("上下文 {context_id} 版本 {old_version}→{}（源提交变化）", old_version + 1);
        {
            let context = self.contexts.get_mut(context_id).expect("上下文已存在");
            context.history.push(ContextSnapshot {
                version: old_version,
                source_commit: std::mem::take(&mut context.source_commit),
                commit_digest: std::mem::take(&mut context.commit_digest),
                by: context.created_by.clone(),
                at_ms: context.at_ms,
                restored_from: None,
            });
            context.source_commit = source_commit.to_string();
            context.commit_digest = commit_digest.to_string();
            context.version = old_version + 1;
            context.created_by = by.to_string();
            context.at_ms = at_ms;
        }
        self.invalidate_for_context_version(context_id, &reason, by, at_ms);
        Ok(self.contexts[context_id].clone())
    }

    /// 上下文暂停 / 恢复 / 回退（回退显式指向旧版本内容，历史全留存）。
    pub fn apply_context_state(
        &mut self,
        organization: &str,
        context_id: &str,
        action: &StateAction,
        by: &str,
        at_ms: u64,
    ) -> Result<BuildContext, String> {
        check_text("状态操作人", by, MAX_BUILD_FIELD_BYTES)?;
        check_text("状态操作原因", action.reason(), MAX_BUILD_TEXT_BYTES)?;
        let (current_version, status) = {
            let context = self
                .contexts
                .get(context_id)
                .ok_or_else(|| format!("上下文不存在: {context_id}"))?;
            if context.organization != organization {
                return Err(format!(
                    "上下文 {context_id} 不属于组织 {organization}（实际 {}）",
                    context.organization
                ));
            }
            (context.version, context.status)
        };
        match action {
            StateAction::Pause { .. } => {
                if status == LifecycleStatus::Paused {
                    return Err(format!("上下文 {context_id} 已暂停，拒绝重复暂停"));
                }
            }
            StateAction::Resume { .. } => {
                if status == LifecycleStatus::Active {
                    return Err(format!("上下文 {context_id} 未暂停，无需恢复"));
                }
            }
            StateAction::Rollback { target_version, .. } => {
                if *target_version == 0 || *target_version >= current_version {
                    return Err(format!(
                        "上下文 {context_id} 回退目标版本 {target_version} 非法（须为 1..{} 的既有版本）",
                        current_version
                    ));
                }
                let target = self.contexts[context_id]
                    .history
                    .iter()
                    .find(|snapshot| snapshot.version == *target_version)
                    .ok_or_else(|| format!("上下文 {context_id} 的版本 {target_version} 不在历史中，无法回退"))?;
                let same = {
                    let context = &self.contexts[context_id];
                    context.source_commit == target.source_commit && context.commit_digest == target.commit_digest
                };
                if same {
                    return Err(format!(
                        "上下文 {context_id} 回退目标版本 {target_version} 的内容与当前版本 {current_version} 相同，拒绝"
                    ));
                }
            }
        }
        let reason = format!("上下文 {context_id} {}（原因：{}）", action.as_label(), action.reason());
        {
            let context = self.contexts.get_mut(context_id).expect("上下文已存在");
            if let StateAction::Rollback { target_version, .. } = action {
                let target = context
                    .history
                    .iter()
                    .find(|snapshot| snapshot.version == *target_version)
                    .expect("目标版本已校验存在")
                    .clone();
                context.history.push(ContextSnapshot {
                    version: context.version,
                    source_commit: std::mem::take(&mut context.source_commit),
                    commit_digest: std::mem::take(&mut context.commit_digest),
                    by: context.created_by.clone(),
                    at_ms: context.at_ms,
                    restored_from: Some(*target_version),
                });
                context.source_commit = target.source_commit;
                context.commit_digest = target.commit_digest;
                context.version = current_version + 1;
                context.created_by = by.to_string();
                context.at_ms = at_ms;
            } else {
                context.status = match action {
                    StateAction::Pause { .. } => LifecycleStatus::Paused,
                    _ => LifecycleStatus::Active,
                };
            }
            context.events.push(StateEvent {
                action: action.as_label().to_string(),
                by: by.to_string(),
                at_ms,
                reason: action.reason().to_string(),
                target_version: action.target_version(),
            });
        }
        if matches!(action, StateAction::Rollback { .. }) {
            self.invalidate_for_context_version(context_id, &reason, by, at_ms);
        }
        Ok(self.contexts[context_id].clone())
    }

    // —— 变更与差异 ——

    /// 变更登记：需求引用逐条校验在同空间存在；设计候选引用须同组织同空间；上下文版本
    /// 须为当前版本。
    pub fn register_change(
        &mut self,
        requirements: &RequirementStore,
        designs: &DesignStore,
        record: CodeChange,
    ) -> Result<(), String> {
        check_id("变更 ID", &record.change_id)?;
        check_id("变更所属组织", &record.organization)?;
        check_id("变更所属空间", &record.space_id)?;
        check_text("变更基线提交", &record.baseline_commit, MAX_BUILD_FIELD_BYTES)?;
        check_text("变更提议提交", &record.proposed_commit, MAX_BUILD_FIELD_BYTES)?;
        check_text("变更提交摘要", &record.commit_digest, MAX_BUILD_DIGEST_BYTES)?;
        check_text("变更补丁摘要", &record.patch_digest, MAX_BUILD_DIGEST_BYTES)?;
        check_text("变更补丁内容", &record.patch, MAX_BUILD_TEXT_BYTES)?;
        check_text("变更作者", &record.author, MAX_BUILD_FIELD_BYTES)?;
        if record.version != 1 {
            return Err(format!("变更 {} 登记时版本须为 1", record.change_id));
        }
        if record.status != LifecycleStatus::Active {
            return Err(format!("变更 {} 登记时状态须为有效", record.change_id));
        }
        if !record.history.is_empty() || !record.events.is_empty() {
            return Err(format!("变更 {} 登记时不得携带历史版本或状态事件", record.change_id));
        }
        if record.requirement_items.is_empty() {
            return Err(format!("变更 {} 的需求引用列表不能为空", record.change_id));
        }
        for pair in record.requirement_items.windows(2) {
            if pair[0] >= pair[1] {
                return Err(format!(
                    "变更 {} 的需求引用须升序且去重（{} 之后出现 {}）",
                    record.change_id, pair[0], pair[1]
                ));
            }
        }
        if self.changes.contains_key(&record.change_id) {
            return Err(format!("变更 ID 已存在，拒绝重复登记: {}", record.change_id));
        }
        for item in &record.requirement_items {
            check_id("变更需求引用", item)?;
            if current_item(requirements, &record.organization, &record.space_id, item).is_none() {
                return Err(format!(
                    "变更 {} 引用的需求条目 {item} 在组织 {} 空间 {} 内不存在（需求条目须在同空间存在）",
                    record.change_id, record.organization, record.space_id
                ));
            }
        }
        if let Some(candidate_id) = &record.candidate_id {
            check_id("变更设计候选引用", candidate_id)?;
            let candidate = designs
                .candidates
                .get(candidate_id)
                .ok_or_else(|| format!("变更 {} 引用的设计候选 {candidate_id} 不存在", record.change_id))?;
            if candidate.organization != record.organization || candidate.space_id != record.space_id {
                return Err(format!(
                    "变更 {} 引用的设计候选 {candidate_id} 不在组织 {} 空间 {} 内",
                    record.change_id, record.organization, record.space_id
                ));
            }
        }
        let context = self
            .contexts
            .get(&record.context_id)
            .ok_or_else(|| format!("变更 {} 引用的上下文 {} 不存在", record.change_id, record.context_id))?;
        if context.organization != record.organization || context.space_id != record.space_id {
            return Err(format!(
                "变更 {} 引用的上下文 {} 不在组织 {} 空间 {} 内",
                record.change_id, record.context_id, record.organization, record.space_id
            ));
        }
        check_context_version(context, record.context_version)?;
        check_active(&format!("上下文 {}", record.context_id), context.status)?;
        self.requirement_pins.insert(record.change_id.clone(), crate::change::impact::pin_items(
            requirements, &record.organization, &record.space_id, &record.requirement_items,
        ));
        self.changes.insert(record.change_id.clone(), record);
        Ok(())
    }

    /// 变更修订：新提议提交（新版本 +1，旧版本留存）；旧差异、旧确认与旧构建一律失效
    /// （修订必须重新构建）。
    #[allow(clippy::too_many_arguments)]
    pub fn revise_change(
        &mut self,
        organization: &str,
        change_id: &str,
        context_version: u64,
        proposed_commit: &str,
        commit_digest: &str,
        patch_digest: &str,
        patch: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<CodeChange, String> {
        check_text("变更修订人", by, MAX_BUILD_FIELD_BYTES)?;
        check_text("变更提议提交", proposed_commit, MAX_BUILD_FIELD_BYTES)?;
        check_text("变更提交摘要", commit_digest, MAX_BUILD_DIGEST_BYTES)?;
        check_text("变更补丁摘要", patch_digest, MAX_BUILD_DIGEST_BYTES)?;
        check_text("变更补丁内容", patch, MAX_BUILD_TEXT_BYTES)?;
        let (new_baseline, old_version, unchanged) = {
            let change = self
                .changes
                .get(change_id)
                .ok_or_else(|| format!("变更不存在: {change_id}"))?;
            if change.organization != organization {
                return Err(format!(
                    "变更 {change_id} 不属于组织 {organization}（实际 {}）",
                    change.organization
                ));
            }
            check_active(&format!("变更 {change_id}"), change.status)?;
            let context = self
                .contexts
                .get(&change.context_id)
                .ok_or_else(|| format!("变更 {change_id} 引用的上下文 {} 不存在", change.context_id))?;
            check_context_version(context, context_version)?;
            check_active(&format!("上下文 {}", change.context_id), context.status)?;
            (
                (change.context_version != context_version).then(|| context.source_commit.clone()),
                change.version,
                change.proposed_commit == proposed_commit
                    && change.commit_digest == commit_digest
                    && change.patch_digest == patch_digest
                    && change.patch == patch,
            )
        };
        if unchanged {
            return Err(format!(
                "变更 {change_id} 的修订与当前版本 {old_version} 无实质差异，拒绝（版本号只为实质修订递增）"
            ));
        }
        let reason = format!("变更 {change_id} 修订为版本 {}（新提议提交；修订必须重新构建）", old_version + 1);
        {
            let change = self.changes.get_mut(change_id).expect("变更已存在");
            change.history.push(ChangeSnapshot {
                version: old_version,
                context_version: change.context_version,
                baseline_commit: change.baseline_commit.clone(),
                proposed_commit: std::mem::take(&mut change.proposed_commit),
                commit_digest: std::mem::take(&mut change.commit_digest),
                patch_digest: std::mem::take(&mut change.patch_digest),
                patch: std::mem::take(&mut change.patch),
                by: change.author.clone(),
                at_ms: change.at_ms,
                restored_from: None,
            });
            // 同一上下文保留登记基线，切换版本时采用新上下文的源提交。
            if let Some(baseline) = new_baseline {
                change.baseline_commit = baseline;
            }
            change.proposed_commit = proposed_commit.to_string();
            change.commit_digest = commit_digest.to_string();
            change.patch_digest = patch_digest.to_string();
            change.patch = patch.to_string();
            change.version = old_version + 1;
            change.context_version = context_version;
            change.author = by.to_string();
            change.at_ms = at_ms;
        }
        self.invalidate_for_change_version(change_id, &reason, by, at_ms);
        Ok(self.changes[change_id].clone())
    }

    /// 变更暂停 / 恢复 / 回退（回退显式指向旧版本内容，历史全留存）。
    pub fn apply_change_state(
        &mut self,
        organization: &str,
        change_id: &str,
        action: &StateAction,
        by: &str,
        at_ms: u64,
    ) -> Result<CodeChange, String> {
        check_text("状态操作人", by, MAX_BUILD_FIELD_BYTES)?;
        check_text("状态操作原因", action.reason(), MAX_BUILD_TEXT_BYTES)?;
        let (current_version, status) = {
            let change = self
                .changes
                .get(change_id)
                .ok_or_else(|| format!("变更不存在: {change_id}"))?;
            if change.organization != organization {
                return Err(format!(
                    "变更 {change_id} 不属于组织 {organization}（实际 {}）",
                    change.organization
                ));
            }
            (change.version, change.status)
        };
        match action {
            StateAction::Pause { .. } => {
                if status == LifecycleStatus::Paused {
                    return Err(format!("变更 {change_id} 已暂停，拒绝重复暂停"));
                }
            }
            StateAction::Resume { .. } => {
                if status == LifecycleStatus::Active {
                    return Err(format!("变更 {change_id} 未暂停，无需恢复"));
                }
            }
            StateAction::Rollback { target_version, .. } => {
                if *target_version == 0 || *target_version >= current_version {
                    return Err(format!(
                        "变更 {change_id} 回退目标版本 {target_version} 非法（须为 1..{} 的既有版本）",
                        current_version
                    ));
                }
                let target = self.changes[change_id]
                    .history
                    .iter()
                    .find(|snapshot| snapshot.version == *target_version)
                    .ok_or_else(|| format!("变更 {change_id} 的版本 {target_version} 不在历史中，无法回退"))?;
                let same = {
                    let change = &self.changes[change_id];
                    change.proposed_commit == target.proposed_commit
                        && change.commit_digest == target.commit_digest
                        && change.patch_digest == target.patch_digest
                        && change.patch == target.patch
                };
                if same {
                    return Err(format!(
                        "变更 {change_id} 回退目标版本 {target_version} 的内容与当前版本 {current_version} 相同，拒绝"
                    ));
                }
            }
        }
        let reason = format!("变更 {change_id} {}（原因：{}）", action.as_label(), action.reason());
        {
            let change = self.changes.get_mut(change_id).expect("变更已存在");
            if let StateAction::Rollback { target_version, .. } = action {
                let target = change
                    .history
                    .iter()
                    .find(|snapshot| snapshot.version == *target_version)
                    .expect("目标版本已校验存在")
                    .clone();
                change.history.push(ChangeSnapshot {
                    version: change.version,
                    context_version: change.context_version,
                    baseline_commit: std::mem::take(&mut change.baseline_commit),
                    proposed_commit: std::mem::take(&mut change.proposed_commit),
                    commit_digest: std::mem::take(&mut change.commit_digest),
                    patch_digest: std::mem::take(&mut change.patch_digest),
                    patch: std::mem::take(&mut change.patch),
                    by: change.author.clone(),
                    at_ms: change.at_ms,
                    restored_from: Some(*target_version),
                });
                change.context_version = target.context_version;
                change.baseline_commit = target.baseline_commit;
                change.proposed_commit = target.proposed_commit;
                change.commit_digest = target.commit_digest;
                change.patch_digest = target.patch_digest;
                change.patch = target.patch;
                change.version = current_version + 1;
                change.author = by.to_string();
                change.at_ms = at_ms;
            } else {
                change.status = match action {
                    StateAction::Pause { .. } => LifecycleStatus::Paused,
                    _ => LifecycleStatus::Active,
                };
            }
            change.events.push(StateEvent {
                action: action.as_label().to_string(),
                by: by.to_string(),
                at_ms,
                reason: action.reason().to_string(),
                target_version: action.target_version(),
            });
        }
        if matches!(action, StateAction::Rollback { .. }) {
            self.invalidate_for_change_version(change_id, &reason, by, at_ms);
        }
        Ok(self.changes[change_id].clone())
    }

    /// 差异生成：由当前变更版本与当前上下文版本钉住；同一（变更, 变更版本, 上下文版本）
    /// 的旧差异被取代，依赖旧差异的确认与构建随之失效。
    #[allow(clippy::too_many_arguments)]
    pub fn register_diff(
        &mut self,
        organization: &str,
        diff_id: &str,
        change_id: &str,
        context_version: u64,
        files: Vec<String>,
        summary: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<ChangeDiff, String> {
        check_id("差异 ID", diff_id)?;
        check_text("差异生成人", by, MAX_BUILD_FIELD_BYTES)?;
        check_text("差异摘要", summary, MAX_BUILD_TEXT_BYTES)?;
        if files.is_empty() {
            return Err(format!("差异 {diff_id} 的变化文件清单不能为空"));
        }
        if files.len() > MAX_DIFF_FILES {
            return Err(format!("差异 {diff_id} 的变化文件超过 {MAX_DIFF_FILES} 条上限"));
        }
        for file in &files {
            if !is_safe_rel_path(file, MAX_DIFF_FILE_SEGMENTS) {
                return Err(format!("差异 {diff_id} 的变化文件路径非法: {file:?}"));
            }
        }
        let mut normalized = files.clone();
        normalized.sort();
        normalized.dedup();
        if normalized != files {
            return Err(format!("差异 {diff_id} 的变化文件清单须升序且去重"));
        }
        if self.diffs.contains_key(diff_id) {
            return Err(format!("差异 ID 已存在，拒绝重复登记: {diff_id}"));
        }
        let (space_id, change_version, context_id) = {
            let change = self
                .changes
                .get(change_id)
                .ok_or_else(|| format!("差异 {diff_id} 引用的变更 {change_id} 不存在"))?;
            if change.organization != organization {
                return Err(format!(
                    "变更 {change_id} 不属于组织 {organization}（实际 {}）",
                    change.organization
                ));
            }
            check_active(&format!("变更 {change_id}"), change.status)?;
            let context = self
                .contexts
                .get(&change.context_id)
                .ok_or_else(|| format!("变更 {change_id} 引用的上下文 {} 不存在", change.context_id))?;
            check_context_version(context, context_version)?;
            check_active(&format!("上下文 {}", change.context_id), context.status)?;
            (change.space_id.clone(), change.version, change.context_id.clone())
        };
        let digest = diff_digest(change_id, change_version, &context_id, context_version, &files, summary);
        let mut superseded: Vec<String> = Vec::new();
        for diff in self.diffs.values_mut() {
            if diff.change_id == change_id
                && diff.change_version == change_version
                && diff.context_version == context_version
                && diff.status == DiffStatus::Current
            {
                diff.status = DiffStatus::Superseded;
                superseded.push(diff.diff_id.clone());
            }
        }
        let record = ChangeDiff {
            diff_id: diff_id.to_string(),
            organization: organization.to_string(),
            space_id,
            change_id: change_id.to_string(),
            change_version,
            context_id,
            context_version,
            files,
            summary: summary.to_string(),
            digest,
            status: DiffStatus::Current,
            generated_by: by.to_string(),
            at_ms,
        };
        self.diffs.insert(diff_id.to_string(), record.clone());
        if !superseded.is_empty() {
            let reason = format!("差异 {} 被新差异 {diff_id} 取代（同一变更与上下文版本）", superseded.join("、"));
            self.invalidate_after_diff_change(&reason, by, at_ms);
        }
        Ok(record)
    }

    /// 人工确认：确认人须 ≠ 变更作者；确认只对这一份差异有效（差异摘要 + 上下文版本）；
    /// 拒绝须带原因；同一差异只确认一次。
    #[allow(clippy::too_many_arguments)]
    pub fn confirm_diff(
        &mut self,
        organization: &str,
        confirmation_id: &str,
        change_id: &str,
        diff_id: &str,
        context_version: u64,
        accept: bool,
        reason: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<ChangeConfirmation, String> {
        check_id("确认 ID", confirmation_id)?;
        check_text("确认人", by, MAX_BUILD_FIELD_BYTES)?;
        if !accept {
            check_text("拒绝原因", reason, MAX_BUILD_TEXT_BYTES)?;
        }
        if reason.len() > MAX_BUILD_TEXT_BYTES {
            return Err(format!("确认理由超过 {MAX_BUILD_TEXT_BYTES} 字节上限"));
        }
        if self.confirmations.contains_key(confirmation_id) {
            return Err(format!("确认 ID 已存在，拒绝重复登记: {confirmation_id}"));
        }
        let (space_id, change_version, context_id, author, diff_digest) = {
            let change = self
                .changes
                .get(change_id)
                .ok_or_else(|| format!("确认 {confirmation_id} 引用的变更 {change_id} 不存在"))?;
            if change.organization != organization {
                return Err(format!(
                    "变更 {change_id} 不属于组织 {organization}（实际 {}）",
                    change.organization
                ));
            }
            check_active(&format!("变更 {change_id}"), change.status)?;
            let context = self
                .contexts
                .get(&change.context_id)
                .ok_or_else(|| format!("变更 {change_id} 引用的上下文 {} 不存在", change.context_id))?;
            check_context_version(context, context_version)?;
            check_active(&format!("上下文 {}", change.context_id), context.status)?;
            let diff = self
                .diffs
                .get(diff_id)
                .ok_or_else(|| format!("确认 {confirmation_id} 引用的差异 {diff_id} 不存在"))?;
            if diff.change_id != change_id {
                return Err(format!("差异 {diff_id} 不属于变更 {change_id}（实际 {}）", diff.change_id));
            }
            if diff.status != DiffStatus::Current {
                return Err(format!(
                    "差异 {diff_id} 状态为 {}，不得确认（须基于现行差异重新确认）",
                    diff.status.as_label()
                ));
            }
            if diff.change_version != change.version || diff.context_version != context.version {
                return Err(format!(
                    "差异 {diff_id} 钉住的变更版本 {} / 上下文版本 {} 已非现行（变更 {}，上下文 {}），不得确认",
                    diff.change_version, diff.context_version, change.version, context.version
                ));
            }
            (
                change.space_id.clone(),
                change.version,
                change.context_id.clone(),
                change.author.clone(),
                diff.digest.clone(),
            )
        };
        if by == author {
            return Err(format!(
                "确认人 {by} 不得为变更 {change_id} 当前版本作者（作者基准取最后一次登记/修订的调用方，自审无效）"
            ));
        }
        if let Some(existing) = self.confirmations.values().find(|c| c.diff_id == diff_id) {
            return Err(format!(
                "差异 {diff_id} 已由确认 {} 确认过，同一差异只确认一次（须重新生成差异再确认）",
                existing.confirmation_id
            ));
        }
        let record = ChangeConfirmation {
            confirmation_id: confirmation_id.to_string(),
            organization: organization.to_string(),
            space_id,
            change_id: change_id.to_string(),
            change_version,
            diff_id: diff_id.to_string(),
            diff_digest,
            context_id,
            context_version,
            decision: if accept { ConfirmationDecision::Accepted } else { ConfirmationDecision::Rejected },
            reason: reason.to_string(),
            by: by.to_string(),
            at_ms,
            status: ConfirmationStatus::Valid,
            invalidations: Vec::new(),
        };
        self.confirmations.insert(confirmation_id.to_string(), record.clone());
        Ok(record)
    }

    /// 合入：仅在有效「接受」确认后登记；须有绑定该变更现行版本、现行差异与该确认的
    /// 现行通过构建（人审与回归之后才合入；08.1 依赖失效的构建不得验证合入）；关联提交、
    /// 制品摘要与工单/任务。
    #[allow(clippy::too_many_arguments)]
    pub fn record_merge(
        &mut self,
        designs: &DesignStore,
        organization: &str,
        merge_id: &str,
        change_id: &str,
        confirmation_id: &str,
        context_version: u64,
        commit_id: &str,
        commit_digest: &str,
        artifact_digest: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<MergeRecord, String> {
        check_id("合入 ID", merge_id)?;
        check_text("合入人", by, MAX_BUILD_FIELD_BYTES)?;
        check_text("合入提交 ID", commit_id, MAX_BUILD_FIELD_BYTES)?;
        check_text("合入提交摘要", commit_digest, MAX_BUILD_DIGEST_BYTES)?;
        check_text("合入制品摘要", artifact_digest, MAX_BUILD_DIGEST_BYTES)?;
        if self.merges.contains_key(merge_id) {
            return Err(format!("合入 ID 已存在，拒绝重复登记: {merge_id}"));
        }
        let (space_id, change_version, context_id, work) = {
            let change = self
                .changes
                .get(change_id)
                .ok_or_else(|| format!("合入 {merge_id} 引用的变更 {change_id} 不存在"))?;
            if change.organization != organization {
                return Err(format!(
                    "变更 {change_id} 不属于组织 {organization}（实际 {}）",
                    change.organization
                ));
            }
            check_active(&format!("变更 {change_id}"), change.status)?;
            let context = self
                .contexts
                .get(&change.context_id)
                .ok_or_else(|| format!("变更 {change_id} 引用的上下文 {} 不存在", change.context_id))?;
            check_context_version(context, context_version)?;
            check_active(&format!("上下文 {}", change.context_id), context.status)?;
            (change.space_id.clone(), change.version, change.context_id.clone(), context.work.clone())
        };
        let (diff_id, change_version_of_confirmation) = {
            let confirmation = self
                .confirmations
                .get(confirmation_id)
                .ok_or_else(|| format!("合入 {merge_id} 引用的确认 {confirmation_id} 不存在"))?;
            if confirmation.change_id != change_id {
                return Err(format!(
                    "确认 {confirmation_id} 不属于变更 {change_id}（实际 {}）",
                    confirmation.change_id
                ));
            }
            if confirmation.status != ConfirmationStatus::Valid {
                return Err(format!("确认 {confirmation_id} 已失效，不得据此合入（须重新确认）"));
            }
            if confirmation.decision != ConfirmationDecision::Accepted {
                return Err(format!("确认 {confirmation_id} 结论为拒绝，不得据此合入"));
            }
            (confirmation.diff_id.clone(), confirmation.change_version)
        };
        if change_version_of_confirmation != change_version {
            return Err(format!(
                "确认 {confirmation_id} 绑定变更版本 {change_version_of_confirmation}，当前变更版本 {change_version}，不得据此合入"
            ));
        }
        if self.merges.values().any(|m| m.confirmation_id == confirmation_id) {
            return Err(format!("确认 {confirmation_id} 已合入过，同一确认不得重复合入"));
        }
        // 验证构建须绑定该变更的现行版本、现行差异与该确认（修订后旧版本构建不得验证新版本
        // 合入）；同键多条构建时优先取现行通过的那一条（同键未通过的构建不得造成误拒）
        let candidates: Vec<IsolatedBuild> = self
            .builds
            .values()
            .filter(|b| {
                b.change_id == change_id
                    && b.change_version == change_version
                    && b.diff_id == diff_id
                    && b.confirmation_id == confirmation_id
            })
            .cloned()
            .collect();
        if candidates.is_empty() {
            return Err(format!(
                "变更 {change_id} 版本 {change_version} 没有绑定差异 {diff_id} 与确认 {confirmation_id} 的构建（修订后须重新构建；人审与回归之后才合入）"
            ));
        }
        let mut validating: Option<IsolatedBuild> = None;
        let mut first_error = String::new();
        for candidate in &candidates {
            // 旧合入须按当时的候选顺序重放。新合入在追加 WAL 前另核确认与补丁。
            match self.recorded_passed(designs, candidate) {
                Ok(()) => {
                    validating = Some(candidate.clone());
                    break;
                }
                Err(msg) => {
                    if first_error.is_empty() {
                        first_error = format!("{}: {msg}", candidate.build_id);
                    }
                }
            }
        }
        let Some(build) = validating else {
            return Err(format!(
                "合入 {merge_id} 没有可用的验证构建（绑定差异 {diff_id} 与确认 {confirmation_id} 的构建共 {} 条，均不可用；首条 {}）",
                candidates.len(),
                first_error
            ));
        };
        if build.artifact_digest != artifact_digest {
            return Err(format!(
                "合入 {merge_id} 的制品摘要 {artifact_digest} 与验证构建 {} 绑定的制品摘要 {} 不一致（合入记录须与验证构建同一制品）",
                build.build_id, build.artifact_digest
            ));
        }
        let record = MergeRecord {
            merge_id: merge_id.to_string(),
            organization: organization.to_string(),
            space_id,
            change_id: change_id.to_string(),
            change_version,
            diff_id,
            confirmation_id: confirmation_id.to_string(),
            context_id,
            context_version,
            commit_id: commit_id.to_string(),
            commit_digest: commit_digest.to_string(),
            artifact_digest: artifact_digest.to_string(),
            work,
            by: by.to_string(),
            at_ms,
        };
        self.merges.insert(merge_id.to_string(), record.clone());
        Ok(record)
    }

    // —— 项目、隔离构建与预览 ——

    /// 项目登记（1.15 用户创建项目、绑定信息）。
    pub fn register_project(&mut self, record: ProjectRecord) -> Result<(), String> {
        check_id("项目 ID", &record.project_id)?;
        check_id("项目所属组织", &record.organization)?;
        check_id("项目所属空间", &record.space_id)?;
        check_text("项目所有者", &record.owner, MAX_BUILD_FIELD_BYTES)?;
        check_text("项目名称", &record.name, MAX_BUILD_FIELD_BYTES)?;
        check_text("项目绑定信息", &record.binding, MAX_BUILD_FIELD_BYTES)?;
        if self.projects.contains_key(&record.project_id) {
            return Err(format!("项目 ID 已存在，拒绝重复登记: {}", record.project_id));
        }
        self.projects.insert(record.project_id.clone(), record);
        Ok(())
    }

    /// 隔离构建创建：只从已确认差异创建（无有效确认不得建构建）；登记为 08.1 设计依赖
    /// （接口版本变化沿用 08.1 失效传播）。
    pub fn create_build(
        &mut self,
        designs: &mut DesignStore,
        input: IsolatedBuildInput,
    ) -> Result<IsolatedBuild, String> {
        check_id("构建 ID", &input.build_id)?;
        check_id("构建所属组织", &input.organization)?;
        check_text("隔离环境标识", &input.isolation_id, MAX_BUILD_FIELD_BYTES)?;
        check_text("隔离环境摘要", &input.isolation_digest, MAX_BUILD_DIGEST_BYTES)?;
        check_text("构建绑定提交", &input.commit_id, MAX_BUILD_FIELD_BYTES)?;
        check_text("构建制品摘要", &input.artifact_digest, MAX_BUILD_DIGEST_BYTES)?;
        check_text("构建创建人", &input.by, MAX_BUILD_FIELD_BYTES)?;
        if self.builds.contains_key(&input.build_id) {
            return Err(format!("构建 ID 已存在，拒绝重复登记: {}", input.build_id));
        }
        let project = self
            .projects
            .get(&input.project_id)
            .ok_or_else(|| format!("构建 {} 引用的项目 {} 不存在", input.build_id, input.project_id))?;
        if project.organization != input.organization {
            return Err(format!(
                "项目 {} 不属于组织 {}（实际 {}）",
                input.project_id, input.organization, project.organization
            ));
        }
        let space_id = project.space_id.clone();
        let (change_version, context_id) = {
            let change = self
                .changes
                .get(&input.change_id)
                .ok_or_else(|| format!("构建 {} 引用的变更 {} 不存在", input.build_id, input.change_id))?;
            if change.organization != input.organization || change.space_id != space_id {
                return Err(format!(
                    "变更 {} 不在组织 {} 空间 {space_id} 内",
                    input.change_id, input.organization
                ));
            }
            check_active(&format!("变更 {}", input.change_id), change.status)?;
            let context = self
                .contexts
                .get(&change.context_id)
                .ok_or_else(|| format!("变更 {} 引用的上下文 {} 不存在", input.change_id, change.context_id))?;
            check_context_version(context, input.context_version)?;
            check_active(&format!("上下文 {}", change.context_id), context.status)?;
            (change.version, change.context_id.clone())
        };
        let diff_digest = {
            let diff = self
                .diffs
                .get(&input.diff_id)
                .ok_or_else(|| format!("构建 {} 引用的差异 {} 不存在", input.build_id, input.diff_id))?;
            if diff.change_id != input.change_id {
                return Err(format!(
                    "差异 {} 不属于变更 {}（实际 {}）",
                    input.diff_id, input.change_id, diff.change_id
                ));
            }
            if diff.status != DiffStatus::Current {
                return Err(format!(
                    "差异 {} 状态为 {}，不得据此建构建（须基于现行差异）",
                    input.diff_id,
                    diff.status.as_label()
                ));
            }
            if diff.change_version != change_version || diff.context_version != input.context_version {
                return Err(format!(
                    "差异 {} 钉住的变更版本 {} / 上下文版本 {} 已非现行，不得据此建构建",
                    input.diff_id, diff.change_version, diff.context_version
                ));
            }
            diff.digest.clone()
        };
        {
            let confirmation = self
                .confirmations
                .get(&input.confirmation_id)
                .ok_or_else(|| {
                    format!("构建 {} 引用的确认 {} 不存在（无有效确认不得建构建）", input.build_id, input.confirmation_id)
                })?;
            if confirmation.diff_id != input.diff_id || confirmation.change_id != input.change_id {
                return Err(format!(
                    "确认 {} 不属于差异 {} / 变更 {}（无有效确认不得建构建）",
                    input.confirmation_id, input.diff_id, input.change_id
                ));
            }
            if confirmation.status != ConfirmationStatus::Valid {
                return Err(format!(
                    "确认 {} 已失效，不得据此建构建（须重新确认）",
                    input.confirmation_id
                ));
            }
            if confirmation.decision != ConfirmationDecision::Accepted {
                return Err(format!("确认 {} 结论为拒绝，不得据此建构建", input.confirmation_id));
            }
        }
        // 被重建取代的旧构建：08.2 侧已失效，或 08.1 依赖已失效（接口升版；08.1 失效不镜像进
        // BuildStatus，但旧构建的制品与报告同样不得再被当作现行依据）——两者都按重建归档。
        let rebuilt_from = self
            .builds
            .values()
            .filter(|b| b.change_id == input.change_id)
            .filter(|b| {
                b.status == BuildStatus::Invalidated
                    || designs.admit_dependent(DependentKind::Build, &b.build_id).is_err()
            })
            .max_by(|a, b| (a.at_ms, a.build_id.as_str()).cmp(&(b.at_ms, b.build_id.as_str())))
            .map(|b| b.build_id.clone());
        let dependent = DependentRecord {
            dependency_id: input.build_id.clone(),
            kind: DependentKind::Build,
            organization: input.organization.clone(),
            space_id: space_id.clone(),
            generation: 1,
            interfaces: input.interfaces.clone(),
            status: DependencyStatus::Valid,
            invalidations: Vec::new(),
            history: Vec::new(),
            registered_by: input.by.clone(),
            at_ms: input.at_ms,
        };
        // 08.1 依赖登记（现行受控接口版本、ID 唯一、上限）——失败则本次构建不落状态
        designs.register_dependent(dependent)?;
        let record = IsolatedBuild {
            build_id: input.build_id.clone(),
            organization: input.organization.clone(),
            space_id,
            project_id: input.project_id.clone(),
            change_id: input.change_id.clone(),
            change_version,
            diff_id: input.diff_id.clone(),
            diff_digest,
            confirmation_id: input.confirmation_id.clone(),
            context_id,
            context_version: input.context_version,
            isolation_id: input.isolation_id.clone(),
            isolation_digest: input.isolation_digest.clone(),
            commit_id: input.commit_id.clone(),
            artifact_digest: input.artifact_digest.clone(),
            interfaces: input.interfaces.clone(),
            status: BuildStatus::Created,
            invalidations: Vec::new(),
            rebuilt_from,
            executed_by: None,
            executed_at_ms: None,
            failure_reason: None,
            created_by: input.by.clone(),
            at_ms: input.at_ms,
        };
        self.builds.insert(record.build_id.clone(), record.clone());
        Ok(record)
    }

    /// 构建执行记录（已创建 → 已执行）。
    pub fn execute_build(
        &mut self,
        organization: &str,
        build_id: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<IsolatedBuild, String> {
        check_text("构建执行人", by, MAX_BUILD_FIELD_BYTES)?;
        let build = self
            .builds
            .get_mut(build_id)
            .ok_or_else(|| format!("构建不存在: {build_id}"))?;
        if build.organization != organization {
            return Err(format!(
                "构建 {build_id} 不属于组织 {organization}（实际 {}）",
                build.organization
            ));
        }
        if build.status != BuildStatus::Created {
            return Err(format!(
                "构建 {build_id} 状态为 {}，不得执行（只有已创建的构建可执行）",
                build.status.as_label()
            ));
        }
        build.status = BuildStatus::Executed;
        build.executed_by = Some(by.to_string());
        build.executed_at_ms = Some(at_ms);
        Ok(build.clone())
    }

    /// 构建通过闸门：四类报告齐备（缺任一类 `missing-report` 并点名缺哪类）、未通过 run
    /// 不得放行、08.1 依赖须有效、性能回归超阈值显式拒绝。正常通过归档 `covered`，
    /// 失效后重建通过归档 `rebuilt`。
    pub fn pass_build(
        &mut self,
        designs: &DesignStore,
        organization: &str,
        build_id: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<BuildGateReport, String> {
        check_text("构建通过人", by, MAX_BUILD_FIELD_BYTES)?;
        let _ = at_ms;
        let (space_id, project_id, status) = {
            let build = self
                .builds
                .get(build_id)
                .ok_or_else(|| format!("构建不存在: {build_id}"))?;
            if build.organization != organization {
                return Err(format!(
                    "构建 {build_id} 不属于组织 {organization}（实际 {}）",
                    build.organization
                ));
            }
            (build.space_id.clone(), build.project_id.clone(), build.status)
        };
        let _ = space_id;
        if status == BuildStatus::Invalidated {
            let reason = self.builds[build_id]
                .invalidations
                .last()
                .map(|i| i.reason.clone())
                .unwrap_or_else(|| "失效原因未记录".to_string());
            return Err(format!(
                "{AUDIT_LABEL_BUILD_MISSING_REPORT}: 构建 {build_id} 已失效（{reason}），其报告已失效，须重新构建"
            ));
        }
        // 08.1 依赖闸门：接口版本变更致失效的构建不得通过
        designs
            .admit_dependent(DependentKind::Build, build_id)
            .map_err(|msg| format!("{AUDIT_LABEL_DESIGN_INVALIDATED}: {msg}"))?;
        if status != BuildStatus::Executed {
            return Err(format!(
                "构建 {build_id} 状态为 {}，不得通过（须先执行构建；已通过/未通过/已失效为终态）",
                status.as_label()
            ));
        }
        self.recorded_review(&self.builds[build_id])?;
        // 四类报告齐备（同一构建；缺报告不能由进程成功退出补足）
        if let Some(stale) = self.runs.values().find(|run| run.build_id == build_id && run.stale.is_some()) {
            return Err(format!(
                "{AUDIT_LABEL_BUILD_MISSING_REPORT}: 构建 {build_id} 的报告 {} 已失效（{}），须重新构建",
                stale.report_id,
                stale.stale.as_ref().map(|s| s.reason.as_str()).unwrap_or_default()
            ));
        }
        let mut reports = Vec::new();
        for kind in RunKind::ALL {
            let Some(run) = self.latest_run(build_id, kind) else {
                return Err(format!(
                    "{AUDIT_LABEL_BUILD_MISSING_REPORT}: 构建 {build_id} 缺少{}报告（同一构建须有规则检查、单元测试、集成测试与性能测试四类报告；缺报告不能由进程成功退出补足）",
                    kind.name()
                ));
            };
            if run.outcome == RunOutcome::Failed {
                return Err(format!(
                    "构建 {build_id} 的{}报告 {} 未通过（运行 {}），不得通过构建",
                    kind.name(),
                    run.report_id,
                    run.run_id
                ));
            }
            reports.push(GateReportEntry { kind, run_id: run.run_id.clone(), report_id: run.report_id.clone() });
        }
        // 08.1 用例闸门：失效用例的结果不得支撑构建通过（失效状态的单一事实源在 design.rs）
        for kind in RunKind::ALL {
            let Some(run) = self.latest_run(build_id, kind) else {
                continue;
            };
            for result in &run.case_results {
                if let Err(msg) = case_is_current(designs, &result.case_id) {
                    return Err(format!(
                        "{AUDIT_LABEL_DESIGN_INVALIDATED}: 构建 {build_id} 的{}报告 {} 引用失效用例，失效用例的结果不得支撑构建通过: {msg}",
                        kind.name(),
                        run.report_id
                    ));
                }
            }
        }
        // 性能回归：与同一项目先前通过的性能报告（基线）比较
        let mut regressions = Vec::new();
        let mut unbaselined = Vec::new();
        if let Some(run) = self.latest_run(build_id, RunKind::PerformanceTest) {
            for metric in &run.metrics {
                let baseline = self
                    .baselines
                    .values()
                    .find(|b| b.organization == organization && b.project_id == project_id && b.metric == metric.name);
                match baseline {
                    None => unbaselined.push(metric.name.clone()),
                    Some(baseline) => {
                        if let Some(finding) = regression_finding(metric, baseline) {
                            regressions.push(finding);
                        }
                    }
                }
            }
        }
        if !regressions.is_empty() {
            return Err(format!(
                "构建 {build_id} 性能退化拒绝发布: {}",
                regressions.iter().map(|r| r.detail.as_str()).collect::<Vec<_>>().join("；")
            ));
        }
        let rebuilt_from = self.builds[build_id].rebuilt_from.clone();
        let build = self.builds.get_mut(build_id).expect("构建已存在");
        build.status = BuildStatus::Passed;
        let build = build.clone();
        Ok(BuildGateReport {
            label: if rebuilt_from.is_some() {
                AUDIT_LABEL_BUILD_REBUILT.to_string()
            } else {
                AUDIT_LABEL_BUILD_COVERED.to_string()
            },
            build,
            reports,
            regressions,
            unbaselined,
        })
    }

    /// 构建显式未通过（须带原因）。
    pub fn fail_build(
        &mut self,
        organization: &str,
        build_id: &str,
        reason: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<IsolatedBuild, String> {
        check_text("构建未通过登记人", by, MAX_BUILD_FIELD_BYTES)?;
        check_text("构建未通过原因", reason, MAX_BUILD_TEXT_BYTES)?;
        let build = self
            .builds
            .get_mut(build_id)
            .ok_or_else(|| format!("构建不存在: {build_id}"))?;
        if build.organization != organization {
            return Err(format!(
                "构建 {build_id} 不属于组织 {organization}（实际 {}）",
                build.organization
            ));
        }
        if !matches!(build.status, BuildStatus::Created | BuildStatus::Executed) {
            return Err(format!(
                "构建 {build_id} 状态为 {}，不得再登记未通过（终态不可改）",
                build.status.as_label()
            ));
        }
        build.status = BuildStatus::Failed;
        build.failure_reason = Some(reason.to_string());
        let _ = at_ms;
        Ok(build.clone())
    }

    /// 低码预览登记：须引用现行通过构建（08.1 依赖失效的构建不得预览），且产物摘要与
    /// 构建一致。
    pub fn register_preview(&mut self, designs: &DesignStore, record: LowCodePreview) -> Result<(), String> {
        check_id("预览 ID", &record.preview_id)?;
        check_text("预览可访问面", &record.surface, MAX_BUILD_FIELD_BYTES)?;
        check_text("预览登记人", &record.by, MAX_BUILD_FIELD_BYTES)?;
        check_text("预览产物摘要", &record.artifact_digest, MAX_BUILD_DIGEST_BYTES)?;
        if self.previews.contains_key(&record.preview_id) {
            return Err(format!("预览 ID 已存在，拒绝重复登记: {}", record.preview_id));
        }
        let build = self
            .builds
            .get(&record.build_id)
            .ok_or_else(|| format!("预览 {} 引用的构建 {} 不存在", record.preview_id, record.build_id))?;
        if build.organization != record.organization || build.space_id != record.space_id {
            return Err(format!(
                "构建 {} 不在组织 {} 空间 {} 内",
                record.build_id, record.organization, record.space_id
            ));
        }
        if build.project_id != record.project_id {
            return Err(format!(
                "构建 {} 不属于项目 {}（实际 {}）",
                record.build_id, record.project_id, build.project_id
            ));
        }
        // 与合入相同，旧预览可重放，新预览另须通过 check_build_review。
        if let Err(msg) = self.recorded_passed(designs, build) {
            return Err(format!("预览 {} 引用的构建不可用: {msg}", record.preview_id));
        }
        if build.artifact_digest != record.artifact_digest {
            return Err(format!(
                "预览 {} 的产物摘要与构建 {} 绑定的制品摘要不一致",
                record.preview_id, record.build_id
            ));
        }
        self.previews.insert(record.preview_id.clone(), record);
        Ok(())
    }

    // —— 运行、报告与性能基线 ——

    /// 运行与报告登记：报告不可覆盖（报告 ID 唯一）；报告与构建绑定；用例结果须引用已
    /// 登记用例；失败用例结果须带原因引用；通过结论不得含失败用例结果。
    pub fn record_run(&mut self, input: RunInput) -> Result<TestRun, String> {
        check_id("运行 ID", &input.run_id)?;
        check_id("报告 ID", &input.report_id)?;
        check_text("运行登记人", &input.by, MAX_BUILD_FIELD_BYTES)?;
        check_text("报告摘要", &input.report_digest, MAX_BUILD_DIGEST_BYTES)?;
        check_text("报告说明", &input.report_summary, MAX_BUILD_TEXT_BYTES)?;
        if self.reports.contains_key(&input.report_id) {
            return Err(format!(
                "报告 ID 已存在，报告不可覆盖: {}（每次运行须留存独立报告）",
                input.report_id
            ));
        }
        if self.runs.contains_key(&input.run_id) {
            return Err(format!("运行 ID 已存在，拒绝重复登记: {}", input.run_id));
        }
        let space_id = {
            let build = self
                .builds
                .get(&input.build_id)
                .ok_or_else(|| format!("运行 {} 引用的构建 {} 不存在", input.run_id, input.build_id))?;
            if build.organization != input.organization {
                return Err(format!(
                    "构建 {} 不属于组织 {}（实际 {}）",
                    input.build_id, input.organization, build.organization
                ));
            }
            if build.status == BuildStatus::Invalidated {
                let reason = build
                    .invalidations
                    .last()
                    .map(|i| i.reason.clone())
                    .unwrap_or_else(|| "失效原因未记录".to_string());
                return Err(format!(
                    "{AUDIT_LABEL_BUILD_MISSING_REPORT}: 构建 {} 已失效（{reason}），旧报告不得重投，须重新构建",
                    input.build_id
                ));
            }
            build.space_id.clone()
        };
        if input.case_results.len() > MAX_CASE_RESULTS_PER_RUN {
            return Err(format!("运行 {} 的用例结果超过 {MAX_CASE_RESULTS_PER_RUN} 条上限", input.run_id));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for result in &input.case_results {
            if !seen.insert(result.case_id.as_str()) {
                return Err(format!("运行 {} 的用例结果重复: {}", input.run_id, result.case_id));
            }
            let case = self
                .cases
                .get(&result.case_id)
                .ok_or_else(|| format!("运行 {} 引用的用例 {} 未登记", input.run_id, result.case_id))?;
            if case.organization != input.organization || case.space_id != space_id {
                return Err(format!(
                    "用例 {} 不在组织 {} 空间 {space_id} 内",
                    result.case_id, input.organization
                ));
            }
            if !result.passed && result.reason.trim().is_empty() {
                return Err(format!(
                    "运行 {} 的失败用例 {} 须带原因引用（失败结论不得静默）",
                    input.run_id, result.case_id
                ));
            }
        }
        if input.outcome == RunOutcome::Passed && input.case_results.iter().any(|r| !r.passed) {
            return Err(format!(
                "运行 {} 结论为通过，但含失败用例结果（结论须与用例结果一致）",
                input.run_id
            ));
        }
        match input.kind {
            RunKind::PerformanceTest => {
                if input.metrics.is_empty() {
                    return Err(format!("性能测试运行 {} 须带至少一项性能指标", input.run_id));
                }
            }
            _ => {
                if !input.metrics.is_empty() {
                    return Err(format!("非性能测试运行 {} 不得携带性能指标", input.run_id));
                }
            }
        }
        if input.metrics.len() > MAX_METRICS_PER_RUN {
            return Err(format!("运行 {} 的性能指标超过 {MAX_METRICS_PER_RUN} 项上限", input.run_id));
        }
        let mut metric_names: BTreeSet<&str> = BTreeSet::new();
        for metric in &input.metrics {
            check_text("性能指标名", &metric.name, MAX_BUILD_FIELD_BYTES)?;
            check_text("性能指标单位", &metric.unit, MAX_BUILD_FIELD_BYTES)?;
            if !metric_names.insert(metric.name.as_str()) {
                return Err(format!("运行 {} 的性能指标重复: {}", input.run_id, metric.name));
            }
        }
        let report = TestReport {
            report_id: input.report_id.clone(),
            organization: input.organization.clone(),
            space_id: space_id.clone(),
            build_id: input.build_id.clone(),
            kind: input.kind,
            digest: input.report_digest.clone(),
            summary: input.report_summary.clone(),
            by: input.by.clone(),
            at_ms: input.at_ms,
            stale: None,
        };
        let run = TestRun {
            run_id: input.run_id.clone(),
            organization: input.organization.clone(),
            space_id,
            build_id: input.build_id.clone(),
            kind: input.kind,
            outcome: input.outcome,
            report_id: input.report_id.clone(),
            report_digest: input.report_digest.clone(),
            case_results: input.case_results.clone(),
            metrics: input.metrics.clone(),
            by: input.by.clone(),
            at_ms: input.at_ms,
            stale: None,
        };
        self.reports.insert(report.report_id.clone(), report);
        self.runs.insert(run.run_id.clone(), run.clone());
        Ok(run)
    }

    /// 性能基线登记：指向同一项目先前通过的性能运行；阈值在登记时给出；同一（项目, 指标）
    /// 只登记一次（重定基线属专项规格，不得静默覆盖）；来源运行的构建 08.1 依赖须有效
    /// （不要求构建通过——基线取自通过的性能报告）。
    #[allow(clippy::too_many_arguments)]
    pub fn register_baseline(
        &mut self,
        designs: &DesignStore,
        organization: &str,
        baseline_id: &str,
        project_id: &str,
        run_id: &str,
        metric: &str,
        direction: RegressionDirection,
        max_regression_bps: u32,
        by: &str,
        at_ms: u64,
    ) -> Result<PerfBaseline, String> {
        check_id("基线 ID", baseline_id)?;
        check_text("基线登记人", by, MAX_BUILD_FIELD_BYTES)?;
        check_text("基线指标名", metric, MAX_BUILD_FIELD_BYTES)?;
        if max_regression_bps > MAX_REGRESSION_BPS {
            return Err(format!("基线 {baseline_id} 的回归阈值 {max_regression_bps} bps 超过 {MAX_REGRESSION_BPS} 上限"));
        }
        if self.baselines.contains_key(baseline_id) {
            return Err(format!("基线 ID 已存在，拒绝重复登记: {baseline_id}"));
        }
        let run = self
            .runs
            .get(run_id)
            .ok_or_else(|| format!("基线 {baseline_id} 引用的运行 {run_id} 不存在"))?;
        if run.organization != organization {
            return Err(format!(
                "运行 {run_id} 不属于组织 {organization}（实际 {}）",
                run.organization
            ));
        }
        if run.kind != RunKind::PerformanceTest {
            return Err(format!("基线 {baseline_id} 引用的运行 {run_id} 不是性能测试运行"));
        }
        if run.outcome != RunOutcome::Passed {
            return Err(format!("基线 {baseline_id} 引用的运行 {run_id} 未通过，基线须取自通过的性能报告"));
        }
        if run.stale.is_some() {
            return Err(format!("基线 {baseline_id} 引用的运行 {run_id} 报告已失效"));
        }
        let build = self
            .builds
            .get(&run.build_id)
            .ok_or_else(|| format!("基线 {baseline_id} 引用的运行 {run_id} 所属构建不存在"))?;
        if build.status == BuildStatus::Invalidated {
            return Err(format!(
                "基线 {baseline_id} 引用的运行 {run_id} 所属构建 {} 已失效",
                build.build_id
            ));
        }
        if build.project_id != project_id {
            return Err(format!(
                "运行 {run_id} 所属构建的项目为 {}，与基线项目 {project_id} 不一致",
                build.project_id
            ));
        }
        // 08.1 依赖闸门：接口版本变更致失效的构建，其性能运行不得登记为基线
        designs.admit_dependent(DependentKind::Build, &build.build_id).map_err(|msg| {
            format!(
                "{AUDIT_LABEL_DESIGN_INVALIDATED}: 基线 {baseline_id} 引用的运行 {run_id} 所属构建 {} 的 08.1 依赖已失效: {msg}",
                build.build_id
            )
        })?;
        let found = run
            .metrics
            .iter()
            .find(|m| m.name == metric)
            .ok_or_else(|| format!("运行 {run_id} 没有指标 {metric}"))?;
        if found.value == 0 {
            return Err(format!("基线 {baseline_id} 的指标 {metric} 基线值不能为 0"));
        }
        if self
            .baselines
            .values()
            .any(|b| b.organization == organization && b.project_id == project_id && b.metric == metric)
        {
            return Err(format!(
                "项目 {project_id} 的指标 {metric} 已有基线，同一（项目, 指标）只登记一次（重定基线属专项规格）"
            ));
        }
        let record = PerfBaseline {
            baseline_id: baseline_id.to_string(),
            organization: organization.to_string(),
            space_id: build.space_id.clone(),
            project_id: project_id.to_string(),
            metric: metric.to_string(),
            unit: found.unit.clone(),
            baseline_value: found.value,
            direction,
            max_regression_bps,
            source_run_id: run_id.to_string(),
            source_build_id: build.build_id.clone(),
            by: by.to_string(),
            at_ms,
        };
        self.baselines.insert(baseline_id.to_string(), record.clone());
        Ok(record)
    }

    // —— 用例 ——

    /// 用例登记：关联需求条目/验收条目（校验同空间存在）；登记为 08.1 用例依赖。
    pub fn register_case(
        &mut self,
        designs: &mut DesignStore,
        requirements: &RequirementStore,
        input: CaseInput,
    ) -> Result<TestCaseRecord, String> {
        check_id("用例 ID", &input.case_id)?;
        check_id("用例所属组织", &input.organization)?;
        check_id("用例所属空间", &input.space_id)?;
        check_text("用例预期", &input.expected, MAX_BUILD_TEXT_BYTES)?;
        check_text("用例步骤摘要", &input.steps, MAX_BUILD_TEXT_BYTES)?;
        check_text("用例登记人", &input.by, MAX_BUILD_FIELD_BYTES)?;
        if self.cases.contains_key(&input.case_id) {
            return Err(format!("用例 ID 已存在，拒绝重复登记: {}", input.case_id));
        }
        if let Some(project_id) = &input.project_id {
            check_id("用例所属项目", project_id)?;
            let project = self
                .projects
                .get(project_id)
                .ok_or_else(|| format!("用例 {} 引用的项目 {project_id} 不存在", input.case_id))?;
            if project.organization != input.organization || project.space_id != input.space_id {
                return Err(format!(
                    "用例 {} 引用的项目 {project_id} 不在组织 {} 空间 {} 内",
                    input.case_id, input.organization, input.space_id
                ));
            }
        }
        if let Some(candidate_id) = &input.candidate_id {
            check_id("用例所属候选", candidate_id)?;
            let candidate = designs
                .candidates
                .get(candidate_id)
                .ok_or_else(|| format!("用例 {} 引用的设计候选 {candidate_id} 不存在", input.case_id))?;
            if candidate.organization != input.organization || candidate.space_id != input.space_id {
                return Err(format!(
                    "用例 {} 引用的设计候选 {candidate_id} 不在组织 {} 空间 {} 内",
                    input.case_id, input.organization, input.space_id
                ));
            }
        }
        check_id("用例关联需求条目", &input.requirement_item_id)?;
        let (set_id, rev) = {
            let (set, item) = current_item(requirements, &input.organization, &input.space_id, &input.requirement_item_id)
                .ok_or_else(|| {
                    format!(
                        "用例 {} 关联的需求条目 {} 在组织 {} 空间 {} 内不存在（需求条目须在同空间存在）",
                        input.case_id, input.requirement_item_id, input.organization, input.space_id
                    )
                })?;
            if let Some(acceptance) = &input.acceptance {
                if !item.acceptance.iter().any(|a| a == acceptance) {
                    return Err(format!(
                        "用例 {} 关联的验收条目 {acceptance:?} 不在需求条目 {} 的验收条目内",
                        input.case_id, input.requirement_item_id
                    ));
                }
            }
            (set.set_id.clone(), set.rev)
        };
        let dependent = DependentRecord {
            dependency_id: input.case_id.clone(),
            kind: DependentKind::Case,
            organization: input.organization.clone(),
            space_id: input.space_id.clone(),
            generation: 1,
            interfaces: input.interfaces.clone(),
            status: DependencyStatus::Valid,
            invalidations: Vec::new(),
            history: Vec::new(),
            registered_by: input.by.clone(),
            at_ms: input.at_ms,
        };
        designs.register_dependent(dependent)?;
        let record = TestCaseRecord {
            case_id: input.case_id.clone(),
            organization: input.organization.clone(),
            space_id: input.space_id.clone(),
            project_id: input.project_id.clone(),
            candidate_id: input.candidate_id.clone(),
            requirement_item_id: input.requirement_item_id.clone(),
            acceptance: input.acceptance.clone(),
            set_id,
            rev,
            expected: input.expected.clone(),
            steps: input.steps.clone(),
            interfaces: input.interfaces.clone(),
            bindings: Vec::new(),
            by: input.by.clone(),
            at_ms: input.at_ms,
        };
        self.cases.insert(record.case_id.clone(), record.clone());
        Ok(record)
    }

    /// 用例复核状态：需求条目在绑定版本之后被修订（复用 06 `change::diff_items` 条目
    /// diff 语义）或验收条目绑定已不存在 → 显式标记需复核。
    pub fn case_review_state(&self, requirements: &RequirementStore, case: &TestCaseRecord) -> CaseReviewState {
        let Some((set, item)) =
            current_item(requirements, &case.organization, &case.space_id, &case.requirement_item_id)
        else {
            return CaseReviewState::NeedsReview {
                reason: format!(
                    "需求条目 {} 在组织 {} 空间 {} 内已不存在",
                    case.requirement_item_id, case.organization, case.space_id
                ),
            };
        };
        let acceptance_missing = case
            .acceptance
            .as_ref()
            .is_some_and(|acceptance| !item.acceptance.iter().any(|a| a == acceptance));
        if set.set_id == case.set_id && set.rev == case.rev {
            if acceptance_missing {
                return CaseReviewState::NeedsReview {
                    reason: format!(
                        "用例绑定的验收条目 {:?} 已不在需求条目 {} 的现行验收条目内",
                        case.acceptance, case.requirement_item_id
                    ),
                };
            }
            return CaseReviewState::Current;
        }
        let Some(bound) = requirements.get(&case.organization, &case.set_id, case.rev) else {
            return CaseReviewState::NeedsReview {
                reason: format!(
                    "用例绑定的需求集版本 {}@{} 已不存在（现行 {}@{}）",
                    case.set_id, case.rev, set.set_id, set.rev
                ),
            };
        };
        let changes = diff_items(&bound.items, &set.items);
        match changes.iter().find(|change| change.item_id == case.requirement_item_id) {
            Some(change) => CaseReviewState::NeedsReview {
                reason: format!(
                    "需求条目 {} 在修订 {}@{}→{}@{} 发生变更（{:?}），用例须复核",
                    case.requirement_item_id, case.set_id, case.rev, set.set_id, set.rev, change.kind
                ),
            },
            None => {
                if acceptance_missing {
                    CaseReviewState::NeedsReview {
                        reason: format!(
                            "用例绑定的验收条目 {:?} 已不在需求条目 {} 的现行验收条目内",
                            case.acceptance, case.requirement_item_id
                        ),
                    }
                } else {
                    CaseReviewState::Current
                }
            }
        }
    }

    /// 用例复核：改绑到现行需求修订（显式动作；旧绑定留存）；无待复核标记拒绝。
    pub fn recheck_case(
        &mut self,
        requirements: &RequirementStore,
        organization: &str,
        case_id: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<TestCaseRecord, String> {
        check_text("用例复核人", by, MAX_BUILD_FIELD_BYTES)?;
        let case = self
            .cases
            .get(case_id)
            .ok_or_else(|| format!("用例不存在: {case_id}"))?;
        if case.organization != organization {
            return Err(format!(
                "用例 {case_id} 不属于组织 {organization}（实际 {}）",
                case.organization
            ));
        }
        let state = self.case_review_state(requirements, case);
        let CaseReviewState::NeedsReview { reason } = state else {
            return Err(format!("用例 {case_id} 无待复核标记，拒绝复核（复核只清除待复核状态）"));
        };
        let (set_id, rev, acceptance) = {
            let (set, item) = current_item(requirements, &case.organization, &case.space_id, &case.requirement_item_id)
                .ok_or_else(|| format!("用例 {case_id} 关联的需求条目 {} 已不存在，无法复核: {reason}", case.requirement_item_id))?;
            // 原绑定的验收条目若已不在现行验收条目内，复核后解除该绑定（显式记录于绑定历史）
            let acceptance = case
                .acceptance
                .clone()
                .filter(|acceptance| item.acceptance.iter().any(|a| a == acceptance));
            (set.set_id.clone(), set.rev, acceptance)
        };
        let case = self.cases.get_mut(case_id).expect("用例已存在");
        case.bindings.push(CaseBinding {
            set_id: case.set_id.clone(),
            rev: case.rev,
            item_id: case.requirement_item_id.clone(),
            acceptance: case.acceptance.clone(),
            by: case.by.clone(),
            at_ms: case.at_ms,
        });
        case.set_id = set_id;
        case.rev = rev;
        case.acceptance = acceptance;
        case.by = by.to_string();
        case.at_ms = at_ms;
        Ok(case.clone())
    }

    /// 正向追溯：需求条目 → 用例。
    pub fn cases_for_requirement(&self, organization: &str, requirement_item_id: &str) -> Vec<&TestCaseRecord> {
        self.cases
            .values()
            .filter(|case| case.organization == organization && case.requirement_item_id == requirement_item_id)
            .collect()
    }

    /// 反向追溯：用例 → 需求条目（含复核状态）。
    pub fn requirement_of_case(
        &self,
        requirements: &RequirementStore,
        organization: &str,
        case_id: &str,
    ) -> Result<CaseTrace, String> {
        let case = self
            .cases
            .get(case_id)
            .ok_or_else(|| format!("用例不存在: {case_id}"))?;
        if case.organization != organization {
            return Err(format!(
                "用例 {case_id} 不属于组织 {organization}（实际 {}）",
                case.organization
            ));
        }
        Ok(CaseTrace {
            case_id: case.case_id.clone(),
            requirement_item_id: case.requirement_item_id.clone(),
            set_id: case.set_id.clone(),
            rev: case.rev,
            acceptance: case.acceptance.clone(),
            review_state: self.case_review_state(requirements, case),
        })
    }

    // —— 覆盖率、失败定位与修复回归 ——

    /// 覆盖率报告：由运行记录解析——哪些必测条目有用例通过、哪些没有；未覆盖条目、需复核
    /// 用例与 08.1 依赖已失效的用例逐项列出；与 `build_coverage::covered` 同口径。只消费
    /// 现行通过构建（08.1 依赖失效的构建不得作为覆盖率来源）。
    pub fn coverage_report(
        &self,
        designs: &DesignStore,
        requirements: &RequirementStore,
        organization: &str,
        build_id: &str,
        required_items: &[String],
    ) -> Result<CoverageReport, String> {
        self.coverage_for_runs(designs, requirements, organization, build_id, required_items, None, |_, _| true)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn coverage_for_runs(
        &self,
        designs: &DesignStore,
        requirements: &RequirementStore,
        organization: &str,
        build_id: &str,
        required_items: &[String],
        history: Option<&crate::wal::LegacyReplay>,
        include: impl Fn(&TestRun, &CaseResult) -> bool,
    ) -> Result<CoverageReport, String> {
        let build = self
            .builds
            .get(build_id)
            .ok_or_else(|| format!("构建不存在: {build_id}"))?;
        if build.organization != organization {
            return Err(format!(
                "构建 {build_id} 不属于组织 {organization}（实际 {}）",
                build.organization
            ));
        }
        if let Err(msg) = self.build_for_decision(designs, build, history) {
            return Err(format!("覆盖率不得消费非现行通过构建: {msg}"));
        }
        if required_items.is_empty() {
            return Err(format!("构建 {build_id} 的覆盖率必测条目列表不能为空"));
        }
        let mut results: Vec<CoverageResult> = Vec::new();
        let mut needs_review: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut invalidated: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for run in self.runs.values().filter(|run| run.build_id == build_id && run.stale.is_none()) {
            for result in &run.case_results {
                if !include(run, result) {
                    continue;
                }
                let Some(case) = self.cases.get(&result.case_id) else {
                    continue;
                };
                // 08.1 依赖失效的用例：结果不计入覆盖，显式列为缺口
                if case_is_current(designs, &case.case_id).is_err() {
                    let entry = invalidated.entry(case.requirement_item_id.clone()).or_default();
                    if !entry.contains(&case.case_id) {
                        entry.push(case.case_id.clone());
                    }
                    continue;
                }
                if matches!(self.case_review_state(requirements, case), CaseReviewState::NeedsReview { .. }) {
                    let entry = needs_review.entry(case.requirement_item_id.clone()).or_default();
                    if !entry.contains(&case.case_id) {
                        entry.push(case.case_id.clone());
                    }
                    continue;
                }
                results.push(CoverageResult {
                    build_id: build_id.to_string(),
                    case_id: case.case_id.clone(),
                    item_id: case.requirement_item_id.clone(),
                    passed: result.passed,
                });
            }
        }
        let mut covered_items = Vec::new();
        let mut gaps = Vec::new();
        for item_id in required_items {
            let Some((_, item)) = current_item(requirements, organization, &build.space_id, item_id) else {
                return Err(format!(
                    "覆盖率必测条目 {item_id} 在组织 {organization} 空间 {} 内不存在",
                    build.space_id
                ));
            };
            let failed: Vec<String> = results
                .iter()
                .filter(|r| r.item_id == *item_id && !r.passed)
                .map(|r| r.case_id.clone())
                .collect();
            let passing = results.iter().any(|r| r.item_id == *item_id && r.passed);
            let review_cases = needs_review.get(item_id).cloned().unwrap_or_default();
            let invalidated_cases = invalidated.get(item_id).cloned().unwrap_or_default();
            let bound: BTreeSet<String> = self
                .cases
                .values()
                .filter(|case| case.organization == organization && case.requirement_item_id == *item_id)
                .filter_map(|case| case.acceptance.clone())
                .collect();
            let acceptance_without_case: Vec<String> = item
                .acceptance
                .iter()
                .filter(|acceptance| !bound.contains(*acceptance))
                .cloned()
                .collect();
            if passing && failed.is_empty() && review_cases.is_empty() && invalidated_cases.is_empty() {
                covered_items.push(item_id.clone());
            } else {
                let reason = if !invalidated_cases.is_empty() {
                    format!(
                        "条目 {item_id} 的用例 {} 08.1 依赖已失效（接口版本变更），其结果不计入覆盖（须重建为现行接口版本的新一代后复核）",
                        invalidated_cases.join("、")
                    )
                } else if !review_cases.is_empty() {
                    format!("条目 {item_id} 的用例需复核（需求条目已修订），不计入覆盖")
                } else if !failed.is_empty() {
                    format!("条目 {item_id} 有未通过用例")
                } else {
                    format!("条目 {item_id} 没有用例通过")
                };
                gaps.push(CoverageGap {
                    item_id: item_id.clone(),
                    reason,
                    failed_cases: failed,
                    needs_review_cases: review_cases,
                    invalidated_cases,
                    acceptance_without_case,
                });
            }
        }
        let triples: Vec<(&str, &str, bool)> = results
            .iter()
            .map(|r| (r.build_id.as_str(), r.item_id.as_str(), r.passed))
            .collect();
        let required_refs: Vec<&str> = required_items.iter().map(String::as_str).collect();
        let covered = crate::build_coverage::covered(build_id, &required_refs, &triples);
        Ok(CoverageReport {
            organization: organization.to_string(),
            space_id: build.space_id.clone(),
            build_id: build_id.to_string(),
            required_items: required_items.to_vec(),
            covered_items,
            results,
            gaps,
            covered,
        })
    }

    /// 失败定位：未通过运行的失败项逐条定位到变更（变更 ID/变更修订）与用例 ID。
    pub fn failures(&self, organization: &str, build_id: &str) -> Result<Vec<FailureLocalization>, String> {
        let build = self
            .builds
            .get(build_id)
            .ok_or_else(|| format!("构建不存在: {build_id}"))?;
        if build.organization != organization {
            return Err(format!(
                "构建 {build_id} 不属于组织 {organization}（实际 {}）",
                build.organization
            ));
        }
        let mut out = Vec::new();
        for run in self.runs.values().filter(|run| run.build_id == build_id) {
            let mut any_failed_case = false;
            for result in run.case_results.iter().filter(|r| !r.passed) {
                any_failed_case = true;
                out.push(FailureLocalization {
                    run_id: run.run_id.clone(),
                    kind: run.kind,
                    report_id: run.report_id.clone(),
                    case_id: Some(result.case_id.clone()),
                    reason: result.reason.clone(),
                    change_id: build.change_id.clone(),
                    change_version: build.change_version,
                    diff_id: build.diff_id.clone(),
                    confirmation_id: build.confirmation_id.clone(),
                    context_id: build.context_id.clone(),
                    context_version: build.context_version,
                });
            }
            if run.outcome == RunOutcome::Failed && !any_failed_case {
                out.push(FailureLocalization {
                    run_id: run.run_id.clone(),
                    kind: run.kind,
                    report_id: run.report_id.clone(),
                    case_id: None,
                    reason: format!("{}运行 {} 未通过且无用例级失败项（运行级失败）", run.kind.name(), run.run_id),
                    change_id: build.change_id.clone(),
                    change_version: build.change_version,
                    diff_id: build.diff_id.clone(),
                    confirmation_id: build.confirmation_id.clone(),
                    context_id: build.context_id.clone(),
                    context_version: build.context_version,
                });
            }
        }
        out.sort_by(|a, b| (a.run_id.as_str(), a.case_id.as_deref().unwrap_or("")).cmp(&(b.run_id.as_str(), b.case_id.as_deref().unwrap_or(""))));
        Ok(out)
    }

    /// 修复回归校验：原构建须已失效（08.2 失效或 08.1 依赖失效）；新构建须为现行通过
    /// 构建；先前失败用例全部转绿、无新增失败用例、先前失败的类别都有通过运行，且证据
    /// 不得来自 08.1 依赖已失效的用例 → 校验通过（归档 `rebuilt`）；否则继续拒绝并列明。
    pub fn verify_fix(
        &self,
        designs: &DesignStore,
        organization: &str,
        change_id: &str,
        prior_build_id: &str,
        new_build_id: &str,
    ) -> Result<FixVerification, String> {
        let prior = self
            .builds
            .get(prior_build_id)
            .ok_or_else(|| format!("原构建不存在: {prior_build_id}"))?;
        let new = self
            .builds
            .get(new_build_id)
            .ok_or_else(|| format!("新构建不存在: {new_build_id}"))?;
        for build in [prior, new] {
            if build.organization != organization {
                return Err(format!(
                    "构建 {} 不属于组织 {organization}（实际 {}）",
                    build.build_id, build.organization
                ));
            }
            if build.change_id != change_id {
                return Err(format!(
                    "构建 {} 不属于变更 {change_id}（实际 {}）",
                    build.build_id, build.change_id
                ));
            }
        }
        if prior_build_id == new_build_id {
            return Err(format!("修复校验的原构建与新构建不能相同: {prior_build_id}"));
        }
        let prior_design_current = designs.admit_dependent(DependentKind::Build, prior_build_id).is_ok();
        if prior.status != BuildStatus::Invalidated && prior_design_current {
            return Err(format!(
                "原构建 {prior_build_id} 状态为 {}，未失效不得做修复校验（须先修订变更或接口版本变更使其失效）",
                prior.status.as_label()
            ));
        }
        if let Err(msg) = self.build_binding_current(designs, new) {
            return Err(format!("新构建 {new_build_id} 不是现行构建，不得做修复校验: {msg}"));
        }
        let prior_runs: Vec<&TestRun> = self.runs.values().filter(|r| r.build_id == prior_build_id).collect();
        let mut prior_failed_cases: BTreeSet<String> = BTreeSet::new();
        let mut prior_failed_kinds: BTreeSet<RunKind> = BTreeSet::new();
        for run in &prior_runs {
            if run.outcome == RunOutcome::Failed {
                prior_failed_kinds.insert(run.kind);
            }
            for result in run.case_results.iter().filter(|r| !r.passed) {
                prior_failed_cases.insert(result.case_id.clone());
            }
        }
        if prior_failed_cases.is_empty() && prior_failed_kinds.is_empty() {
            return Err(format!("原构建 {prior_build_id} 没有失败记录，无需修复校验"));
        }
        let new_runs: Vec<&TestRun> =
            self.runs.values().filter(|r| r.build_id == new_build_id && r.stale.is_none()).collect();
        // 08.1 依赖已失效的用例：其结果不得作为「转绿」证据（须重建为现行接口版本的新一代）
        let mut invalidated_cases: BTreeSet<String> = BTreeSet::new();
        for case_id in &prior_failed_cases {
            if case_is_current(designs, case_id).is_err() {
                invalidated_cases.insert(case_id.clone());
            }
        }
        for run in &new_runs {
            for result in &run.case_results {
                if case_is_current(designs, &result.case_id).is_err() {
                    invalidated_cases.insert(result.case_id.clone());
                }
            }
        }
        let mut still_failing: Vec<String> = Vec::new();
        for case_id in &prior_failed_cases {
            if invalidated_cases.contains(case_id) {
                continue;
            }
            let failing = new_runs.iter().any(|r| r.case_results.iter().any(|c| &c.case_id == case_id && !c.passed));
            let passing = new_runs.iter().any(|r| r.case_results.iter().any(|c| &c.case_id == case_id && c.passed));
            if failing || !passing {
                still_failing.push(case_id.clone());
            }
        }
        let mut new_failures: Vec<String> = Vec::new();
        for run in &new_runs {
            for result in run.case_results.iter().filter(|r| !r.passed) {
                if invalidated_cases.contains(&result.case_id) {
                    continue;
                }
                if !prior_failed_cases.contains(&result.case_id) && !new_failures.contains(&result.case_id) {
                    new_failures.push(result.case_id.clone());
                }
            }
        }
        let unverified_kinds: Vec<RunKind> = prior_failed_kinds
            .iter()
            .copied()
            .filter(|kind| {
                !matches!(self.latest_run(new_build_id, *kind), Some(run) if run.outcome == RunOutcome::Passed)
            })
            .collect();
        let passed = still_failing.is_empty()
            && new_failures.is_empty()
            && unverified_kinds.is_empty()
            && invalidated_cases.is_empty();
        Ok(FixVerification {
            change_id: change_id.to_string(),
            prior_build_id: prior_build_id.to_string(),
            new_build_id: new_build_id.to_string(),
            prior_failed_cases: prior_failed_cases.into_iter().collect(),
            still_failing,
            new_failures,
            unverified_kinds,
            invalidated_cases: invalidated_cases.into_iter().collect(),
            passed,
            label: if passed { AUDIT_LABEL_BUILD_REBUILT.to_string() } else { AUDIT_LABEL_BUILD_GATE.to_string() },
        })
    }

    // —— 验收聚合 ——

    /// 正向验收记录：需求条目 → 候选方案（08.1）→ 变更 → 构建 → 测试报告 → 合入；缺口逐项
    /// 列出，结论由记录推导。
    pub fn acceptance_from_requirement(
        &self,
        designs: &DesignStore,
        organization: &str,
        requirement_item_id: &str,
    ) -> AcceptanceReport {
        let mut hops = Vec::new();
        let mut gaps = Vec::new();
        let space_id = self
            .changes
            .values()
            .find(|c| c.organization == organization && c.requirement_items.iter().any(|i| i == requirement_item_id))
            .map(|c| c.space_id.clone())
            .or_else(|| {
                designs
                    .candidates
                    .values()
                    .find(|c| {
                        c.organization == organization && c.requirement_items.iter().any(|i| i == requirement_item_id)
                    })
                    .map(|c| c.space_id.clone())
            })
            .unwrap_or_default();
        hops.push(AcceptanceHop {
            stage: "requirement".into(),
            id: requirement_item_id.to_string(),
            version: String::new(),
            status: "recorded".into(),
            via: String::new(),
        });
        let candidates: Vec<&crate::design::DesignCandidate> = designs
            .candidates
            .values()
            .filter(|c| c.organization == organization && c.requirement_items.iter().any(|i| i == requirement_item_id))
            .collect();
        if candidates.is_empty() {
            gaps.push(AcceptanceGap {
                stage: "candidate".into(),
                subject: requirement_item_id.to_string(),
                detail: format!("需求条目 {requirement_item_id} 没有关联的 08.1 设计候选方案"),
            });
        }
        for candidate in &candidates {
            hops.push(AcceptanceHop {
                stage: "candidate".into(),
                id: candidate.candidate_id.clone(),
                version: candidate.version.to_string(),
                status: candidate.status.as_label().to_string(),
                via: "requirement".into(),
            });
        }
        let changes: Vec<&CodeChange> = self
            .changes
            .values()
            .filter(|c| c.organization == organization && c.requirement_items.iter().any(|i| i == requirement_item_id))
            .collect();
        if changes.is_empty() {
            gaps.push(AcceptanceGap {
                stage: "change".into(),
                subject: requirement_item_id.to_string(),
                detail: format!("需求条目 {requirement_item_id} 没有关联的变更"),
            });
        }
        let mut has_merge = false;
        let mut has_passed_build = false;
        for change in &changes {
            hops.push(AcceptanceHop {
                stage: "change".into(),
                id: change.change_id.clone(),
                version: change.version.to_string(),
                status: change.status.as_label().to_string(),
                via: change.candidate_id.clone().unwrap_or_else(|| "requirement".into()),
            });
            let builds: Vec<&IsolatedBuild> =
                self.builds.values().filter(|b| b.change_id == change.change_id).collect();
            if builds.is_empty() {
                gaps.push(AcceptanceGap {
                    stage: "build".into(),
                    subject: change.change_id.clone(),
                    detail: format!("变更 {} 没有隔离构建", change.change_id),
                });
            }
            for build in &builds {
                hops.push(AcceptanceHop {
                    stage: "build".into(),
                    id: build.build_id.clone(),
                    version: build.change_version.to_string(),
                    status: build.status.as_label().to_string(),
                    via: "change".into(),
                });
                if let Err(msg) = self.build_is_current(designs, build) {
                    gaps.push(AcceptanceGap {
                        stage: "build".into(),
                        subject: build.build_id.clone(),
                        detail: format!("构建 {} 不是现行通过构建: {msg}", build.build_id),
                    });
                } else {
                    has_passed_build = true;
                }
                let missing: Vec<&str> = RunKind::ALL
                    .iter()
                    .filter(|kind| self.latest_run(&build.build_id, **kind).is_none())
                    .map(|kind| kind.name())
                    .collect();
                if !missing.is_empty() {
                    gaps.push(AcceptanceGap {
                        stage: "report".into(),
                        subject: build.build_id.clone(),
                        detail: format!("构建 {} 缺少报告: {}", build.build_id, missing.join("、")),
                    });
                }
                for run in self.runs.values().filter(|r| r.build_id == build.build_id) {
                    hops.push(AcceptanceHop {
                        stage: "report".into(),
                        id: run.report_id.clone(),
                        version: run.kind.as_label().to_string(),
                        status: run.outcome.as_label().to_string(),
                        via: "build".into(),
                    });
                }
            }
            let merges: Vec<&MergeRecord> =
                self.merges.values().filter(|m| m.change_id == change.change_id).collect();
            if merges.is_empty() {
                gaps.push(AcceptanceGap {
                    stage: "merge".into(),
                    subject: change.change_id.clone(),
                    detail: format!("变更 {} 尚未合入", change.change_id),
                });
            }
            for merge in merges {
                if merge.change_version == change.version {
                    has_merge = true;
                    hops.push(AcceptanceHop {
                        stage: "merge".into(),
                        id: merge.merge_id.clone(),
                        version: merge.change_version.to_string(),
                        status: "merged".into(),
                        via: "change".into(),
                    });
                } else {
                    hops.push(AcceptanceHop {
                        stage: "merge".into(),
                        id: merge.merge_id.clone(),
                        version: merge.change_version.to_string(),
                        status: "superseded".into(),
                        via: "change".into(),
                    });
                    gaps.push(AcceptanceGap {
                        stage: "merge".into(),
                        subject: merge.merge_id.clone(),
                        detail: format!(
                            "合入 {} 绑定变更版本 {}，当前变更版本 {}（旧版本合入不代表现行版本已验收，须重新构建并合入）",
                            merge.merge_id, merge.change_version, change.version
                        ),
                    });
                }
            }
        }
        let conclusion = if changes.is_empty() {
            "not-started"
        } else if has_merge {
            "accepted"
        } else if has_passed_build {
            "verified"
        } else {
            "blocked"
        };
        AcceptanceReport {
            root: requirement_item_id.to_string(),
            direction: "forward".into(),
            organization: organization.to_string(),
            space_id,
            hops,
            gaps,
            conclusion: conclusion.to_string(),
        }
    }

    /// 反向验收记录：变更 / 构建 / 用例 → 需求条目。
    pub fn acceptance_to_requirement(
        &self,
        organization: &str,
        stage: &str,
        object_id: &str,
    ) -> Result<AcceptanceReport, String> {
        let mut hops = Vec::new();
        let mut gaps = Vec::new();
        let (space_id, items): (String, Vec<String>) = match stage {
            "change" => {
                let change = self
                    .changes
                    .get(object_id)
                    .ok_or_else(|| format!("变更不存在或不属于组织 {organization}: {object_id}"))?;
                if change.organization != organization {
                    return Err(format!("变更 {object_id} 不属于组织 {organization}"));
                }
                hops.push(AcceptanceHop {
                    stage: "change".into(),
                    id: change.change_id.clone(),
                    version: change.version.to_string(),
                    status: change.status.as_label().to_string(),
                    via: String::new(),
                });
                (change.space_id.clone(), change.requirement_items.clone())
            }
            "build" => {
                let build = self
                    .builds
                    .get(object_id)
                    .ok_or_else(|| format!("构建不存在或不属于组织 {organization}: {object_id}"))?;
                if build.organization != organization {
                    return Err(format!("构建 {object_id} 不属于组织 {organization}"));
                }
                hops.push(AcceptanceHop {
                    stage: "build".into(),
                    id: build.build_id.clone(),
                    version: build.change_version.to_string(),
                    status: build.status.as_label().to_string(),
                    via: String::new(),
                });
                let change = self
                    .changes
                    .get(&build.change_id)
                    .ok_or_else(|| format!("构建 {object_id} 引用的变更 {} 不存在", build.change_id))?;
                hops.push(AcceptanceHop {
                    stage: "change".into(),
                    id: change.change_id.clone(),
                    version: change.version.to_string(),
                    status: change.status.as_label().to_string(),
                    via: "build".into(),
                });
                (change.space_id.clone(), change.requirement_items.clone())
            }
            "case" => {
                let case = self
                    .cases
                    .get(object_id)
                    .ok_or_else(|| format!("用例不存在或不属于组织 {organization}: {object_id}"))?;
                if case.organization != organization {
                    return Err(format!("用例 {object_id} 不属于组织 {organization}"));
                }
                hops.push(AcceptanceHop {
                    stage: "case".into(),
                    id: case.case_id.clone(),
                    version: case.rev.to_string(),
                    status: "recorded".into(),
                    via: String::new(),
                });
                (case.space_id.clone(), vec![case.requirement_item_id.clone()])
            }
            other => {
                return Err(format!("不支持的追溯起点阶段: {other}（须为 change/build/case）"));
            }
        };
        if items.is_empty() {
            gaps.push(AcceptanceGap {
                stage: "requirement".into(),
                subject: object_id.to_string(),
                detail: format!("{stage} {object_id} 没有关联的需求条目"),
            });
        }
        for item in &items {
            hops.push(AcceptanceHop {
                stage: "requirement".into(),
                id: item.clone(),
                version: String::new(),
                status: "recorded".into(),
                via: stage.to_string(),
            });
        }
        Ok(AcceptanceReport {
            root: object_id.to_string(),
            direction: "reverse".into(),
            organization: organization.to_string(),
            space_id,
            hops,
            gaps,
            conclusion: if items.is_empty() { "gap".into() } else { "traced".into() },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::design::{
        CandidateStatus, DesignCandidate, DesignStore, DependentKind, InterfaceDirection,
        InterfaceRecord, InterfaceRef, InterfaceStatus, Tradeoff, ViewElement, ViewKind,
    };
    use crate::requirements::{build_requirement_set, ItemPlan, RequirementStore};
    use crate::roles::Stage;
    use crate::workflow::{WorkItem, WorkItemStatus, WorkflowStore};

    const ORG: &str = "alpha";
    const SPACE: &str = "proj-a";

    /// 需求集 set-a：rev 1 两条（各带验收条目），rev 2 三条（0001 的验收条目被修改、
    /// 0002 未变、0003 新增）；set-b 在同组织另一个空间（条目 set-b-0001）。
    fn requirements() -> RequirementStore {
        let mut store = RequirementStore::default();
        store
            .import(
                build_requirement_set(
                    ORG,
                    SPACE,
                    "set-a",
                    1,
                    "src-1",
                    "p1#1",
                    "网关须离线推理\n网关须断网冷启",
                    &[
                        ItemPlan {
                            acceptance: vec!["冷启成功率不低于 95%".into()],
                            owner: "erin".into(),
                            iteration: "iter-1".into(),
                            capacity: 2,
                        },
                        ItemPlan {
                            acceptance: vec!["断网可用".into()],
                            owner: "erin".into(),
                            iteration: "iter-1".into(),
                            capacity: 2,
                        },
                    ],
                    "alice",
                    1_000,
                )
                .unwrap(),
            )
            .unwrap();
        store
    }

    /// 只含 rev 1 的需求集（用例登记后再导入 rev 2，用于验证「需求条目修订后需复核」）。
    fn requirements_rev1() -> RequirementStore {
        requirements()
    }

    fn import_rev2(store: &mut RequirementStore) {
        store
            .import(
                build_requirement_set(
                    ORG,
                    SPACE,
                    "set-a",
                    2,
                    "src-1",
                    "p1#2",
                    "网关须离线推理\n网关须断网冷启\n网关须记录审计",
                    &[
                        ItemPlan {
                            acceptance: vec!["冷启成功率不低于 99%".into()],
                            owner: "erin".into(),
                            iteration: "iter-1".into(),
                            capacity: 2,
                        },
                        ItemPlan {
                            acceptance: vec!["断网可用".into()],
                            owner: "erin".into(),
                            iteration: "iter-1".into(),
                            capacity: 2,
                        },
                        ItemPlan {
                            acceptance: vec!["审计留存 180 天".into()],
                            owner: "dave".into(),
                            iteration: "iter-2".into(),
                            capacity: 1,
                        },
                    ],
                    "alice",
                    1_100,
                )
                .unwrap(),
            )
            .unwrap();
    }

    fn workflows() -> WorkflowStore {
        let mut store = WorkflowStore::default();
        for (id, space) in [("wf-1", SPACE), ("wf-b", "proj-b")] {
            store.items.insert(
                id.into(),
                WorkItem {
                    id: id.into(),
                    space_id: space.into(),
                    title: "工单".into(),
                    description: "描述".into(),
                    workspace: format!("/tmp/{id}"),
                    line: "main".into(),
                    current_stage: Stage::DevBuild,
                    status: WorkItemStatus::Pending,
                    author: "alice".into(),
                    last_exit: None,
                    created_at_ms: 900,
                    completed_at_ms: None,
                    artifacts: BTreeMap::new(),
                    history: Vec::new(),
                },
            );
        }
        store
    }

    fn candidate(id: &str, items: &[&str]) -> DesignCandidate {
        DesignCandidate {
            candidate_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            requirement_items: items.iter().map(|s| s.to_string()).collect(),
            summary: format!("方案 {id}"),
            tradeoffs: vec![Tradeoff {
                option: "本地推理".into(),
                cost: "算力翻倍".into(),
                rationale: "断网可用".into(),
            }],
            status: CandidateStatus::Draft,
            author: "alice".into(),
            requires_external_receipt: false,
            version: 1,
            at_ms: 2_000,
            history: Vec::new(),
            decision: None,
        }
    }

    fn element(id: &str) -> ViewElement {
        ViewElement {
            element_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            view: ViewKind::Application,
            element_type: "block".into(),
            anchor: format!("{id}#a1"),
            version: 1,
            registered_by: "alice".into(),
            at_ms: 2_100,
            history: Vec::new(),
            review_marks: Vec::new(),
        }
    }

    fn interface(version: &str, digest: &str) -> InterfaceRecord {
        InterfaceRecord {
            interface_id: "ifc-a".into(),
            version: version.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            candidate_id: "cand-a".into(),
            direction: InterfaceDirection::Inbound,
            protocol: "grpc".into(),
            endpoint_element_id: "el-app".into(),
            contract_digest: digest.into(),
            status: InterfaceStatus::Draft,
            registered_by: "alice".into(),
            at_ms: 2_200,
            revisions: Vec::new(),
            requires_external_receipt: false,
        }
    }

    fn ifref(version: &str) -> InterfaceRef {
        InterfaceRef { candidate_id: "cand-a".into(), interface_id: "ifc-a".into(), version: version.into() }
    }

    /// 候选 cand-a + 元素 el-app + 受控接口 ifc-a@v1（另有草稿 v2 待受控）。
    fn designs() -> DesignStore {
        let reqs = requirements();
        let mut store = DesignStore::default();
        store.register_candidate(&reqs, candidate("cand-a", &["set-a-0001"])).unwrap();
        store.register_element(element("el-app")).unwrap();
        store.register_interface(interface("v1", "d-a1")).unwrap();
        store.register_interface(interface("v2", "d-a2")).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-a", "v1", "carol", 2_300).unwrap();
        store
    }

    fn context_record(id: &str, work: WorkRef, commit: &str, digest: &str, by: &str, at: u64) -> BuildContext {
        BuildContext {
            context_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            work,
            source_commit: commit.into(),
            commit_digest: digest.into(),
            version: 1,
            status: LifecycleStatus::Active,
            dispatches: vec![ContextDispatch { by: by.into(), source: ContextSource::Ide, at_ms: at }],
            history: Vec::new(),
            events: Vec::new(),
            created_by: by.into(),
            at_ms: at,
        }
    }

    fn change_record(
        id: &str,
        context_id: &str,
        context_version: u64,
        items: &[&str],
        candidate: Option<&str>,
        proposed: &str,
        by: &str,
        at: u64,
    ) -> CodeChange {
        CodeChange {
            change_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            context_id: context_id.into(),
            context_version,
            requirement_items: items.iter().map(|s| s.to_string()).collect(),
            candidate_id: candidate.map(str::to_string),
            baseline_commit: "base-1".into(),
            proposed_commit: proposed.into(),
            commit_digest: format!("cd-{proposed}"),
            patch_digest: format!("pd-{proposed}"),
            patch: format!("patch of {proposed}"),
            version: 1,
            status: LifecycleStatus::Active,
            history: Vec::new(),
            events: Vec::new(),
            author: by.into(),
            at_ms: at,
        }
    }

    fn project(id: &str, owner: &str, at: u64) -> ProjectRecord {
        ProjectRecord {
            project_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            owner: owner.into(),
            name: format!("项目 {id}"),
            binding: "git://example/repo".into(),
            at_ms: at,
        }
    }

    fn build_input(
        build_id: &str,
        project_id: &str,
        change_id: &str,
        diff_id: &str,
        confirmation_id: &str,
        context_version: u64,
        by: &str,
        at: u64,
    ) -> IsolatedBuildInput {
        IsolatedBuildInput {
            organization: ORG.into(),
            build_id: build_id.into(),
            project_id: project_id.into(),
            change_id: change_id.into(),
            diff_id: diff_id.into(),
            confirmation_id: confirmation_id.into(),
            context_version,
            isolation_id: format!("iso-{build_id}"),
            isolation_digest: format!("env-{build_id}"),
            commit_id: "p1".into(),
            artifact_digest: format!("art-{build_id}"),
            interfaces: vec![ifref("v1")],
            by: by.into(),
            at_ms: at,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_input(
        run_id: &str,
        build_id: &str,
        kind: RunKind,
        outcome: RunOutcome,
        report_id: &str,
        cases: &[(&str, bool, &str)],
        metrics: &[(&str, u64, &str)],
        by: &str,
        at: u64,
    ) -> RunInput {
        RunInput {
            run_id: run_id.into(),
            organization: ORG.into(),
            build_id: build_id.into(),
            kind,
            outcome,
            report_id: report_id.into(),
            report_digest: format!("rd-{report_id}"),
            report_summary: format!("报告 {report_id}"),
            case_results: cases
                .iter()
                .map(|(case_id, passed, reason)| CaseResult {
                    case_id: (*case_id).to_string(),
                    passed: *passed,
                    reason: (*reason).to_string(),
                })
                .collect(),
            metrics: metrics
                .iter()
                .map(|(name, value, unit)| PerfMetric {
                    name: (*name).to_string(),
                    value: *value,
                    unit: (*unit).to_string(),
                })
                .collect(),
            by: by.into(),
            at_ms: at,
        }
    }

    fn case_input(case_id: &str, item_id: &str, acceptance: Option<&str>, by: &str, at: u64) -> CaseInput {
        CaseInput {
            case_id: case_id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            project_id: Some("proj-1".into()),
            candidate_id: Some("cand-a".into()),
            requirement_item_id: item_id.into(),
            acceptance: acceptance.map(str::to_string),
            expected: "预期结果".into(),
            steps: "步骤摘要".into(),
            interfaces: vec![ifref("v1")],
            by: by.into(),
            at_ms: at,
        }
    }

    /// 上下文 ctx-a(v1) + 变更 chg-a(v1) + 差异 diff-a（现行）；未确认。
    fn open_chain() -> BuildStore {
        let reqs = requirements();
        let wfs = workflows();
        let designs = designs();
        let mut store = BuildStore::default();
        store
            .register_context(
                &reqs,
                &wfs,
                context_record("ctx-a", WorkRef::WorkItem { id: "wf-1".into() }, "c1", "d1", "alice", 1_000),
            )
            .unwrap();
        store
            .register_change(
                &reqs,
                &designs,
                change_record("chg-a", "ctx-a", 1, &["set-a-0001"], Some("cand-a"), "p1", "alice", 2_000),
            )
            .unwrap();
        store
            .register_diff(ORG, "diff-a", "chg-a", 1, vec!["src/a.rs".into()], "差异摘要", "alice", 2_100)
            .unwrap();
        store
    }

    /// open_chain + 人工确认 cfm-a（bob ≠ 作者 alice）。
    fn chain() -> BuildStore {
        let mut store = open_chain();
        store.confirm_diff(ORG, "cfm-a", "chg-a", "diff-a", 1, true, "人工确认", "bob", 3_000).unwrap();
        store
    }

    /// 已执行且四类报告齐备（全部通过）的构建。
    fn executed_build(store: &mut BuildStore, designs: &mut DesignStore, build_id: &str, at: u64) {
        store.register_project(project("proj-1", "alice", at)).unwrap();
        store.create_build(designs, build_input(build_id, "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", at)).unwrap();
        store.execute_build(ORG, build_id, "alice", at + 1).unwrap();
        for (idx, kind) in [
            RunKind::RuleCheck,
            RunKind::UnitTest,
            RunKind::IntegrationTest,
            RunKind::PerformanceTest,
        ]
        .into_iter()
        .enumerate()
        {
            let metrics: &[(&str, u64, &str)] =
                if kind == RunKind::PerformanceTest { &[("latency_p95", 100, "ms")] } else { &[] };
            store
                .record_run(run_input(
                    &format!("{build_id}-run-{idx}"),
                    build_id,
                    kind,
                    RunOutcome::Passed,
                    &format!("{build_id}-rep-{idx}"),
                    &[],
                    metrics,
                    "alice",
                    at + 10 + idx as u64,
                ))
                .unwrap();
        }
    }

    /// 1.13/4.01/8.03：上下文版本是所有基于上下文操作的闸门——IDE 与 CLI 共享同一
    /// 上下文存储，落后版本的操作显式拒绝并点名上下文 ID、携带版本与当前版本。
    #[test]
    fn context_version_must_be_current_for_every_context_based_operation() {
        let reqs = requirements();
        let wfs = workflows();
        let designs = designs();
        let mut store = BuildStore::default();
        store
            .register_context(
                &reqs,
                &wfs,
                context_record("ctx-a", WorkRef::WorkItem { id: "wf-1".into() }, "c1", "d1", "alice", 1_000),
            )
            .unwrap();

        // 关联工单/需求条目登记时校验存在（同空间）
        let err = store
            .register_context(
                &reqs,
                &wfs,
                context_record("ctx-x", WorkRef::WorkItem { id: "wf-9".into() }, "c1", "d1", "alice", 1_000),
            )
            .unwrap_err();
        assert!(err.contains("wf-9"), "{err}");
        let err = store
            .register_context(
                &reqs,
                &wfs,
                context_record("ctx-y", WorkRef::WorkItem { id: "wf-b".into() }, "c1", "d1", "alice", 1_000),
            )
            .unwrap_err();
        assert!(err.contains("wf-b"), "{err}");
        let err = store
            .register_context(
                &reqs,
                &wfs,
                context_record(
                    "ctx-z",
                    WorkRef::RequirementItem { item_id: "set-b-0001".into() },
                    "c1",
                    "d1",
                    "alice",
                    1_000,
                ),
            )
            .unwrap_err();
        assert!(err.contains("set-b-0001"), "{err}");
        assert_eq!(store.contexts.len(), 1, "被拒上下文不得落状态");

        // IDE 与 CLI 是同一存储的两个来源面；派发不改上下文版本
        let ctx = store.dispatch_context(ORG, "ctx-a", ContextSource::Cli, "bob", 1_100).unwrap();
        assert_eq!(ctx.dispatches.len(), 2);
        assert_eq!((ctx.dispatches[1].source.as_label(), ctx.dispatches[1].by.as_str()), ("cli", "bob"));
        assert_eq!(ctx.version, 1, "派发不改变上下文版本");

        // 源提交变化 = 实质变化：版本 +1，旧版本留存
        let ctx = store.advance_context(ORG, "ctx-a", 1, "c2", "d2", "bob", 1_200).unwrap();
        assert_eq!((ctx.version, ctx.source_commit.as_str(), ctx.history.len()), (2, "c2", 1));
        assert_eq!(ctx.history[0].source_commit, "c1");
        let err = store.advance_context(ORG, "ctx-a", 1, "c3", "d3", "bob", 1_300).unwrap_err();
        assert!(err.contains("ctx-a") && err.contains("携带版本 1") && err.contains("当前版本 2"), "{err}");
        assert!(store.advance_context(ORG, "ctx-a", 2, "c2", "d2", "bob", 1_300).is_err(), "无实质变化拒绝");

        // 落后版本的差异生成显式拒绝（两处改动并发时不得静默覆盖）
        store
            .register_change(
                &reqs,
                &designs,
                change_record("chg-a", "ctx-a", 2, &["set-a-0001"], Some("cand-a"), "p1", "alice", 2_000),
            )
            .unwrap();
        let err = store
            .register_diff(ORG, "diff-a", "chg-a", 1, vec!["src/a.rs".into()], "差异摘要", "alice", 2_100)
            .unwrap_err();
        assert!(err.contains("ctx-a") && err.contains("携带版本 1") && err.contains("当前版本 2"), "{err}");
        assert!(store.diffs.is_empty(), "被拒差异不得落状态");
    }

    /// 4.01/1.13：确认只对这一份差异有效；作者不得自确认；拒绝须带原因；差异被取代、
    /// 上下文版本变化或变更修订后旧确认一律失效。
    #[test]
    fn confirmation_binds_one_diff_and_dies_with_diff_context_or_change() {
        let mut store = open_chain();

        // 作者自确认拒绝（沿 08.1 评审独立性口径）
        let err = store.confirm_diff(ORG, "cfm-self", "chg-a", "diff-a", 1, true, "自审", "alice", 3_000).unwrap_err();
        assert!(err.contains("alice") && err.contains("作者"), "{err}");
        // 拒绝须带原因
        assert!(store.confirm_diff(ORG, "cfm-r", "chg-a", "diff-a", 1, false, "", "bob", 3_100).is_err());
        let rejected = store.confirm_diff(ORG, "cfm-r", "chg-a", "diff-a", 1, false, "缺少回滚路径", "bob", 3_100).unwrap();
        assert_eq!(rejected.decision, ConfirmationDecision::Rejected);
        // 同一差异只确认一次
        let err = store.confirm_diff(ORG, "cfm-b", "chg-a", "diff-a", 1, true, "再确认", "carol", 3_150).unwrap_err();
        assert!(err.contains("cfm-r"), "{err}");

        // 接受确认绑定差异摘要与上下文版本
        let mut store = open_chain();
        let accepted = store.confirm_diff(ORG, "cfm-a", "chg-a", "diff-a", 1, true, "人工确认", "bob", 3_200).unwrap();
        assert_eq!(accepted.status, ConfirmationStatus::Valid);
        assert_eq!(accepted.diff_digest, store.diffs["diff-a"].digest);
        assert_eq!(accepted.context_version, 1);

        // 差异变化（被新差异取代）→ 旧确认失效
        store
            .register_diff(ORG, "diff-b", "chg-a", 1, vec!["src/a.rs".into(), "src/b.rs".into()], "补充差异", "alice", 3_300)
            .unwrap();
        assert_eq!(store.diffs["diff-a"].status, DiffStatus::Superseded);
        assert_eq!(store.confirmations["cfm-a"].status, ConfirmationStatus::Invalidated);
        assert!(!store.confirmations["cfm-a"].invalidations.is_empty());

        // 上下文版本变化 → 旧差异与旧确认失效
        let mut store = chain();
        store.advance_context(ORG, "ctx-a", 1, "c2", "d2", "bob", 3_400).unwrap();
        assert_eq!(store.diffs["diff-a"].status, DiffStatus::Stale);
        assert_eq!(store.confirmations["cfm-a"].status, ConfirmationStatus::Invalidated);

        // 变更修订 → 旧差异与旧确认失效
        let mut store = chain();
        store.revise_change(ORG, "chg-a", 1, "p2", "cd-p2", "pd-p2", "patch of p2", "alice", 3_500).unwrap();
        assert_eq!(store.diffs["diff-a"].status, DiffStatus::Stale);
        assert_eq!(store.confirmations["cfm-a"].status, ConfirmationStatus::Invalidated);
    }

    /// 1.15：隔离构建只从已确认差异创建，并登记为 08.1 设计依赖；接口版本变更沿用
    /// 08.1 失效传播使构建与用例失效（不另起一套）。
    #[test]
    fn isolated_build_needs_confirmed_diff_and_follows_design_invalidation() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain();
        store.register_project(project("proj-1", "alice", 2_500)).unwrap();

        // 无有效确认不得建构建
        let err = store
            .create_build(&mut designs, build_input("bld-x", "proj-1", "chg-a", "diff-a", "cfm-none", 1, "alice", 4_000))
            .unwrap_err();
        assert!(err.contains("cfm-none") && err.contains("确认"), "{err}");
        // 落后上下文版本不得建构建
        let err = store
            .create_build(&mut designs, build_input("bld-y", "proj-1", "chg-a", "diff-a", "cfm-a", 9, "alice", 4_000))
            .unwrap_err();
        assert!(err.contains("ctx-a") && err.contains("携带版本 9"), "{err}");
        assert!(store.builds.is_empty(), "被拒构建不得落状态");

        let build = store
            .create_build(&mut designs, build_input("bld-1", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_100))
            .unwrap();
        assert_eq!(build.status, BuildStatus::Created);
        assert_eq!((build.change_version, build.context_version), (1, 1));
        // 登记为 08.1 设计依赖
        let dependent = designs.dependent(DependentKind::Build, "bld-1").expect("构建须登记为设计依赖");
        assert_eq!(dependent.interfaces, vec![ifref("v1")]);
        // 同一构建 ID 不得重复
        assert!(store
            .create_build(&mut designs, build_input("bld-1", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_200))
            .is_err());

        // 用例同样登记为 08.1 依赖
        store
            .register_case(&mut designs, &reqs, case_input("case-1", "set-a-0001", Some("冷启成功率不低于 95%"), "alice", 4_300))
            .unwrap();
        assert!(designs.dependent(DependentKind::Case, "case-1").is_some());

        // 08.1 接口版本变更：构建与用例依赖一并失效（沿用 design.rs 失效传播）
        let outcome = designs.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 5_000).unwrap();
        assert_eq!(outcome.invalidated_dependents, vec!["bld-1".to_string(), "case-1".to_string()]);
        store.execute_build(ORG, "bld-1", "alice", 5_100).unwrap();
        let err = store.pass_build(&designs, ORG, "bld-1", "alice", 5_200).unwrap_err();
        assert!(err.contains("bld-1") && err.contains("失效"), "{err}");
    }

    /// 1.16/6.10：构建通过须四类报告齐备；缺任一类 `missing-report` 并点名缺哪类；
    /// 未通过 run 不得放行；报告不可覆盖。
    #[test]
    fn build_passes_only_when_all_four_report_kinds_are_present() {
        let mut design_store = designs();
        let mut store = chain();
        store.register_project(project("proj-1", "alice", 2_500)).unwrap();
        store
            .create_build(&mut design_store, build_input("bld-1", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_000))
            .unwrap();

        // 未执行不得通过（状态显式，不得静默通过）
        assert!(store.pass_build(&design_store, ORG, "bld-1", "alice", 4_100).is_err());
        store.execute_build(ORG, "bld-1", "alice", 4_200).unwrap();

        for (idx, kind) in [RunKind::RuleCheck, RunKind::UnitTest, RunKind::IntegrationTest].into_iter().enumerate() {
            store
                .record_run(run_input(
                    &format!("run-{idx}"),
                    "bld-1",
                    kind,
                    RunOutcome::Passed,
                    &format!("rep-{idx}"),
                    &[],
                    &[],
                    "alice",
                    4_300 + idx as u64,
                ))
                .unwrap();
        }
        let err = store.pass_build(&design_store, ORG, "bld-1", "alice", 4_400).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_BUILD_MISSING_REPORT), "{err}");
        assert!(err.contains("性能测试") && err.contains("bld-1"), "{err}");

        // 性能类须带指标；非性能类不得带指标
        assert!(store
            .record_run(run_input("run-bad", "bld-1", RunKind::PerformanceTest, RunOutcome::Passed, "rep-bad", &[], &[], "alice", 4_450))
            .is_err());

        store
            .record_run(run_input(
                "run-3",
                "bld-1",
                RunKind::PerformanceTest,
                RunOutcome::Passed,
                "rep-3",
                &[],
                &[("latency_p95", 120, "ms")],
                "alice",
                4_500,
            ))
            .unwrap();
        let gate = store.pass_build(&design_store, ORG, "bld-1", "alice", 4_600).unwrap();
        assert_eq!(gate.label, AUDIT_LABEL_BUILD_COVERED);
        assert_eq!(gate.build.status, BuildStatus::Passed);
        assert_eq!(gate.reports.len(), 4);
        assert!(gate.regressions.is_empty());

        // 报告不可覆盖：报告 ID 已存在拒绝
        let err = store
            .record_run(run_input("run-4", "bld-1", RunKind::UnitTest, RunOutcome::Passed, "rep-1", &[], &[], "alice", 4_700))
            .unwrap_err();
        assert!(err.contains("rep-1"), "{err}");

        // 未通过 run 不得放行构建
        let mut designs2 = designs();
        let mut store2 = chain();
        store2.register_project(project("proj-1", "alice", 2_500)).unwrap();
        store2
            .create_build(&mut designs2, build_input("bld-2", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_000))
            .unwrap();
        store2.execute_build(ORG, "bld-2", "alice", 4_100).unwrap();
        for (idx, kind) in [RunKind::RuleCheck, RunKind::UnitTest, RunKind::IntegrationTest, RunKind::PerformanceTest]
            .into_iter()
            .enumerate()
        {
            let outcome = if kind == RunKind::UnitTest { RunOutcome::Failed } else { RunOutcome::Passed };
            let metrics: &[(&str, u64, &str)] =
                if kind == RunKind::PerformanceTest { &[("latency_p95", 100, "ms")] } else { &[] };
            store2
                .record_run(run_input(
                    &format!("b2-run-{idx}"),
                    "bld-2",
                    kind,
                    outcome,
                    &format!("b2-rep-{idx}"),
                    &[],
                    metrics,
                    "alice",
                    4_200 + idx as u64,
                ))
                .unwrap();
        }
        let err = store2.pass_build(&designs2, ORG, "bld-2", "alice", 4_300).unwrap_err();
        assert!(err.contains("单元测试") && err.contains("未通过"), "{err}");
        assert_eq!(store2.builds["bld-2"].status, BuildStatus::Executed, "被拒通过不得改状态");
    }

    /// 1.16：性能退化拒绝发布——与同一项目先前通过的性能报告（基线）比较，回归超过
    /// 阈值显式拒绝并点名指标、回归幅度与基线；阈值内放行。
    #[test]
    fn performance_regression_against_baseline_blocks_the_gate() {
        let mut design_store = designs();
        let mut store = chain();
        executed_build(&mut store, &mut design_store, "bld-1", 4_000);
        let gate = store.pass_build(&design_store, ORG, "bld-1", "alice", 4_100).unwrap();
        assert_eq!(gate.label, AUDIT_LABEL_BUILD_COVERED);

        // 基线须指向同一项目先前通过的性能 run；阈值登记时给出（1000 bps = 10%）
        let baseline = store
            .register_baseline(
                &design_store,
                ORG,
                "base-lat",
                "proj-1",
                "bld-1-run-3",
                "latency_p95",
                RegressionDirection::LowerIsBetter,
                1_000,
                "alice",
                4_200,
            )
            .unwrap();
        assert_eq!((baseline.baseline_value, baseline.unit.as_str()), (100, "ms"));
        // 非性能 run、未知指标、他项目 run 一律拒绝
        assert!(store
            .register_baseline(&design_store, ORG, "base-x", "proj-1", "bld-1-run-1", "latency_p95", RegressionDirection::LowerIsBetter, 1_000, "alice", 4_210)
            .is_err());
        assert!(store
            .register_baseline(&design_store, ORG, "base-y", "proj-1", "bld-1-run-3", "unknown", RegressionDirection::LowerIsBetter, 1_000, "alice", 4_220)
            .is_err());
        // 同一（项目, 指标）只登记一次
        assert!(store
            .register_baseline(&design_store, ORG, "base-z", "proj-1", "bld-1-run-3", "latency_p95", RegressionDirection::LowerIsBetter, 1_000, "alice", 4_230)
            .is_err());

        // 第二次构建：延迟 100 → 140（+40%，超过 10% 阈值）→ 拒绝并点名指标/回归/基线
        store
            .create_build(&mut design_store, build_input("bld-2", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 5_000))
            .unwrap();
        store.execute_build(ORG, "bld-2", "alice", 5_100).unwrap();
        for (idx, kind) in [RunKind::RuleCheck, RunKind::UnitTest, RunKind::IntegrationTest].into_iter().enumerate() {
            store
                .record_run(run_input(
                    &format!("b2-run-{idx}"),
                    "bld-2",
                    kind,
                    RunOutcome::Passed,
                    &format!("b2-rep-{idx}"),
                    &[],
                    &[],
                    "alice",
                    5_200 + idx as u64,
                ))
                .unwrap();
        }
        store
            .record_run(run_input(
                "b2-run-3",
                "bld-2",
                RunKind::PerformanceTest,
                RunOutcome::Passed,
                "b2-rep-3",
                &[],
                &[("latency_p95", 140, "ms")],
                "alice",
                5_300,
            ))
            .unwrap();
        let err = store.pass_build(&design_store, ORG, "bld-2", "alice", 5_400).unwrap_err();
        assert!(err.contains("latency_p95") && err.contains("140") && err.contains("100"), "{err}");
        assert!(err.contains("base-lat") && err.contains("bld-1-run-3"), "{err}");
        assert_eq!(store.builds["bld-2"].status, BuildStatus::Executed, "退化被拒不得改状态");

        // 阈值内（100 → 105，+5%）→ 通过
        let mut designs3 = designs();
        let mut store3 = chain();
        executed_build(&mut store3, &mut designs3, "bld-1", 4_000);
        store3.pass_build(&designs3, ORG, "bld-1", "alice", 4_100).unwrap();
        store3
            .register_baseline(&designs3, ORG, "base-lat", "proj-1", "bld-1-run-3", "latency_p95", RegressionDirection::LowerIsBetter, 1_000, "alice", 4_200)
            .unwrap();
        store3
            .create_build(&mut designs3, build_input("bld-2", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 5_000))
            .unwrap();
        store3.execute_build(ORG, "bld-2", "alice", 5_100).unwrap();
        for (idx, kind) in [RunKind::RuleCheck, RunKind::UnitTest, RunKind::IntegrationTest].into_iter().enumerate() {
            store3
                .record_run(run_input(
                    &format!("b2-run-{idx}"),
                    "bld-2",
                    kind,
                    RunOutcome::Passed,
                    &format!("b2-rep-{idx}"),
                    &[],
                    &[],
                    "alice",
                    5_200 + idx as u64,
                ))
                .unwrap();
        }
        store3
            .record_run(run_input(
                "b2-run-3",
                "bld-2",
                RunKind::PerformanceTest,
                RunOutcome::Passed,
                "b2-rep-3",
                &[],
                &[("latency_p95", 105, "ms")],
                "alice",
                5_300,
            ))
            .unwrap();
        let gate = store3.pass_build(&designs3, ORG, "bld-2", "alice", 5_400).unwrap();
        assert_eq!(gate.build.status, BuildStatus::Passed);
        assert!(gate.unbaselined.is_empty());
    }

    /// I-1 末段：08.1 依赖记录的接口声明必须与 `IsolatedBuild.interfaces` 一致——被改写或
    /// 冒充的依赖记录不得支撑构建现行性（`build_binding_current` / `build_is_current` 拒绝）。
    #[test]
    fn build_binding_rejects_dependency_record_that_does_not_match_build_interfaces() {
        let mut designs = designs_two_interfaces();
        let mut store = chain();
        store.register_project(project("proj-1", "alice", 4_000)).unwrap();
        store
            .create_build(
                &mut designs,
                build_input_on("ifc-a", "v1", "bld-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_000),
            )
            .unwrap();
        store.execute_build(ORG, "bld-1", "alice", 4_001).unwrap();
        for (idx, kind) in [RunKind::RuleCheck, RunKind::UnitTest, RunKind::IntegrationTest, RunKind::PerformanceTest]
            .into_iter()
            .enumerate()
        {
            let metrics: &[(&str, u64, &str)] =
                if kind == RunKind::PerformanceTest { &[("latency_p95", 100, "ms")] } else { &[] };
            store
                .record_run(run_input(
                    &format!("bld-1-run-{idx}"),
                    "bld-1",
                    kind,
                    RunOutcome::Passed,
                    &format!("bld-1-rep-{idx}"),
                    &[],
                    metrics,
                    "alice",
                    4_010 + idx as u64,
                ))
                .unwrap();
        }
        let gate = store.pass_build(&designs, ORG, "bld-1", "alice", 4_100).unwrap();
        assert_eq!(gate.label, AUDIT_LABEL_BUILD_COVERED);
        assert!(store.build_is_current(&designs, &store.builds["bld-1"]).is_ok());

        // 依赖记录被改写为另一现行受控接口（ifc-b@v1）：与构建自身声明分叉 → 拒绝
        designs.builds.get_mut("bld-1").unwrap().interfaces = vec![ifref_named("ifc-b", "v1")];
        let err = store.build_binding_current(&designs, &store.builds["bld-1"]).unwrap_err();
        assert!(
            err.starts_with(AUDIT_LABEL_DESIGN_INVALIDATED) && err.contains("bld-1") && err.contains("不一致"),
            "{err}"
        );
        assert!(store.build_is_current(&designs, &store.builds["bld-1"]).is_err());

        // 依赖记录多声明一条接口：同样拒绝
        designs.builds.get_mut("bld-1").unwrap().interfaces =
            vec![ifref_named("ifc-a", "v1"), ifref_named("ifc-b", "v1")];
        assert!(store.build_is_current(&designs, &store.builds["bld-1"]).is_err());

        // 恢复一致后重新现行
        designs.builds.get_mut("bld-1").unwrap().interfaces = vec![ifref_named("ifc-a", "v1")];
        assert!(store.build_is_current(&designs, &store.builds["bld-1"]).is_ok());
    }

    /// 2.06/4.04：变更修订使旧构建、旧 run 与旧报告失效（重建后旧报告失效）；旧报告
    /// 重投被拒；重建通过归档 `rebuilt`。
    #[test]
    fn change_revision_invalidates_prior_builds_runs_and_reports() {
        let mut designs = designs();
        let mut store = chain();
        executed_build(&mut store, &mut designs, "bld-1", 4_000);
        let gate = store.pass_build(&designs, ORG, "bld-1", "alice", 4_100).unwrap();
        assert_eq!(gate.label, AUDIT_LABEL_BUILD_COVERED);
        assert!(gate.build.rebuilt_from.is_none());

        // 修订 = 新提议提交（新版本 +1，旧版本留存）
        let revised = store
            .revise_change(ORG, "chg-a", 1, "p2", "cd-p2", "pd-p2", "patch of p2", "alice", 6_000)
            .unwrap();
        assert_eq!((revised.version, revised.proposed_commit.as_str(), revised.history.len()), (2, "p2", 1));
        assert_eq!(revised.history[0].proposed_commit, "p1");

        // 旧构建失效，旧 run 与旧报告标记失效
        assert_eq!(store.builds["bld-1"].status, BuildStatus::Invalidated);
        assert!(store.runs["bld-1-run-0"].stale.is_some());
        assert!(store.reports["bld-1-rep-0"].stale.is_some());
        // 旧差异与旧确认失效
        assert_eq!(store.diffs["diff-a"].status, DiffStatus::Stale);
        assert_eq!(store.confirmations["cfm-a"].status, ConfirmationStatus::Invalidated);

        // 旧报告重投被拒（missing-report）；旧构建不得再通过
        let err = store
            .record_run(run_input("run-x", "bld-1", RunKind::UnitTest, RunOutcome::Passed, "rep-x", &[], &[], "alice", 6_100))
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_BUILD_MISSING_REPORT) && err.contains("bld-1"), "{err}");
        let err = store.pass_build(&designs, ORG, "bld-1", "alice", 6_200).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_BUILD_MISSING_REPORT), "{err}");

        // 修订必须重新构建：新差异 → 新确认 → 新构建
        let err = store
            .create_build(&mut designs, build_input("bld-2", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 6_300))
            .unwrap_err();
        assert!(err.contains("diff-a"), "{err}");
        store
            .register_diff(ORG, "diff-b", "chg-a", 1, vec!["src/a.rs".into()], "修订差异", "alice", 6_400)
            .unwrap();
        store.confirm_diff(ORG, "cfm-b", "chg-a", "diff-b", 1, true, "重新确认", "bob", 6_500).unwrap();
        let rebuilt = store
            .create_build(&mut designs, build_input("bld-2", "proj-1", "chg-a", "diff-b", "cfm-b", 1, "alice", 6_600))
            .unwrap();
        assert_eq!(rebuilt.change_version, 2);
        assert_eq!(rebuilt.rebuilt_from.as_deref(), Some("bld-1"));
        store.execute_build(ORG, "bld-2", "alice", 6_700).unwrap();
        for (idx, kind) in [RunKind::RuleCheck, RunKind::UnitTest, RunKind::IntegrationTest, RunKind::PerformanceTest]
            .into_iter()
            .enumerate()
        {
            let metrics: &[(&str, u64, &str)] =
                if kind == RunKind::PerformanceTest { &[("latency_p95", 100, "ms")] } else { &[] };
            store
                .record_run(run_input(
                    &format!("bld-2-run-{idx}"),
                    "bld-2",
                    kind,
                    RunOutcome::Passed,
                    &format!("bld-2-rep-{idx}"),
                    &[],
                    metrics,
                    "alice",
                    6_800 + idx as u64,
                ))
                .unwrap();
        }
        let gate = store.pass_build(&designs, ORG, "bld-2", "alice", 6_900).unwrap();
        assert_eq!(gate.label, AUDIT_LABEL_BUILD_REBUILT, "重建后通过归档 rebuilt");
        assert_eq!(gate.build.status, BuildStatus::Passed);
    }

    /// 4.04：失败定位到变更与用例；修复后原用例转绿且无新增失败 → `rebuilt` 校验通过；
    /// 仍有失败或新增失败 → 继续拒绝并列明。
    #[test]
    fn fix_verification_requires_prior_failures_green_and_no_new_failures() {
        let reqs = requirements();
        let mut designs = designs();
        let mut store = chain();
        store.register_project(project("proj-1", "alice", 2_500)).unwrap();
        for case_id in ["case-1", "case-2"] {
            store
                .register_case(&mut designs, &reqs, case_input(case_id, "set-a-0001", None, "alice", 3_000))
                .unwrap();
        }
        store
            .create_build(&mut designs, build_input("bld-1", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_000))
            .unwrap();
        store.execute_build(ORG, "bld-1", "alice", 4_100).unwrap();
        store
            .record_run(run_input(
                "run-u",
                "bld-1",
                RunKind::UnitTest,
                RunOutcome::Failed,
                "rep-u",
                &[("case-1", true, ""), ("case-2", false, "断言失败 a.rs:42")],
                &[],
                "alice",
                4_200,
            ))
            .unwrap();

        // 失败逐条定位到变更（变更 ID/变更修订）与用例 ID
        let failures = store.failures(ORG, "bld-1").unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(
            (
                failures[0].case_id.as_deref(),
                failures[0].change_id.as_str(),
                failures[0].change_version,
                failures[0].diff_id.as_str(),
                failures[0].reason.as_str()
            ),
            (Some("case-2"), "chg-a", 1, "diff-a", "断言失败 a.rs:42")
        );
        // 失败用例结果须带原因引用
        assert!(store
            .record_run(run_input(
                "run-bad",
                "bld-1",
                RunKind::UnitTest,
                RunOutcome::Failed,
                "rep-bad",
                &[("case-1", false, "")],
                &[],
                "alice",
                4_250
            ))
            .is_err());
        // 通过的 run 不得含失败用例结果
        assert!(store
            .record_run(run_input(
                "run-bad2",
                "bld-1",
                RunKind::UnitTest,
                RunOutcome::Passed,
                "rep-bad2",
                &[("case-1", false, "失败")],
                &[],
                "alice",
                4_260
            ))
            .is_err());

        // 修复：变更新修订 → 原构建与报告失效 → 新构建上原用例转绿
        store.revise_change(ORG, "chg-a", 1, "p2", "cd-p2", "pd-p2", "patch of p2", "alice", 5_000).unwrap();
        assert_eq!(store.builds["bld-1"].status, BuildStatus::Invalidated);
        store
            .register_diff(ORG, "diff-b", "chg-a", 1, vec!["src/a.rs".into()], "修复差异", "alice", 5_100)
            .unwrap();
        store.confirm_diff(ORG, "cfm-b", "chg-a", "diff-b", 1, true, "确认修复", "bob", 5_200).unwrap();
        store
            .create_build(&mut designs, build_input("bld-2", "proj-1", "chg-a", "diff-b", "cfm-b", 1, "alice", 5_300))
            .unwrap();
        store.execute_build(ORG, "bld-2", "alice", 5_400).unwrap();
        store
            .record_run(run_input(
                "b2-run-u",
                "bld-2",
                RunKind::UnitTest,
                RunOutcome::Passed,
                "b2-rep-u",
                &[("case-1", true, ""), ("case-2", true, "")],
                &[],
                "alice",
                5_500,
            ))
            .unwrap();
        let verification = store.verify_fix(&designs, ORG, "chg-a", "bld-1", "bld-2").unwrap();
        assert!(verification.passed, "{verification:?}");
        assert_eq!(verification.label, AUDIT_LABEL_BUILD_REBUILT);
        assert_eq!(verification.prior_failed_cases, vec!["case-2".to_string()]);
        assert!(verification.still_failing.is_empty() && verification.new_failures.is_empty());
        assert!(verification.invalidated_cases.is_empty(), "{verification:?}");
        assert!(verification.unverified_kinds.is_empty(), "{verification:?}");

        // 原用例转绿但出现新增失败 → 继续拒绝并列明（重跑仍红的类别计入 unverified_kinds）
        store
            .create_build(&mut designs, build_input("bld-3", "proj-1", "chg-a", "diff-b", "cfm-b", 1, "alice", 5_600))
            .unwrap();
        store.execute_build(ORG, "bld-3", "alice", 5_700).unwrap();
        store
            .record_run(run_input(
                "b3-run-u",
                "bld-3",
                RunKind::UnitTest,
                RunOutcome::Failed,
                "b3-rep-u",
                &[("case-2", true, ""), ("case-1", false, "回归失败")],
                &[],
                "alice",
                5_800,
            ))
            .unwrap();
        let verification = store.verify_fix(&designs, ORG, "chg-a", "bld-1", "bld-3").unwrap();
        assert!(!verification.passed);
        assert_eq!(verification.new_failures, vec!["case-1".to_string()]);
        assert_eq!(verification.unverified_kinds, vec![RunKind::UnitTest]);

        // 原失败用例重跑仍红 → 继续拒绝并列明（原用例仍在 still_failing）
        store
            .create_build(&mut designs, build_input("bld-4", "proj-1", "chg-a", "diff-b", "cfm-b", 1, "alice", 5_900))
            .unwrap();
        store.execute_build(ORG, "bld-4", "alice", 5_950).unwrap();
        store
            .record_run(run_input(
                "b4-run-u",
                "bld-4",
                RunKind::UnitTest,
                RunOutcome::Failed,
                "b4-rep-u",
                &[("case-2", false, "仍未修复")],
                &[],
                "alice",
                6_000,
            ))
            .unwrap();
        let verification = store.verify_fix(&designs, ORG, "chg-a", "bld-1", "bld-4").unwrap();
        assert!(!verification.passed);
        assert_eq!(verification.still_failing, vec!["case-2".to_string()]);
        assert_eq!(verification.unverified_kinds, vec![RunKind::UnitTest]);

        // 原构建未失效不得做修复校验
        assert!(store.verify_fix(&designs, ORG, "chg-a", "bld-3", "bld-4").is_err());

        // 新构建已失效（非现行）不得做修复校验
        store.revise_change(ORG, "chg-a", 1, "p3", "cd-p3", "pd-p3", "patch of p3", "alice", 6_100).unwrap();
        assert_eq!(store.builds["bld-4"].status, BuildStatus::Invalidated);
        let err = store.verify_fix(&designs, ORG, "chg-a", "bld-1", "bld-4").unwrap_err();
        assert!(err.contains("bld-4"), "{err}");
    }

    /// 6.10：按验收条目生成用例；覆盖率报告逐项列出未覆盖条目（与 `build_coverage::covered`
    /// 同口径）；需求条目修订后旧用例标记需复核（复用 06 条目 diff 语义）。
    #[test]
    fn coverage_report_itemizes_uncovered_items_and_flags_cases_needing_review() {
        let mut reqs = requirements_rev1();
        let mut designs = designs();
        let mut store = chain();
        store.register_project(project("proj-1", "alice", 2_500)).unwrap();

        // 用例关联需求条目/验收条目（登记时校验同空间存在）
        let err = store
            .register_case(&mut designs, &reqs, case_input("case-x", "set-b-0001", None, "alice", 3_000))
            .unwrap_err();
        assert!(err.contains("set-b-0001"), "{err}");
        let err = store
            .register_case(
                &mut designs,
                &reqs,
                case_input("case-y", "set-a-0001", Some("不存在的验收条目"), "alice", 3_000),
            )
            .unwrap_err();
        assert!(err.contains("不存在的验收条目"), "{err}");

        store
            .register_case(&mut designs, &reqs, case_input("case-1", "set-a-0001", Some("冷启成功率不低于 95%"), "alice", 3_100))
            .unwrap();
        store
            .register_case(&mut designs, &reqs, case_input("case-2", "set-a-0002", Some("断网可用"), "alice", 3_200))
            .unwrap();
        // 正反向追溯
        assert_eq!(store.cases_for_requirement(ORG, "set-a-0001").len(), 1);
        let trace = store.requirement_of_case(&reqs, ORG, "case-1").unwrap();
        assert_eq!((trace.requirement_item_id.as_str(), trace.rev), ("set-a-0001", 1));
        assert!(matches!(trace.review_state, CaseReviewState::Current));

        store
            .create_build(&mut designs, build_input("bld-1", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_000))
            .unwrap();
        store.execute_build(ORG, "bld-1", "alice", 4_100).unwrap();
        store
            .record_run(run_input(
                "run-u",
                "bld-1",
                RunKind::UnitTest,
                RunOutcome::Failed,
                "rep-u",
                &[("case-1", true, ""), ("case-2", false, "断网失败")],
                &[],
                "alice",
                4_200,
            ))
            .unwrap();

        // 重跑转绿后闸门通过（覆盖率只消费现行通过构建；仍按该构建全部非失效运行汇总，
        // 早期失败结果仍是缺口）
        four_passing_runs(&mut store, "bld-1", &[("case-1", true, ""), ("case-2", true, "")], 4_300);
        store.pass_build(&designs, ORG, "bld-1", "alice", 4_400).unwrap();

        let required = vec!["set-a-0001".to_string(), "set-a-0002".to_string()];
        let report = store.coverage_report(&designs, &reqs, ORG, "bld-1", &required).unwrap();
        assert!(!report.covered);
        assert_eq!(report.covered_items, vec!["set-a-0001".to_string()]);
        assert_eq!(report.gaps.len(), 1);
        assert_eq!(report.gaps[0].item_id, "set-a-0002");
        assert_eq!(report.gaps[0].failed_cases, vec!["case-2".to_string()]);
        // 与 build_coverage::covered 同口径
        let triples: Vec<(&str, &str, bool)> =
            report.results.iter().map(|r| (r.build_id.as_str(), r.item_id.as_str(), r.passed)).collect();
        let required_refs: Vec<&str> = required.iter().map(String::as_str).collect();
        assert_eq!(report.covered, crate::build_coverage::covered("bld-1", &required_refs, &triples));

        // 无用例的条目逐项列出（含其下无用例的验收条目）
        let required = vec!["set-a-0001".to_string(), "set-a-0003".to_string()];
        let err = store.coverage_report(&designs, &reqs, ORG, "bld-1", &required).unwrap_err();
        assert!(err.contains("set-a-0003"), "未知条目须显式拒绝: {err}");

        // 需求条目修订（rev 2 修改 0001 的验收条目）→ 旧用例标记需复核（显式状态）
        import_rev2(&mut reqs);
        let state = store.case_review_state(&reqs, &store.cases["case-1"]);
        assert!(matches!(state, CaseReviewState::NeedsReview { .. }), "{state:?}");
        let state2 = store.case_review_state(&reqs, &store.cases["case-2"]);
        assert!(matches!(state2, CaseReviewState::Current), "未修订条目的用例不需复核: {state2:?}");
        // 需复核用例不计入覆盖，并逐项列出
        let report = store.coverage_report(&designs, &reqs, ORG, "bld-1", &["set-a-0001".to_string()]).unwrap();
        assert!(!report.covered);
        assert_eq!(report.gaps[0].needs_review_cases, vec!["case-1".to_string()]);

        // 复核：改绑到现行修订（显式动作；旧绑定留存）；无待复核标记拒绝
        assert!(store.recheck_case(&reqs, ORG, "case-2", "alice", 7_000).is_err());
        let case = store.recheck_case(&reqs, ORG, "case-1", "alice", 7_100).unwrap();
        assert_eq!(case.rev, 2);
        assert_eq!(case.bindings.len(), 1);
        assert_eq!(case.bindings[0].rev, 1);
        assert!(matches!(store.case_review_state(&reqs, &case), CaseReviewState::Current));
    }

    /// 8.03：上下文与变更可暂停、恢复与回退；暂停期间拒绝后续操作；回退显式指向旧
    /// 版本且历史全留存。
    #[test]
    fn pause_resume_and_rollback_keep_full_history() {
        let mut store = open_chain();

        // 暂停：基于上下文的操作被拒
        let ctx = store
            .apply_context_state(ORG, "ctx-a", &StateAction::Pause { reason: "等待评审".into() }, "alice", 3_000)
            .unwrap();
        assert_eq!(ctx.status, LifecycleStatus::Paused);
        let err = store
            .register_diff(ORG, "diff-b", "chg-a", 1, vec!["src/b.rs".into()], "暂停期差异", "alice", 3_100)
            .unwrap_err();
        assert!(err.contains("ctx-a") && err.contains("暂停"), "{err}");
        let ctx = store
            .apply_context_state(ORG, "ctx-a", &StateAction::Resume { reason: "继续".into() }, "bob", 3_200)
            .unwrap();
        assert_eq!(ctx.status, LifecycleStatus::Active);
        assert_eq!(ctx.events.len(), 2);

        // 上下文回退：当前版本显式指向旧版本内容，历史全留存
        store.advance_context(ORG, "ctx-a", 1, "c2", "d2", "bob", 3_300).unwrap();
        let ctx = store
            .apply_context_state(
                ORG,
                "ctx-a",
                &StateAction::Rollback { target_version: 1, reason: "提交回滚".into() },
                "bob",
                3_400,
            )
            .unwrap();
        assert_eq!(ctx.source_commit, "c1");
        assert_eq!(ctx.history.len(), 2, "旧版本与被回退版本都留存");
        assert_eq!(ctx.history[1].restored_from, Some(1));
        assert_eq!(ctx.events.last().unwrap().target_version, Some(1));
        // 回退后基于旧上下文版本的差异失效
        assert_eq!(store.diffs["diff-a"].status, DiffStatus::Stale);
        // 不存在的目标版本拒绝
        assert!(store
            .apply_context_state(ORG, "ctx-a", &StateAction::Rollback { target_version: 9, reason: "x".into() }, "bob", 3_500)
            .is_err());

        // 变更暂停与回退
        let mut store = chain();
        let chg = store
            .apply_change_state(ORG, "chg-a", &StateAction::Pause { reason: "等待评审".into() }, "alice", 4_000)
            .unwrap();
        assert_eq!(chg.status, LifecycleStatus::Paused);
        assert!(store.revise_change(ORG, "chg-a", 1, "p2", "cd-p2", "pd-p2", "patch", "alice", 4_100).is_err());
        store
            .apply_change_state(ORG, "chg-a", &StateAction::Resume { reason: "继续".into() }, "alice", 4_200)
            .unwrap();
        store.revise_change(ORG, "chg-a", 1, "p2", "cd-p2", "pd-p2", "patch of p2", "alice", 4_300).unwrap();
        let chg = store
            .apply_change_state(
                ORG,
                "chg-a",
                &StateAction::Rollback { target_version: 1, reason: "修订撤回".into() },
                "alice",
                4_400,
            )
            .unwrap();
        assert_eq!(chg.proposed_commit, "p1");
        assert_eq!(chg.history.len(), 2);
        assert_eq!(chg.history[1].restored_from, Some(1));
    }

    /// 1.13/1.15/8.03：合入须有效「接受」确认；预览须引用已成功构建；同一需求 → 候选 →
    /// 变更 → 构建 → 报告 → 验收结论正向与反向可查，缺口逐项列出。
    #[test]
    fn merge_preview_and_acceptance_aggregation_with_gaps() {
        let mut designs = designs();
        let mut store = open_chain();
        store.register_project(project("proj-1", "alice", 2_500)).unwrap();

        // 无有效接受确认不得合入
        let err = store
            .record_merge(&designs, ORG, "mrg-x", "chg-a", "cfm-none", 1, "m1", "md1", "ad1", "alice", 3_000)
            .unwrap_err();
        assert!(err.contains("cfm-none"), "{err}");
        // 拒绝的确认不得合入
        store.confirm_diff(ORG, "cfm-r", "chg-a", "diff-a", 1, false, "不接受", "bob", 3_100).unwrap();
        let err = store
            .record_merge(&designs, ORG, "mrg-y", "chg-a", "cfm-r", 1, "m1", "md1", "ad1", "alice", 3_200)
            .unwrap_err();
        assert!(err.contains("cfm-r") && err.contains("拒绝"), "{err}");

        // 拒绝结论的确认不得建构建
        let err = store
            .create_build(&mut designs, build_input("bld-1", "proj-1", "chg-a", "diff-a", "cfm-r", 1, "alice", 3_300))
            .unwrap_err();
        assert!(err.contains("cfm-r") && err.contains("拒绝"), "{err}");

        let mut store = chain();
        executed_build(&mut store, &mut designs, "bld-1", 4_000);
        // 未通过构建不得预览
        let err = store
            .register_preview(&designs, LowCodePreview {
                preview_id: "pv-1".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                project_id: "proj-1".into(),
                build_id: "bld-1".into(),
                artifact_digest: "art-bld-1".into(),
                surface: "http://preview/bld-1".into(),
                by: "alice".into(),
                at_ms: 4_050,
            })
            .unwrap_err();
        assert!(err.contains("bld-1"), "{err}");
        store.pass_build(&designs, ORG, "bld-1", "alice", 4_100).unwrap();
        store
            .register_preview(&designs, LowCodePreview {
                preview_id: "pv-1".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                project_id: "proj-1".into(),
                build_id: "bld-1".into(),
                artifact_digest: "art-bld-1".into(),
                surface: "http://preview/bld-1".into(),
                by: "alice".into(),
                at_ms: 4_200,
            })
            .unwrap();

        // 合入：关联提交、制品摘要与工单，可追溯到变更、差异与确认
        let merge = store
            .record_merge(&designs, ORG, "mrg-1", "chg-a", "cfm-a", 1, "m1", "md1", "art-bld-1", "alice", 4_300)
            .unwrap();
        assert_eq!((merge.change_version, merge.diff_id.as_str(), merge.confirmation_id.as_str()), (1, "diff-a", "cfm-a"));
        assert_eq!(merge.work, WorkRef::WorkItem { id: "wf-1".into() });
        // 同一确认不得重复合入
        assert!(store.record_merge(&designs, ORG, "mrg-2", "chg-a", "cfm-a", 1, "m2", "md2", "ad2", "alice", 4_400).is_err());

        // 正向：需求条目 → 候选 → 变更 → 构建 → 报告 → 验收结论
        let report = store.acceptance_from_requirement(&designs, ORG, "set-a-0001");
        let stages: Vec<&str> = report.hops.iter().map(|h| h.stage.as_str()).collect();
        for stage in ["requirement", "candidate", "change", "build", "report", "merge"] {
            assert!(stages.contains(&stage), "正向缺 {stage}: {stages:?}");
        }
        assert_eq!(report.conclusion, "accepted");
        assert!(report.gaps.is_empty(), "{:?}", report.gaps);

        // 无变更的需求条目：缺口逐项列出
        let report = store.acceptance_from_requirement(&designs, ORG, "set-a-0002");
        assert!(report.hops.iter().any(|h| h.stage == "requirement"));
        assert!(report.gaps.iter().any(|g| g.stage == "change"), "{:?}", report.gaps);
        assert_eq!(report.conclusion, "not-started");

        // 反向：构建 → 变更 → 需求条目
        let reverse = store.acceptance_to_requirement(ORG, "build", "bld-1").unwrap();
        assert_eq!(reverse.root, "bld-1");
        assert!(reverse.hops.iter().any(|h| h.stage == "requirement" && h.id == "set-a-0001"));
        assert!(store.acceptance_to_requirement(ORG, "build", "nope").is_err());
        assert!(store.acceptance_to_requirement(ORG, "unknown", "bld-1").is_err());
    }

    // —— 复审修复轮（I-1/I-2/I-3）回归测试 ——

    fn interface_named(interface_id: &str, version: &str, digest: &str) -> InterfaceRecord {
        let mut record = interface(version, digest);
        record.interface_id = interface_id.into();
        record
    }

    fn ifref_named(interface_id: &str, version: &str) -> InterfaceRef {
        InterfaceRef { candidate_id: "cand-a".into(), interface_id: interface_id.into(), version: version.into() }
    }

    /// 候选 cand-a + 元素 el-app + 受控接口 ifc-a@v1 与 ifc-b@v1（各带 v2 草稿）：
    /// 构建依赖 ifc-a、用例依赖 ifc-b，便于只失效用例而不失效构建。
    fn designs_two_interfaces() -> DesignStore {
        let reqs = requirements();
        let mut store = DesignStore::default();
        store.register_candidate(&reqs, candidate("cand-a", &["set-a-0001"])).unwrap();
        store.register_element(element("el-app")).unwrap();
        for interface_id in ["ifc-a", "ifc-b"] {
            for version in ["v1", "v2"] {
                store
                    .register_interface(interface_named(interface_id, version, &format!("d-{interface_id}-{version}")))
                    .unwrap();
            }
        }
        store.control_interface(ORG, "cand-a", "ifc-a", "v1", "carol", 2_300).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-b", "v1", "carol", 2_310).unwrap();
        store
    }

    fn case_input_on(interface_id: &str, case_id: &str, item_id: &str, by: &str, at: u64) -> CaseInput {
        let mut input = case_input(case_id, item_id, None, by, at);
        input.interfaces = vec![ifref_named(interface_id, "v1")];
        input
    }

    #[allow(clippy::too_many_arguments)]
    fn build_input_on(
        interface_id: &str,
        version: &str,
        build_id: &str,
        change_id: &str,
        diff_id: &str,
        confirmation_id: &str,
        context_version: u64,
        by: &str,
        at: u64,
    ) -> IsolatedBuildInput {
        let mut input = build_input(build_id, "proj-1", change_id, diff_id, confirmation_id, context_version, by, at);
        input.interfaces = vec![ifref_named(interface_id, version)];
        input
    }

    /// 四类运行全部通过（单元测试带用例结果；性能测试带指标）。
    fn four_passing_runs(store: &mut BuildStore, build_id: &str, cases: &[(&str, bool, &str)], at: u64) {
        for (idx, kind) in [RunKind::RuleCheck, RunKind::UnitTest, RunKind::IntegrationTest, RunKind::PerformanceTest]
            .into_iter()
            .enumerate()
        {
            let case_results: &[(&str, bool, &str)] = if kind == RunKind::UnitTest { cases } else { &[] };
            let metrics: &[(&str, u64, &str)] =
                if kind == RunKind::PerformanceTest { &[("latency_p95", 100, "ms")] } else { &[] };
            store
                .record_run(run_input(
                    &format!("{build_id}-run-{idx}"),
                    build_id,
                    kind,
                    RunOutcome::Passed,
                    &format!("{build_id}-rep-{idx}"),
                    case_results,
                    metrics,
                    "alice",
                    at + idx as u64,
                ))
                .unwrap();
        }
    }

    /// I-1（A2/A3）：合入闸门须绑定变更现行版本、现行差异与有效接受确认；已合入版本的
    /// 构建留作历史，但不得验证后续版本的合入（修订后必须重建）。
    #[test]
    fn merge_gate_binds_current_change_version_diff_and_confirmation() {
        let mut designs = designs();
        let mut store = chain();
        executed_build(&mut store, &mut designs, "bld-1", 4_000);
        store.pass_build(&designs, ORG, "bld-1", "alice", 4_100).unwrap();
        store.record_merge(&designs, ORG, "mrg-1", "chg-a", "cfm-a", 1, "m1", "md1", "art-bld-1", "alice", 4_200).unwrap();

        // 修订到 v2：已合入的 v1 构建留作历史（不被失效），但不得再验证 v2 合入
        let revised = store
            .revise_change(ORG, "chg-a", 1, "p2", "cd-p2", "pd-p2", "patch of p2", "alice", 5_000)
            .unwrap();
        assert_eq!(revised.version, 2);
        assert_eq!(store.builds["bld-1"].status, BuildStatus::Passed, "已合入版本的构建留作历史");
        store.register_diff(ORG, "diff-b", "chg-a", 1, vec!["src/a.rs".into()], "修订差异", "alice", 5_100).unwrap();
        store.confirm_diff(ORG, "cfm-b", "chg-a", "diff-b", 1, true, "复评通过", "bob", 5_200).unwrap();

        // A2/A3：没有任何 v2 构建 → v2 合入必须拒绝
        let err = store
            .record_merge(&designs, ORG, "mrg-2", "chg-a", "cfm-b", 1, "m2", "md2", "ad2", "alice", 5_300)
            .unwrap_err();
        assert!(err.contains("chg-a"), "{err}");
        assert!(store.merges.get("mrg-2").is_none(), "被拒合入不得落状态");

        // v2 重建并通过后，绑定现行变更版本/差异/确认的构建才可合入
        store
            .create_build(&mut designs, build_input("bld-2", "proj-1", "chg-a", "diff-b", "cfm-b", 1, "alice", 5_400))
            .unwrap();
        store.execute_build(ORG, "bld-2", "alice", 5_500).unwrap();
        four_passing_runs(&mut store, "bld-2", &[], 5_600);
        store.pass_build(&designs, ORG, "bld-2", "alice", 5_700).unwrap();
        let merge = store
            .record_merge(&designs, ORG, "mrg-2", "chg-a", "cfm-b", 1, "m2", "md2", "art-bld-2", "alice", 5_800)
            .unwrap();
        assert_eq!((merge.change_version, merge.diff_id.as_str()), (2, "diff-b"));
    }

    /// I-2（B2/B3/B4）：08.1 接口失效（构建依赖 Invalidated）后，该构建不得合入、不得
    /// 预览、不得作为覆盖率与修复校验的「通过构建」；修复校验接受仅 08.1 失效的原构建。
    #[test]
    fn design_invalidation_blocks_merge_preview_coverage_and_fix_verification() {
        let reqs = requirements();
        let mut design_store = designs();
        let mut store = chain();
        executed_build(&mut store, &mut design_store, "bld-1", 4_000);
        store.pass_build(&design_store, ORG, "bld-1", "alice", 4_100).unwrap();

        // B1/B2：接口版本变更使构建依赖失效；08.2 构建状态不镜像（单一事实源在 design.rs）
        let outcome = design_store.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 5_000).unwrap();
        assert!(outcome.invalidated_dependents.contains(&"bld-1".to_string()));
        assert_eq!(store.builds["bld-1"].status, BuildStatus::Passed);
        assert_eq!(
            design_store.dependent(DependentKind::Build, "bld-1").unwrap().status,
            crate::design::DependencyStatus::Invalidated
        );

        // B3：合入拒绝
        let err = store
            .record_merge(&design_store, ORG, "mrg-1", "chg-a", "cfm-a", 1, "m1", "md1", "ad1", "alice", 5_100)
            .unwrap_err();
        assert!(err.contains("bld-1") && err.contains("失效"), "{err}");
        assert!(store.merges.get("mrg-1").is_none(), "被拒合入不得落状态");

        // B4：预览拒绝
        let err = store
            .register_preview(&design_store, LowCodePreview {
                preview_id: "pv-1".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                project_id: "proj-1".into(),
                build_id: "bld-1".into(),
                artifact_digest: "art-bld-1".into(),
                surface: "http://preview/bld-1".into(),
                by: "alice".into(),
                at_ms: 5_200,
            })
            .unwrap_err();
        assert!(err.contains("bld-1") && err.contains("失效"), "{err}");
        assert!(store.previews.get("pv-1").is_none(), "被拒预览不得落状态");

        // 覆盖率不得消费 08.1 已失效的通过构建
        let err = store.coverage_report(&design_store, &reqs, ORG, "bld-1", &["set-a-0001".to_string()]).unwrap_err();
        assert!(err.contains("bld-1") && err.contains("失效"), "{err}");

        // 修复校验：原构建仅因 08.1 失效也视为已失效（不得以「原构建未失效」误拒）；
        // 新构建须为现行通过构建（08.1 依赖有效）。
        let mut designs2 = designs();
        let mut store2 = chain();
        store2.register_project(project("proj-1", "alice", 2_500)).unwrap();
        for case_id in ["case-1", "case-2"] {
            store2
                .register_case(&mut designs2, &reqs, case_input(case_id, "set-a-0001", None, "alice", 3_000))
                .unwrap();
        }
        store2
            .create_build(&mut designs2, build_input("bld-p", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_000))
            .unwrap();
        store2.execute_build(ORG, "bld-p", "alice", 4_100).unwrap();
        store2
            .record_run(run_input(
                "p-run-u",
                "bld-p",
                RunKind::UnitTest,
                RunOutcome::Failed,
                "p-rep-u",
                &[("case-1", true, ""), ("case-2", false, "断言失败")],
                &[],
                "alice",
                4_200,
            ))
            .unwrap();
        designs2.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 5_000).unwrap();
        assert_eq!(
            designs2.dependent(DependentKind::Build, "bld-p").unwrap().status,
            crate::design::DependencyStatus::Invalidated
        );
        assert_eq!(store2.builds["bld-p"].status, BuildStatus::Executed, "08.1 失效不镜像进 BuildStatus");
        for case_id in ["case-1", "case-2"] {
            designs2
                .rebuild_dependent(ORG, DependentKind::Case, case_id, &[ifref("v2")], "alice", 5_100)
                .unwrap();
        }
        store2
            .create_build(
                &mut designs2,
                build_input_on("ifc-a", "v2", "bld-n", "chg-a", "diff-a", "cfm-a", 1, "alice", 5_200),
            )
            .unwrap();
        store2.execute_build(ORG, "bld-n", "alice", 5_300).unwrap();
        four_passing_runs(&mut store2, "bld-n", &[("case-1", true, ""), ("case-2", true, "")], 5_400);
        store2.pass_build(&designs2, ORG, "bld-n", "alice", 5_500).unwrap();
        let verification = store2.verify_fix(&designs2, ORG, "chg-a", "bld-p", "bld-n").unwrap();
        assert!(verification.passed, "{verification:?}");
        assert_eq!(verification.label, AUDIT_LABEL_BUILD_REBUILT);

        // 新构建非现行（08.1 依赖失效）不得做修复校验
        designs2.register_interface(interface("v3", "d-a3")).unwrap();
        designs2.control_interface(ORG, "cand-a", "ifc-a", "v3", "carol", 5_600).unwrap();
        let err = store2.verify_fix(&designs2, ORG, "chg-a", "bld-p", "bld-n").unwrap_err();
        assert!(err.contains("bld-n"), "{err}");
    }

    /// I-3（C1/C2）：08.1 用例依赖失效后，该用例的通过结果不得计入覆盖率（显式缺口），
    /// 也不得支撑构建通过与修复校验。
    #[test]
    fn invalidated_cases_do_not_count_as_coverage_or_gate() {
        let reqs = requirements();
        let mut designs = designs_two_interfaces();
        let mut store = chain();
        store.register_project(project("proj-1", "alice", 2_500)).unwrap();
        store
            .register_case(&mut designs, &reqs, case_input_on("ifc-b", "case-1", "set-a-0001", "alice", 3_000))
            .unwrap();
        store
            .register_case(&mut designs, &reqs, case_input_on("ifc-b", "case-2", "set-a-0002", "alice", 3_100))
            .unwrap();

        // 原构建：单元测试失败（case-2）
        store
            .create_build(&mut designs, build_input("bld-p", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_000))
            .unwrap();
        store.execute_build(ORG, "bld-p", "alice", 4_100).unwrap();
        store
            .record_run(run_input(
                "p-run-u",
                "bld-p",
                RunKind::UnitTest,
                RunOutcome::Failed,
                "p-rep-u",
                &[("case-1", true, ""), ("case-2", false, "断言失败")],
                &[],
                "alice",
                4_200,
            ))
            .unwrap();

        // 修订 → 新差异 → 新确认 → 新构建通过（用例全部有效时）
        store.revise_change(ORG, "chg-a", 1, "p2", "cd-p2", "pd-p2", "patch of p2", "alice", 5_000).unwrap();
        store.register_diff(ORG, "diff-b", "chg-a", 1, vec!["src/a.rs".into()], "修复差异", "alice", 5_100).unwrap();
        store.confirm_diff(ORG, "cfm-b", "chg-a", "diff-b", 1, true, "复评通过", "bob", 5_200).unwrap();
        store
            .create_build(&mut designs, build_input("bld-n", "proj-1", "chg-a", "diff-b", "cfm-b", 1, "alice", 5_300))
            .unwrap();
        store.execute_build(ORG, "bld-n", "alice", 5_400).unwrap();
        four_passing_runs(&mut store, "bld-n", &[("case-1", true, ""), ("case-2", true, "")], 5_500);
        store.pass_build(&designs, ORG, "bld-n", "alice", 5_600).unwrap();
        let baseline = store.verify_fix(&designs, ORG, "chg-a", "bld-p", "bld-n").unwrap();
        assert!(baseline.passed, "{baseline:?}");
        let required = vec!["set-a-0001".to_string(), "set-a-0002".to_string()];
        let cov = store.coverage_report(&designs, &reqs, ORG, "bld-n", &required).unwrap();
        assert!(cov.covered, "{cov:?}");

        // C1：接口 ifc-b 版本变更只失效用例依赖（构建依赖 ifc-a 仍有效）
        let outcome = designs.control_interface(ORG, "cand-a", "ifc-b", "v2", "carol", 6_000).unwrap();
        assert_eq!(outcome.invalidated_dependents, vec!["case-1".to_string(), "case-2".to_string()]);
        assert_eq!(
            designs.dependent(DependentKind::Build, "bld-n").unwrap().status,
            crate::design::DependencyStatus::Valid
        );

        // C2：失效用例的通过结果不得计入覆盖，显式列为缺口
        let cov = store.coverage_report(&designs, &reqs, ORG, "bld-n", &required).unwrap();
        assert!(!cov.covered, "{cov:?}");
        assert!(cov.covered_items.is_empty(), "{cov:?}");
        assert_eq!(cov.gaps.len(), 2, "{cov:?}");
        for gap in &cov.gaps {
            assert!(gap.reason.contains("失效"), "{gap:?}");
        }

        // 修复校验：原失败用例的「转绿」证据来自失效用例时不得通过
        let verification = store.verify_fix(&designs, ORG, "chg-a", "bld-p", "bld-n").unwrap();
        assert!(!verification.passed, "{verification:?}");

        // 闸门：运行引用失效用例的构建不得通过
        store
            .create_build(&mut designs, build_input("bld-2", "proj-1", "chg-a", "diff-b", "cfm-b", 1, "alice", 6_100))
            .unwrap();
        store.execute_build(ORG, "bld-2", "alice", 6_200).unwrap();
        four_passing_runs(&mut store, "bld-2", &[("case-1", true, ""), ("case-2", true, "")], 6_300);
        let err = store.pass_build(&designs, ORG, "bld-2", "alice", 6_400).unwrap_err();
        assert!(err.contains("case-1") && err.contains("失效"), "{err}");
        assert_eq!(store.builds["bld-2"].status, BuildStatus::Executed, "被拒通过不得改状态");
    }

    /// F1：绑定键相同的多条构建中须优先取现行通过构建（同键的未通过构建不得造成误拒）。
    #[test]
    fn merge_prefers_passed_build_among_same_binding_key() {
        let mut designs = designs();
        let mut store = chain();
        store.register_project(project("proj-1", "alice", 2_500)).unwrap();
        // bld-1：同键但仅执行、未过闸门
        store
            .create_build(&mut designs, build_input("bld-1", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_000))
            .unwrap();
        store.execute_build(ORG, "bld-1", "alice", 4_100).unwrap();
        // bld-2：同键且已通过
        store
            .create_build(&mut designs, build_input("bld-2", "proj-1", "chg-a", "diff-a", "cfm-a", 1, "alice", 4_200))
            .unwrap();
        store.execute_build(ORG, "bld-2", "alice", 4_300).unwrap();
        four_passing_runs(&mut store, "bld-2", &[], 4_400);
        store.pass_build(&designs, ORG, "bld-2", "alice", 4_500).unwrap();

        let merge = store
            .record_merge(&designs, ORG, "mrg-1", "chg-a", "cfm-a", 1, "m1", "md1", "art-bld-2", "alice", 4_600)
            .unwrap();
        assert_eq!(merge.artifact_digest, "art-bld-2");
        assert_eq!(merge.change_version, 1);
    }

    /// F2：合入记录的制品摘要须与验证构建绑定的制品摘要一致（不一致显式拒绝并点名两个摘要）。
    #[test]
    fn merge_rejects_artifact_digest_mismatch() {
        let mut designs = designs();
        let mut store = chain();
        executed_build(&mut store, &mut designs, "bld-1", 4_000);
        store.pass_build(&designs, ORG, "bld-1", "alice", 4_100).unwrap();

        let err = store
            .record_merge(&designs, ORG, "mrg-1", "chg-a", "cfm-a", 1, "m1", "md1", "art-other", "alice", 4_200)
            .unwrap_err();
        assert!(err.contains("art-other") && err.contains("art-bld-1"), "{err}");
        assert!(store.merges.get("mrg-1").is_none(), "被拒合入不得落状态");

        let merge = store
            .record_merge(&designs, ORG, "mrg-1", "chg-a", "cfm-a", 1, "m1", "md1", "art-bld-1", "alice", 4_300)
            .unwrap();
        assert_eq!(merge.artifact_digest, "art-bld-1");
    }

    /// D1：基线来源运行的构建 08.1 依赖失效后不得登记为基线（不要求构建通过）。
    #[test]
    fn baseline_rejects_design_invalidated_source_build() {
        let mut designs = designs();
        let mut store = chain();
        executed_build(&mut store, &mut designs, "bld-1", 4_000);
        store.pass_build(&designs, ORG, "bld-1", "alice", 4_100).unwrap();
        designs.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 5_000).unwrap();

        let err = store
            .register_baseline(
                &designs,
                ORG,
                "base-lat",
                "proj-1",
                "bld-1-run-3",
                "latency_p95",
                RegressionDirection::LowerIsBetter,
                1_000,
                "alice",
                5_100,
            )
            .unwrap_err();
        assert!(err.contains("bld-1") && err.contains("失效"), "{err}");
        assert!(store.baselines.get("base-lat").is_none(), "被拒基线不得落状态");
    }
}
