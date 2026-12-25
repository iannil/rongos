//! 扩批裁定：按已验真的实际回执决定是否进入下一批。
//! 保守语义：全员健康才扩批。

pub fn advance(targets:&[&str],plan:&str,receipts:&[(&str,&str,bool)]) -> bool {
    let ids:std::collections::BTreeSet<_>=targets.iter().copied().collect();
    !plan.is_empty() && !ids.is_empty() && !ids.contains("") && ids.len()==targets.len()
        && receipts.len()==ids.len() && ids.iter().all(|id| receipts.contains(&(*id,plan,true)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blueprint_rollout() {
        let t=["a","b"];
        assert!(advance(&t,"p",&[("a","p",true),("b","p",true)]));
        assert!(!advance(&t,"p",&[("a","p",true)]));
        assert!(!advance(&t,"p",&[("a","p",true),("a","p",true)]));
        assert!(!advance(&t,"p",&[("a","p",true),("b","p",false)]));
    }
}

// 13.1 交付与运维中心：发布环境、回退点、发布计划（审批摘要）、发布批次、
// 实际回执与漂移核对。计划、批准与执行分离；发布前必须有已验证回退点；
// 离线永不生成成功回执且不扩批；冲突回执单独暂停；审批过期停止。

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// 发布环境：测试与生产共用同一摘要依次部署。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EnvStage {
    Test,
    Prod,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentRecord {
    pub env_id: String,
    pub organization: String,
    pub space_id: String,
    pub name: String,
    pub stage: EnvStage,
}

/// 回退点：回退目标制品摘要（固定版本制品），发布前必须 `verified == true`。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RollbackPoint {
    pub point_id: String,
    pub env_id: String,
    /// 回退目标制品摘要（10/11 固定版本制品）
    pub artifact_digest: String,
    pub version_label: String,
    /// 已验证回退点；发布前必须 true
    pub verified: bool,
    /// 验真者（verified=true 时必填）
    pub verified_by: String,
    pub verified_at_ms: u64,
}

/// 环境状态五维：目标状态与实际状态共用（集群/网络/配置/存储/数据库）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EnvState {
    pub env_id: String,
    pub cluster: String,
    pub network: String,
    pub config: String,
    pub storage: String,
    pub database: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DriftItem {
    pub dimension: String,
    pub expected: String,
    pub actual: String,
}

/// 发布计划：审批摘要绑定内容不绑定批准者；执行须批准、未过期且回退点已验真。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PlanRecord {
    pub plan_id: String,
    pub organization: String,
    pub space_id: String,
    pub env_id: String,
    /// 被测/被发布制品摘要
    pub artifact_digest: String,
    pub version_label: String,
    /// 变更差异（发布窗口展示面）
    pub change_diff: String,
    /// 提交/计划作者（自批拦截）
    pub submitted_by: String,
    /// 批准者（PlanApprove 时绑定）
    pub approved_by: String,
    pub approved_at_ms: u64,
    /// 审批过期 → 拒绝执行（5.02）
    pub approval_valid_until_ms: u64,
    /// 回退点引用（发布前必须已验证）
    pub rollback_point_id: String,
    /// 目标状态五维
    pub target_state: EnvState,
    /// 设备组
    pub device_group: String,
    /// 目标集合（非空、去重有序）
    pub targets: Vec<String>,
    /// 审批摘要（见 `compute_plan_digest`）
    pub plan_digest: String,
    pub state: PlanState,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlanState {
    Draft,
    Approved,
    Executing,
    Paused,
    Completed,
    RolledBack,
    Cancelled,
}

/// 发布批次（按设备组切批；attempt=重试游标，从 1 起，冻结后重投同批次时 +1）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BatchRecord {
    pub batch_id: String,
    pub plan_id: String,
    pub env_id: String,
    pub device_group: String,
    pub targets: Vec<String>,
    /// 从 1 起；重投同批次时 +1（冻结后重试）
    pub attempt: u32,
    pub state: BatchState,
    /// 暂停/冻结原因（drift/offline/failed/receipt-conflict/approval-expired/version-drift…）
    pub reason: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BatchState {
    Planned,
    Active,
    Paused,
    Frozen,
    Completed,
    RolledBack,
}

/// 实际回执（设备终态）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RolloutReceipt {
    pub device_id: String,
    pub batch_id: String,
    /// 回执所针对的批准摘要（须与批次计划一致才计数）
    pub plan_digest: String,
    pub artifact_digest: String,
    pub attempt: u32,
    /// 健康通过
    pub healthy: bool,
    /// 离线设备回执（永不成功）
    pub offline: bool,
    /// 实际设备版本
    pub version: String,
    pub at_ms: u64,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// 审批摘要的规范串：字段按固定顺序 JSON 序列化（确定性）。
#[derive(Serialize)]
struct CanonicalPlanDigest<'a> {
    org: &'a str,
    space: &'a str,
    env_id: &'a str,
    artifact_digest: &'a str,
    version_label: &'a str,
    change_diff: &'a str,
    rollback_point_id: &'a str,
    device_group: &'a str,
    targets: &'a [String],
    target_state: &'a EnvState,
}

/// 计算发布计划审批摘要：`sha256:<hex>`（小写）。绑定内容字段与目标状态五维；
/// 不绑定 `submitted_by` / `approved_by` / 时间戳 / `state`（批准者与状态不进入摘要）。
/// `target_state.env_id` 必须等于 `env_id`，由调用方（`RolloutStore::submit_plan`、
/// `may_execute` 等）校验；本函数如实绑定传入值。
#[allow(clippy::too_many_arguments)]
pub fn compute_plan_digest(
    org: &str,
    space: &str,
    env_id: &str,
    artifact_digest: &str,
    version_label: &str,
    change_diff: &str,
    rollback_point_id: &str,
    device_group: &str,
    targets: &[String],
    target_state: &EnvState,
) -> String {
    let canonical = CanonicalPlanDigest {
        org,
        space,
        env_id,
        artifact_digest,
        version_label,
        change_diff,
        rollback_point_id,
        device_group,
        targets,
        target_state,
    };
    let json = serde_json::to_string(&canonical).expect("规范发布计划序列化不可失败");
    format!("sha256:{}", sha256_hex(json.as_bytes()))
}

/// 由计划记录重算审批摘要（等价于按字段调用 `compute_plan_digest`）。
pub fn plan_digest_of(plan: &PlanRecord) -> String {
    compute_plan_digest(
        &plan.organization,
        &plan.space_id,
        &plan.env_id,
        &plan.artifact_digest,
        &plan.version_label,
        &plan.change_diff,
        &plan.rollback_point_id,
        &plan.device_group,
        &plan.targets,
        &plan.target_state,
    )
}

/// 执行前闸门：状态、审批有效期、已验证回退点、计划/批准/执行分离、摘要完整。
/// 拒绝文案点名维度（`state` / `approval-expired` / `rollback-point` / `separation` / `digest`）。
pub fn may_execute(
    plan: &PlanRecord,
    rollback_points: &BTreeMap<String, RollbackPoint>,
    executor: &str,
    now_ms: u64,
) -> Result<(), String> {
    if !matches!(plan.state, PlanState::Approved | PlanState::Executing) {
        return Err(format!("计划状态不可执行（state）: {:?}", plan.state));
    }
    if now_ms >= plan.approval_valid_until_ms {
        return Err(format!(
            "审批已过期（approval-expired）: now_ms={now_ms} valid_until_ms={}",
            plan.approval_valid_until_ms
        ));
    }
    match rollback_points.get(&plan.rollback_point_id) {
        None => {
            return Err(format!("回退点缺失（rollback-point）: {}", plan.rollback_point_id));
        }
        Some(point) if !point.verified => {
            return Err(format!("回退点未验证（rollback-point）: {}", plan.rollback_point_id));
        }
        Some(point) if point.env_id != plan.env_id => {
            return Err(format!(
                "回退点环境不符（rollback-point）: {} != {}",
                point.env_id, plan.env_id
            ));
        }
        Some(_) => {}
    }
    if executor.is_empty() || executor == plan.approved_by {
        return Err(format!(
            "计划、批准与执行须分离（separation）: executor={executor:?} approved_by={:?}",
            plan.approved_by
        ));
    }
    let recomputed = plan_digest_of(plan);
    if plan.plan_digest != recomputed {
        return Err(format!(
            "审批摘要被篡改（digest）: {} != {recomputed}",
            plan.plan_digest
        ));
    }
    Ok(())
}

/// 目标状态与实际状态逐维核对：环境不符 → Err；逐维不同即生成 `DriftItem`；
/// 无漂移返回空 vec。
pub fn drift_check(expected: &EnvState, actual: &EnvState) -> Result<Vec<DriftItem>, String> {
    if expected.env_id != actual.env_id {
        return Err(format!(
            "目标状态与实际状态环境不符（env）: {} != {}",
            expected.env_id, actual.env_id
        ));
    }
    let dimensions: [(&str, &str, &str); 5] = [
        ("cluster", &expected.cluster, &actual.cluster),
        ("network", &expected.network, &actual.network),
        ("config", &expected.config, &actual.config),
        ("storage", &expected.storage, &actual.storage),
        ("database", &expected.database, &actual.database),
    ];
    let mut items = Vec::new();
    for (dimension, expected_value, actual_value) in dimensions {
        if expected_value != actual_value {
            items.push(DriftItem {
                dimension: dimension.into(),
                expected: expected_value.into(),
                actual: actual_value.into(),
            });
        }
    }
    Ok(items)
}

/// 批次裁定结果。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BatchVerdict {
    /// 全员健康同版本且 `advance` 通过 → 扩批
    Expand,
    /// 冻结扩批（离线/失败/版本漂移/缺回执/advance 拒绝）
    Freeze(String),
    /// 暂停批次（冲突回执/审批过期）
    Pause(String),
}

/// 按去重后的计数回执裁定批次：审批过期或冲突回执暂停；离线/失败/版本漂移/缺回执
/// 冻结；其余组合 Task 1 `advance` 决定扩批。
pub fn batch_verdict(
    batch: &BatchRecord,
    plan: &PlanRecord,
    receipts: &[RolloutReceipt],
    now_ms: u64,
) -> BatchVerdict {
    if now_ms >= plan.approval_valid_until_ms {
        return BatchVerdict::Pause("approval-expired".into());
    }
    // 只计数本批、本计划摘要、本尝试号的回执；按 (device_id, batch_id, attempt) 去重。
    let mut counted: Vec<&RolloutReceipt> = Vec::new();
    for receipt in receipts {
        if receipt.batch_id != batch.batch_id
            || receipt.plan_digest != plan.plan_digest
            || receipt.attempt != batch.attempt
        {
            continue;
        }
        if let Some(seen) = counted.iter().find(|r| r.device_id == receipt.device_id) {
            if seen.healthy != receipt.healthy
                || seen.version != receipt.version
                || seen.offline != receipt.offline
                || seen.artifact_digest != receipt.artifact_digest
            {
                return BatchVerdict::Pause(format!("receipt-conflict: {}", receipt.device_id));
            }
            continue;
        }
        counted.push(receipt);
    }
    if let Some(bad) = counted.iter().find(|r| r.offline) {
        return BatchVerdict::Freeze(format!("offline: {}", bad.device_id));
    }
    if let Some(bad) = counted.iter().find(|r| !r.healthy) {
        return BatchVerdict::Freeze(format!("failed: {}", bad.device_id));
    }
    if let Some(bad) = counted.iter().find(|r| r.version != plan.version_label) {
        return BatchVerdict::Freeze(format!("version-drift: {}", bad.device_id));
    }
    for target in &batch.targets {
        if !counted.iter().any(|r| &r.device_id == target) {
            return BatchVerdict::Freeze(format!("missing: {target}"));
        }
    }
    // 不得重写 advance 语义：必须组合调用 Task 1 的 `advance`。
    let triples: Vec<(&str, &str, bool)> = counted
        .iter()
        .map(|r| (r.device_id.as_str(), r.plan_digest.as_str(), r.healthy))
        .collect();
    let targets: Vec<&str> = batch.targets.iter().map(String::as_str).collect();
    if advance(&targets, &plan.plan_digest, &triples) {
        BatchVerdict::Expand
    } else {
        BatchVerdict::Freeze("advance-refused".into())
    }
}

/// 交付与运维台账：环境 / 回退点 / 计划 / 批次 / 实际回执。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct RolloutStore {
    #[serde(default)]
    pub environments: BTreeMap<String, EnvironmentRecord>,
    #[serde(default)]
    pub rollback_points: BTreeMap<String, RollbackPoint>,
    #[serde(default)]
    pub plans: BTreeMap<String, PlanRecord>,
    #[serde(default)]
    pub batches: BTreeMap<String, BatchRecord>,
    #[serde(default)]
    pub receipts: Vec<RolloutReceipt>,
}

fn check_targets(targets: &[String]) -> Result<(), String> {
    if targets.is_empty() {
        return Err("目标集合不得为空".into());
    }
    let mut seen = BTreeSet::new();
    for target in targets {
        if target.is_empty() {
            return Err("目标集合不得含空串".into());
        }
        if !seen.insert(target.as_str()) {
            return Err(format!("目标集合存在重复目标: {target}"));
        }
    }
    Ok(())
}

impl RolloutStore {
    /// 设置环境记录：env_id/name/org/space 非空；同 id 整体替换。
    pub fn set_environment(&mut self, env: EnvironmentRecord) -> Result<(), String> {
        if env.env_id.is_empty() {
            return Err("环境 ID 不得为空".into());
        }
        if env.organization.is_empty() {
            return Err("环境所属组织不得为空".into());
        }
        if env.space_id.is_empty() {
            return Err("环境所属空间不得为空".into());
        }
        if env.name.is_empty() {
            return Err("环境名称不得为空".into());
        }
        self.environments.insert(env.env_id.clone(), env);
        Ok(())
    }

    /// 设置回退点：id/env/artifact_digest/version_label 非空；已验证时验真者与验真时间必填；
    /// 同 id 整体替换。
    pub fn set_rollback_point(&mut self, point: RollbackPoint) -> Result<(), String> {
        if point.point_id.is_empty() {
            return Err("回退点 ID 不得为空".into());
        }
        if point.env_id.is_empty() {
            return Err("回退点环境不得为空".into());
        }
        if point.artifact_digest.is_empty() {
            return Err("回退点制品摘要不得为空".into());
        }
        if point.version_label.is_empty() {
            return Err("回退点版本标签不得为空".into());
        }
        if point.verified && (point.verified_by.is_empty() || point.verified_at_ms == 0) {
            return Err(format!(
                "已验证回退点须记录验真者与验真时间（rollback-point）: {}",
                point.point_id
            ));
        }
        self.rollback_points.insert(point.point_id.clone(), point);
        Ok(())
    }

    /// 提交发布计划：plan_id 已存在 → Ok 幂等忽略；否则校验字段、目标集合、Draft 状态、
    /// 目标状态环境一致，并由 store 重算写入审批摘要。
    pub fn submit_plan(&mut self, mut plan: PlanRecord) -> Result<(), String> {
        if plan.plan_id.is_empty() {
            return Err("发布计划 ID 不得为空".into());
        }
        if self.plans.contains_key(&plan.plan_id) {
            return Ok(());
        }
        for (label, value) in [
            ("所属组织", &plan.organization),
            ("所属空间", &plan.space_id),
            ("发布环境", &plan.env_id),
            ("制品摘要", &plan.artifact_digest),
            ("版本标签", &plan.version_label),
            ("回退点引用", &plan.rollback_point_id),
            ("设备组", &plan.device_group),
            ("提交人", &plan.submitted_by),
        ] {
            if value.is_empty() {
                return Err(format!("发布计划{label}不得为空: {}", plan.plan_id));
            }
        }
        check_targets(&plan.targets)?;
        if plan.state != PlanState::Draft {
            return Err(format!(
                "新提交发布计划必须为 Draft（state）: {:?}",
                plan.state
            ));
        }
        if plan.target_state.env_id != plan.env_id {
            return Err(format!(
                "目标状态环境与计划环境不符（env）: {} != {}",
                plan.target_state.env_id, plan.env_id
            ));
        }
        plan.plan_digest = plan_digest_of(&plan);
        if !plan.plan_digest.starts_with("sha256:") || plan.plan_digest.len() != "sha256:".len() + 64 {
            return Err(format!("重算审批摘要非法（digest）: {}", plan.plan_digest));
        }
        self.plans.insert(plan.plan_id.clone(), plan);
        Ok(())
    }

    /// 批准发布计划：必须 Draft；批准者非空且不得为提交人（自批拒绝）；有效期晚于批准时间。
    pub fn approve_plan(
        &mut self,
        plan_id: &str,
        approver: &str,
        approved_at_ms: u64,
        valid_until_ms: u64,
    ) -> Result<(), String> {
        let plan = self
            .plans
            .get_mut(plan_id)
            .ok_or_else(|| format!("发布计划不存在: {plan_id}"))?;
        if plan.state != PlanState::Draft {
            return Err(format!(
                "仅 Draft 计划可批准（state）: {:?}",
                plan.state
            ));
        }
        if approver.is_empty() || approver == plan.submitted_by {
            return Err(format!(
                "计划与批准须分离（separation）: approver={approver:?} submitted_by={:?}",
                plan.submitted_by
            ));
        }
        if valid_until_ms <= approved_at_ms {
            return Err(format!(
                "审批有效期必须晚于批准时间: valid_until_ms={valid_until_ms} approved_at_ms={approved_at_ms}"
            ));
        }
        plan.approved_by = approver.to_string();
        plan.approved_at_ms = approved_at_ms;
        plan.approval_valid_until_ms = valid_until_ms;
        plan.state = PlanState::Approved;
        Ok(())
    }

    /// 创建发布批次：batch_id 已存在 → Ok 幂等忽略；计划须 Approved/Executing；
    /// 环境/设备组一致、目标非空无重复且为计划目标子集；attempt 从 1 起；初始 Planned。
    /// 入库后计划 Approved → Executing。
    pub fn create_batch(&mut self, batch: BatchRecord) -> Result<(), String> {
        if batch.batch_id.is_empty() {
            return Err("发布批次 ID 不得为空".into());
        }
        if self.batches.contains_key(&batch.batch_id) {
            return Ok(());
        }
        let plan = self
            .plans
            .get(&batch.plan_id)
            .ok_or_else(|| format!("发布计划不存在: {}", batch.plan_id))?;
        if !matches!(plan.state, PlanState::Approved | PlanState::Executing) {
            return Err(format!(
                "计划状态不可创建批次（state）: {:?}",
                plan.state
            ));
        }
        if batch.env_id != plan.env_id {
            return Err(format!(
                "批次环境与计划不符（env）: {} != {}",
                batch.env_id, plan.env_id
            ));
        }
        if batch.device_group != plan.device_group {
            return Err(format!(
                "批次设备组与计划不符（device_group）: {} != {}",
                batch.device_group, plan.device_group
            ));
        }
        check_targets(&batch.targets)?;
        if let Some(extra) = batch.targets.iter().find(|t| !plan.targets.contains(t)) {
            return Err(format!("批次目标不在计划目标集合内: {extra}"));
        }
        if batch.attempt < 1 {
            return Err(format!("批次尝试号必须从 1 起: {}", batch.attempt));
        }
        if batch.state != BatchState::Planned {
            return Err(format!(
                "新创建批次必须为 Planned（state）: {:?}",
                batch.state
            ));
        }
        let plan_id = batch.plan_id.clone();
        self.batches.insert(batch.batch_id.clone(), batch);
        if let Some(plan) = self.plans.get_mut(&plan_id) {
            if plan.state == PlanState::Approved {
                plan.state = PlanState::Executing;
            }
        }
        Ok(())
    }

    /// 批次状态迁移：Planned → Active|Paused|Frozen；Active → Completed|Paused|Frozen；
    /// Paused → Active|Frozen|RolledBack；Frozen → Active|RolledBack（Frozen → Active 为
    /// 回滚复测后重投同批次，attempt + 1）；Completed → RolledBack；RolledBack 终态。
    /// 同态重复 → Ok 幂等（忽略 reason）；`reason` 原样写入。
    pub fn set_batch_state(
        &mut self,
        batch_id: &str,
        state: BatchState,
        reason: Option<String>,
    ) -> Result<(), String> {
        let batch = self
            .batches
            .get_mut(batch_id)
            .ok_or_else(|| format!("发布批次不存在: {batch_id}"))?;
        if batch.state == state {
            return Ok(());
        }
        let allowed = matches!(
            (batch.state, state),
            (
                BatchState::Planned,
                BatchState::Active | BatchState::Paused | BatchState::Frozen
            ) | (
                BatchState::Active,
                BatchState::Completed | BatchState::Paused | BatchState::Frozen
            ) | (
                BatchState::Paused,
                BatchState::Active | BatchState::Frozen | BatchState::RolledBack
            ) | (
                BatchState::Frozen,
                BatchState::Active | BatchState::RolledBack
            ) | (BatchState::Completed, BatchState::RolledBack)
        );
        if !allowed {
            return Err(format!(
                "非法批次状态迁移（state）: {:?} → {:?}",
                batch.state, state
            ));
        }
        if batch.state == BatchState::Frozen && state == BatchState::Active {
            batch.attempt += 1;
        }
        batch.state = state;
        batch.reason = reason;
        Ok(())
    }

    /// 记录实际回执：字段非空、attempt 从 1 起、批次须存在；离线不得成功；
    /// 完全相同的回执幂等忽略；同键不同内容允许追加（冲突由 `batch_verdict` 判暂停）。
    pub fn record_receipt(&mut self, receipt: RolloutReceipt) -> Result<(), String> {
        for (label, value) in [
            ("设备 ID", &receipt.device_id),
            ("批次 ID", &receipt.batch_id),
            ("计划摘要", &receipt.plan_digest),
            ("制品摘要", &receipt.artifact_digest),
            ("设备版本", &receipt.version),
        ] {
            if value.is_empty() {
                return Err(format!("回执{label}不得为空"));
            }
        }
        if receipt.attempt < 1 {
            return Err(format!("回执尝试号必须从 1 起: {}", receipt.attempt));
        }
        if !self.batches.contains_key(&receipt.batch_id) {
            return Err(format!("回执引用的发布批次不存在: {}", receipt.batch_id));
        }
        if receipt.offline && receipt.healthy {
            return Err(format!(
                "离线设备不得生成成功回执（offline）: {}",
                receipt.device_id
            ));
        }
        if self.receipts.contains(&receipt) {
            return Ok(());
        }
        self.receipts.push(receipt);
        Ok(())
    }

    /// 授权回退：计划/批次存在；授权人非空；计划引用的回退点已验证且环境相符；
    /// 批次归属该计划；已 RolledBack 的同计划/批次 → Ok 幂等忽略；否则批次须为
    /// Active/Paused/Frozen/Completed，置计划与批次为 RolledBack 并记录授权者。
    pub fn apply_rollback(
        &mut self,
        plan_id: &str,
        batch_id: &str,
        authorized_by: &str,
        _at_ms: u64,
    ) -> Result<(), String> {
        let (rollback_point_id, plan_env_id) = {
            let plan = self
                .plans
                .get(plan_id)
                .ok_or_else(|| format!("发布计划不存在: {plan_id}"))?;
            (plan.rollback_point_id.clone(), plan.env_id.clone())
        };
        let (batch_plan_id, batch_state) = {
            let batch = self
                .batches
                .get(batch_id)
                .ok_or_else(|| format!("发布批次不存在: {batch_id}"))?;
            (batch.plan_id.clone(), batch.state)
        };
        if authorized_by.is_empty() {
            return Err("回退授权人不得为空（authorized_by）".into());
        }
        let point = self
            .rollback_points
            .get(&rollback_point_id)
            .ok_or_else(|| format!("回退点缺失（rollback-point）: {rollback_point_id}"))?;
        if !point.verified {
            return Err(format!("回退点未验证（rollback-point）: {rollback_point_id}"));
        }
        if point.env_id != plan_env_id {
            return Err(format!(
                "回退点环境不符（rollback-point）: {} != {plan_env_id}",
                point.env_id
            ));
        }
        if batch_plan_id != plan_id {
            return Err(format!(
                "批次不属于该发布计划: {batch_plan_id} != {plan_id}"
            ));
        }
        if batch_state == BatchState::RolledBack {
            return Ok(());
        }
        if !matches!(
            batch_state,
            BatchState::Active | BatchState::Paused | BatchState::Frozen | BatchState::Completed
        ) {
            return Err(format!(
                "批次状态不可回滚（state）: {:?}",
                batch_state
            ));
        }
        if let Some(plan) = self.plans.get_mut(plan_id) {
            plan.state = PlanState::RolledBack;
        }
        if let Some(batch) = self.batches.get_mut(batch_id) {
            batch.state = BatchState::RolledBack;
            batch.reason = Some(format!("rollback: {authorized_by}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod rollout_tests {
    use super::*;

    fn env_state(env_id: &str) -> EnvState {
        EnvState {
            env_id: env_id.into(),
            cluster: "cluster-a".into(),
            network: "net-a".into(),
            config: "cfg-v1".into(),
            storage: "storage-a".into(),
            database: "db-v1".into(),
        }
    }

    fn draft_plan(plan_id: &str) -> PlanRecord {
        PlanRecord {
            plan_id: plan_id.into(),
            organization: "org-alpha".into(),
            space_id: "space-proj".into(),
            env_id: "env-test".into(),
            artifact_digest: "sha256:artifact-v1".into(),
            version_label: "v1.0.0".into(),
            change_diff: "diff --git a/app b/app".into(),
            submitted_by: "alice".into(),
            approved_by: String::new(),
            approved_at_ms: 0,
            approval_valid_until_ms: 0,
            rollback_point_id: "rp-1".into(),
            target_state: env_state("env-test"),
            device_group: "group-edge".into(),
            targets: vec!["d1".into(), "d2".into()],
            plan_digest: String::new(),
            state: PlanState::Draft,
        }
    }

    fn environment(env_id: &str) -> EnvironmentRecord {
        EnvironmentRecord {
            env_id: env_id.into(),
            organization: "org-alpha".into(),
            space_id: "space-proj".into(),
            name: format!("环境 {env_id}"),
            stage: EnvStage::Test,
        }
    }

    fn verified_point(point_id: &str, env_id: &str) -> RollbackPoint {
        RollbackPoint {
            point_id: point_id.into(),
            env_id: env_id.into(),
            artifact_digest: "sha256:artifact-v0".into(),
            version_label: "v0.9.0".into(),
            verified: true,
            verified_by: "qa-lead".into(),
            verified_at_ms: 9_000,
        }
    }

    fn batch_record(batch_id: &str, plan_id: &str, targets: Vec<&str>) -> BatchRecord {
        BatchRecord {
            batch_id: batch_id.into(),
            plan_id: plan_id.into(),
            env_id: "env-test".into(),
            device_group: "group-edge".into(),
            targets: targets.into_iter().map(Into::into).collect(),
            attempt: 1,
            state: BatchState::Planned,
            reason: None,
        }
    }

    fn receipt_for(
        plan: &PlanRecord,
        batch_id: &str,
        attempt: u32,
        device: &str,
        healthy: bool,
        offline: bool,
        version: &str,
    ) -> RolloutReceipt {
        RolloutReceipt {
            device_id: device.into(),
            batch_id: batch_id.into(),
            plan_digest: plan.plan_digest.clone(),
            artifact_digest: plan.artifact_digest.clone(),
            attempt,
            healthy,
            offline,
            version: version.into(),
            at_ms: 50,
        }
    }

    #[test]
    fn plan_digest_binds_content_and_approval_separates_duties() {
        let plan = draft_plan("plan-1");
        let baseline = plan_digest_of(&plan);
        assert!(baseline.starts_with("sha256:"), "{baseline}");
        assert_eq!(baseline.len(), "sha256:".len() + 64, "sha256 hex 摘要长度");
        assert_eq!(plan_digest_of(&plan), baseline, "摘要必须确定");
        assert_eq!(
            compute_plan_digest(
                &plan.organization,
                &plan.space_id,
                &plan.env_id,
                &plan.artifact_digest,
                &plan.version_label,
                &plan.change_diff,
                &plan.rollback_point_id,
                &plan.device_group,
                &plan.targets,
                &plan.target_state,
            ),
            baseline,
            "纯函数与记录视图一致"
        );

        let mut changed = plan.clone();
        changed.artifact_digest = "sha256:artifact-v2".into();
        assert_ne!(plan_digest_of(&changed), baseline, "制品摘要必须绑定");
        changed = plan.clone();
        changed.env_id = "env-prod".into();
        assert_ne!(plan_digest_of(&changed), baseline, "环境必须绑定");
        changed = plan.clone();
        changed.version_label = "v1.0.1".into();
        assert_ne!(plan_digest_of(&changed), baseline, "版本标签必须绑定");
        changed = plan.clone();
        changed.change_diff = "diff --git a/other b/other".into();
        assert_ne!(plan_digest_of(&changed), baseline, "变更差异必须绑定");
        changed = plan.clone();
        changed.rollback_point_id = "rp-2".into();
        assert_ne!(plan_digest_of(&changed), baseline, "回退点必须绑定");
        changed = plan.clone();
        changed.device_group = "group-cloud".into();
        assert_ne!(plan_digest_of(&changed), baseline, "设备组必须绑定");
        changed = plan.clone();
        changed.targets.push("d3".into());
        assert_ne!(plan_digest_of(&changed), baseline, "目标集合必须绑定");
        for mutate in [
            |s: &mut EnvState| s.env_id = "env-prod".into(),
            |s: &mut EnvState| s.cluster = "cluster-b".into(),
            |s: &mut EnvState| s.network = "net-b".into(),
            |s: &mut EnvState| s.config = "cfg-v2".into(),
            |s: &mut EnvState| s.storage = "storage-b".into(),
            |s: &mut EnvState| s.database = "db-v2".into(),
        ] {
            let mut changed = plan.clone();
            mutate(&mut changed.target_state);
            assert_ne!(
                plan_digest_of(&changed),
                baseline,
                "目标状态任一分维/环境必须绑定"
            );
        }

        let mut approver_changed = plan.clone();
        approver_changed.submitted_by = "carol".into();
        approver_changed.approved_by = "bob".into();
        approver_changed.approved_at_ms = 123;
        approver_changed.approval_valid_until_ms = 999;
        approver_changed.state = PlanState::Approved;
        assert_eq!(
            plan_digest_of(&approver_changed),
            baseline,
            "批准者/时间戳/状态不得进入摘要"
        );

        let mut store = RolloutStore::default();
        store.set_environment(environment("env-test")).unwrap();
        store.set_rollback_point(verified_point("rp-1", "env-test")).unwrap();
        store.submit_plan(plan.clone()).unwrap();
        let stored = store.plans["plan-1"].clone();
        assert_eq!(stored.plan_digest, baseline, "store 必须重算写入摘要");
        assert_eq!(stored.state, PlanState::Draft);
        let mut duplicate = plan.clone();
        duplicate.version_label = "v9".into();
        store.submit_plan(duplicate).unwrap();
        assert_eq!(store.plans["plan-1"], stored, "重复提交同 ID 幂等忽略");

        // 自批拒绝（计划/批准分离）
        let err = store.approve_plan("plan-1", "alice", 100, 200).unwrap_err();
        assert!(err.contains("separation"), "{err}");
        assert_eq!(store.plans["plan-1"].state, PlanState::Draft);
        // 有效期必须晚于批准时间
        assert!(store.approve_plan("plan-1", "bob", 200, 200).is_err());
        store.approve_plan("plan-1", "bob", 100, 200).unwrap();
        let approved = store.plans["plan-1"].clone();
        assert_eq!(approved.state, PlanState::Approved);
        assert_eq!(approved.approved_by, "bob");
        assert_eq!(approved.approved_at_ms, 100);
        assert_eq!(approved.approval_valid_until_ms, 200);
        assert_eq!(approved.plan_digest, baseline, "批准不改变摘要");

        let points = store.rollback_points.clone();
        // 全通过
        assert!(may_execute(&approved, &points, "exec-1", 150).is_ok());
        // 审批过期（now_ms >= valid_until）
        let err = may_execute(&approved, &points, "exec-1", 200).unwrap_err();
        assert!(err.contains("approval-expired"), "{err}");
        // 执行者与批准者相同 / 执行者为空
        let err = may_execute(&approved, &points, "bob", 150).unwrap_err();
        assert!(err.contains("separation"), "{err}");
        let err = may_execute(&approved, &points, "", 150).unwrap_err();
        assert!(err.contains("separation"), "{err}");
        // 回退点缺失 / 未验证 / 环境不符
        let mut missing = points.clone();
        missing.remove("rp-1");
        let err = may_execute(&approved, &missing, "exec-1", 150).unwrap_err();
        assert!(err.contains("rollback-point"), "{err}");
        let mut unverified = points.clone();
        unverified.get_mut("rp-1").unwrap().verified = false;
        let err = may_execute(&approved, &unverified, "exec-1", 150).unwrap_err();
        assert!(err.contains("rollback-point"), "{err}");
        let mut wrong_env = points.clone();
        wrong_env.get_mut("rp-1").unwrap().env_id = "env-prod".into();
        let err = may_execute(&approved, &wrong_env, "exec-1", 150).unwrap_err();
        assert!(err.contains("rollback-point"), "{err}");
        // 摘要被篡改 / 内容改动后摘要不符
        let mut tampered_digest = approved.clone();
        tampered_digest.plan_digest = "sha256:tampered".into();
        let err = may_execute(&tampered_digest, &points, "exec-1", 150).unwrap_err();
        assert!(err.contains("digest"), "{err}");
        let mut tampered_content = approved.clone();
        tampered_content.artifact_digest = "sha256:artifact-v9".into();
        let err = may_execute(&tampered_content, &points, "exec-1", 150).unwrap_err();
        assert!(err.contains("digest"), "{err}");
        // 状态闸门
        let mut paused = approved.clone();
        paused.state = PlanState::Paused;
        let err = may_execute(&paused, &points, "exec-1", 150).unwrap_err();
        assert!(err.contains("state"), "{err}");
        let mut executing = approved.clone();
        executing.state = PlanState::Executing;
        assert!(may_execute(&executing, &points, "exec-1", 150).is_ok());
    }

    #[test]
    fn batch_verdict_composes_advance_and_pauses_on_conflict_or_offline() {
        let mut store = RolloutStore::default();
        store.set_environment(environment("env-test")).unwrap();
        store.set_rollback_point(verified_point("rp-1", "env-test")).unwrap();
        store.submit_plan(draft_plan("plan-1")).unwrap();
        store.approve_plan("plan-1", "bob", 100, 2_000).unwrap();
        let plan = store.plans["plan-1"].clone();
        store
            .create_batch(batch_record("batch-1", "plan-1", vec!["d1", "d2"]))
            .unwrap();
        assert_eq!(store.plans["plan-1"].state, PlanState::Executing);
        store.set_batch_state("batch-1", BatchState::Active, None).unwrap();
        let batch = store.batches["batch-1"].clone();

        let d1_ok = receipt_for(&plan, "batch-1", 1, "d1", true, false, "v1.0.0");
        let d2_ok = receipt_for(&plan, "batch-1", 1, "d2", true, false, "v1.0.0");
        let ok = vec![d1_ok.clone(), d2_ok.clone()];
        assert_eq!(
            batch_verdict(&batch, &plan, &ok, 1_500),
            BatchVerdict::Expand,
            "全员健康同版本 → 组合 advance 扩批"
        );

        // 同键同内容回执去重后仍扩批
        let mut with_duplicate = ok.clone();
        with_duplicate.push(d1_ok.clone());
        assert_eq!(
            batch_verdict(&batch, &plan, &with_duplicate, 1_500),
            BatchVerdict::Expand,
            "重复同容回执去重"
        );

        // 非本批 / 旧 attempt / 错计划摘要的回执一律忽略
        let mut ignored = ok.clone();
        ignored.push(receipt_for(&plan, "batch-other", 1, "d3", false, true, "v0"));
        ignored.push(receipt_for(&plan, "batch-1", 2, "d3", false, true, "v0"));
        let mut wrong_digest = receipt_for(&plan, "batch-1", 1, "d3", false, true, "v0");
        wrong_digest.plan_digest = "sha256:other".into();
        ignored.push(wrong_digest.clone());
        assert_eq!(
            batch_verdict(&batch, &plan, &ignored, 1_500),
            BatchVerdict::Expand,
            "无关回执不得影响裁定"
        );
        // 被忽略的回执也不能补缺回执
        let mut missing_with_ignored = vec![d1_ok.clone()];
        missing_with_ignored.push(wrong_digest);
        missing_with_ignored.push(receipt_for(&plan, "batch-1", 2, "d2", true, false, "v1.0.0"));
        assert_eq!(
            batch_verdict(&batch, &plan, &missing_with_ignored, 1_500),
            BatchVerdict::Freeze("missing: d2".into())
        );

        // 缺回执
        assert_eq!(
            batch_verdict(&batch, &plan, &ok[..1], 1_500),
            BatchVerdict::Freeze("missing: d2".into())
        );

        // 离线回执不成功且不扩批；离线+健康在 store 层被拒
        let err = store
            .record_receipt(receipt_for(&plan, "batch-1", 1, "d1", true, true, "v1.0.0"))
            .unwrap_err();
        assert!(err.contains("offline"), "{err}");
        assert!(store.receipts.is_empty(), "离线成功回执不得入库");
        store
            .record_receipt(receipt_for(&plan, "batch-1", 1, "d1", false, true, "v1.0.0"))
            .unwrap();
        assert_eq!(store.receipts.len(), 1);
        let offline = vec![
            receipt_for(&plan, "batch-1", 1, "d1", false, true, "v1.0.0"),
            d2_ok.clone(),
        ];
        assert_eq!(
            batch_verdict(&batch, &plan, &offline, 1_500),
            BatchVerdict::Freeze("offline: d1".into())
        );

        // 健康失败
        let failed = vec![
            receipt_for(&plan, "batch-1", 1, "d1", false, false, "v1.0.0"),
            d2_ok.clone(),
        ];
        assert_eq!(
            batch_verdict(&batch, &plan, &failed, 1_500),
            BatchVerdict::Freeze("failed: d1".into())
        );

        // 版本漂移
        let version_drift = vec![
            receipt_for(&plan, "batch-1", 1, "d1", true, false, "v0.9.0"),
            d2_ok.clone(),
        ];
        assert_eq!(
            batch_verdict(&batch, &plan, &version_drift, 1_500),
            BatchVerdict::Freeze("version-drift: d1".into())
        );

        // 冲突回执（同键不同内容）单独暂停
        let conflict = vec![
            d1_ok.clone(),
            receipt_for(&plan, "batch-1", 1, "d1", true, false, "v0.9.0"),
        ];
        assert_eq!(
            batch_verdict(&batch, &plan, &conflict, 1_500),
            BatchVerdict::Pause("receipt-conflict: d1".into())
        );
        let conflict_failed = vec![
            d1_ok.clone(),
            receipt_for(&plan, "batch-1", 1, "d1", false, false, "v1.0.0"),
        ];
        assert_eq!(
            batch_verdict(&batch, &plan, &conflict_failed, 1_500),
            BatchVerdict::Pause("receipt-conflict: d1".into())
        );

        // 组合 advance：额外设备健康回执使 advance 拒绝（并非仅检查目标全员健康）
        let mut extra = ok.clone();
        extra.push(receipt_for(&plan, "batch-1", 1, "d3", true, false, "v1.0.0"));
        assert_eq!(
            batch_verdict(&batch, &plan, &extra, 1_500),
            BatchVerdict::Freeze("advance-refused".into())
        );

        // 审批过期停止（包含边界）
        assert_eq!(
            batch_verdict(&batch, &plan, &ok, 2_000),
            BatchVerdict::Pause("approval-expired".into())
        );
    }

    #[test]
    fn drift_check_reports_five_dimensions() {
        let expected = env_state("env-test");
        assert!(drift_check(&expected, &expected).unwrap().is_empty());

        let cases: [(&str, fn(&mut EnvState)); 5] = [
            ("cluster", |s| s.cluster = "cluster-b".into()),
            ("network", |s| s.network = "net-b".into()),
            ("config", |s| s.config = "cfg-v2".into()),
            ("storage", |s| s.storage = "storage-b".into()),
            ("database", |s| s.database = "db-v2".into()),
        ];
        for (dimension, mutate) in cases {
            let mut actual = expected.clone();
            mutate(&mut actual);
            let items = drift_check(&expected, &actual).unwrap();
            assert_eq!(items.len(), 1, "{dimension} 单维漂移");
            assert_eq!(items[0].dimension, dimension);
            let expected_value = match dimension {
                "cluster" => &expected.cluster,
                "network" => &expected.network,
                "config" => &expected.config,
                "storage" => &expected.storage,
                "database" => &expected.database,
                _ => unreachable!(),
            };
            let actual_value = match dimension {
                "cluster" => &actual.cluster,
                "network" => &actual.network,
                "config" => &actual.config,
                "storage" => &actual.storage,
                "database" => &actual.database,
                _ => unreachable!(),
            };
            assert_eq!(&items[0].expected, expected_value);
            assert_eq!(&items[0].actual, actual_value);
        }

        // 多维漂移按固定维度顺序报告
        let mut multi = expected.clone();
        multi.cluster = "cluster-b".into();
        multi.config = "cfg-v2".into();
        multi.database = "db-v2".into();
        let items = drift_check(&expected, &multi).unwrap();
        assert_eq!(
            items.iter().map(|i| i.dimension.as_str()).collect::<Vec<_>>(),
            vec!["cluster", "config", "database"]
        );

        // env 不符
        let mut other_env = expected.clone();
        other_env.env_id = "env-prod".into();
        let err = drift_check(&expected, &other_env).unwrap_err();
        assert!(err.contains("env"), "{err}");
    }
}
