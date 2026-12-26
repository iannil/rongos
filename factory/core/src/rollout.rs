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
    if now_ms < plan.approved_at_ms || now_ms >= plan.approval_valid_until_ms {
        return Err(format!(
            "审批已过期（approval-expired）: now_ms={now_ms} valid_until_ms={}",
            plan.approval_valid_until_ms
        ));
    }
    check_approval(plan, rollback_points)?;
    if executor.is_empty() || executor == plan.approved_by || executor == plan.submitted_by {
        return Err(format!(
            "计划、批准与执行须分离（separation）: executor={executor:?}"
        ));
    }
    Ok(())
}

fn check_approval(
    plan: &PlanRecord,
    rollback_points: &BTreeMap<String, RollbackPoint>,
) -> Result<(), String> {
    if plan.approved_by.is_empty()
        || plan.submitted_by.is_empty()
        || plan.approved_by == plan.submitted_by
        || plan.approved_at_ms >= plan.approval_valid_until_ms
    {
        return Err("计划审批记录无效（separation/approval-expired）".into());
    }
    match rollback_points.get(&plan.rollback_point_id) {
        None => {
            return Err(format!(
                "回退点缺失（rollback-point）: {}",
                plan.rollback_point_id
            ));
        }
        Some(point) if !point.verified => {
            return Err(format!(
                "回退点未验证（rollback-point）: {}",
                plan.rollback_point_id
            ));
        }
        Some(point) if point.env_id != plan.env_id => {
            return Err(format!(
                "回退点环境不符（rollback-point）: {} != {}",
                point.env_id, plan.env_id
            ));
        }
        Some(_) => {}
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
    if now_ms < plan.approved_at_ms || now_ms >= plan.approval_valid_until_ms {
        return BatchVerdict::Pause("approval-expired".into());
    }
    if !matches!(
        plan.state,
        PlanState::Approved | PlanState::Executing | PlanState::Completed
    ) || batch.state == BatchState::RolledBack
        || batch.plan_id != plan.plan_id
        || batch.env_id != plan.env_id
        || batch.device_group != plan.device_group
        || batch.attempt == 0
        || plan.plan_digest != plan_digest_of(plan)
        || batch.targets.iter().any(|t| !plan.targets.contains(t))
    {
        return BatchVerdict::Pause("plan-mismatch".into());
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
    if let Some(bad) = counted
        .iter()
        .find(|r| r.artifact_digest != plan.artifact_digest)
    {
        return BatchVerdict::Freeze(format!("artifact-drift: {}", bad.device_id));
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
    /// 授权前观察只作留痕，永不提升为当前尝试的有效证据。
    #[serde(default)]
    pub pending_receipts: Vec<RolloutReceipt>,
    /// 旧快照没有重试授权记录。不能仅凭非首轮尝试号认定旧预置回执有效。
    #[serde(default)]
    pub authorized_retries: BTreeMap<String, u32>,
    /// 已授权重试轮的服务端开始时间。暂停恢复、重复激活不得刷新窗口。
    #[serde(default)]
    pub retry_started_ms: BTreeMap<String, u64>,
    /// 旧 Frozen → Active 可能已发出的编号。仅用于避开旧轮次，不代表执行授权。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub legacy_attempt_ceiling: BTreeMap<String, u32>,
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
    /// 同 id 必须保持环境、制品及版本不变；允许撤销、重新验真。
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
        if let Some(old) = self.rollback_points.get(&point.point_id) {
            if point.env_id != old.env_id || point.artifact_digest != old.artifact_digest
                || point.version_label != old.version_label
            {
                return Err("回退点环境、制品或版本冲突（rollback-point）".into());
            }
        }
        self.rollback_points.insert(point.point_id.clone(), point);
        Ok(())
    }

    /// 提交发布计划：同一提交者重放相同内容幂等；否则校验字段、目标集合、Draft 状态、
    /// 目标状态环境一致，并由 store 重算写入审批摘要。
    pub fn submit_plan(&mut self, mut plan: PlanRecord) -> Result<(), String> {
        if plan.plan_id.is_empty() {
            return Err("发布计划 ID 不得为空".into());
        }
        if let Some(old) = self.plans.get(&plan.plan_id) {
            if old.submitted_by != plan.submitted_by || old.plan_digest != plan_digest_of(&plan)
                || old.plan_digest != plan_digest_of(old)
            {
                return Err(format!("发布计划 ID 内容冲突: {}", plan.plan_id));
            }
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

    /// 完成标记本身不构成扩批凭据。回放时按原审批窗口核验证据，
    /// 当前有效期由执行入口使用服务端时间单独核验。
    fn proven(&self, plan: &PlanRecord, batch: &BatchRecord) -> bool {
        batch.state == BatchState::Completed
            && batch_verdict(batch, plan, &self.receipts, plan.approved_at_ms)
                == BatchVerdict::Expand
    }

    fn check_batch(&self, batch: &BatchRecord, plan: &PlanRecord) -> Result<(), String> {
        if batch.env_id != plan.env_id || batch.device_group != plan.device_group {
            return Err("批次环境或设备组与计划不符（env/device_group）".into());
        }
        check_targets(&batch.targets)?;
        if batch.targets.iter().any(|t| !plan.targets.contains(t)) {
            return Err("批次目标不在计划目标集合内".into());
        }
        for prior in self
            .batches
            .values()
            .filter(|b| b.plan_id == plan.plan_id && b.batch_id != batch.batch_id)
        {
            if !self.proven(plan, prior) {
                return Err(format!(
                    "同计划批次 {} 未完成或缺少健康证明",
                    prior.batch_id
                ));
            }
            if prior.targets.iter().any(|t| batch.targets.contains(t)) {
                return Err(format!("目标已由批次 {} 覆盖", prior.batch_id));
            }
        }
        Ok(())
    }

    /// 创建请求的原始 attempt 固定为 1，当前状态、原因和重试游标由服务端维护。
    fn is_replay(&self, batch: &BatchRecord) -> Result<bool, String> {
        if batch.batch_id.is_empty() || batch.attempt != 1 || batch.state != BatchState::Planned {
            return Err("建批须提供批次 ID、Planned 状态和初始 attempt=1".into());
        }
        let Some(old) = self.batches.get(&batch.batch_id) else {
            return Ok(false);
        };
        if old.plan_id != batch.plan_id
            || old.env_id != batch.env_id
            || old.device_group != batch.device_group
            || old.targets != batch.targets
        {
            return Err(format!("发布批次 ID 内容冲突: {}", batch.batch_id));
        }
        Ok(true)
    }

    /// 旧 WAL 的建批阶段。仅登记 Planned，不能借重放激活任何批次。
    pub fn create_batch(&mut self, mut batch: BatchRecord) -> Result<(), String> {
        if self.is_replay(&batch)? {
            return Ok(());
        }
        let plan = self.plans.get(&batch.plan_id).ok_or("发布计划不存在")?;
        if !matches!(plan.state, PlanState::Approved | PlanState::Executing) {
            return Err(format!("计划状态不可创建批次（state）: {:?}", plan.state));
        }
        check_approval(plan, &self.rollback_points)?;
        self.check_batch(&batch, plan)?;
        batch.reason = None;
        self.plans.get_mut(&batch.plan_id).unwrap().state = PlanState::Executing;
        self.batches.insert(batch.batch_id.clone(), batch);
        Ok(())
    }

    fn check_execution(&self, plan_id: &str, executor: &str, at_ms: u64) -> Result<(), String> {
        let plan = self.plans.get(plan_id).ok_or("发布计划不存在")?;
        may_execute(plan, &self.rollback_points, executor, at_ms)?;
        let env = self
            .environments
            .get(&plan.env_id)
            .ok_or("rollout-env: 环境不存在")?;
        if env.organization != plan.organization || env.space_id != plan.space_id {
            return Err("rollout-env-space: 环境归属不符".into());
        }
        Ok(())
    }

    /// 新建和首次激活作为一次事务。旧 WAL 只写完 Planned 时可补齐首次激活。
    pub fn start_batch(
        &mut self,
        batch: BatchRecord,
        executor: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        if self.is_replay(&batch)? {
            if self.batches[&batch.batch_id].state == BatchState::Planned {
                return self.activate_batch(&batch.batch_id, executor, at_ms);
            }
            return Ok(());
        }
        self.check_execution(&batch.plan_id, executor, at_ms)?;
        let id = batch.batch_id.clone();
        self.create_batch(batch)?;
        self.batches.get_mut(&id).unwrap().state = BatchState::Active;
        Ok(())
    }

    pub fn activate_batch(&mut self, id: &str, executor: &str, at_ms: u64) -> Result<(), String> {
        let batch = self.batches.get(id).ok_or("发布批次不存在")?;
        self.check_execution(&batch.plan_id, executor, at_ms)?;
        self.activate(id, at_ms)
    }

    fn activate(&mut self, id: &str, at_ms: u64) -> Result<(), String> {
        let batch = self.batches.get(id).ok_or("发布批次不存在")?;
        let plan = self.plans.get(&batch.plan_id).ok_or("发布计划不存在")?;
        if plan.state != PlanState::Executing
            || matches!(batch.state, BatchState::Completed | BatchState::RolledBack)
        {
            return Err("计划或批次状态不可激活（state）".into());
        }
        check_approval(plan, &self.rollback_points)?;
        self.check_batch(batch, plan)?;
        let batch = self.batches.get_mut(id).unwrap();
        if batch.state == BatchState::Frozen {
            let reserved = self.legacy_attempt_ceiling.get(id).copied().unwrap_or(0);
            batch.attempt = batch
                .attempt
                .max(reserved)
                .checked_add(1)
                .ok_or("批次尝试号溢出")?;
            self.legacy_attempt_ceiling.remove(id);
            self.authorized_retries.insert(id.into(), batch.attempt);
            self.retry_started_ms.insert(id.into(), at_ms);
        }
        batch.state = BatchState::Active;
        batch.reason = None;
        Ok(())
    }

    /// 手动迁移只能暂停或冻结。重试需要执行人和时间，终态需要实际回执或授权回退。
    pub fn set_batch_state(
        &mut self,
        batch_id: &str,
        state: BatchState,
        reason: Option<String>,
    ) -> Result<(), String> {
        let batch = self.batches.get_mut(batch_id).ok_or("发布批次不存在")?;
        if !matches!(state, BatchState::Paused | BatchState::Frozen) {
            return Err("批次状态需要专用操作（state）".into());
        }
        if batch.state == state {
            return Ok(());
        }
        if !matches!(batch.state, BatchState::Planned | BatchState::Active)
            && !(batch.state == BatchState::Paused && state == BatchState::Frozen)
        {
            return Err(format!(
                "非法批次状态迁移（state）: {:?} → {:?}",
                batch.state, state
            ));
        }
        batch.state = state;
        batch.reason = reason;
        Ok(())
    }

    // 以下导入只服务磁盘上的旧记录，保留已经发生的事实，不能用作执行入口。
    pub(crate) fn import_batch(&mut self, batch: &BatchRecord) -> Result<(), String> {
        if self.batches.contains_key(&batch.batch_id) {
            return Ok(());
        }
        let plan = self.plans.get_mut(&batch.plan_id).ok_or("旧批次缺少计划")?;
        check_targets(&batch.targets)?;
        if batch.batch_id.is_empty()
            || batch.attempt == 0
            || batch.state != BatchState::Planned
            || batch.env_id != plan.env_id
            || batch.device_group != plan.device_group
            || batch.targets.iter().any(|t| !plan.targets.contains(t))
        {
            return Err("旧批次与计划不匹配".into());
        }
        if matches!(plan.state, PlanState::Approved | PlanState::Completed) {
            plan.state = PlanState::Executing;
        }
        self.batches.insert(batch.batch_id.clone(), batch.clone());
        Ok(())
    }

    pub(crate) fn import_batch_state(
        &mut self,
        id: &str,
        state: BatchState,
        reason: Option<String>,
    ) -> Result<(), String> {
        let batch = self.batches.get_mut(id).ok_or("旧状态缺少批次")?;
        // 裸激活不能解冻，但旧版可能已把下一轮编号发给设备。连续 Active
        // 属同态重放，只保留一个上界；重新冻结后才算该轮结束。
        if batch.state == BatchState::Frozen {
            match state {
                BatchState::Active => {
                    self.legacy_attempt_ceiling
                        .entry(id.into())
                        .or_insert_with(|| batch.attempt.saturating_add(1));
                    return Ok(());
                }
                BatchState::Frozen => {
                    if let Some(reserved) = self.legacy_attempt_ceiling.remove(id) {
                        batch.attempt = batch.attempt.max(reserved);
                        batch.reason = reason;
                    }
                    return Ok(());
                }
                BatchState::Paused if self.legacy_attempt_ceiling.contains_key(id) => {
                    // 未授权轮次不能经 Paused → Active 原号恢复。
                    return Ok(());
                }
                _ => (),
            }
        }
        // 跨压缩边界的重复建批与无执行人、时间的旧重试不可区分。
        // 只有 Planned 可首次激活。后续裸完成也不能解除暂停或冻结。
        if batch.state == BatchState::RolledBack
            || batch.state == state
            || (state == BatchState::Active && batch.state != BatchState::Planned)
            || (state == BatchState::Completed && batch.state != BatchState::Active)
        {
            return Ok(());
        }
        batch.state = state;
        batch.reason = reason;
        Ok(())
    }

    pub(crate) fn import_receipt(&mut self, receipt: &RolloutReceipt) -> Result<(), String> {
        if !self.batches.contains_key(&receipt.batch_id) {
            return Err("旧回执缺少批次".into());
        }
        // 旧版没有独立预置区。统一交给 reconcile 处理，避免 WAL 与快照分叉。
        if !self.receipts.contains(receipt) {
            self.receipts.push(receipt.clone());
        }
        Ok(())
    }

    /// 兼容旧版已持久化的分步操作。Completed 必须有匹配回执，绝不接受裸 RolledBack。
    pub(crate) fn replay_batch_state(
        &mut self,
        id: &str,
        state: BatchState,
        reason: Option<String>,
    ) -> Result<(), String> {
        match state {
            BatchState::Active
                if self
                    .batches
                    .get(id)
                    .is_some_and(|b| b.state == BatchState::Planned) =>
            {
                self.activate(id, 0)
            }
            BatchState::Completed => {
                let batch = self.batches.get(id).ok_or("发布批次不存在")?;
                let plan = self.plans.get(&batch.plan_id).ok_or("发布计划不存在")?;
                if !matches!(batch.state, BatchState::Active | BatchState::Completed)
                    || batch_verdict(batch, plan, &self.receipts, plan.approved_at_ms)
                        != BatchVerdict::Expand
                {
                    return Err("缺少完成批次所需的健康证明（state）".into());
                }
                self.complete(id);
                Ok(())
            }
            _ => self.set_batch_state(id, state, reason),
        }
    }

    fn complete(&mut self, id: &str) {
        let batch = self.batches.get_mut(id).unwrap();
        batch.state = BatchState::Completed;
        batch.reason = None;
        let plan_id = batch.plan_id.clone();
        let plan = &self.plans[&plan_id];
        if self.fully_covered(plan) {
            self.plans.get_mut(&plan_id).unwrap().state = PlanState::Completed;
        }
    }

    fn fully_covered(&self, plan: &PlanRecord) -> bool {
        let mut covered = BTreeSet::new();
        for batch in self.batches.values().filter(|b| b.plan_id == plan.plan_id) {
            if !self.proven(plan, batch) || !batch.targets.iter().all(|t| covered.insert(t)) {
                return false;
            }
        }
        !covered.is_empty() && covered.len() == plan.targets.len()
    }

    /// 仅限制可作为成功证明的观测，失败、离线或漂移仍须留档。
    fn stale_observation(&self, receipt: &RolloutReceipt, received_ms: u64) -> bool {
        let Some(batch) = self.batches.get(&receipt.batch_id) else {
            return false;
        };
        let Some(plan) = self.plans.get(&batch.plan_id) else {
            return false;
        };
        if receipt.attempt != batch.attempt
            || !receipt.healthy
            || receipt.offline
            || receipt.artifact_digest != plan.artifact_digest
            || receipt.version != plan.version_label
            || receipt.plan_digest != plan.plan_digest
            || !batch.targets.contains(&receipt.device_id)
        {
            return false;
        }
        self.pending_receipts.contains(receipt)
            || (batch.attempt > 1
                && (self
                    .retry_started_ms
                    .get(&batch.batch_id)
                    .is_none_or(|start| receipt.at_ms < *start)
                    || receipt.at_ms > received_ms))
    }

    /// 旧版曾把预置包再次写成裁定记录。恢复时隔离旧包，不能遗失原始观测或再次放行。
    pub(crate) fn restore_assessment(
        &mut self,
        receipt: &RolloutReceipt,
        at_ms: u64,
    ) -> Result<(), String> {
        if self.stale_observation(receipt, at_ms) {
            if !self.pending_receipts.contains(receipt) {
                self.pending_receipts.push(receipt.clone());
            }
            return Ok(());
        }
        self.assess_receipt(receipt.clone(), at_ms)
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
        let batch = self
            .batches
            .get(&receipt.batch_id)
            .ok_or("回执引用的发布批次不存在")?;
        let plan = self.plans.get(&batch.plan_id).ok_or("发布计划不存在")?;
        if !batch.targets.contains(&receipt.device_id) || !plan.targets.contains(&receipt.device_id)
        {
            return Err("回执设备不属于批次（device）".into());
        }
        if receipt.plan_digest != plan.plan_digest || plan.plan_digest != plan_digest_of(plan) {
            return Err("回执计划摘要不符（digest）".into());
        }
        if receipt.offline && receipt.healthy {
            return Err(format!(
                "离线设备不得生成成功回执（offline）: {}",
                receipt.device_id
            ));
        }
        // 只有当前尝试允许幂等重放。冻结时只暂存下一轮匹配批准内容的健康回执，
        // 避免旧的错误回执或未来的漂移回执借用当前尝试的 Expand。
        if receipt.attempt != batch.attempt
            && !(batch.state == BatchState::Frozen
                && batch.attempt.checked_add(1) == Some(receipt.attempt)
                && receipt.healthy
                && !receipt.offline
                && receipt.artifact_digest == plan.artifact_digest
                && receipt.version == plan.version_label)
        {
            return Err("回执尝试号或预置内容不符（attempt）".into());
        }
        if receipt.attempt != batch.attempt {
            if !self.pending_receipts.contains(&receipt) {
                self.pending_receipts.push(receipt);
            }
            return Ok(());
        }
        if self.stale_observation(&receipt, u64::MAX) {
            return Err("回执为预置包或早于重试授权（stale-receipt）".into());
        }
        if self.receipts.contains(&receipt) {
            return Ok(());
        }
        if !matches!(
            plan.state,
            PlanState::Executing | PlanState::Completed | PlanState::RolledBack
        ) || !matches!(
            batch.state,
            BatchState::Active
                | BatchState::Paused
                | BatchState::Frozen
                | BatchState::Completed
                | BatchState::RolledBack
        ) {
            return Err("批次状态不接受新回执（state）".into());
        }
        let id = receipt.batch_id.clone();
        self.receipts.push(receipt);
        if self.batches[&id].state == BatchState::Completed {
            self.recheck_completed(&id);
        }
        Ok(())
    }

    /// 单批证据和同计划门禁分别判断，暂停的前批不能让在途批次丢失实报。
    pub fn receipt_verdict(&self, batch: &BatchRecord, at_ms: u64) -> BatchVerdict {
        let Some(plan) = self.plans.get(&batch.plan_id) else {
            return BatchVerdict::Pause("missing-plan".into());
        };
        let verdict = batch_verdict(batch, plan, &self.receipts, at_ms);
        if verdict == BatchVerdict::Expand
            && batch.state != BatchState::Completed
            && self.check_batch(batch, plan).is_err()
        {
            return BatchVerdict::Pause("unproven-peer".into());
        }
        verdict
    }

    /// 使用服务端接收时间裁定，重放不读取当前时钟。暂停或冻结时仅补录证据。
    pub fn assess_receipt(&mut self, receipt: RolloutReceipt, at_ms: u64) -> Result<(), String> {
        if self.stale_observation(&receipt, at_ms) {
            return Err("预置回执或观测时间不在重试授权窗口（stale-receipt）".into());
        }
        let id = receipt.batch_id.clone();
        self.record_receipt(receipt)?;
        let batch = &self.batches[&id];
        if batch.state == BatchState::Active {
            match self.receipt_verdict(batch, at_ms) {
                BatchVerdict::Expand => self.complete(&id),
                // 缺少其余设备的证据仅冻结扩批，不结束当前轮观测。
                BatchVerdict::Freeze(reason) if reason.starts_with("missing: ") => (),
                BatchVerdict::Freeze(reason) => {
                    self.set_batch_state(&id, BatchState::Frozen, Some(reason))?
                }
                BatchVerdict::Pause(reason) => {
                    self.set_batch_state(&id, BatchState::Paused, Some(reason))?
                }
            }
        }
        Ok(())
    }

    fn recheck_completed(&mut self, id: &str) {
        let batch = &self.batches[id];
        let Some(plan) = self.plans.get(&batch.plan_id) else {
            return;
        };
        let verdict = batch_verdict(batch, plan, &self.receipts, plan.approved_at_ms);
        let batch = self.batches.get_mut(id).unwrap();
        match verdict {
            BatchVerdict::Expand => return,
            BatchVerdict::Pause(reason) => {
                batch.state = BatchState::Paused;
                batch.reason = Some(reason);
            }
            BatchVerdict::Freeze(_) => {
                batch.state = BatchState::Frozen;
                batch.reason = Some("unproven-completion".into());
            }
        }
        if plan.state == PlanState::Completed {
            self.plans.get_mut(&batch.plan_id).unwrap().state = PlanState::Executing;
        }
        let plan_id = batch.plan_id.clone();
        for other in self
            .batches
            .values_mut()
            .filter(|b| b.plan_id == plan_id && b.state == BatchState::Active)
        {
            other.state = BatchState::Paused;
            other.reason = Some(format!("unproven-peer: {id}"));
        }
    }

    /// 快照和旧日志导入后都按同一组规则复核，未授权的单批回退保持阻塞。
    pub(crate) fn reconcile(&mut self) {
        // 旧格式混存预置和实报。看见过的轮次不能再次分配，即使裸 Active 没有权限解冻。
        // 仅旧版混存区参与推断，新版明确预置的数据不占用轮次。
        for receipt in &self.receipts {
            let Some(batch) = self.batches.get_mut(&receipt.batch_id) else {
                continue;
            };
            if receipt.attempt > batch.attempt {
                batch.attempt = receipt.attempt;
                if batch.state != BatchState::RolledBack {
                    batch.state = BatchState::Frozen;
                    batch.reason = Some("unverified-legacy-attempt".into());
                }
            }
        }
        // 若实报已将游标推进到旧上界，无需再为同一轮保留额外编号。
        self.legacy_attempt_ceiling.retain(|id, ceiling| {
            self.batches
                .get(id)
                .is_some_and(|b| b.state == BatchState::Frozen && b.attempt < *ceiling)
        });
        for receipt in std::mem::take(&mut self.receipts) {
            let unverified = self.batches.get(&receipt.batch_id).is_some_and(|b| {
                b.state == BatchState::Planned
                    || (receipt.attempt == b.attempt
                        && b.attempt > 1
                        && self
                            .retry_started_ms
                            .get(&b.batch_id)
                            .is_none_or(|start| receipt.at_ms < *start))
            });
            let positive = self
                .batches
                .get(&receipt.batch_id)
                .and_then(|b| self.plans.get(&b.plan_id))
                .is_some_and(|p| {
                    receipt.healthy
                        && !receipt.offline
                        && receipt.artifact_digest == p.artifact_digest
                        && receipt.version == p.version_label
                        && receipt.plan_digest == p.plan_digest
                });
            if positive && (unverified || self.pending_receipts.contains(&receipt)) {
                if !self.pending_receipts.contains(&receipt) {
                    self.pending_receipts.push(receipt);
                }
            } else {
                self.receipts.push(receipt);
            }
        }
        // 旧授权回退只为被指定批次保存授权人，向同计划其余批次同步已有审计原因。
        let mut rollback_reasons = BTreeMap::new();
        for batch in self
            .batches
            .values()
            .filter(|b| b.state == BatchState::RolledBack)
        {
            if let Some(reason) = batch
                .reason
                .as_ref()
                .filter(|r| r.starts_with("rollback: "))
            {
                rollback_reasons
                    .entry(batch.plan_id.clone())
                    .or_insert_with(|| reason.clone());
            }
        }
        for id in self.batches.keys().cloned().collect::<Vec<_>>() {
            let batch = self.batches.get_mut(&id).unwrap();
            let Some(plan) = self.plans.get(&batch.plan_id) else {
                continue;
            };
            if plan.state == PlanState::RolledBack && batch.state != BatchState::RolledBack {
                batch.state = BatchState::RolledBack;
                batch.reason = rollback_reasons
                    .get(&batch.plan_id)
                    .cloned()
                    .or_else(|| Some("recovered-plan-rollback".into()));
            } else if batch.attempt > 1
                && (self.authorized_retries.get(&id) != Some(&batch.attempt)
                    || !self.retry_started_ms.contains_key(&id))
                && matches!(
                    batch.state,
                    BatchState::Active | BatchState::Completed | BatchState::Paused
                )
            {
                batch.state = BatchState::Frozen;
                batch.reason = Some("unverified-legacy-attempt".into());
            } else if batch.state == BatchState::Completed {
                self.recheck_completed(&id);
            }
        }
        for id in self.plans.keys().cloned().collect::<Vec<_>>() {
            let plan = &self.plans[&id];
            if matches!(plan.state, PlanState::Executing | PlanState::Completed) {
                let state = if self.fully_covered(plan) {
                    PlanState::Completed
                } else {
                    PlanState::Executing
                };
                self.plans.get_mut(&id).unwrap().state = state;
            }
        }
    }

    /// 授权回退覆盖整个计划。先核验回退点和归属，再判幂等，兼容旧版单批回退。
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
            return Err(format!(
                "回退点未验证（rollback-point）: {rollback_point_id}"
            ));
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
        if batch_state == BatchState::Planned {
            return Err("批次状态不可回滚（state）: Planned".into());
        }
        let plan = self.plans.get_mut(plan_id).unwrap();
        let already_rolled_back = plan.state == PlanState::RolledBack;
        plan.state = PlanState::RolledBack;
        for batch in self.batches.values_mut().filter(|b| b.plan_id == plan_id) {
            self.legacy_attempt_ceiling.remove(&batch.batch_id);
            if !already_rolled_back || batch.state != BatchState::RolledBack {
                batch.state = BatchState::RolledBack;
                batch.reason = Some(format!("rollback: {authorized_by}"));
            }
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
        assert!(store.submit_plan(duplicate).is_err(), "同键不同内容必须拒绝");
        store.submit_plan(plan.clone()).unwrap();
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
        store.activate_batch("batch-1", "exec", 150).unwrap();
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


    fn executing_store() -> RolloutStore {
        let mut store = RolloutStore::default();
        store.set_environment(environment("env-test")).unwrap();
        store
            .set_rollback_point(verified_point("rp-1", "env-test"))
            .unwrap();
        store.submit_plan(draft_plan("p")).unwrap();
        store.approve_plan("p", "bob", 100, 2_000).unwrap();
        store
            .create_batch(batch_record("b", "p", vec!["d1"]))
            .unwrap();
        store.activate_batch("b", "exec", 150).unwrap();
        store
    }

    #[test]
    fn legacy_completed_requires_healthy_bound_evidence() {
        let mut store = executing_store();
        store.batches.get_mut("b").unwrap().state = BatchState::Completed;
        let next = batch_record("next", "p", vec!["d2"]);
        let good = receipt_for(&store.plans["p"], "b", 1, "d1", true, false, "v1.0.0");
        for field in [
            "missing", "version", "artifact", "device", "digest", "attempt", "offline",
        ] {
            let mut probe = store.clone();
            let mut receipt = good.clone();
            match field {
                "version" => receipt.version = "other".into(),
                "artifact" => receipt.artifact_digest = "other".into(),
                "device" => receipt.device_id = "d2".into(),
                "digest" => receipt.plan_digest = "other".into(),
                "attempt" => receipt.attempt = 2,
                "offline" => receipt.offline = true,
                _ => (),
            }
            if field != "missing" {
                probe.receipts.push(receipt);
            }
            let before = probe.clone();
            assert!(probe.create_batch(next.clone()).is_err(), "{field}");
            assert_eq!(probe, before);
            assert_ne!(
                batch_verdict(&probe.batches["b"], &probe.plans["p"], &probe.receipts, 150),
                BatchVerdict::Expand
            );
        }
        store.receipts.push(good);
        store.create_batch(next).unwrap();
    }

    #[test]
    fn store_rejects_duplicate_key_changes_and_manual_terminals() {
        let mut store = executing_store();
        let before = store.clone();
        assert!(store
            .create_batch(batch_record("b", "p", vec!["d2"]))
            .is_err());
        assert!(store
            .set_batch_state("b", BatchState::Completed, None)
            .is_err());
        assert_eq!(store, before);
        store
            .set_batch_state("b", BatchState::Paused, None)
            .unwrap();
        let before = store.clone();
        assert!(store
            .set_batch_state("b", BatchState::RolledBack, None)
            .is_err());
        assert!(store
            .set_batch_state("b", BatchState::Active, None)
            .is_err());
        assert_eq!(store, before);
    }

    #[test]
    fn authorized_rollback_repairs_legacy_partial_terminal() {
        let mut store = executing_store();
        store.batches.get_mut("b").unwrap().state = BatchState::RolledBack;
        let before = store.clone();
        assert!(store.apply_rollback("p", "b", "", 150).is_err());
        assert_eq!(store, before);
        store.apply_rollback("p", "b", "ops", 150).unwrap();
        assert_eq!(store.plans["p"].state, PlanState::RolledBack);
        assert_eq!(store.batches["b"].reason.as_deref(), Some("rollback: ops"));
        let repaired = store.clone();
        store.apply_rollback("p", "b", "admin", 151).unwrap();
        assert_eq!(store, repaired);
    }

    #[test]
    fn plan_content_and_author_are_bound_on_replay() {
        let mut store = executing_store();
        let before = store.clone();
        let mut plan = draft_plan("p");
        store.submit_plan(plan.clone()).unwrap();
        plan.version_label = "v9".into();
        assert!(store.submit_plan(plan).is_err());
        assert!(may_execute(&store.plans["p"], &store.rollback_points, "alice", 150).is_err());
        assert_eq!(store, before);
    }

    #[test]
    fn rollout_restart_requires_fresh_authorized_activation() {
        let mut store = executing_store();
        store
            .set_batch_state("b", BatchState::Frozen, Some("offline".into()))
            .unwrap();
        let before = store.clone();
        assert!(store.activate_batch("b", "bob", 150).is_err());
        assert!(store.activate_batch("b", "alice", 150).is_err());
        assert!(store.activate_batch("b", "exec", 2_000).is_err());
        assert_eq!(store, before);
        store.batches.get_mut("b").unwrap().attempt = u32::MAX;
        let before = store.clone();
        assert!(store.activate_batch("b", "exec", 150).is_err());
        assert_eq!(store, before);
    }

    #[test]
    fn rollout_expansion_rechecks_proof_on_legacy_planned_activation() {
        let mut store = executing_store();
        let pending = batch_record("pending", "p", vec!["d2"]);
        store.batches.insert("pending".into(), pending.clone());
        let before = store.clone();
        assert!(store.start_batch(pending.clone(), "exec", 150).is_err());
        assert!(store.activate_batch("pending", "exec", 150).is_err());
        assert_eq!(store, before);
        store.batches.remove("b");
        store.start_batch(pending, "exec", 150).unwrap();
        assert_eq!(store.batches["pending"].state, BatchState::Active);
        assert_eq!(store.batches["pending"].attempt, 1);
    }

    #[test]
    fn rollout_active_batch_rejects_wrong_attempt_even_with_complete_evidence() {
        let mut store = executing_store();
        let good = receipt_for(&store.plans["p"], "b", 1, "d1", true, false, "v1.0.0");
        store.record_receipt(good.clone()).unwrap();
        let mut wrong = good.clone();
        wrong.attempt = 2;
        let before = store.clone();
        assert!(store.assess_receipt(wrong, 150).is_err());
        assert_eq!(store, before);
        store.assess_receipt(good, 2_000).unwrap();
        assert_eq!(store.batches["b"].state, BatchState::Paused);
        assert_eq!(
            store.batches["b"].reason.as_deref(),
            Some("approval-expired")
        );
    }

    #[test]
    fn rollout_old_artifact_never_gets_new_attempts_expand() {
        let mut store = executing_store();
        let mut wrong = receipt_for(&store.plans["p"], "b", 1, "d1", true, false, "v1.0.0");
        wrong.artifact_digest = "other".into();
        store.assess_receipt(wrong.clone(), 150).unwrap();
        store.activate_batch("b", "exec", 151).unwrap();
        let mut good = receipt_for(&store.plans["p"], "b", 2, "d1", true, false, "v1.0.0");
        good.at_ms = 152;
        store.assess_receipt(good.clone(), 152).unwrap();
        let before = store.clone();
        assert!(store.assess_receipt(wrong, 153).is_err());
        store.assess_receipt(good, 154).unwrap();
        assert_eq!(store, before);
    }

    #[test]
    fn rollout_new_batch_does_not_trust_an_unverified_point() {
        let mut store = executing_store();
        store.batches.clear();
        store.plans.get_mut("p").unwrap().state = PlanState::Approved;
        store.rollback_points.get_mut("rp-1").unwrap().verified = false;
        let batch = batch_record("b", "p", vec!["d1"]);
        let before = store.clone();
        assert!(store.start_batch(batch.clone(), "exec", 150).is_err());
        assert!(store.create_batch(batch).is_err());
        assert_eq!(store, before);
    }

    #[test]
    fn rollout_activation_time_binds_retry_observations() {
        let mut store = executing_store();
        store
            .set_batch_state("b", BatchState::Frozen, None)
            .unwrap();
        let mut good = receipt_for(&store.plans["p"], "b", 2, "d1", true, false, "v1.0.0");
        good.at_ms = 250;
        store.assess_receipt(good.clone(), 175).unwrap();
        store.activate_batch("b", "exec", 200).unwrap();
        let before = store.clone();
        for time in [199, 250, 301] {
            let old = RolloutReceipt {
                at_ms: time,
                ..good.clone()
            };
            assert!(store.assess_receipt(old, 300).is_err(), "{time}");
            assert_eq!(store, before);
        }
        good.at_ms = 280;
        store.assess_receipt(good.clone(), 300).unwrap();
        let completed = store.clone();
        store.assess_receipt(good, 350).unwrap();
        assert_eq!(store, completed);
        assert_eq!(store.batches["b"].state, BatchState::Completed);
        assert_eq!(store.pending_receipts.len(), 1);
        assert_eq!(store.receipts.len(), 1);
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
