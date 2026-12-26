//! 06.3 需求变更影响域：条目级 diff、本体图影响闭包接线（按 kind 分组 + 遗漏标注 +
//! 深度截断=影响未知）、变更确认（批准显式失效）、重新评审闭环（`revised`）与
//! 外部需求更新按来源 ID + 修订号幂等去重（9.06）。
//!
//! - 变更识别（3.05 第 1 步）：同需求集新 rev 导入后与上一 rev 的条目集做确定性
//!   diff——按条目 ID（`{需求集}-{序号:04}`，同集内稳定）对齐，新增 / 删除 / 修改
//!   （修改 = 文本、验收条目、负责人、迭代、容量任一变化；确认状态与原文锚点区间
//!   不参与——前者是流程态、后者随排版漂移）。未变化条目不得进变更集。
//! - 影响闭包接线（3.05 第 2 步）：变更集条目作为本体图起点，用
//!   `OntologyGraph::impact_closure_marked` 计算受影响对象。图由已落地数据确定性
//!   构建：计划派发项（dispatch）与真实工单（ticket）分列；WAL 在同一快照上补入
//!   设计、提交、用例、构建、实际发布及工单。输出按 kind 分组，遗漏标注 =
//!   变更条目（新增/修改）的可达下游缺少测试实体。
//! - 深度截断 = 影响未知（3.05 第 3 步）：闭包到 `max_depth` 截断时，边界上仍有
//!   出边的可达对象标为影响未知（单列，不并入已知清单）。变更确认时已知受影响与
//!   影响未知的对象一律不得保留原批准（fail-closed：上一版冻结基线与已签发草案的
//!   批准态显式失效并留痕），失效入审计。
//! - 重新评审与新版本留存（归档 `revised`）：失效后受影响对象复用 06.2 闸门在新
//!   rev 上重走（条目确认 → 三报告 → 冻结），新 rev 冻结（或确认时已冻结）即闭环
//!   （`revised`）；旧版本与旧批准痕迹留存不删除、可查询。
//! - 外部更新去重（9.06）：外部需求更新按独立幂等键 `组织@需求集:来源:修订号` 判定
//!   ——同键同摘要回放（`replayed`，不重复触发变更分析）、同键异文冲突拒绝；新修订
//!   与内部导入共用 rev 单调约束（不回退、同 rev 拒换源）。按来源 ID 可查询该来源
//!   的全部需求集/版本与历次变更（受影响的项目与版本从该查询面取得）。

pub(crate) mod impact;

use crate::event_receipt::apply_once;
use crate::ids::is_safe_id;
use crate::ontology::{OntologyEntity, OntologyGraph, OntologyRelation};
use crate::planning::PlanStore;
use crate::requirements::{
    build_requirement_set, import_digest, RequirementItem, RequirementSetRecord, RequirementStore,
    ItemPlan,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 06.3 归档标签：变更分析完成的检索类别，逐字写在 `GovernanceAudit.reason` 开头。
pub const AUDIT_LABEL_REQ_CHANGE_ANALYZED: &str = "change-analyzed";
/// 06.3 归档标签：变更确认后既有批准/冻结/签发态显式失效。
pub const AUDIT_LABEL_REQ_APPROVAL_INVALIDATED: &str = "approval-invalidated";
/// 06.3 归档标签（计划册「归档」的 `revised`）：变更后重新签署完成（新版本基线冻结）。
pub const AUDIT_LABEL_REQ_REVISED: &str = "revised";

/// 本体图实体类型（kind）——影响闭包的分组口径。
/// 条目（起点）；设计/提交/测试沿本体 API 由调用方注册（`extra` 图并入）；
/// 文档/里程碑/版本计划/派发项由已落地数据构建。
pub const KIND_REQUIREMENT_ITEM: &str = "requirement_item";
pub const KIND_DESIGN: &str = "design";
pub const KIND_COMMIT: &str = "commit";
pub const KIND_TEST: &str = "test";
pub const KIND_DOCUMENT: &str = "document";
pub const KIND_MILESTONE: &str = "milestone";
pub const KIND_RELEASE: &str = "release";
pub const KIND_TICKET: &str = "ticket";
pub const KIND_DISPATCH: &str = "dispatch";

/// 受影响清单的固定分组（3.05 验收动作：受影响设计、提交、测试、发布及遗漏；
/// 发布 = 里程碑 + 版本计划，文档单列）。`by_group` 恒含全部七组（空组保留），
/// 形状确定、可对账。
pub const GROUP_DESIGN: &str = "design";
pub const GROUP_COMMIT: &str = "commit";
pub const GROUP_TEST: &str = "test";
pub const GROUP_RELEASE: &str = "release";
pub const GROUP_TICKET: &str = KIND_TICKET;
pub const GROUP_DISPATCH: &str = KIND_DISPATCH;
pub const GROUP_DOCUMENT: &str = "document";
/// 固定分组顺序（`by_group` 的初始化序；BTreeMap 按键排序输出）
pub const GROUPS: [&str; 7] = [
    GROUP_COMMIT,
    GROUP_DESIGN,
    GROUP_DISPATCH,
    GROUP_DOCUMENT,
    GROUP_RELEASE,
    GROUP_TEST,
    GROUP_TICKET,
];

/// 遗漏检查的下游 kind（3.05「及遗漏」：变更条目的可达下游缺少测试实体 → 遗漏）。
/// 只检测试（计划册示例口径）；设计/提交的覆盖面由分组输出呈现，不强制。
pub const OMISSION_KINDS: [&str; 1] = [KIND_TEST];

/// 影响闭包的默认深度上限（条目→草案/里程碑→版本计划→派发项四层 + extra 图余量）
pub const DEFAULT_IMPACT_MAX_DEPTH: usize = 8;
/// 深度上限的防呆护栏（拒绝把闭包当全图遍历的调用）
pub const MAX_IMPACT_DEPTH: usize = 64;

/// 单条目变更类型（3.05 第 1 步）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// 新增（新 rev 有、上一 rev 无）
    Added,
    /// 删除（上一 rev 有、新 rev 无）
    Removed,
    /// 修改（两代都有，字段有变化；`fields` 列出变化的字段名，固定序）
    Modified { fields: Vec<String> },
}

/// 一条变更条目（按条目 ID 升序输出）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ItemChange {
    pub item_id: String,
    pub kind: ChangeKind,
}

/// 遗漏标注：变更条目的可达下游缺少对应物（如无测试实体关联）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Omission {
    pub item_id: String,
    /// 缺少的下游 kind（当前只检 `test`）
    pub missing_kind: String,
}

/// 影响分析结果（3.05 第 2/3 步）：按 kind 分组的受影响清单 + 影响未知单列 + 遗漏。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ImpactReport {
    /// 固定七组（commit/design/dispatch/document/release/test/ticket），组内对象 ID 升序；
    /// extra 图注册的其他 kind 按其 kind 字面量追加成组
    #[serde(deserialize_with = "read_impact_groups")]
    pub by_group: BTreeMap<String, Vec<String>>,
    /// 影响未知对象 ID（深度截断边界上仍有出边者；单列，不并入任何组）
    pub unknown: Vec<String>,
    /// 是否发生深度截断
    pub truncated: bool,
    /// 遗漏（新增/修改条目的可达下游缺测试实体）
    pub omissions: Vec<Omission>,
}

// 旧版 daemon 没有工单来源，六组报告里的 ticket 全是计划派发项。
// 不根据编号外观猜测：新版始终有 dispatch（即使为空）。
fn read_impact_groups<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Vec<String>>, D::Error> {
    let mut groups = BTreeMap::<String, Vec<String>>::deserialize(d)?;
    if !groups.contains_key(GROUP_DISPATCH) {
        let dispatch = groups.insert(GROUP_TICKET.into(), Vec::new()).unwrap_or_default();
        groups.insert(GROUP_DISPATCH.into(), dispatch);
    }
    Ok(groups)
}

/// 既有批准/冻结/签发态的失效留痕（撤批准标记：不删除、可追溯）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Invalidation {
    /// 失效操作人（变更确认人）
    pub by: String,
    pub at_ms: u64,
    /// 触发失效的变更记录键（`组织@需求集:新版本`）
    pub change_key: String,
    pub reason: String,
}

/// 变更记录状态机：Analyzed →（确认）Confirmed →（新版本基线冻结/重新签署）Revised。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeState {
    /// 已分析（条目 diff + 影响闭包在档）
    Analyzed,
    /// 已确认（接受变更）：上一版批准态已显式失效（`invalidated` 列出失效对象）
    Confirmed { by: String, at_ms: u64, invalidated: Vec<InvalidatedApproval> },
    /// 重新签署完成（新 rev 基线冻结，`revised` 归档路径闭环）
    Revised { by: String, at_ms: u64 },
}

/// 一条被失效的批准对象。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InvalidatedApproval {
    /// baseline（冻结基线）| draft（已签发草案）
    pub kind: String,
    /// 对象标识（基线编号 / 草案键）
    pub id: String,
}

/// 变更记录：一次「新 rev 对照上一 rev」的完整生命周期。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChangeRecord {
    pub organization: String,
    pub space_id: String,
    pub set_id: String,
    /// 对照的上一版本（该需求集低于 next_rev 的最大已存在 rev）
    pub prev_rev: u64,
    pub next_rev: u64,
    /// 条目级变更集（按条目 ID 升序）
    pub changes: Vec<ItemChange>,
    pub impact: ImpactReport,
    /// 分析时使用的闭包深度上限（重放同参数）
    pub max_depth: usize,
    pub analyzed_by: String,
    pub analyzed_at_ms: u64,
    pub state: ChangeState,
}

/// 外部需求更新投递回执（9.06 幂等键 `组织@需求集:来源:修订号` 的在档记录）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ExternalUpdateRecord {
    pub organization: String,
    pub set_id: String,
    pub source_id: String,
    pub rev: u64,
    /// 投递业务摘要（`import_digest` 同一规范化口径，含来源 ID）
    pub digest: String,
    pub delivered_by: String,
    pub at_ms: u64,
    /// Some(变更键) = 新修订自动触发的变更分析；None = 重复投递回放、内部已导入
    /// 修订的外部补记、或该来源首次导入（无上一版可对照）
    pub analysis: Option<String>
}

/// 按来源定位的单行视图（9.06）：一个（组织 × 需求集 × 版本）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SourceEntry {
    pub organization: String,
    pub space_id: String,
    pub set_id: String,
    pub rev: u64,
    /// 该修订的外部投递回执（内部导入的修订为 None）
    pub external: Option<ExternalUpdateRecord>,
    /// 该修订的变更记录状态（无变更记录为 None）
    pub change_state: Option<ChangeState>,
    /// 直接返回在档分析，不用当前数据重新推测历史影响。
    #[serde(default)]
    pub prev_rev: Option<u64>,
    #[serde(default)]
    pub impact: Option<ImpactReport>,
}

/// 外部更新投递判定（沿 07.2 `Admission` 口径的外部面三态 + 内部已导入补记）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExternalAdmission {
    /// 新修订：可写入（导入 + 自动触发变更分析）
    Fresh,
    /// 该 (来源, 修订) 已由内部导入同内容：外部面补记回执（不重复分析）
    InternalMatch,
    /// 同键同摘要：回放原结果（不重复触发变更分析）
    Replayed { record: ExternalUpdateRecord },
    /// 同键异文：冲突拒绝
    Conflict { saved_digest: String },
}

/// 变更分析判定（沿导入/报告侧三态口径）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnalysisAdmission {
    /// 新键：可写入
    Fresh(ChangeRecord),
    /// 同键在档：回放（分析确定性，同键回放内容一致）
    Replayed(ChangeRecord),
}

/// 外部更新投递结果（给调用方的回执面）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ExternalDelivery {
    /// applied = 新修订落库；replayed = 幂等回放（沿 07.2 口径）
    pub status: ExternalDeliveryStatus,
    pub record: ExternalUpdateRecord,
    /// 新修订导入的需求集记录（回放路径为 None）
    pub imported: Option<RequirementSetRecord>,
    /// 新修订自动触发的变更分析（无上一版或回放路径为 None）
    pub analysis: Option<ChangeRecord>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExternalDeliveryStatus {
    Applied,
    Replayed,
}

/// 06.3 变更域存储：变更记录（按 `组织@需求集:新版本` 键）与外部更新回执
/// （按 `组织@需求集:来源:修订号` 键）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ChangeStore {
    pub changes: BTreeMap<String, ChangeRecord>,
    pub external: BTreeMap<String, ExternalUpdateRecord>,
}

/// 条目内容字段是否变化（修改判定；确认状态与锚点区间不参与）。
fn item_fields_changed(a: &RequirementItem, b: &RequirementItem) -> Vec<String> {
    let mut fields = Vec::new();
    if a.text != b.text {
        fields.push("text".into());
    }
    if a.acceptance != b.acceptance {
        fields.push("acceptance".into());
    }
    if a.owner != b.owner {
        fields.push("owner".into());
    }
    if a.iteration != b.iteration {
        fields.push("iteration".into());
    }
    if a.capacity != b.capacity {
        fields.push("capacity".into());
    }
    fields
}

/// 条目级确定性 diff（3.05 第 1 步）：按条目 ID 对齐两代条目集——新增 / 删除 /
/// 修改（`fields` 固定序：text、acceptance、owner、iteration、capacity）。
/// 未变化条目不进变更集；输出按条目 ID 升序（条目 ID 内嵌序号，字典序 = 序号序）。
pub fn diff_items(prev: &[RequirementItem], next: &[RequirementItem]) -> Vec<ItemChange> {
    let prev_by_id: BTreeMap<&str, &RequirementItem> =
        prev.iter().map(|i| (i.item_id.as_str(), i)).collect();
    let next_by_id: BTreeMap<&str, &RequirementItem> =
        next.iter().map(|i| (i.item_id.as_str(), i)).collect();
    let mut ids: BTreeSet<&str> = prev_by_id.keys().copied().collect();
    ids.extend(next_by_id.keys().copied());
    let mut out = Vec::new();
    for id in ids {
        match (prev_by_id.get(id), next_by_id.get(id)) {
            (Some(_), None) => out.push(ItemChange { item_id: id.to_string(), kind: ChangeKind::Removed }),
            (None, Some(_)) => out.push(ItemChange { item_id: id.to_string(), kind: ChangeKind::Added }),
            (Some(a), Some(b)) => {
                let fields = item_fields_changed(a, b);
                if !fields.is_empty() {
                    out.push(ItemChange { item_id: id.to_string(), kind: ChangeKind::Modified { fields } });
                }
            }
            (None, None) => unreachable!("并集里的 ID 必在某一侧"),
        }
    }
    out
}

/// 从已落地数据构建该需求集某一 rev 的影响图（3.05 第 2 步）：
/// - 条目实体（requirement_item，起点层）；
/// - 文档草案（document）：条目 -documented_in-> 草案；
/// - 里程碑（milestone）：条目 -packed_into-> 里程碑；
/// - 版本计划（release）：里程碑 -released_via-> 计划；
/// - 派发项（dispatch）：计划 -dispatches-> 派发项，且条目 -dispatched_as-> 派发项。
/// `extra` 图最后并入，落地对象保留原 ID，重名扩展节点的边独立。派发项实体 ID = `{计划 ID}.{序号:04}`。
pub fn build_set_graph(
    requirements: &RequirementStore,
    plans: &PlanStore,
    organization: &str,
    set_id: &str,
    rev: u64,
    extra: Option<&OntologyGraph>,
) -> Result<OntologyGraph, String> {
    let record = requirements
        .get(organization, set_id, rev)
        .ok_or_else(|| format!("需求集版本不存在: {}", RequirementStore::key(organization, set_id, rev)))?
        .clone();
    let mut graph = OntologyGraph::default();
    // 已落地实体间的 ID 冲突（里程碑/计划/条目同 ID）是配置错误：显式失败不静默覆盖
    let mut landed: BTreeMap<String, String> = BTreeMap::new();
    let mut add_landed =
        |graph: &mut OntologyGraph, id: &str, kind: &str, label: String, attrs: BTreeMap<String, String>| {
            if let Some(prev_kind) = landed.get(id) {
                if *prev_kind != kind {
                    return Err(format!(
                        "本体图实体 ID 冲突: {id} 已作为 {prev_kind} 注册，不能再作为 {kind}"
                    ));
                }
            }
            landed.insert(id.to_string(), kind.to_string());
            graph.add_entity(OntologyEntity {
                id: id.to_string(),
                kind: kind.to_string(),
                label,
                attrs,
            })
        };
    let base_attrs = |extra_pairs: &[(&str, String)]| {
        let mut attrs = BTreeMap::new();
        attrs.insert("organization".to_string(), organization.to_string());
        attrs.insert("set_id".to_string(), set_id.to_string());
        attrs.insert("rev".to_string(), rev.to_string());
        for (k, v) in extra_pairs {
            attrs.insert((*k).to_string(), v.clone());
        }
        attrs
    };
    // 条目（起点层；新增条目只在新 rev 存在，也注册为孤立实体供 extra 关系挂接）
    for item in &record.items {
        add_landed(
            &mut graph,
            &item.item_id,
            KIND_REQUIREMENT_ITEM,
            format!("条目 {}（第 {} 条）", item.item_id, item.ordinal),
            base_attrs(&[]),
        )?;
    }
    let draft_id = format!("{set_id}-draft-{rev:04}");
    let draft = plans.drafts.get(&PlanStore::draft_key(organization, set_id, rev))
        .filter(|d| d.organization == organization && d.space_id == record.space_id && d.set_id == set_id && d.rev == rev);
    if draft.is_some() {
        add_landed(
            &mut graph,
            &draft_id,
            KIND_DOCUMENT,
            format!("文档草案 {}@{}:{}", organization, set_id, rev),
            base_attrs(&[]),
        )?;
    }
    // 发布基线（冻结产物）：发布组对象；条目经批准落在其所属基线上，里程碑绑定到它
    let baseline_id = record.frozen.as_ref().map(|b| b.baseline_id.clone());
    if let Some(baseline_id) = &baseline_id {
        add_landed(
            &mut graph,
            baseline_id,
            KIND_RELEASE,
            format!("发布基线 {}", baseline_id),
            base_attrs(&[("baseline_id", baseline_id.clone())]),
        )?;
    }
    for milestone in plans
        .milestones
        .values()
        .filter(|m| m.organization == organization && m.space_id == record.space_id && m.set_id == set_id && m.rev == rev)
    {
        add_landed(
            &mut graph,
            &milestone.milestone_id,
            KIND_MILESTONE,
            format!("里程碑 {}（迭代 {}，发布 {}）", milestone.milestone_id, milestone.iteration, milestone.release),
            base_attrs(&[]),
        )?;
    }
    for plan in plans
        .plans
        .values()
        .filter(|p| p.organization == organization && p.space_id == record.space_id && p.set_id == set_id && p.rev == rev)
    {
        add_landed(
            &mut graph,
            &plan.plan_id,
            KIND_RELEASE,
            format!("版本计划 {}（角色 {}）", plan.plan_id, plan.role),
            base_attrs(&[]),
        )?;
    }
    // —— 关系（沿既有数据建模：条目→草案→里程碑→版本计划→派发项）——
    let relate = |graph: &mut OntologyGraph, from: &str, relation: &str, to: &str| {
        graph.add_relation(OntologyRelation {
            from: from.to_string(),
            relation: relation.to_string(),
            to: to.to_string(),
        })
    };
    if let Some(draft) = draft {
        // 只认实际段落；裁决后序号可重排，回链键始终是原条目 ID。
        for section in &draft.sections {
            relate(&mut graph, &section.item_id, "documented_in", &draft_id)?;
        }
    }
    if let Some(frozen) = &record.frozen {
        for item in &record.items {
            // 旧版基线全量冻结。缺少快照只能用于历史追溯，不能授权新签发。
            if frozen.approved_item_ids.as_ref().is_none_or(|ids| ids.contains(&item.item_id)) {
                relate(&mut graph, &item.item_id, "approved_in", &frozen.baseline_id)?;
            }
        }
    }
    for milestone in plans
        .milestones
        .values()
        .filter(|m| m.organization == organization && m.space_id == record.space_id && m.set_id == set_id && m.rev == rev)
    {
        for item_id in &milestone.item_ids {
            relate(&mut graph, item_id, "packed_into", &milestone.milestone_id)?;
        }
        if let Some(baseline_id) = &baseline_id {
            relate(&mut graph, &milestone.milestone_id, "pinned_to", baseline_id)?;
        }
    }
    for plan in plans
        .plans
        .values()
        .filter(|p| p.organization == organization && p.space_id == record.space_id && p.set_id == set_id && p.rev == rev)
    {
        relate(&mut graph, &plan.milestone_id, "released_via", &plan.plan_id)?;
        for entry in &plan.entries {
            let ordinal = record
                .items
                .iter()
                .find(|i| i.item_id == entry.item_id)
                .map(|i| i.ordinal)
                .ok_or_else(|| {
                    format!("版本计划 {} 的派发项 {} 不在需求集 {}@{}:{} 的条目中", plan.plan_id, entry.item_id, organization, set_id, rev)
                })?;
            let dispatch_id = format!("{}.{ordinal:04}", plan.plan_id);
            add_landed(
                &mut graph,
                &dispatch_id,
                KIND_DISPATCH,
                format!("派发项 {}（{}，组 {}）", entry.item_id, plan.plan_id, entry.group),
                base_attrs(&[("plan_id", plan.plan_id.clone()), ("item_id", entry.item_id.clone())]),
            )?;
            relate(&mut graph, &plan.plan_id, "dispatches", &dispatch_id)?;
            relate(&mut graph, &entry.item_id, "dispatched_as", &dispatch_id)?;
        }
    }
    if let Some(extra) = extra {
        impact::merge(&mut graph, extra)?;
    }
    Ok(graph)
}

fn graph_group_of(kind: &str) -> String {
    match kind {
        KIND_MILESTONE | KIND_RELEASE => GROUP_RELEASE.into(),
        other => other.to_string(),
    }
}

impl ChangeStore {
    /// 变更记录键：`组织@需求集:新版本`。
    pub fn key(organization: &str, set_id: &str, next_rev: u64) -> String {
        format!("{organization}@{set_id}:{next_rev}")
    }

    /// 外部更新回执键：`组织@需求集:来源:修订号`（外部面独立幂等键——与内部导入的
    /// `组织@需求集:版本` 键并存，互不替代）。
    pub fn external_key(organization: &str, set_id: &str, source_id: &str, rev: u64) -> String {
        format!("{organization}@{set_id}:{source_id}:{rev}")
    }

    pub fn get(&self, organization: &str, set_id: &str, next_rev: u64) -> Option<&ChangeRecord> {
        self.changes.get(&Self::key(organization, set_id, next_rev))
    }

    /// 该需求集低于 `rev` 的最大已存在版本（变更对照的上一代）。
    fn prev_rev_of(requirements: &RequirementStore, organization: &str, set_id: &str, rev: u64) -> Option<u64> {
        requirements
            .sets
            .values()
            .filter(|r| r.organization == organization && r.set_id == set_id && r.rev < rev)
            .map(|r| r.rev)
            .max()
    }

    /// 计算变更分析（纯函数，不落状态）：条目 diff + 影响闭包 + 分组 + 遗漏。
    /// daemon 与 WAL 在同一快照上构造 extra，不接受请求携带的关系。
    #[allow(clippy::too_many_arguments)]
    pub fn compute_analysis(
        &self,
        requirements: &RequirementStore,
        plans: &PlanStore,
        organization: &str,
        set_id: &str,
        next_rev: u64,
        extra: Option<&OntologyGraph>,
        max_depth: usize,
        by: &str,
        at_ms: u64,
    ) -> Result<ChangeRecord, String> {
        if by.trim().is_empty() {
            return Err(format!(
                "变更分析人不能为空: {}",
                Self::key(organization, set_id, next_rev)
            ));
        }
        if max_depth == 0 || max_depth > MAX_IMPACT_DEPTH {
            return Err(format!(
                "影响闭包深度上限必须在 1..={MAX_IMPACT_DEPTH}，收到 {max_depth}（{}）",
                Self::key(organization, set_id, next_rev)
            ));
        }
        let next = requirements.get(organization, set_id, next_rev).ok_or_else(|| {
            format!(
                "需求集版本不存在，无法分析变更: {}",
                RequirementStore::key(organization, set_id, next_rev)
            )
        })?;
        let prev_rev = Self::prev_rev_of(requirements, organization, set_id, next_rev).ok_or_else(|| {
            format!("需求集 {organization}@{set_id}:{next_rev} 没有上一版本，无可对照的变更（首次导入无需分析）")
        })?;
        let prev = requirements
            .get(organization, set_id, prev_rev)
            .ok_or_else(|| format!("上一版本不存在: {}", RequirementStore::key(organization, set_id, prev_rev)))?;
        if prev.space_id != next.space_id {
            return Err(format!(
                "需求集 {organization}@{set_id} 的修订谱系跨空间：上一版 {prev_rev}（空间 {}）与新版本 {next_rev}（空间 {}）不属于同一空间，拒绝变更分析",
                prev.space_id, next.space_id
            ));
        }
        let changes = diff_items(&prev.items, &next.items);
        let graph = build_set_graph(requirements, plans, organization, set_id, prev_rev, extra)?;

        // 逐变更条目求带截断标记的影响闭包；同一对象被多个起点以不同深度命中时按最保守处理
        //（任何一条起点把它标为影响未知，就不并入已知组）。
        let mut truncated = false;
        let mut known_set: BTreeSet<String> = BTreeSet::new();
        let mut unknown_set: BTreeSet<String> = BTreeSet::new();
        let mut per_item_reachable: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for change in &changes {
            let marked = graph.impact_closure_marked(&change.item_id, max_depth);
            truncated |= marked.truncated;
            let mut reachable = BTreeSet::new();
            for id in &marked.known {
                if graph.entities[id].kind == impact::UNRESOLVED {
                    unknown_set.insert(id.clone());
                    continue;
                }
                reachable.insert(id.clone());
                known_set.insert(id.clone());
            }
            for id in &marked.unknown {
                unknown_set.insert(id.clone());
            }
            per_item_reachable.insert(change.item_id.clone(), reachable);
        }
        // 影响未知单列，不并入任何已知组
        for id in &unknown_set {
            known_set.remove(id);
        }

        let display_id = |id: &String| graph.entities[id].attrs.get(impact::OBJECT_ID).unwrap_or(id).clone();
        let unknown: BTreeSet<_> = unknown_set.iter().map(display_id).collect();
        let mut by_group: BTreeMap<String, Vec<String>> =
            GROUPS.iter().map(|g| ((*g).to_string(), Vec::new())).collect();
        for id in &known_set {
            let kind = graph
                .entities
                .get(id)
                .map(|e| e.kind.as_str())
                .unwrap_or("unknown_kind");
            let group = graph_group_of(kind);
            // 只在输出时投影显示 ID；未知提交与已知用例可能同名，二者并非同一节点。
            let object = display_id(id);
            if kind == "work_item" {
                by_group.entry(GROUP_TICKET.into()).or_default().push(object.clone());
            }
            by_group.entry(group).or_default().push(object);
        }
        for ids in by_group.values_mut() {
            ids.sort();
            ids.dedup();
        }
        let unknown: Vec<String> = unknown.into_iter().collect();
        // 遗漏：新增/修改的变更条目可达下游没有已知测试实体，未知不能消除遗漏
        let mut omissions = Vec::new();
        for change in &changes {
            if matches!(change.kind, ChangeKind::Removed) {
                continue;
            }
            let reachable = per_item_reachable.get(&change.item_id).cloned().unwrap_or_default();
            for missing_kind in OMISSION_KINDS {
                let present = reachable.iter().any(|id| {
                    graph
                        .entities
                        .get(id)
                        .map(|e| e.kind == missing_kind && known_set.contains(id))
                        .unwrap_or(false)
                });
                if !present {
                    omissions.push(Omission {
                        item_id: change.item_id.clone(),
                        missing_kind: missing_kind.to_string(),
                    });
                }
            }
        }
        omissions.sort_by(|a, b| (&a.item_id, &a.missing_kind).cmp(&(&b.item_id, &b.missing_kind)));

        let impact = ImpactReport {
            by_group,
            truncated,
            unknown,
            omissions,
        };
        Ok(ChangeRecord {
            organization: organization.to_string(),
            space_id: next.space_id.clone(),
            set_id: set_id.to_string(),
            prev_rev,
            next_rev,
            changes,
            impact,
            max_depth,
            analyzed_by: by.to_string(),
            analyzed_at_ms: at_ms,
            state: ChangeState::Analyzed,
        })
    }

    /// 分析判定（只读，不落状态）：同键在档回放，否则计算新记录。
    #[allow(clippy::too_many_arguments)]
    pub fn admit_analysis(
        &self,
        requirements: &RequirementStore,
        plans: &PlanStore,
        organization: &str,
        set_id: &str,
        next_rev: u64,
        extra: Option<&OntologyGraph>,
        max_depth: usize,
        by: &str,
        at_ms: u64,
    ) -> Result<AnalysisAdmission, String> {
        if let Some(existing) = self.get(organization, set_id, next_rev) {
            return Ok(AnalysisAdmission::Replayed(existing.clone()));
        }
        Ok(AnalysisAdmission::Fresh(self.compute_analysis(
            requirements,
            plans,
            organization,
            set_id,
            next_rev,
            extra,
            max_depth,
            by,
            at_ms,
        )?))
    }

    /// 落一条新分析（分析与 WAL 重放共用；同键同容幂等，同键异容拒绝——分析确定性，
    /// 异容只可能是重放序被破坏）。
    pub fn record_analysis(&mut self, record: ChangeRecord) -> Result<(), String> {
        let key = Self::key(&record.organization, &record.set_id, record.next_rev);
        if let Some(existing) = self.changes.get(&key) {
            if *existing == record {
                return Ok(()); // 同键同容：幂等（分析确定性，重放安全）
            }
            return Err(format!(
                "变更记录 {key} 已在档且内容不一致（在档分析人 {} / 时刻 {}，新入 {} / {}）；同键异容拒绝覆盖（重放序被破坏）",
                existing.analyzed_by, existing.analyzed_at_ms, record.analyzed_by, record.analyzed_at_ms
            ));
        }
        self.changes.insert(key, record);
        Ok(())
    }

    /// 变更确认（3.05 第 3 步）：接受变更——上一版的冻结基线与已签发草案（若在）
    /// 批准态显式失效（撤批准标记，不删除、可追溯），已知受影响与影响未知的对象
    /// 一律不得保留原批准。即使仅改动裁决淘汰项，确认后也须对新版重新签署。
    /// 影响报告单独按冻结时批准的条目和实际文档段落建立关联。
    pub fn confirm(
        &mut self,
        requirements: &mut RequirementStore,
        plans: &mut PlanStore,
        organization: &str,
        set_id: &str,
        next_rev: u64,
        by: &str,
        at_ms: u64,
    ) -> Result<ChangeRecord, String> {
        let key = Self::key(organization, set_id, next_rev);
        if by.trim().is_empty() {
            return Err(format!("变更确认人不能为空: {key}"));
        }
        let existing = self
            .changes
            .get(&key)
            .ok_or_else(|| format!("变更记录不存在，禁止确认: {key}（先触发变更分析）"))?
            .clone();
        match &existing.state {
            ChangeState::Analyzed => {}
            ChangeState::Confirmed { by: confirmer, .. } => {
                return Err(format!(
                    "变更 {key} 已由 {confirmer} 确认，重复确认拒绝；重新签署走新版本闸门"
                ));
            }
            ChangeState::Revised { .. } => {
                return Err(format!("变更 {key} 已闭环（revised），不再接受确认"));
            }
        }
        if existing.changes.is_empty() {
            return Err(format!("变更 {key} 没有变更条目，无需确认（未变化条目不得进变更集）"));
        }
        let prev_rev = existing.prev_rev;
        // 修订谱系绑定空间（F-1）：上一版与新版本必须同空间；跨空间确认拒绝，
        // 不得读取或撤销上一版所在空间的批准态。
        let next_space = requirements
            .get(organization, set_id, next_rev)
            .ok_or_else(|| format!("需求集版本不存在，无法确认变更: {}", Self::key(organization, set_id, next_rev)))?
            .space_id
            .clone();
        if let Some(prev) = requirements.get(organization, set_id, prev_rev) {
            if prev.space_id != next_space {
                return Err(format!(
                    "需求集 {organization}@{set_id} 的修订谱系跨空间：上一版 {prev_rev}（空间 {}）与新版本 {next_rev}（空间 {next_space}）不属于同一空间，拒绝变更确认",
                    prev.space_id
                ));
            }
        }
        let invalidation = Invalidation {
            by: by.to_string(),
            at_ms,
            change_key: key.clone(),
            reason: format!(
                "变更确认 {key}（{} 条变更条目）使上一版 {prev_rev} 的既有批准显式失效；重新评审走新版本",
                existing.changes.len()
            ),
        };
        let mut invalidated: Vec<InvalidatedApproval> = Vec::new();
        // 上一版冻结基线：批准态显式失效（已知受影响与影响未知的对象一律不得保留原批准）
        let prev_set_key = RequirementStore::key(organization, set_id, prev_rev);
        if let Some(prev) = requirements.sets.get_mut(&prev_set_key) {
            if let Some(baseline) = prev.frozen.as_mut() {
                if baseline.invalidated.is_none() {
                    baseline.invalidated = Some(invalidation.clone());
                    invalidated.push(InvalidatedApproval {
                        kind: "baseline".into(),
                        id: baseline.baseline_id.clone(),
                    });
                }
            }
        }
        if let Some(prev) = requirements.sets.get(&prev_set_key) {
            prev.validate()?;
        }
        // 上一版已签发的文档草案：签发批准态显式失效（未签发草案无批准可撤）
        let draft_key = PlanStore::draft_key(organization, set_id, prev_rev);
        if let Some(draft) = plans.drafts.get_mut(&draft_key) {
            if draft.issued.is_some() && draft.invalidated.is_none() {
                draft.invalidated = Some(invalidation);
                invalidated.push(InvalidatedApproval {
                    kind: "draft".into(),
                    id: draft_key.clone(),
                });
            }
        }
        if let Some(draft) = plans.drafts.get(&draft_key) {
            draft.validate()?;
        }
        let mut record = existing;
        record.state = ChangeState::Confirmed {
            by: by.to_string(),
            at_ms,
            invalidated,
        };
        self.changes.insert(key, record.clone());
        Ok(record)
    }

    /// 尚未冻结时允许先确认变更，稍后由真实冻结闭环。历史冻结必须能通过当前批准集合校验。
    pub fn check_revision_approval(
        requirements: &RequirementStore,
        organization: &str,
        set_id: &str,
        rev: u64,
    ) -> Result<(), String> {
        if let Some(record) = requirements.get(organization, set_id, rev).filter(|r| r.is_frozen()) {
            record.approved_items()?;
        }
        Ok(())
    }

    /// 重新签署闭环（归档 `revised`）：Confirmed 的变更记录在其新 rev 基线冻结后
    /// 转 Revised（冻结路径与确认路径都会调用——谁后到谁闭环）。
    pub fn note_revised(
        &mut self,
        requirements: &RequirementStore,
        organization: &str,
        set_id: &str,
        rev: u64,
        by: &str,
        at_ms: u64,
    ) -> Result<Option<ChangeRecord>, String> {
        self.record_revised(requirements, organization, set_id, rev, by, at_ms, None)
    }

    /// 旧版已发生的闭环只在恢复裸 WAL 时保留，不能由新请求指定。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_revised(
        &mut self,
        requirements: &RequirementStore,
        organization: &str,
        set_id: &str,
        rev: u64,
        by: &str,
        at_ms: u64,
        history: Option<crate::wal::LegacyRequirement>,
    ) -> Result<Option<ChangeRecord>, String> {
        let key = Self::key(organization, set_id, rev);
        let Some(record) = self.changes.get_mut(&key) else {
            return Ok(None);
        };
        if !matches!(record.state, ChangeState::Confirmed { .. }) {
            return Ok(None);
        }
        let frozen = requirements
            .get(organization, set_id, rev)
            .and_then(|r| r.frozen.as_ref());
        let Some(frozen) = frozen else {
            return Ok(None); // 新版本尚未冻结：等待冻结路径闭环
        };
        if frozen.invalidated.is_some() {
            return Err(format!(
                "变更 {key} 的新版本基线 {} 处于失效态，不能闭环为 revised",
                frozen.baseline_id
            ));
        }
        if history.is_none() {
            Self::check_revision_approval(requirements, organization, set_id, rev)?;
        }
        record.state = ChangeState::Revised {
            by: by.to_string(),
            at_ms,
        };
        Ok(Some(record.clone()))
    }

    /// 外部更新投递判定（只读，不落状态）。
    pub fn admit_external(
        &self,
        requirements: &RequirementStore,
        organization: &str,
        set_id: &str,
        space_id: &str,
        source_id: &str,
        rev: u64,
        digest: &str,
    ) -> Result<ExternalAdmission, String> {
        let key = Self::external_key(organization, set_id, source_id, rev);
        if digest.is_empty() {
            return Err(format!("外部更新 {key} 缺少投递摘要，拒绝判定"));
        }
        if !is_safe_id(source_id, 64) {
            return Err(format!("非法来源 ID: {source_id:?}（{key}）"));
        }
        // 修订谱系绑定空间（F-1）：外部更新与内部导入共用空间谱系唯一约束
        requirements.check_lineage_space(organization, set_id, rev, space_id)?;
        // 1) 外部回执在档：同键同摘要回放，同键异文冲突
        if let Some(record) = self.external.get(&key) {
            return match apply_once(Some(record.digest.as_str()), digest) {
                Ok(false) => Ok(ExternalAdmission::Replayed {
                    record: record.clone(),
                }),
                Err("conflict") => Ok(ExternalAdmission::Conflict {
                    saved_digest: record.digest.clone(),
                }),
                Err(other) => Err(format!("外部更新 {key} 摘要判定失败: {other}")),
                Ok(true) => Err(format!("外部回执 {key} 已在档却判定为新摘要，状态不一致")),
            };
        }
        // 2) 该修订已由内部导入：同源同文补记外部回执（不重复分析），异源拒换源
        if let Some(existing) = requirements.get(organization, set_id, rev) {
            if existing.source_id != source_id {
                return Err(format!(
                    "需求集 {organization}@{set_id}:{rev} 已由来源 {} 导入，拒绝同版本换源 {source_id}",
                    existing.source_id
                ));
            }
            return match apply_once(Some(existing.import_digest.as_str()), digest) {
                Ok(false) => Ok(ExternalAdmission::InternalMatch),
                Err("conflict") => Ok(ExternalAdmission::Conflict {
                    saved_digest: existing.import_digest.clone(),
                }),
                Err(other) => Err(format!("外部更新 {key} 摘要判定失败: {other}")),
                Ok(true) => Err(format!("外部更新 {key} 与内部导入同位却判定为新摘要，状态不一致")),
            };
        }
        // 3) 新修订：与内部导入共用 rev 单调约束（不回退）
        if requirements
            .sets
            .values()
            .any(|r| r.organization == organization && r.set_id == set_id && r.rev >= rev)
        {
            return Err(format!(
                "需求集 {organization}@{set_id} 已有不低于 {rev} 的版本，外部更新 {key} 拒绝版本回退"
            ));
        }
        Ok(ExternalAdmission::Fresh)
    }

    /// 外部更新投递落库（daemon 写路径与 WAL 重放共用同一校验）：Fresh 导入新修订并
    /// 自动触发变更分析；InternalMatch 补记外部回执（不分析）；Replayed 幂等无操作。
    #[allow(clippy::too_many_arguments)]
    pub fn deliver_external(
        &mut self,
        requirements: &mut RequirementStore,
        plans: &PlanStore,
        organization: &str,
        space_id: &str,
        set_id: &str,
        source_id: &str,
        rev: u64,
        source_anchor: &str,
        source_text: &str,
        items: &[ItemPlan],
        delivered_by: &str,
        at_ms: u64,
        max_depth: usize,
    ) -> Result<ExternalDelivery, String> {
        self.deliver_external_with_graph(requirements, plans, organization, space_id, set_id, source_id,
            rev, source_anchor, source_text, items, delivered_by, at_ms, max_depth, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn deliver_external_with_graph(
        &mut self,
        requirements: &mut RequirementStore,
        plans: &PlanStore,
        organization: &str,
        space_id: &str,
        set_id: &str,
        source_id: &str,
        rev: u64,
        source_anchor: &str,
        source_text: &str,
        items: &[ItemPlan],
        delivered_by: &str,
        at_ms: u64,
        max_depth: usize,
        extra: Option<&OntologyGraph>,
    ) -> Result<ExternalDelivery, String> {
        if delivered_by.trim().is_empty() {
            return Err(format!(
                "外部更新投递人不能为空: {}",
                Self::external_key(organization, set_id, source_id, rev)
            ));
        }
        let digest = import_digest(
            organization,
            space_id,
            set_id,
            rev,
            source_id,
            source_anchor,
            source_text,
            items,
        );
        match self.admit_external(requirements, organization, set_id, space_id, source_id, rev, &digest)? {
            ExternalAdmission::Replayed { record } => Ok(ExternalDelivery {
                status: ExternalDeliveryStatus::Replayed,
                record,
                imported: None,
                analysis: None,
            }),
            ExternalAdmission::InternalMatch => {
                // 内部已导入修订的外部补投：补记回执（不重建、不分析）
                let record = ExternalUpdateRecord {
                    organization: organization.to_string(),
                    set_id: set_id.to_string(),
                    source_id: source_id.to_string(),
                    rev,
                    digest,
                    delivered_by: delivered_by.to_string(),
                    at_ms,
                    analysis: None,
                };
                self.external
                    .insert(Self::external_key(organization, set_id, source_id, rev), record.clone());
                Ok(ExternalDelivery {
                    status: ExternalDeliveryStatus::Replayed,
                    record,
                    imported: None,
                    analysis: None,
                })
            }
            ExternalAdmission::Conflict { saved_digest } => Err(format!(
                "digest-conflict: 外部更新 {organization}@{set_id}:{source_id}:{rev} 同键异文，拒绝覆盖（在档摘要 {saved_digest}）"
            )),
            ExternalAdmission::Fresh => {
                let imported = build_requirement_set(
                    organization,
                    space_id,
                    set_id,
                    rev,
                    source_id,
                    source_anchor,
                    source_text,
                    items,
                    delivered_by,
                    at_ms,
                )?;
                requirements.import(imported.clone())?;
                // 新修订自动触发变更分析（有上一版可对照时）
                let mut analysis = None;
                let mut analysis_key = None;
                if Self::prev_rev_of(requirements, organization, set_id, rev).is_some() {
                    let computed = self.compute_analysis(
                        requirements,
                        plans,
                        organization,
                        set_id,
                        rev,
                        extra,
                        max_depth,
                        delivered_by,
                        at_ms,
                    ).and_then(|record| {
                        self.record_analysis(record.clone())?;
                        Ok(record)
                    });
                    match computed {
                        Ok(record) => analysis = Some(record),
                        Err(err) => {
                            // 本次 import 只新增了此键；WAL 跳过无效操作时也不能残留新版本。
                            requirements.sets.remove(&RequirementStore::key(organization, set_id, rev));
                            return Err(err);
                        }
                    }
                    analysis_key = Some(Self::key(organization, set_id, rev));
                }
                let record = ExternalUpdateRecord {
                    organization: organization.to_string(),
                    set_id: set_id.to_string(),
                    source_id: source_id.to_string(),
                    rev,
                    digest,
                    delivered_by: delivered_by.to_string(),
                    at_ms,
                    analysis: analysis_key,
                };
                self.external
                    .insert(Self::external_key(organization, set_id, source_id, rev), record.clone());
                Ok(ExternalDelivery {
                    status: ExternalDeliveryStatus::Applied,
                    record,
                    imported: Some(imported),
                    analysis,
                })
            }
        }
    }

    /// 按来源定位（9.06）：该来源交付的全部需求集/版本与历次变更状态。
    /// 空间归属取自对应需求集记录（记录不可解析的版本不外泄）。
    pub fn list_by_source(
        &self,
        requirements: &RequirementStore,
        source_id: &str,
    ) -> Result<Vec<SourceEntry>, String> {
        if source_id.trim().is_empty() || !is_safe_id(source_id, 64) {
            return Err(format!("非法来源 ID: {source_id:?}"));
        }
        let mut out = Vec::new();
        for r in requirements.sets.values().filter(|r| r.source_id == source_id) {
            let external = self
                .external
                .get(&Self::external_key(&r.organization, &r.set_id, source_id, r.rev))
                .cloned();
            let change = self.get(&r.organization, &r.set_id, r.rev).filter(|c| {
                c.organization == r.organization && c.space_id == r.space_id && c.set_id == r.set_id && c.next_rev == r.rev
            });
            out.push(SourceEntry {
                organization: r.organization.clone(),
                space_id: r.space_id.clone(),
                set_id: r.set_id.clone(),
                rev: r.rev,
                external,
                change_state: change.map(|c| c.state.clone()),
                prev_rev: change.map(|c| c.prev_rev),
                impact: change.map(|c| c.impact.clone()),
            });
        }
        out.sort_by(|a, b| {
            (&a.organization, &a.set_id, a.rev).cmp(&(&b.organization, &b.set_id, b.rev))
        });
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planning::PlanStore;
    use crate::requirements::{
        build_requirement_set, report_digest, ItemPlan, ReportRecord, RequirementStore,
        SPECIALIST_ORDER,
    };

    /// 冻结就绪环境：三条条目（容量 2/3/1，验收互不重复/冲突），三份报告在档并冻结。
    fn frozen_env() -> (RequirementStore, PlanStore) {
        let mut store = RequirementStore::default();
        let record = build_requirement_set(
            "alpha",
            "proj-a",
            "set-c",
            1,
            "src-1",
            "p3#7",
            "1. 支持离线推理\n2. 审计日志留存 180 天\n3. 密钥文件权限 0600",
            &[
                ItemPlan { acceptance: vec!["离线推理可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
                ItemPlan { acceptance: vec!["审计留存可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 3 },
                ItemPlan { acceptance: vec!["权限可验证".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
            ],
            "alice",
            1_000,
        )
        .unwrap();
        store.import(record).unwrap();
        for (idx, sp) in SPECIALIST_ORDER.iter().enumerate() {
            let d = report_digest(*sp, "alpha", "set-c", 1, 1, &format!("报告-{idx}"), None);
            store
                .record_report("alpha", "set-c", 1, *sp, ReportRecord {
                    attempt: 1,
                    digest: d,
                    aid: 10 + idx as u32,
                    summary: format!("报告-{idx}"),
                    failure: None,
                    findings: Vec::new(),
                })
                .unwrap();
        }
        store.confirm_fixture_items("set-c", 1, 2_000);
        store.freeze_baseline("alpha", "set-c", 1, "carol", 2_000).unwrap();
        (store, PlanStore::default())
    }

    /// v2 导入：改第 2 条的验收 + 容量，删第 3 条（换两条例子保持编号稳定）。
    fn import_v2(store: &mut RequirementStore, text: &str, items: &[ItemPlan]) {
        let record = build_requirement_set(
            "alpha", "proj-a", "set-c", 2, "src-1", "p4#1", text, items, "alice", 5_000,
        )
        .unwrap();
        store.import(record).unwrap();
    }

    const V2_TEXT: &str = "1. 支持离线推理\n2. 审计日志留存 365 天\n3. 密钥文件权限 0600";

    fn v2_items() -> Vec<ItemPlan> {
        vec![
            ItemPlan { acceptance: vec!["离线推理可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
            ItemPlan { acceptance: vec!["审计留存 365 天可验证".into()], owner: "erin".into(), iteration: "iter-2".into(), capacity: 4 },
            ItemPlan { acceptance: vec!["权限可验证".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
        ]
    }

    #[test]
    fn diff_items_flags_added_removed_modified_and_skips_unchanged() {
        let (mut store, _) = frozen_env();
        // v2：改第 2 条（文本/验收/迭代/容量），第 1/3 条不变
        import_v2(&mut store, V2_TEXT, &v2_items());
        let (prev, next) = (
            store.get("alpha", "set-c", 1).unwrap(),
            store.get("alpha", "set-c", 2).unwrap(),
        );
        let diff = diff_items(&prev.items, &next.items);
        assert_eq!(
            diff,
            vec![ItemChange {
                item_id: "set-c-0002".into(),
                kind: ChangeKind::Modified {
                    fields: vec!["text".into(), "acceptance".into(), "iteration".into(), "capacity".into()]
                },
            }],
            "未变化条目不得进变更集: {diff:?}"
        );

        // v3：删尾部第 3 条（条目 ID 按序号对齐——只有尾部删除不引起位移）
        let v3_text = "1. 支持离线推理\n2. 审计日志留存 365 天";
        let v3_items = vec![v2_items()[0].clone(), v2_items()[1].clone()];
        let v3 = build_requirement_set("alpha", "proj-a", "set-c", 3, "src-1", "p5#1", v3_text, &v3_items, "alice", 6_000)
            .unwrap();
        assert_eq!(
            diff_items(&next.items, &v3.items),
            vec![ItemChange { item_id: "set-c-0003".into(), kind: ChangeKind::Removed }],
            "尾部删除"
        );

        // v4：尾部新增第 4 条
        let v4_text = "1. 支持离线推理\n2. 审计日志留存 365 天\n3. 密钥文件权限 0600\n4. 新增离线打包要求";
        let mut v4_items = v2_items();
        v4_items.push(ItemPlan { acceptance: vec!["打包可验证".into()], owner: "dave".into(), iteration: "iter-3".into(), capacity: 2 });
        let v4 = build_requirement_set("alpha", "proj-a", "set-c", 4, "src-1", "p6#1", v4_text, &v4_items, "alice", 6_100)
            .unwrap();
        assert_eq!(
            diff_items(&v3.items, &v4.items),
            vec![
                ItemChange { item_id: "set-c-0003".into(), kind: ChangeKind::Added },
                ItemChange { item_id: "set-c-0004".into(), kind: ChangeKind::Added },
            ],
            "尾部新增（0003 重现 + 0004 新增，字段与上一代不同/相同都算新增侧条目）"
        );
        // 中段删除引起位移：按序号对齐表现为“修改”，不误报删除
        let v5_text = "1. 支持离线推理\n2. 密钥文件权限 0600";
        let v5_items = vec![v2_items()[0].clone(), v2_items()[2].clone()];
        let v5 = build_requirement_set("alpha", "proj-a", "set-c", 5, "src-1", "p7#1", v5_text, &v5_items, "alice", 6_200)
            .unwrap();
        let shifted = diff_items(&v4.items, &v5.items);
        assert!(shifted.iter().all(|c| matches!(c.kind, ChangeKind::Modified { .. } | ChangeKind::Removed)), "{shifted:?}");
        assert!(shifted.iter().any(|c| c.item_id == "set-c-0004" && matches!(c.kind, ChangeKind::Removed)));
    }

    #[test]
    fn impact_rejected_external_analysis_does_not_leave_a_revision() {
        let (mut requirements, plans) = frozen_env();
        let mut changes = ChangeStore::default();
        let result = changes.deliver_external(&mut requirements, &plans, "alpha", "proj-a", "set-c",
            "external", 2, "p4#1", V2_TEXT, &v2_items(), "alice", 5_000, MAX_IMPACT_DEPTH + 1);
        assert!(result.is_err());
        assert!(requirements.get("alpha", "set-c", 2).is_none());
        assert_eq!(changes, ChangeStore::default());
    }

    #[test]
    fn impact_plan_id_cannot_capture_evidence_edges() {
        let (mut requirements, mut plans) = frozen_env();
        plans.schedule_milestone(&requirements, "alpha", "set-c", 1, "impact.3", "iter-1", "rel-1", 9, "erin", 3_000).unwrap();
        import_v2(&mut requirements, V2_TEXT, &v2_items());
        let mut extra = OntologyGraph::default();
        for (id, kind) in [("set-c-0001", KIND_REQUIREMENT_ITEM), ("impact.3", KIND_COMMIT), ("impact.4", "build")] {
            extra.add_entity(OntologyEntity {
                id: id.into(), kind: kind.into(), label: id.into(),
                attrs: BTreeMap::from([(impact::OBJECT_ID.into(), "unrelated".into())]),
            }).unwrap();
        }
        for (from, to) in [("set-c-0001", "impact.3"), ("impact.3", "impact.4")] {
            extra.add_relation(OntologyRelation { from: from.into(), relation: "impacts".into(), to: to.into() }).unwrap();
        }
        let report = ChangeStore::default().compute_analysis(
            &requirements, &plans, "alpha", "set-c", 2, Some(&extra), 8, "alice", 7_000,
        ).unwrap().impact;
        assert_eq!(report.by_group["release"], ["impact.3", "set-c-b0001"]);
        assert!(!report.by_group.contains_key("build"));
    }

    #[test]
    fn impact_dispatches_are_not_tickets_even_in_legacy_snapshots() {
        let (mut requirements, mut plans) = frozen_env();
        plans.schedule_milestone(&requirements, "alpha", "set-c", 1, "ms-1", "iter-1", "rel-1", 9, "erin", 3_000).unwrap();
        plans.build_version_plan(&requirements, "alpha", "set-c", 1, "ms-1", "vp-1", "dev", [9, 9], "erin", 3_100).unwrap();
        import_v2(&mut requirements, V2_TEXT, &v2_items());
        let analyze = |plans: &PlanStore| ChangeStore::default().compute_analysis(
            &requirements, plans, "alpha", "set-c", 2, None, 8, "alice", 7_000,
        ).unwrap().impact;
        let report = analyze(&plans);
        assert!(report.by_group["ticket"].is_empty(), "计划编号不能冒充工单");
        assert_eq!(report.by_group["dispatch"], ["vp-1.0001", "vp-1.0002", "vp-1.0003"]);
        let mut legacy = serde_json::to_value(&report).unwrap();
        let groups = legacy["by_group"].as_object_mut().unwrap();
        let ids = groups.remove("dispatch").unwrap();
        groups.insert("ticket".into(), ids);
        assert_eq!(serde_json::from_value::<ImpactReport>(legacy).unwrap(), report);
        plans.plans.values_mut().next().unwrap().space_id = "elsewhere".into();
        plans.milestones.values_mut().next().unwrap().space_id = "elsewhere".into();
        let scoped = analyze(&plans);
        assert_eq!(scoped.by_group["release"], ["set-c-b0001"]);
        assert!(scoped.by_group["dispatch"].is_empty());
    }

    #[test]
    fn analysis_groups_by_kind_marks_omissions_and_unknown() {
        let (mut requirements, mut plans) = frozen_env();
        // 落下游：里程碑（容量 9 装下三条）→ 版本计划 → 草案生成并签发
        plans
            .schedule_milestone(&requirements, "alpha", "set-c", 1, "ms-1", "iter-1", "rel-1", 9, "erin", 3_000)
            .unwrap();
        plans
            .build_version_plan(&requirements, "alpha", "set-c", 1, "ms-1", "vp-1", "dev", [9, 9], "erin", 3_100)
            .unwrap();
        let draft = plans.generate_draft(&requirements, "alpha", "set-c", 1, 3_200).unwrap();
        plans.issue_draft(&requirements, "alpha", "set-c", 1, &draft.sections, "carol", 3_300).unwrap();

        // extra 图：第 1 条挂一个测试实体 + 一个设计实体（补充实体先注册条目占位，落地条目后写覆盖同 ID）
        let mut extra = OntologyGraph::default();
        extra
            .add_entity(OntologyEntity {
                id: "set-c-0001".into(),
                kind: KIND_REQUIREMENT_ITEM.into(),
                label: "条目 set-c-0001".into(),
                attrs: BTreeMap::new(),
            })
            .unwrap();
        extra
            .add_entity(OntologyEntity {
                id: "t-01".into(),
                kind: KIND_TEST.into(),
                label: "离线推理测试".into(),
                attrs: BTreeMap::new(),
            })
            .unwrap();
        extra
            .add_relation(OntologyRelation { from: "set-c-0001".into(), relation: "verified_by".into(), to: "t-01".into() })
            .unwrap();
        extra
            .add_entity(OntologyEntity {
                id: "d-01".into(),
                kind: KIND_DESIGN.into(),
                label: "推理架构".into(),
                attrs: BTreeMap::new(),
            })
            .unwrap();
        extra
            .add_relation(OntologyRelation { from: "set-c-0001".into(), relation: "designed_as".into(), to: "d-01".into() })
            .unwrap();

        import_v2(&mut requirements, V2_TEXT, &v2_items());
        let mut changes = ChangeStore::default();
        let record = changes
            .compute_analysis(&requirements, &plans, "alpha", "set-c", 2, Some(&extra), DEFAULT_IMPACT_MAX_DEPTH, "alice", 7_000)
            .unwrap();
        assert_eq!(record.prev_rev, 1);
        assert_eq!(record.changes.len(), 1, "只改了第 2 条");
        let impact = &record.impact;
        // 变更条目 set-c-0002 的下游：草案（document，深度 1）、里程碑（release，深度 1）
        // → 版本计划（release，深度 2）→ 全部派发项（dispatch；0002 另有直达边）
        assert_eq!(impact.by_group[GROUP_DOCUMENT], vec!["set-c-draft-0001"]);
        assert_eq!(impact.by_group[GROUP_RELEASE], vec!["ms-1", "set-c-b0001", "vp-1"]);
        assert!(impact.by_group[GROUP_TICKET].is_empty());
        assert_eq!(impact.by_group[GROUP_DISPATCH], vec!["vp-1.0001", "vp-1.0002", "vp-1.0003"]);
        // 第 1 条的测试/设计实体不在变更下游（0001 未变），组为空
        assert!(impact.by_group[GROUP_TEST].is_empty());
        assert!(impact.by_group[GROUP_DESIGN].is_empty());
        // 遗漏：变更条目 set-c-0002 可达下游没有测试实体
        assert_eq!(
            impact.omissions,
            vec![Omission { item_id: "set-c-0002".into(), missing_kind: KIND_TEST.into() }]
        );
        // 深度充足：无截断
        assert!(!impact.truncated && impact.unknown.is_empty());
        // 固定七组恒在
        assert_eq!(impact.by_group.keys().collect::<Vec<_>>(), GROUPS.iter().collect::<Vec<_>>());

        // 深度 2 截断：里程碑/草案/直达派发项（深度 1）已知，版本计划（深度 2、
        // 有出边通向其余派发项）影响未知单列
        let shallow = changes
            .compute_analysis(&requirements, &plans, "alpha", "set-c", 2, None, 2, "alice", 7_100)
            .unwrap();
        assert!(shallow.impact.truncated);
        assert_eq!(shallow.impact.unknown, vec!["vp-1"], "{:?}", shallow.impact);
        assert!(shallow.impact.by_group[GROUP_TICKET].is_empty());
        assert_eq!(shallow.impact.by_group[GROUP_DISPATCH], vec!["vp-1.0002"], "未知不并入已知组，直达派发项已知");
        assert_eq!(shallow.impact.by_group[GROUP_RELEASE], vec!["ms-1", "set-c-b0001"], "基线与里程碑（深度 1）已知");

        // 确定性：同输入不同分析人/时刻，变更集与影响面一致；同键回放；同键异容拒绝
        let a = changes
            .compute_analysis(&requirements, &plans, "alpha", "set-c", 2, None, DEFAULT_IMPACT_MAX_DEPTH, "alice", 7_000)
            .unwrap();
        let b = changes
            .compute_analysis(&requirements, &plans, "alpha", "set-c", 2, None, DEFAULT_IMPACT_MAX_DEPTH, "bob", 9_999)
            .unwrap();
        assert_eq!(a.changes, b.changes);
        assert_eq!(a.impact, b.impact);
        assert_ne!(a.analyzed_by, b.analyzed_by);
        changes.record_analysis(a.clone()).unwrap();
        changes.record_analysis(a.clone()).unwrap();
        assert!(matches!(
            changes
                .admit_analysis(&requirements, &plans, "alpha", "set-c", 2, None, DEFAULT_IMPACT_MAX_DEPTH, "alice", 7_000)
                .unwrap(),
            AnalysisAdmission::Replayed(_)
        ));
        assert!(changes.record_analysis(b).is_err(), "同键异容拒绝（daemon 不写重放记录）");

        // 无上一版：拒绝分析
        let mut lone = RequirementStore::default();
        lone.import(
            build_requirement_set("alpha", "proj-a", "set-solo", 1, "src-1", "p1#1", "1. 甲", &[], "alice", 1).unwrap(),
        )
        .unwrap();
        assert!(changes
            .compute_analysis(&lone, &plans, "alpha", "set-solo", 1, None, DEFAULT_IMPACT_MAX_DEPTH, "alice", 1)
            .is_err());
        // 深度护栏与不存在的版本
        assert!(changes
            .compute_analysis(&requirements, &plans, "alpha", "set-c", 2, None, MAX_IMPACT_DEPTH + 1, "alice", 1)
            .is_err());
        assert!(changes
            .compute_analysis(&requirements, &plans, "alpha", "set-c", 9, None, DEFAULT_IMPACT_MAX_DEPTH, "alice", 1)
            .is_err());
    }

    #[test]
    fn confirm_invalidates_approvals_including_unknown_and_closes_revised() {
        let (mut requirements, mut plans) = frozen_env();
        plans
            .schedule_milestone(&requirements, "alpha", "set-c", 1, "ms-1", "iter-1", "rel-1", 9, "erin", 3_000)
            .unwrap();
        plans
            .build_version_plan(&requirements, "alpha", "set-c", 1, "ms-1", "vp-1", "dev", [9, 9], "erin", 3_100)
            .unwrap();
        let draft = plans.generate_draft(&requirements, "alpha", "set-c", 1, 3_200).unwrap();
        plans.issue_draft(&requirements, "alpha", "set-c", 1, &draft.sections, "carol", 3_300).unwrap();

        import_v2(&mut requirements, V2_TEXT, &v2_items());
        let mut changes = ChangeStore::default();
        // 深度 1 截断：草案/里程碑都在边界上（有出边的只有里程碑）→ 影响未知单列；
        // 草案是边界叶子（无出边）→ 已知
        let analyzed = changes
            .compute_analysis(&requirements, &plans, "alpha", "set-c", 2, None, 1, "alice", 7_000)
            .unwrap();
        assert!(analyzed.impact.truncated);
        changes.record_analysis(analyzed).unwrap();

        // 确认：上一版基线与已签发草案的批准态显式失效（影响未知的对象同样失效）
        let confirmed = changes
            .confirm(&mut requirements, &mut plans, "alpha", "set-c", 2, "carol", 8_000)
            .unwrap();
        let ChangeState::Confirmed { invalidated, .. } = &confirmed.state else {
            panic!("确认后应处于 Confirmed: {:?}", confirmed.state)
        };
        assert_eq!(
            invalidated
                .iter()
                .map(|i| (i.kind.as_str(), i.id.as_str()))
                .collect::<Vec<_>>(),
            vec![("baseline", "set-c-b0001"), ("draft", "alpha@set-c:1")]
        );
        let prev = requirements.get("alpha", "set-c", 1).unwrap();
        let inv = prev.frozen.as_ref().unwrap().invalidated.as_ref().unwrap();
        assert_eq!((inv.by.as_str(), inv.change_key.as_str()), ("carol", "alpha@set-c:2"));
        assert!(plans
            .drafts
            .get(&PlanStore::draft_key("alpha", "set-c", 1))
            .unwrap()
            .invalidated
            .is_some());

        // 旧版本留存（不删除、可查询）
        assert!(requirements.get("alpha", "set-c", 1).is_some());
        prev.validate().unwrap();

        // 重复确认：拒绝
        assert!(changes.confirm(&mut requirements, &mut plans, "alpha", "set-c", 2, "carol", 8_100).is_err());
        // 未分析的键：拒绝
        assert!(changes.confirm(&mut requirements, &mut plans, "alpha", "set-c", 3, "carol", 8_200).is_err());

        // 失效后的批准消费闸门：排期/草案生成/签发/版本计划一律拒绝（重新评审走新版本）
        assert!(plans
            .schedule_milestone(&requirements, "alpha", "set-c", 1, "ms-2", "iter-2", "rel-2", 9, "erin", 9_000)
            .is_err());
        assert!(plans.generate_draft(&requirements, "alpha", "set-c", 1, 9_100).is_err());
        assert!(plans
            .issue_draft(&requirements, "alpha", "set-c", 1, &draft.sections, "carol", 9_200)
            .is_err());
        assert!(plans
            .build_version_plan(&requirements, "alpha", "set-c", 1, "ms-1", "vp-2", "dev", [9, 9], "erin", 9_300)
            .is_err());

        // 重新评审（复用 06.2 闸门）：新 rev 三报告 → 冻结 → revised 闭环
        for (idx, sp) in SPECIALIST_ORDER.iter().enumerate() {
            let d = report_digest(*sp, "alpha", "set-c", 2, 1, &format!("复审-{idx}"), None);
            requirements
                .record_report("alpha", "set-c", 2, *sp, ReportRecord {
                    attempt: 1,
                    digest: d,
                    aid: 20 + idx as u32,
                    summary: format!("复审-{idx}"),
                    failure: None,
                    findings: Vec::new(),
                })
                .unwrap();
        }
        requirements.confirm_fixture_items("set-c", 2, 10_000);
        requirements.freeze_baseline("alpha", "set-c", 2, "carol", 10_000).unwrap();
        let closed = changes
            .note_revised(&requirements, "alpha", "set-c", 2, "carol", 10_000)
            .unwrap()
            .expect("Confirmed 记录在新版冻结后闭环");
        assert!(matches!(closed.state, ChangeState::Revised { .. }));
        // 再触发：幂等为 None（已闭环）
        assert!(changes.note_revised(&requirements, "alpha", "set-c", 2, "carol", 10_100).unwrap().is_none());
        // 两代基线共存：旧版失效留痕、新版有效
        assert!(requirements.get("alpha", "set-c", 1).unwrap().frozen.as_ref().unwrap().invalidated.is_some());
        assert!(requirements.get("alpha", "set-c", 2).unwrap().frozen.as_ref().unwrap().invalidated.is_none());
    }

    #[test]
    fn confirm_closes_revised_when_new_rev_was_already_frozen() {
        let (mut requirements, mut plans) = frozen_env();
        import_v2(&mut requirements, V2_TEXT, &v2_items());
        let mut changes = ChangeStore::default();
        changes
            .record_analysis(
                changes
                    .compute_analysis(&requirements, &plans, "alpha", "set-c", 2, None, DEFAULT_IMPACT_MAX_DEPTH, "alice", 7_000)
                    .unwrap(),
            )
            .unwrap();
        // 新 rev 先冻结（闸门按各自条件放行），再确认变更
        for (idx, sp) in SPECIALIST_ORDER.iter().enumerate() {
            let d = report_digest(*sp, "alpha", "set-c", 2, 1, &format!("复审-{idx}"), None);
            requirements
                .record_report("alpha", "set-c", 2, *sp, ReportRecord {
                    attempt: 1,
                    digest: d,
                    aid: 30 + idx as u32,
                    summary: format!("复审-{idx}"),
                    failure: None,
                    findings: Vec::new(),
                })
                .unwrap();
        }
        requirements.confirm_fixture_items("set-c", 2, 9_000);
        requirements.freeze_baseline("alpha", "set-c", 2, "carol", 9_000).unwrap();
        let confirmed = changes.confirm(&mut requirements, &mut plans, "alpha", "set-c", 2, "carol", 9_500).unwrap();
        assert!(matches!(confirmed.state, ChangeState::Confirmed { .. }), "确认时未联动闭环");
        let mut historical = requirements.clone();
        for item in &mut historical.sets.get_mut("alpha@set-c:2").unwrap().items {
            item.confirmed = None;
        }
        let mut pending = changes.clone();
        assert!(pending.note_revised(&historical, "alpha", "set-c", 2, "carol", 9_600).is_err());
        assert_eq!(pending, changes, "历史冻结不能产生新的重新签署");
        let closed = changes
            .note_revised(&requirements, "alpha", "set-c", 2, "carol", 9_600)
            .unwrap()
            .expect("确认后检测到新版已冻结即闭环");
        assert!(matches!(closed.state, ChangeState::Revised { .. }));
    }

    #[test]
    fn analysis_and_confirm_reject_cross_space_lineage() {
        let (mut requirements, mut plans) = frozen_env();
        plans
            .schedule_milestone(&requirements, "alpha", "set-c", 1, "ms-1", "iter-1", "rel-1", 9, "erin", 3_000)
            .unwrap();
        let draft = plans.generate_draft(&requirements, "alpha", "set-c", 1, 3_200).unwrap();
        plans.issue_draft(&requirements, "alpha", "set-c", 1, &draft.sections, "carol", 3_300).unwrap();

        // 模拟绕过导入校验落地到另一空间的 rev2：变更分析与确认都必须拒绝
        let cross = build_requirement_set(
            "alpha", "proj-b", "set-c", 2, "src-1", "p4#1", V2_TEXT, &v2_items(), "bob", 5_000,
        )
        .unwrap();
        requirements.sets.insert(RequirementStore::key("alpha", "set-c", 2), cross);
        let mut changes = ChangeStore::default();
        let err = changes
            .compute_analysis(&requirements, &plans, "alpha", "set-c", 2, None, DEFAULT_IMPACT_MAX_DEPTH, "bob", 7_000)
            .unwrap_err();
        assert!(err.contains("空间"), "跨空间对照须拒绝分析: {err}");
        assert!(changes.get("alpha", "set-c", 2).is_none());

        // 即便变更记录已落档为 Analyzed，确认仍拒绝且不撤销上一空间的批准
        changes.changes.insert(
            ChangeStore::key("alpha", "set-c", 2),
            ChangeRecord {
                organization: "alpha".into(),
                space_id: "proj-b".into(),
                set_id: "set-c".into(),
                prev_rev: 1,
                next_rev: 2,
                changes: vec![ItemChange {
                    item_id: "set-c-0002".into(),
                    kind: ChangeKind::Modified { fields: vec!["text".into()] },
                }],
                impact: ImpactReport {
                    by_group: GROUPS.iter().map(|g| ((*g).to_string(), Vec::new())).collect(),
                    unknown: Vec::new(),
                    truncated: false,
                    omissions: Vec::new(),
                },
                max_depth: DEFAULT_IMPACT_MAX_DEPTH,
                analyzed_by: "bob".into(),
                analyzed_at_ms: 7_000,
                state: ChangeState::Analyzed,
            },
        );
        let err = changes
            .confirm(&mut requirements, &mut plans, "alpha", "set-c", 2, "bob", 8_000)
            .unwrap_err();
        assert!(err.contains("空间"), "跨空间确认须拒绝: {err}");
        let prev = requirements.get("alpha", "set-c", 1).unwrap();
        assert!(prev.frozen.as_ref().unwrap().invalidated.is_none(), "上一空间基线批准不得被撤销");
        let prev_draft = plans.drafts.get(&PlanStore::draft_key("alpha", "set-c", 1)).unwrap();
        assert!(prev_draft.invalidated.is_none(), "上一空间已签发草案不得被撤销");
        assert!(matches!(changes.get("alpha", "set-c", 2).unwrap().state, ChangeState::Analyzed), "变更状态不变");

        // 外部更新跨空间：拒绝，不导入 rev2、不记外部回执、不动 rev1 批准态
        let (mut reqs2, plans2) = frozen_env();
        let mut changes2 = ChangeStore::default();
        let err = changes2
            .deliver_external(
                &mut reqs2, &plans2, "alpha", "proj-b", "set-c", "pm-ext", 2, "p4#1", V2_TEXT,
                &v2_items(), "hook", 20_000, DEFAULT_IMPACT_MAX_DEPTH,
            )
            .unwrap_err();
        assert!(err.contains("空间"), "跨空间外部更新须拒绝: {err}");
        assert!(reqs2.get("alpha", "set-c", 2).is_none(), "跨空间外部更新不得落库");
        assert!(changes2.external.is_empty(), "跨空间外部更新不得记回执");
        assert!(changes2.changes.is_empty());
        assert!(reqs2.get("alpha", "set-c", 1).unwrap().frozen.as_ref().unwrap().invalidated.is_none());
    }

    #[test]
    fn external_updates_dedupe_by_source_and_rev_and_locate_by_source() {
        let (mut requirements, plans) = frozen_env();
        let mut changes = ChangeStore::default();
        let expected_digest = import_digest("alpha", "proj-a", "set-c", 2, "pm-ext", "p4#1", V2_TEXT, &v2_items());

        // 新修订（来源 pm-ext，rev 2 > 内部 rev 1）：导入 + 自动触发变更分析
        let delivered = changes
            .deliver_external(&mut requirements, &plans, "alpha", "proj-a", "set-c", "pm-ext", 2, "p4#1", V2_TEXT, &v2_items(), "hook", 20_000, DEFAULT_IMPACT_MAX_DEPTH)
            .unwrap();
        assert_eq!(delivered.status, ExternalDeliveryStatus::Applied);
        assert_eq!(delivered.record.digest, expected_digest, "回执摘要走 import_digest 同一口径");
        assert!(delivered.imported.is_some(), "Fresh 导入需求集记录");
        let analysis = delivered.analysis.expect("新修订自动触发变更分析");
        assert_eq!(analysis.changes.len(), 1);
        assert!(requirements.get("alpha", "set-c", 2).is_some());

        // 同 (来源, 修订) 同文重复投递：回放，不重复触发变更分析
        let again = changes
            .deliver_external(&mut requirements, &plans, "alpha", "proj-a", "set-c", "pm-ext", 2, "p4#1", V2_TEXT, &v2_items(), "hook", 21_000, DEFAULT_IMPACT_MAX_DEPTH)
            .unwrap();
        assert_eq!(again.status, ExternalDeliveryStatus::Replayed);
        assert!(again.analysis.is_none() && again.imported.is_none());
        assert_eq!(changes.changes.len(), 1, "不重复分析");

        // 同键异文：冲突拒绝
        let conflict = changes
            .deliver_external(&mut requirements, &plans, "alpha", "proj-a", "set-c", "pm-ext", 2, "p4#1", "1. 改过的原文\n2. 审计日志留存 180 天\n3. 密钥文件权限 0600", &v2_items(), "hook", 22_000, DEFAULT_IMPACT_MAX_DEPTH)
            .unwrap_err();
        assert!(conflict.contains("digest-conflict"), "{conflict}");

        // 新 rev 触发分析路径（9.06）：rev 3 外部更新
        let v3_text = "1. 支持离线推理\n2. 审计日志留存 365 天\n3. 密钥文件权限 0600\n4. 新增离线打包";
        let v3_items = vec![
            v2_items()[0].clone(),
            v2_items()[1].clone(),
            v2_items()[2].clone(),
            ItemPlan { acceptance: vec!["打包可验证".into()], owner: "dave".into(), iteration: "iter-3".into(), capacity: 2 },
        ];
        let v3 = changes
            .deliver_external(&mut requirements, &plans, "alpha", "proj-a", "set-c", "pm-ext", 3, "p5#1", v3_text, &v3_items, "hook", 23_000, DEFAULT_IMPACT_MAX_DEPTH)
            .unwrap();
        assert!(v3.analysis.is_some());

        // 版本回退（新 (来源, 修订) 键但 rev 低于已有最高版）：拒绝
        assert!(changes
            .deliver_external(&mut requirements, &plans, "alpha", "proj-a", "set-c", "pm-new", 2, "p4#1", V2_TEXT, &v2_items(), "hook", 24_000, DEFAULT_IMPACT_MAX_DEPTH)
            .is_err());
        // 同 rev 换源：拒绝（与内部导入同规则）
        assert!(changes
            .deliver_external(&mut requirements, &plans, "alpha", "proj-a", "set-c", "pm-other", 3, "p5#1", v3_text, &v3_items, "hook", 25_000, DEFAULT_IMPACT_MAX_DEPTH)
            .is_err());

        // 内部已导入修订的外部补投（同源同文）：回放口径，不重建、不分析
        let internal = changes
            .deliver_external(&mut requirements, &plans, "alpha", "proj-a", "set-c", "src-1", 1, "p3#7", "1. 支持离线推理\n2. 审计日志留存 180 天\n3. 密钥文件权限 0600", &[
                ItemPlan { acceptance: vec!["离线推理可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
                ItemPlan { acceptance: vec!["审计留存可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 3 },
                ItemPlan { acceptance: vec!["权限可验证".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
            ], "hook", 26_000, DEFAULT_IMPACT_MAX_DEPTH)
            .unwrap();
        assert_eq!(internal.status, ExternalDeliveryStatus::Replayed);
        assert!(internal.analysis.is_none(), "内部已导入修订不重复分析");

        // 按来源定位：pm-ext 两代（rev 2/3）+ 变更状态；src-1 一代（rev 1 内部导入 + 外部补记）
        let view = changes.list_by_source(&requirements, "pm-ext").unwrap();
        assert_eq!(
            view.iter().map(|e| (e.set_id.as_str(), e.rev, e.external.is_some())).collect::<Vec<_>>(),
            vec![("set-c", 2u64, true), ("set-c", 3, true)]
        );
        assert!(view.iter().all(|e| e.change_state.is_some()));
        assert!(view[0].external.as_ref().unwrap().analysis.is_some());
        assert_eq!(view[0].space_id, "proj-a");
        let internal_view = changes.list_by_source(&requirements, "src-1").unwrap();
        assert_eq!(internal_view.len(), 1);
        assert!(internal_view[0].external.is_some(), "外部补记回执在档");
        assert!(internal_view[0].change_state.is_none(), "rev 1 无变更记录");
        // 未知来源：空视图；空来源 ID：EINVAL
        assert!(changes.list_by_source(&requirements, "ghost").unwrap().is_empty());
        assert!(changes.list_by_source(&requirements, " ").is_err());
    }

    #[test]
    fn first_external_import_has_no_analysis_and_extra_entities_group() {
        let mut requirements = RequirementStore::default();
        let plans = PlanStore::default();
        let mut changes = ChangeStore::default();
        // 该来源首次导入（无上一版）：不触发变更分析
        let first = changes
            .deliver_external(&mut requirements, &plans, "alpha", "proj-a", "set-f", "pm-ext", 1, "p1#1", "1. 甲\n2. 乙", &[
                ItemPlan { acceptance: vec!["甲可验证".into()], ..Default::default() },
                ItemPlan::default(),
            ], "hook", 1, DEFAULT_IMPACT_MAX_DEPTH)
            .unwrap();
        assert_eq!(first.status, ExternalDeliveryStatus::Applied);
        assert!(first.analysis.is_none());
        assert!(first.record.analysis.is_none());
    }
}
