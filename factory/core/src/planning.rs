//! 06.2 需求工作台规划域：里程碑排期（按容量确定性装包 + 超量回需求池）、
//! 可回链文档草案（从冻结基线确定性重建 + 缺项阻止签发）与版本计划派发
//! （两组并行、故障重排保留人工锁定项、阻塞项回计划表）。
//!
//! - 里程碑（1.03/3.04 数据面）：**已冻结基线**的条目按迭代容量排入里程碑——
//!   确定性装包：按条目序号顺序走，容量数值装得下就入，装不下的超量项回需求池
//!   （池记录回池原因 = 容量超限，不静默丢弃）。里程碑绑定迭代名与发布基线标识，
//!   成员条目列表可查询；同一基线的条目不重复装包（已被先前里程碑装走的跳过）。
//!   条目自带的迭代提示只是导入时的意向，排期以容量为准（规划按容量安排里程碑）。
//! - 可回链文档草案（3.03）：从批准（冻结）条目生成——每段携带来源条目 ID（回链）
//!   与原文片段，草案可整体由基线重建（确定性：同基线输入重建结果一致）。签发是
//!   独立闸门：基线中有批准条目在草案中无对应段 → 拒绝签发（显式列出缺项条目 ID）；
//!   段的文本与验收条目须与基线条目逐字节一致（回链可核），未知条目 ID 拒绝。
//! - 版本计划与派发（3.04/6.03）：由迭代（里程碑）生成版本计划——里程碑条目按
//!   角色生成派发项，两组并行分派（按两组剩余容量择组，装不下并入剩余较大组，
//!   全程确定性）。故障重排：某派发项故障 → 记录故障历史并按剩余容量/顺序重排，
//!   **人工锁定项不动**（锁定标志显式设置/解除，重排保留其组位）；阻塞项标记后
//!   回计划表（显式状态与记录，不静默丢弃），重排与派发不再计入。

use crate::change::AUDIT_LABEL_REQ_APPROVAL_INVALIDATED;
use crate::ids::is_safe_id;
use crate::requirements::{RequirementItem, RequirementSetRecord, RequirementStore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 超量回池原因（06.2 钉死字面量）
pub const POOL_REASON_CAPACITY: &str = "容量超限";

/// 里程碑/版本计划 ID 的字节上限（与工单 ID 同量级）
pub const MAX_PLAN_ID_BYTES: usize = 48;
/// 迭代名 / 发布基线标识 / 派发角色的字节上限
pub const MAX_PLAN_LABEL_BYTES: usize = 64;
/// 单个里程碑的成员条目数上限（沿 `MAX_ITEMS_PER_SET` 的量级，装包不超基线条目数）
pub const MAX_MILESTONE_ITEMS: usize = 512;

/// 里程碑（06.2）：一个（迭代 × 发布基线）的装包结果。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Milestone {
    pub milestone_id: String,
    pub organization: String,
    pub space_id: String,
    pub set_id: String,
    pub rev: u64,
    /// 发布基线标识（冻结产物 `baseline_id` 的引用）
    pub baseline_id: String,
    /// 迭代名
    pub iteration: String,
    /// 发布基线标识（本次里程碑对外的发布标识，可与 baseline_id 不同名）
    pub release: String,
    /// 迭代容量（装包上限）
    pub capacity: u64,
    /// 成员条目（按条目序号升序；1.03 绑定面的查询口径）
    pub item_ids: Vec<String>,
    /// 已装条目的容量合计（≤ capacity）
    pub planned_capacity: u64,
    pub planner: String,
    pub at_ms: u64,
}

/// 需求池回池记录（06.2）：装不下的超量项显式回池，不静默丢弃。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PoolEntry {
    pub organization: String,
    pub set_id: String,
    pub rev: u64,
    /// 尝试装入的里程碑
    pub milestone_id: String,
    pub iteration: String,
    pub item_id: String,
    /// 回池原因（容量超限）
    pub reason: String,
    pub at_ms: u64,
}

/// 文档草案段（06.2 可回链）：一段对应一个批准条目。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DraftSection {
    /// 来源条目 ID（回链）
    pub item_id: String,
    pub ordinal: u32,
    /// 条目原文片段（与基线条目逐字节一致）
    pub text: String,
    /// 验收条目（与基线条目一致）
    #[serde(default)]
    pub acceptance: Vec<String>,
}

/// 草案签发记录（06.2）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DraftIssuance {
    pub by: String,
    pub at_ms: u64,
}

/// 可回链文档草案（06.2 3.03）：从冻结基线确定性生成。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LinkedDraft {
    pub organization: String,
    pub space_id: String,
    pub set_id: String,
    pub rev: u64,
    pub baseline_id: String,
    /// 段（按条目序号升序，每段携带来源条目 ID）
    pub sections: Vec<DraftSection>,
    /// 结构化正文（确定性生成；每段带条目 ID 回链）
    pub body: String,
    pub generated_at_ms: u64,
    /// None = 未签发；Some = 已签发（签发后不可重建覆盖，变更走新版本）
    #[serde(default)]
    pub issued: Option<DraftIssuance>,
    /// 06.3 变更确认后的签发失效留痕：Some = 该签发的批准已显式失效（不删除、
    /// 可追溯；失效后的签发路径一律拒绝，重新评审走新版本）。旧快照没有这个字段。
    #[serde(default)]
    pub invalidated: Option<crate::change::Invalidation>,
}

/// 派发项故障记录（06.2 3.04）：显式记录，不静默丢弃。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FailureRecord {
    pub reason: String,
    pub at_ms: u64,
}

/// 派发项阻塞记录（06.2 6.03）：回计划表的显式状态与记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlockedRecord {
    pub reason: String,
    pub at_ms: u64,
}

/// 派发项（06.2）：里程碑条目按角色生成的分派单元。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DispatchEntry {
    /// 对应的基线条目 ID
    pub item_id: String,
    /// 负责人（来自条目元数据；可为空——排期面不强制逐条有主）
    #[serde(default)]
    pub owner: String,
    /// 派发角色（版本计划统一给定：负责人/专家角色标签）
    pub role: String,
    /// 条目容量（重排按剩余容量择组）
    #[serde(default)]
    pub capacity: u64,
    /// 并行分组（0/1 两组）
    pub group: u8,
    /// 人工锁定：显式设置/解除；故障重排保留锁定项的组位
    #[serde(default)]
    pub locked: bool,
    /// Some = 已阻塞回计划表（显式状态与记录）
    #[serde(default)]
    pub blocked: Option<BlockedRecord>,
    /// 故障历史（按序）
    #[serde(default)]
    pub failures: Vec<FailureRecord>,
}

/// 版本计划（06.2 6.03）：由迭代（里程碑）生成，两组并行分派。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VersionPlan {
    pub plan_id: String,
    pub organization: String,
    pub space_id: String,
    pub set_id: String,
    pub rev: u64,
    pub milestone_id: String,
    pub baseline_id: String,
    pub iteration: String,
    pub release: String,
    /// 派发角色（本计划统一的角色标签）
    pub role: String,
    /// 两组并行容量
    pub group_capacity: [u64; 2],
    /// 派发项（按条目序号升序；重排只改组位不改序）
    pub entries: Vec<DispatchEntry>,
    pub planner: String,
    pub at_ms: u64,
}

/// 派发项状态更新动作（06.2，按语义归并成一个请求变体）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DispatchAction {
    /// 人工锁定（true = 设置，false = 解除）
    Lock(bool),
    /// 故障：记录故障历史并按剩余容量/顺序重排（锁定项不动）
    Fail { reason: String },
    /// 阻塞：回计划表（显式状态与记录）
    Block { reason: String },
}

/// 06.2 规划存储：里程碑、需求池回池记录、文档草案与版本计划。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanStore {
    /// 里程碑（按里程碑 ID 保存）
    pub milestones: BTreeMap<String, Milestone>,
    /// 回池记录（按回池序）
    pub pool: Vec<PoolEntry>,
    /// 文档草案（按 组织@需求集:版本 键保存——一个冻结版本一份草案）
    pub drafts: BTreeMap<String, LinkedDraft>,
    /// 版本计划（按计划 ID 保存）
    pub plans: BTreeMap<String, VersionPlan>,
}

/// 两组择组（确定性）：优先装进剩余容量较大且装得下的组（平手取组 0）；
/// 两组都装不下时并入剩余容量较大的组（平手取组 0）——溢出显式可预期，不抛硬币。
fn pick_group(remaining: [u64; 2], capacity: u64) -> usize {
    let larger = if remaining[0] >= remaining[1] { 0 } else { 1 };
    match (capacity <= remaining[0], capacity <= remaining[1]) {
        (true, true) => larger,
        (true, false) => 0,
        (false, true) => 1,
        (false, false) => larger,
    }
}

/// 重排（06.2 3.04）：锁定项保留组位并占容量；未锁定且未阻塞的项按条目序、
/// 按两组剩余容量重新择组。只改组位，不改条目序。
fn rearrange(plan: &mut VersionPlan) {
    let mut remaining = plan.group_capacity;
    for entry in plan.entries.iter().filter(|e| e.locked) {
        remaining[(entry.group % 2) as usize] =
            remaining[(entry.group % 2) as usize].saturating_sub(entry.capacity);
    }
    for entry in plan.entries.iter_mut().filter(|e| !e.locked && e.blocked.is_none()) {
        let group = pick_group(remaining, entry.capacity) as u8;
        entry.group = group;
        remaining[group as usize] = remaining[group as usize].saturating_sub(entry.capacity);
    }
}

impl Milestone {
    /// 结构自洽校验（排期与 WAL 重放共用）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("里程碑 {}（{}@{}:{}）", self.milestone_id, self.organization, self.set_id, self.rev);
        if !is_safe_id(&self.milestone_id, MAX_PLAN_ID_BYTES) {
            return Err(format!("{who} 的里程碑 ID 非法: {:?}", self.milestone_id));
        }
        if self.iteration.trim().is_empty() || self.iteration.len() > MAX_PLAN_LABEL_BYTES {
            return Err(format!("{who} 的迭代名为空或超过 {MAX_PLAN_LABEL_BYTES} 字节"));
        }
        if self.release.trim().is_empty() || self.release.len() > MAX_PLAN_LABEL_BYTES {
            return Err(format!("{who} 的发布基线标识为空或超过 {MAX_PLAN_LABEL_BYTES} 字节"));
        }
        if self.planner.trim().is_empty() {
            return Err(format!("{who} 缺排期人"));
        }
        if self.baseline_id.trim().is_empty() {
            return Err(format!("{who} 缺发布基线引用"));
        }
        if self.item_ids.is_empty() || self.item_ids.len() > MAX_MILESTONE_ITEMS {
            return Err(format!("{who} 的成员条目数为 0 或超过 {MAX_MILESTONE_ITEMS}"));
        }
        if self.item_ids.windows(2).any(|w| w[0] >= w[1]) {
            return Err(format!("{who} 的成员条目须按条目序号升序且不重复"));
        }
        if self.planned_capacity > self.capacity {
            return Err(format!("{who} 的已装容量 {} 超过迭代容量 {}", self.planned_capacity, self.capacity));
        }
        Ok(())
    }
}

impl LinkedDraft {
    /// 结构自洽校验（生成/签发与 WAL 重放共用）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("草案 {}@{}:{}", self.organization, self.set_id, self.rev);
        if self.baseline_id.trim().is_empty() {
            return Err(format!("{who} 缺发布基线引用"));
        }
        if self.sections.is_empty() {
            return Err(format!("{who} 没有草案段"));
        }
        for (idx, section) in self.sections.iter().enumerate() {
            let ordinal = idx as u32 + 1;
            if section.ordinal != ordinal {
                return Err(format!("{who} 第 {idx} 段的序号须为 {ordinal}，实际 {}", section.ordinal));
            }
            if section.text.trim().is_empty() {
                return Err(format!("{who} 段 {} 的原文片段为空", section.item_id));
            }
        }
        if self.sections.iter().map(|s| s.item_id.as_str()).collect::<Vec<_>>().windows(2).any(|w| w[0] >= w[1])
        {
            return Err(format!("{who} 的段须按条目序号升序且不重复（一条目一段）"));
        }
        if let Some(issued) = &self.issued {
            if issued.by.trim().is_empty() {
                return Err(format!("{who} 的签发人为空"));
            }
        }
        // 06.3 签发失效留痕的形状校验（重放面防篡改）
        if let Some(inv) = &self.invalidated {
            if inv.by.trim().is_empty() {
                return Err(format!("{who} 的签发失效留痕缺失效操作人"));
            }
            if inv.change_key.trim().is_empty() || inv.reason.trim().is_empty() {
                return Err(format!("{who} 的签发失效留痕缺变更键或原因"));
            }
        }
        Ok(())
    }
}

impl VersionPlan {
    /// 结构自洽校验（生成/更新与 WAL 重放共用）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("版本计划 {}（{}@{}:{}）", self.plan_id, self.organization, self.set_id, self.rev);
        if !is_safe_id(&self.plan_id, MAX_PLAN_ID_BYTES) {
            return Err(format!("{who} 的计划 ID 非法: {:?}", self.plan_id));
        }
        if !is_safe_id(&self.milestone_id, MAX_PLAN_ID_BYTES) {
            return Err(format!("{who} 引用的里程碑 ID 非法: {:?}", self.milestone_id));
        }
        if self.role.trim().is_empty() || self.role.len() > MAX_PLAN_LABEL_BYTES {
            return Err(format!("{who} 的派发角色为空或超过 {MAX_PLAN_LABEL_BYTES} 字节"));
        }
        if self.planner.trim().is_empty() {
            return Err(format!("{who} 缺规划人"));
        }
        if self.entries.is_empty() || self.entries.len() > MAX_MILESTONE_ITEMS {
            return Err(format!("{who} 的派发项数为 0 或超过 {MAX_MILESTONE_ITEMS}"));
        }
        for entry in &self.entries {
            if entry.role != self.role {
                return Err(format!("{who} 派发项 {} 的角色与计划角色不一致", entry.item_id));
            }
            if entry.group > 1 {
                return Err(format!("{who} 派发项 {} 的并行分组须为 0/1，实际 {}", entry.item_id, entry.group));
            }
            if let Some(blocked) = &entry.blocked {
                if blocked.reason.trim().is_empty() {
                    return Err(format!("{who} 派发项 {} 的阻塞原因为空", entry.item_id));
                }
            }
            for failure in &entry.failures {
                if failure.reason.trim().is_empty() {
                    return Err(format!("{who} 派发项 {} 的故障原因为空", entry.item_id));
                }
            }
        }
        if self
            .entries
            .iter()
            .map(|e| e.item_id.as_str())
            .collect::<Vec<_>>()
            .windows(2)
            .any(|w| w[0] >= w[1])
        {
            return Err(format!("{who} 的派发项须按条目序号升序且不重复"));
        }
        Ok(())
    }
}

/// 在线调用只接收需求库。旧版 WAL 恢复凭据只能由加载器构造，不能序列化或由请求传入。
pub struct PlanInput<'a> {
    pub(crate) requirements: &'a RequirementStore,
    pub(crate) history: Option<crate::wal::LegacyRequirement>,
}

impl<'a> From<&'a RequirementStore> for PlanInput<'a> {
    fn from(requirements: &'a RequirementStore) -> Self {
        Self { requirements, history: None }
    }
}

impl<'a> PlanInput<'a> {
    fn items(&self, record: &'a RequirementSetRecord) -> Result<Vec<&'a RequirementItem>, String> {
        if self.history.is_some() {
            return Ok(record.items.iter().collect());
        }
        record.approved_items()
    }
}

impl PlanStore {
    /// 草案键：`组织@需求集:版本`（三字段字符集不含 `@` 与 `:`，编码无歧义）。
    pub fn draft_key(organization: &str, set_id: &str, rev: u64) -> String {
        format!("{organization}@{set_id}:{rev}")
    }

    /// 已装包的条目集合（同一基线）：已被先前里程碑装走的条目不再参与装包。
    fn packed_items(&self, organization: &str, set_id: &str, rev: u64) -> BTreeMap<String, ()> {
        self.milestones
            .values()
            .filter(|m| m.organization == organization && m.set_id == set_id && m.rev == rev)
            .flat_map(|m| m.item_ids.iter().cloned())
            .map(|id| (id, ()))
            .collect()
    }

    /// 里程碑排期（06.2 3.04/1.03）：已冻结基线的条目按容量确定性装包，装不下的
    /// 超量项回需求池。排期与 WAL 重放共用同一校验（幂等：里程碑 ID 已存在拒绝）。
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub fn schedule_milestone<'a>(
        &mut self,
        requirements: impl Into<PlanInput<'a>>,
        organization: &str,
        set_id: &str,
        rev: u64,
        milestone_id: &str,
        iteration: &str,
        release: &str,
        capacity: u64,
        planner: &str,
        at_ms: u64,
    ) -> Result<(Milestone, Vec<PoolEntry>), String> {
        if planner.trim().is_empty() {
            return Err(format!("里程碑 {milestone_id} 的排期人不能为空"));
        }
        let key = RequirementStore::key(organization, set_id, rev);
        let input = requirements.into();
        let record = input.requirements
            .get(organization, set_id, rev)
            .ok_or_else(|| format!("需求集版本不存在: {key}"))?;
        let Some(baseline) = &record.frozen else {
            return Err(format!("需求集 {key} 未冻结为基线，禁止排期（里程碑只装已批准条目）"));
        };
        let approved = input.items(record)?;
        if let Some(inv) = &baseline.invalidated {
            return Err(format!(
                "需求集 {key} 的基线 {} 已因需求变更失效（{AUDIT_LABEL_REQ_APPROVAL_INVALIDATED}，失效人 {}），禁止排期；重新评审走新版本",
                baseline.baseline_id, inv.by
            ));
        }
        if self.milestones.contains_key(milestone_id) {
            return Err(format!("里程碑已存在，拒绝重复排期: {milestone_id}"));
        }
        let packed = self.packed_items(organization, set_id, rev);
        let mut item_ids = Vec::new();
        let mut planned = 0u64;
        let mut returned = Vec::new();
        for item in approved {
            if packed.contains_key(&item.item_id) {
                continue; // 已被先前里程碑装走：同一基线不重复装包
            }
            match planned.checked_add(item.capacity) {
                Some(next) if next <= capacity => {
                    item_ids.push(item.item_id.clone());
                    planned = next;
                }
                // 溢出与超容量同口径：u64 加法溢出必然大于任何容量上限，
                // 按容量超限项回需求池（不 panic、不回绕装包）
                _ => {
                    // 超量项回需求池：显式记录回池原因，不静默丢弃
                    returned.push(PoolEntry {
                        organization: organization.to_string(),
                        set_id: set_id.to_string(),
                        rev,
                        milestone_id: milestone_id.to_string(),
                        iteration: iteration.to_string(),
                        item_id: item.item_id.clone(),
                        reason: POOL_REASON_CAPACITY.to_string(),
                        at_ms,
                    });
                }
            }
        }
        let milestone = Milestone {
            milestone_id: milestone_id.to_string(),
            organization: organization.to_string(),
            space_id: record.space_id.clone(),
            set_id: set_id.to_string(),
            rev,
            baseline_id: baseline.baseline_id.clone(),
            iteration: iteration.to_string(),
            release: release.to_string(),
            capacity,
            item_ids,
            planned_capacity: planned,
            planner: planner.to_string(),
            at_ms,
        };
        milestone.validate()?;
        if milestone.item_ids.is_empty() {
            return Err(format!(
                "里程碑 {milestone_id} 装包后没有成员条目（容量 {capacity} 装不下任何未装条目）"
            ));
        }
        self.milestones.insert(milestone_id.to_string(), milestone.clone());
        self.pool.extend(returned.iter().cloned());
        Ok((milestone, returned))
    }

    /// 从冻结基线确定性重建草案内容（06.2 3.03）：段与正文只依赖基线输入。
    fn rebuild_sections(approved: &[&RequirementItem]) -> Vec<DraftSection> {
        approved.iter().enumerate()
            .map(|(index, item)| DraftSection {
                item_id: item.item_id.clone(),
                ordinal: index as u32 + 1,
                text: item.text.clone(),
                acceptance: item.acceptance.clone(),
            })
            .collect()
    }

    fn render_body(
        organization: &str,
        set_id: &str,
        rev: u64,
        baseline_id: &str,
        sections: &[DraftSection],
    ) -> String {
        let mut body = format!(
            "# 需求文档草案（基线 {baseline_id}）\n- 需求集: {organization}@{set_id}:{rev}\n- 段数: {}\n",
            sections.len()
        );
        for section in sections {
            body.push_str(&format!("\n## {}（第 {} 条）\n{}\n", section.item_id, section.ordinal, section.text));
            if section.acceptance.is_empty() {
                body.push_str("- 验收: （无验收条目）\n");
            } else {
                body.push_str("- 验收:\n");
                for acc in &section.acceptance {
                    body.push_str(&format!("  - {acc}\n"));
                }
            }
        }
        body
    }

    /// 文档草案生成（06.2 3.03）：服务端从冻结基线确定性重建（未冻结拒绝）。
    /// 已签发的草案不可重建覆盖（变更后重新签署走新版本——06.3 数据入口）。
    pub fn generate_draft<'a>(
        &mut self,
        requirements: impl Into<PlanInput<'a>>,
        organization: &str,
        set_id: &str,
        rev: u64,
        at_ms: u64,
    ) -> Result<LinkedDraft, String> {
        let key = RequirementStore::key(organization, set_id, rev);
        let input = requirements.into();
        let record = input.requirements
            .get(organization, set_id, rev)
            .ok_or_else(|| format!("需求集版本不存在: {key}"))?;
        let Some(baseline) = &record.frozen else {
            return Err(format!("需求集 {key} 未冻结为基线，无批准条目可生成草案"));
        };
        let approved = input.items(record)?;
        if let Some(inv) = &baseline.invalidated {
            return Err(format!(
                "需求集 {key} 的基线 {} 已因需求变更失效（{AUDIT_LABEL_REQ_APPROVAL_INVALIDATED}，失效人 {}），禁止生成草案；重新评审走新版本",
                baseline.baseline_id, inv.by
            ));
        }
        let draft_key = Self::draft_key(organization, set_id, rev);
        if let Some(issued) = self.drafts.get(&draft_key).and_then(|d| d.issued.as_ref()) {
            return Err(format!(
                "草案 {draft_key} 已签发（签发人 {}），不得重建覆盖；变更后重新签署走新版本",
                issued.by
            ));
        }
        let sections = Self::rebuild_sections(&approved);
        let draft = LinkedDraft {
            organization: organization.to_string(),
            space_id: record.space_id.clone(),
            set_id: set_id.to_string(),
            rev,
            baseline_id: baseline.baseline_id.clone(),
            body: Self::render_body(organization, set_id, rev, &baseline.baseline_id, &sections),
            generated_at_ms: at_ms,
            issued: None,
            invalidated: None,
            sections,
        };
        draft.validate()?;
        self.drafts.insert(draft_key, draft.clone());
        Ok(draft)
    }

    /// 文档草案签发（06.2 3.03）：缺项阻止签发——基线中有批准条目在草案中无对应段
    /// → 拒绝（显式列出缺项条目 ID）；段的文本/验收须与基线条目逐字节一致（回链
    /// 可核），未知条目 ID 拒绝。签发与 WAL 重放共用同一校验（已签发拒绝重复签发）。
    #[allow(clippy::too_many_arguments)]
    pub fn issue_draft<'a>(
        &mut self,
        requirements: impl Into<PlanInput<'a>>,
        organization: &str,
        set_id: &str,
        rev: u64,
        sections: &[DraftSection],
        by: &str,
        at_ms: u64,
    ) -> Result<LinkedDraft, String> {
        if by.trim().is_empty() {
            return Err(format!("草案 {}@{set_id}:{rev} 的签发人不能为空", organization));
        }
        let key = RequirementStore::key(organization, set_id, rev);
        let input = requirements.into();
        let record = input.requirements
            .get(organization, set_id, rev)
            .ok_or_else(|| format!("需求集版本不存在: {key}"))?;
        let Some(baseline) = &record.frozen else {
            return Err(format!("需求集 {key} 未冻结为基线，无批准条目可签发"));
        };
        let approved = input.items(record)?;
        if let Some(inv) = &baseline.invalidated {
            return Err(format!(
                "需求集 {key} 的基线 {} 已因需求变更失效（{AUDIT_LABEL_REQ_APPROVAL_INVALIDATED}，失效人 {}），禁止签发；重新评审走新版本",
                baseline.baseline_id, inv.by
            ));
        }
        let draft_key = Self::draft_key(organization, set_id, rev);
        if let Some(existing) = self.drafts.get(&draft_key) {
            if let Some(issued) = &existing.issued {
                return Err(format!(
                    "草案 {draft_key} 已签发（签发人 {}），不得重复签发；变更后重新签署走新版本",
                    issued.by
                ));
            }
        }
        // 回链可核：每段指向基线条目，文本与验收逐字节一致，一条目一段
        let mut seen: Vec<&str> = Vec::new();
        for section in sections {
            let item = approved.iter().find(|i| i.item_id == section.item_id).ok_or_else(|| {
                format!("草案段 {} 不属于基线 {} 的任何批准条目（回链不可核）", section.item_id, baseline.baseline_id)
            })?;
            if section.text != item.text || section.acceptance != item.acceptance {
                return Err(format!(
                    "草案段 {} 与基线条目不一致（回链不可核：文本或验收被改动）",
                    section.item_id
                ));
            }
            if seen.contains(&section.item_id.as_str()) {
                return Err(format!("草案段 {} 重复出现（一条目一段）", section.item_id));
            }
            seen.push(section.item_id.as_str());
        }
        // 缺项阻止签发：显式列出缺项条目 ID
        let missing: Vec<String> = approved
            .iter()
            .filter(|item| !seen.contains(&item.item_id.as_str()))
            .map(|item| item.item_id.clone())
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "缺项阻止签发: 基线 {} 有批准条目在草案中无对应段: {}",
                baseline.baseline_id,
                missing.join("、")
            ));
        }
        // 签发内容 = 基线确定性重建（与提交段一致——上面已逐段核对）
        let canonical = Self::rebuild_sections(&approved);
        let mut draft = LinkedDraft {
            organization: organization.to_string(),
            space_id: record.space_id.clone(),
            set_id: set_id.to_string(),
            rev,
            baseline_id: baseline.baseline_id.clone(),
            body: Self::render_body(organization, set_id, rev, &baseline.baseline_id, &canonical),
            generated_at_ms: at_ms,
            issued: None,
            invalidated: None,
            sections: canonical,
        };
        draft.issued = Some(DraftIssuance { by: by.to_string(), at_ms });
        draft.validate()?;
        self.drafts.insert(draft_key, draft.clone());
        Ok(draft)
    }

    /// 版本计划生成（06.2 6.03/3.04）：由迭代（里程碑）生成——里程碑条目按角色
    /// 生成派发项，两组并行分派（按两组剩余容量择组，确定性）。生成与 WAL 重放
    /// 共用同一校验（计划 ID 已存在拒绝）。
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub fn build_version_plan<'a>(
        &mut self,
        requirements: impl Into<PlanInput<'a>>,
        organization: &str,
        set_id: &str,
        rev: u64,
        milestone_id: &str,
        plan_id: &str,
        role: &str,
        group_capacity: [u64; 2],
        planner: &str,
        at_ms: u64,
    ) -> Result<VersionPlan, String> {
        if planner.trim().is_empty() {
            return Err(format!("版本计划 {plan_id} 的规划人不能为空"));
        }
        if role.trim().is_empty() || role.len() > MAX_PLAN_LABEL_BYTES {
            return Err(format!("版本计划 {plan_id} 的派发角色为空或超过 {MAX_PLAN_LABEL_BYTES} 字节"));
        }
        let key = RequirementStore::key(organization, set_id, rev);
        let input = requirements.into();
        let record = input.requirements
            .get(organization, set_id, rev)
            .ok_or_else(|| format!("需求集版本不存在: {key}"))?;
        let Some(baseline) = &record.frozen else {
            return Err(format!("需求集 {key} 未冻结为基线，迭代未批准，禁止生成版本计划"));
        };
        let approved = input.items(record)?;
        if let Some(inv) = &baseline.invalidated {
            return Err(format!(
                "需求集 {key} 的基线 {} 已因需求变更失效（{AUDIT_LABEL_REQ_APPROVAL_INVALIDATED}，失效人 {}），禁止生成版本计划；重新评审走新版本",
                baseline.baseline_id, inv.by
            ));
        }
        let milestone = self
            .milestones
            .get(milestone_id)
            .ok_or_else(|| format!("里程碑不存在: {milestone_id}"))?;
        if milestone.organization != organization || milestone.set_id != set_id || milestone.rev != rev {
            return Err(format!(
                "里程碑 {milestone_id} 不属于需求集 {key}（{}@{}:{}），拒绝跨集生成版本计划",
                milestone.organization, milestone.set_id, milestone.rev
            ));
        }
        if self.plans.contains_key(plan_id) {
            return Err(format!("版本计划已存在，拒绝重复生成: {plan_id}"));
        }
        let by_id: BTreeMap<&str, &RequirementItem> =
            approved.into_iter().map(|i| (i.item_id.as_str(), i)).collect();
        let mut remaining = group_capacity;
        let mut entries = Vec::new();
        for item_id in &milestone.item_ids {
            let item = by_id
                .get(item_id.as_str())
                .ok_or_else(|| format!("里程碑 {milestone_id} 的成员条目 {item_id} 不在基线 {} 中", baseline.baseline_id))?;
            let group = pick_group(remaining, item.capacity) as u8;
            remaining[group as usize] = remaining[group as usize].saturating_sub(item.capacity);
            entries.push(DispatchEntry {
                item_id: item.item_id.clone(),
                owner: item.owner.clone(),
                role: role.to_string(),
                capacity: item.capacity,
                group,
                locked: false,
                blocked: None,
                failures: Vec::new(),
            });
        }
        let plan = VersionPlan {
            plan_id: plan_id.to_string(),
            organization: organization.to_string(),
            space_id: record.space_id.clone(),
            set_id: set_id.to_string(),
            rev,
            milestone_id: milestone_id.to_string(),
            baseline_id: baseline.baseline_id.clone(),
            iteration: milestone.iteration.clone(),
            release: milestone.release.clone(),
            role: role.to_string(),
            group_capacity,
            entries,
            planner: planner.to_string(),
            at_ms,
        };
        plan.validate()?;
        self.plans.insert(plan_id.to_string(), plan.clone());
        Ok(plan)
    }

    /// 派发项状态更新（06.2 3.04/6.03）：锁定（显式设置/解除）、故障（记录历史并
    /// 按剩余容量/顺序重排，人工锁定项不动）、阻塞（回计划表，显式状态与记录）。
    /// 更新与 WAL 重放共用同一校验。
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_update<'a>(
        &mut self,
        requirements: impl Into<PlanInput<'a>>,
        organization: &str,
        set_id: &str,
        rev: u64,
        plan_id: &str,
        item_id: &str,
        action: DispatchAction,
        at_ms: u64,
    ) -> Result<VersionPlan, String> {
        let key = RequirementStore::key(organization, set_id, rev);
        let input = requirements.into();
        let record = input.requirements.get(organization, set_id, rev)
            .ok_or_else(|| format!("需求集版本不存在: {key}"))?;
        let approved = input.items(record)?;
        let plan = self
            .plans
            .get_mut(plan_id)
            .ok_or_else(|| format!("版本计划不存在: {plan_id}"))?;
        if plan.organization != organization || plan.set_id != set_id || plan.rev != rev {
            return Err(format!(
                "版本计划 {plan_id} 不属于需求集 {key}（{}@{}:{}），拒绝跨集更新",
                plan.organization, plan.set_id, plan.rev
            ));
        }
        // 故障重排可触及整份计划，故所有派发项都要属于当前批准集合。
        if input.history.is_none() && (record.frozen.as_ref().is_none_or(|b| b.invalidated.is_some())
            || plan.entries.iter().any(|e| !approved.iter().any(|item| item.item_id == e.item_id))) {
            return Err(format!("版本计划 {plan_id} 含未批准条目或基线已失效，禁止更新派发"));
        }
        let entry = plan
            .entries
            .iter_mut()
            .find(|e| e.item_id == item_id)
            .ok_or_else(|| format!("版本计划 {plan_id} 没有派发项 {item_id}"))?;
        match action {
            DispatchAction::Lock(locked) => {
                entry.locked = locked;
            }
            DispatchAction::Fail { reason } => {
                if reason.trim().is_empty() {
                    return Err(format!("派发项 {item_id} 的故障原因为空"));
                }
                entry.failures.push(FailureRecord { reason, at_ms });
                // 故障重排：按剩余容量/顺序重排未锁定项，人工锁定项不动
                rearrange(plan);
            }
            DispatchAction::Block { reason } => {
                if reason.trim().is_empty() {
                    return Err(format!("派发项 {item_id} 的阻塞原因为空"));
                }
                if entry.blocked.is_some() {
                    return Err(format!("派发项 {item_id} 已阻塞回计划表（显式状态不静默改写）"));
                }
                entry.blocked = Some(BlockedRecord { reason, at_ms });
            }
        }
        plan.validate()?;
        let out = plan.clone();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requirements::{
        build_requirement_set, report_digest, ItemPlan, ReportRecord, RequirementStore,
        SPECIALIST_ORDER,
    };

    /// 冻结就绪的需求集：三条条目（容量 2/3/1，验收互不重复/冲突），三份报告在档。
    fn frozen_store() -> RequirementStore {
        let mut store = RequirementStore::default();
        let record = build_requirement_set(
            "alpha",
            "proj-a",
            "set-p",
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
        assert!(record.items.iter().all(|i| i.capacity > 0));
        store.import(record).unwrap();
        for (idx, sp) in SPECIALIST_ORDER.iter().enumerate() {
            let d = report_digest(*sp, "alpha", "set-p", 1, 1, &format!("报告-{idx}"), None);
            store
                .record_report("alpha", "set-p", 1, *sp, ReportRecord {
                    attempt: 1,
                    digest: d,
                    aid: 10 + idx as u32,
                    summary: format!("报告-{idx}"),
                    failure: None,
                    findings: Vec::new(),
                })
                .unwrap();
        }
        store.confirm_fixture_items("set-p", 1, 2_000);
        let baseline = store.freeze_baseline("alpha", "set-p", 1, "carol", 2_000).unwrap();
        assert_eq!(baseline.baseline_id, "set-p-b0001");
        store
    }

    /// F-2 回归：容量累加溢出 ([1, u64::MAX], capacity=1) 不得 panic 或回绕后把
    /// 超量项装入里程碑；溢出项按容量超限回需求池，已装容量保持首条之和。
    #[test]
    fn milestone_capacity_overflow_returns_item_to_pool() {
        let mut store = RequirementStore::default();
        let record = build_requirement_set(
            "alpha", "proj-a", "set-o", 1, "src-1", "p1#1", "1. 甲\n2. 乙",
            &[
                ItemPlan { acceptance: vec!["甲可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 1 },
                ItemPlan { acceptance: vec!["乙可验证".into()], owner: "dave".into(), iteration: "iter-1".into(), capacity: u64::MAX },
            ],
            "alice", 1_000,
        )
        .unwrap();
        store.import(record).unwrap();
        for (idx, sp) in SPECIALIST_ORDER.iter().enumerate() {
            let d = report_digest(*sp, "alpha", "set-o", 1, 1, &format!("报告-{idx}"), None);
            store
                .record_report("alpha", "set-o", 1, *sp, ReportRecord {
                    attempt: 1,
                    digest: d,
                    aid: 10 + idx as u32,
                    summary: format!("报告-{idx}"),
                    failure: None,
                    findings: Vec::new(),
                })
                .unwrap();
        }
        store.confirm_fixture_items("set-o", 1, 2_000);
        store.freeze_baseline("alpha", "set-o", 1, "carol", 2_000).unwrap();

        let mut plans = PlanStore::default();
        let (ms, returned) = plans
            .schedule_milestone(&store, "alpha", "set-o", 1, "ms-o", "iter-1", "rel-1", 1, "erin", 3_000)
            .unwrap();
        assert_eq!(ms.item_ids, vec!["set-o-0001"], "容量 1 只装第一条；u64::MAX 条不得装入");
        assert_eq!(ms.planned_capacity, 1, "已装容量不得回绕为 0");
        ms.validate().unwrap();
        assert_eq!(returned.len(), 1, "{returned:?}");
        assert_eq!(returned[0].item_id, "set-o-0002");
        assert_eq!(returned[0].reason, POOL_REASON_CAPACITY);
        assert_eq!(plans.pool.len(), 1, "超量项显式回池");
    }

    /// 06.2 容量装包与超量回池（确定性）：按条目顺序装，装不下的回池（原因=容量
    /// 超限）；同一基线不重复装包；未冻结禁止排期。
    #[test]
    fn milestones_pack_by_capacity_and_return_overflow_to_the_pool() {
        let requirements = frozen_store();
        let mut plans = PlanStore::default();

        // 未冻结的版本：禁止排期
        let mut unfrozen = RequirementStore::default();
        unfrozen
            .import(build_requirement_set(
                "alpha", "proj-a", "set-x", 1, "src-1", "p3#7", "1. 甲\n2. 乙", &[
                    ItemPlan::default(), ItemPlan::default(),
                ], "alice", 1,
            ).unwrap())
            .unwrap();
        assert!(plans
            .schedule_milestone(&unfrozen, "alpha", "set-x", 1, "ms-x", "iter-1", "rel-1", 10, "erin", 1)
            .is_err());

        // 容量 4：条目 1（容量 2）装入；条目 2（容量 3，2+3>4）回池；条目 3（容量 1，2+1≤4）装入
        let (ms, returned) = plans
            .schedule_milestone(&requirements, "alpha", "set-p", 1, "ms-1", "iter-1", "rel-2026q1", 4, "erin", 3_000)
            .unwrap();
        assert_eq!(ms.item_ids, vec!["set-p-0001", "set-p-0003"]);
        assert_eq!(ms.planned_capacity, 3);
        assert_eq!(ms.baseline_id, "set-p-b0001");
        assert_eq!((ms.iteration.as_str(), ms.release.as_str()), ("iter-1", "rel-2026q1"));
        assert_eq!(returned.len(), 1, "{returned:?}");
        assert_eq!(returned[0].item_id, "set-p-0002");
        assert_eq!(returned[0].reason, POOL_REASON_CAPACITY);
        assert_eq!(plans.pool.len(), 1);

        // 确定性：同一输入重放装包结果一致（先取走再做一次对照——用新里程碑 ID 重排剩余）
        let (ms2, returned2) = plans
            .schedule_milestone(&requirements, "alpha", "set-p", 1, "ms-2", "iter-2", "rel-2026q2", 5, "erin", 4_000)
            .unwrap();
        // 上一里程碑已装走 0001/0003：本里程碑只剩 0002（容量 3 ≤ 5）装入
        assert_eq!(ms2.item_ids, vec!["set-p-0002"]);
        assert!(returned2.is_empty(), "装得下不得回池: {returned2:?}");

        // 重复里程碑 ID：拒绝
        assert!(plans
            .schedule_milestone(&requirements, "alpha", "set-p", 1, "ms-1", "iter-1", "rel-2026q1", 4, "erin", 5_000)
            .is_err());
        // 需求集不存在：显式失败
        assert!(plans
            .schedule_milestone(&requirements, "alpha", "nope", 1, "ms-9", "iter-1", "rel-1", 4, "erin", 5_000)
            .is_err());
        // 全部装走后再排：没有可装条目 → 拒绝（里程碑不得为空壳）
        assert!(plans
            .schedule_milestone(&requirements, "alpha", "set-p", 1, "ms-3", "iter-3", "rel-3", 9, "erin", 6_000)
            .is_err());
        // 非法里程碑 ID / 空迭代名：拒绝
        assert!(plans
            .schedule_milestone(&requirements, "alpha", "set-p", 1, "Bad ID", "iter-1", "rel-1", 9, "erin", 7_000)
            .is_err());
    }

    #[test]
    fn historical_unconfirmed_baselines_cannot_create_new_plans() {
        let mut req = frozen_store();
        let mut plans = PlanStore::default();
        plans.schedule_milestone(&req, "alpha", "set-p", 1, "ms", "i", "r", 2, "erin", 1).unwrap();
        req.sets.get_mut("alpha@set-p:1").unwrap().items[1].confirmed = None;
        let before = plans.clone();
        assert!(plans.build_version_plan(&req, "alpha", "set-p", 1, "ms", "vp", "dev", [3,4], "erin", 2).is_err());
        assert!(plans.schedule_milestone(&req, "alpha", "set-p", 1, "ms2", "i", "r", 10, "erin", 3).is_err());
        assert!(plans.generate_draft(&req, "alpha", "set-p", 1, 4).is_err());
        assert_eq!(plans, before);
    }

    /// 06.2 可回链草案：确定性重建（同基线输入重建结果一致）、每段携带来源条目 ID、
    /// 签发缺项拒绝（显式列出缺项条目 ID）、回链不可核拒绝、重复签发拒绝。
    #[test]
    fn drafts_rebuild_deterministically_and_missing_sections_block_issuance() {
        let requirements = frozen_store();
        let mut plans = PlanStore::default();

        // 未冻结：不能生成
        let mut unfrozen = RequirementStore::default();
        unfrozen
            .import(build_requirement_set(
                "alpha", "proj-a", "set-x", 1, "src-1", "p3#7", "1. 甲\n2. 乙", &[
                    ItemPlan::default(), ItemPlan::default(),
                ], "alice", 1,
            ).unwrap())
            .unwrap();
        assert!(plans.generate_draft(&unfrozen, "alpha", "set-x", 1, 1).is_err());

        // 生成：段携带来源条目 ID 与原文；正文逐段带 ID（回链）
        let draft = plans.generate_draft(&requirements, "alpha", "set-p", 1, 5_000).unwrap();
        assert_eq!(draft.sections.iter().map(|s| s.item_id.as_str()).collect::<Vec<_>>(),
            vec!["set-p-0001", "set-p-0002", "set-p-0003"]);
        assert_eq!(draft.sections[0].text, "支持离线推理");
        for section in &draft.sections {
            assert!(draft.body.contains(&format!("## {}（第 {} 条）", section.item_id, section.ordinal)));
        }
        assert!(draft.issued.is_none());

        // 确定性重建：同基线输入重建结果一致（段与正文逐字节相同）
        let again = plans.generate_draft(&requirements, "alpha", "set-p", 1, 9_000).unwrap();
        assert_eq!(again.sections, draft.sections, "同基线输入重建段落一致");
        assert_eq!(again.body, draft.body, "同基线输入重建正文一致");

        // 缺项阻止签发：漏掉 0003 的段 → 拒绝且错误列出缺项 ID
        let missing = &draft.sections[..2];
        let err = plans
            .issue_draft(&requirements, "alpha", "set-p", 1, missing, "carol", 6_000)
            .unwrap_err();
        assert!(err.contains("缺项阻止签发"), "{err}");
        assert!(err.contains("set-p-0003"), "{err}");

        // 回链不可核：段文本被改动 → 拒绝
        let mut tampered = draft.sections.clone();
        tampered[0].text.push_str("（改动）");
        assert!(plans
            .issue_draft(&requirements, "alpha", "set-p", 1, &tampered, "carol", 6_100)
            .is_err());
        // 未知条目 ID / 重复段：拒绝
        let mut foreign = draft.sections.clone();
        foreign[2].item_id = "set-p-9999".into();
        assert!(plans
            .issue_draft(&requirements, "alpha", "set-p", 1, &foreign, "carol", 6_200)
            .is_err());
        let mut duplicated = draft.sections.clone();
        duplicated[2] = duplicated[0].clone();
        assert!(plans
            .issue_draft(&requirements, "alpha", "set-p", 1, &duplicated, "carol", 6_300)
            .is_err());

        // 全段签发：成功，签发人入档
        let issued = plans
            .issue_draft(&requirements, "alpha", "set-p", 1, &draft.sections, "carol", 7_000)
            .unwrap();
        assert_eq!(issued.issued.as_ref().map(|i| i.by.as_str()), Some("carol"));
        assert_eq!(issued.sections, draft.sections, "签发内容与基线重建一致");

        // 重复签发 / 已签发后重建覆盖：拒绝
        assert!(plans
            .issue_draft(&requirements, "alpha", "set-p", 1, &draft.sections, "carol", 8_000)
            .is_err());
        assert!(plans.generate_draft(&requirements, "alpha", "set-p", 1, 8_100).is_err());
    }

    /// 06.2 版本计划与派发：两组并行、故障重排保留锁定项、阻塞回计划表。
    #[test]
    fn version_plans_dispatch_two_groups_rearrange_on_failure_and_block() {
        let requirements = frozen_store();
        let mut plans = PlanStore::default();
        plans
            .schedule_milestone(&requirements, "alpha", "set-p", 1, "ms-1", "iter-1", "rel-1", 9, "erin", 3_000)
            .unwrap();
        // 三条目容量 2/3/1，两组容量 [3, 4]：
        // 0001（2）→ 组 1（两组都装得下，组 1 剩余更大）；0002（3）→ 组 0（组 1 只剩 2）；
        // 0003（1）→ 组 1（组 0 剩 0，组 1 剩 2）。
        let plan = plans
            .build_version_plan(&requirements, "alpha", "set-p", 1, "ms-1", "vp-1", "dev", [3, 4], "erin", 4_000)
            .unwrap();
        assert_eq!(
            plan.entries.iter().map(|e| (e.item_id.as_str(), e.group, e.owner.as_str())).collect::<Vec<_>>(),
            vec![("set-p-0001", 1, "erin"), ("set-p-0002", 0, "erin"), ("set-p-0003", 1, "dave")]
        );
        assert!(plan.entries.iter().all(|e| e.role == "dev" && !e.locked && e.blocked.is_none()));

        // 锁定 0003（组 1）：显式设置，可解除
        let locked = plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-1", "set-p-0003", DispatchAction::Lock(true), 5_000)
            .unwrap();
        assert!(locked.entries[2].locked);
        plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-1", "set-p-0003", DispatchAction::Lock(false), 5_100)
            .unwrap();
        assert!(!plans.plans.get("vp-1").unwrap().entries[2].locked);

        // 重新锁定 0003（组 1，容量 1）并让 0001 故障：重排按剩余容量/顺序——
        // 锁定项 0003 不动（仍组 1），未锁定项 0001/0002 重新择组（0001→组 0、0002→组 1）
        plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-1", "set-p-0003", DispatchAction::Lock(true), 5_200)
            .unwrap();
        let rearranged = plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-1", "set-p-0001", DispatchAction::Fail { reason: "构建环境失联".into() }, 6_000)
            .unwrap();
        let by_item = |p: &VersionPlan, id: &str| p.entries.iter().find(|e| e.item_id == id).unwrap().clone();
        assert_eq!(by_item(&rearranged, "set-p-0003").group, 1, "人工锁定项重排不动");
        assert!(by_item(&rearranged, "set-p-0003").locked);
        // 故障历史显式记录，不静默丢弃
        assert_eq!(by_item(&rearranged, "set-p-0001").failures.len(), 1);
        assert_eq!(by_item(&rearranged, "set-p-0001").failures[0].reason, "构建环境失联");
        // 重排确定性：锁定 0003 占组 1 容量 1 → 剩余 [3,3]；0001（2）平手取组 0、0002（3）只装得下组 1
        assert_eq!(by_item(&rearranged, "set-p-0001").group, 0, "未锁定项按剩余容量重排（1→0）");
        assert_eq!(by_item(&rearranged, "set-p-0002").group, 1, "未锁定项按剩余容量重排（0→1）");

        // 阻塞 0002：回计划表（显式状态与记录），重复阻塞拒绝
        let blocked = plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-1", "set-p-0002", DispatchAction::Block { reason: "上游接口未定".into() }, 7_000)
            .unwrap();
        let entry = by_item(&blocked, "set-p-0002");
        assert_eq!(entry.blocked.as_ref().map(|b| b.reason.as_str()), Some("上游接口未定"));
        assert!(plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-1", "set-p-0002", DispatchAction::Block { reason: "再阻塞".into() }, 7_100)
            .is_err());
        // 阻塞项不参与重排（容量不占组）：再故障 0001，0002 组位不被重排触碰
        let after = plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-1", "set-p-0001", DispatchAction::Fail { reason: "再次故障".into() }, 8_000)
            .unwrap();
        assert_eq!(by_item(&after, "set-p-0002").group, 1, "阻塞项组位不被重排改写");
        assert_eq!(by_item(&after, "set-p-0001").failures.len(), 2, "故障历史累积");

        // 重复计划 ID / 跨集生成 / 空角色 / 不存在的里程碑或派发项：拒绝
        assert!(plans
            .build_version_plan(&requirements, "alpha", "set-p", 1, "ms-1", "vp-1", "dev", [4, 3], "erin", 9_000)
            .is_err());
        assert!(plans
            .build_version_plan(&requirements, "alpha", "set-p", 1, "ms-1", "vp-2", " ", [4, 3], "erin", 9_100)
            .is_err());
        assert!(plans
            .build_version_plan(&requirements, "alpha", "set-p", 1, "ms-9", "vp-3", "dev", [4, 3], "erin", 9_200)
            .is_err());
        assert!(plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-1", "set-p-9999", DispatchAction::Lock(true), 9_300)
            .is_err());
        assert!(plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-9", "set-p-0001", DispatchAction::Lock(true), 9_400)
            .is_err());
        // 故障/阻塞原因为空：拒绝
        assert!(plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-1", "set-p-0001", DispatchAction::Fail { reason: " ".into() }, 9_500)
            .is_err());
        assert!(plans
            .dispatch_update(&requirements, "alpha", "set-p", 1, "vp-1", "set-p-0001", DispatchAction::Block { reason: String::new() }, 9_600)
            .is_err());
        // 空里程碑（不存在成员）上的计划：不存在的里程碑 → 拒绝
        assert!(PlanStore::default()
            .build_version_plan(&requirements, "alpha", "set-p", 1, "ms-none", "vp-4", "dev", [4, 3], "erin", 9_700)
            .is_err());
    }
}
