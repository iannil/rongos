//! 08.1 设计工作台核心域：候选设计与取舍（6.06 多种方案）、4A 视图元素与跨视图联动
//! （1.12）、接口版本与矛盾检测（1.12）、接口版本变更的失效传播、设计评审绑定与
//! 接口冻结（1.12/6.06）、外部建模器回执（无有效回执不能通过）与正反向追溯（2.05）。
//!
//! 归档标签（逐字写在 `GovernanceAudit.reason` 开头）：正常通过 `covered`；缺回执或
//! 缺评审报告类拒绝 `missing-report`；失效后经重建/重新评审恢复 `rebuilt`。另有两个
//! 面向本册的标签：接口矛盾未解决 `interface-conflict`、接口版本变更致失效
//! `interface-invalidated`。
//!
//! 边界：不做真实 SysML 解析器/建模器/IDE/CI 对接（锚点、契约摘要等用短串 opaque
//! 测试标识；生产关联完整摘要属专项规格）；构建/用例的登记原语与失效传播供
//! 08.2/08.3 使用。

use crate::ids::{is_safe_id, is_safe_version};
use crate::provenance::{ProvenanceStore, ToolIdentity};
use crate::requirements::RequirementStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 08.1 归档标签：正常通过（评审通过 / 冻结成功，且此前没有失效记录）。
pub const AUDIT_LABEL_DESIGN_COVERED: &str = "covered";
/// 08.1 归档标签：缺回执或缺报告类拒绝（回执缺失/摘要不匹配/过期、缺有效评审报告）。
pub const AUDIT_LABEL_DESIGN_MISSING_REPORT: &str = "missing-report";
/// 08.1 归档标签：失效后经重建或重新评审恢复。
pub const AUDIT_LABEL_DESIGN_REBUILT: &str = "rebuilt";
/// 08.1 归档标签：接口矛盾未解决（评审通过 / 冻结被拒）。
pub const AUDIT_LABEL_DESIGN_CONFLICT: &str = "interface-conflict";
/// 08.1 归档标签：接口版本变更使相关构建、用例、评审与冻结失效。
pub const AUDIT_LABEL_DESIGN_INVALIDATED: &str = "interface-invalidated";
/// 08.1 审计标签（写路径）：设计候选登记 / 修订 / 采纳否决决定。
pub const AUDIT_LABEL_DESIGN_CANDIDATE: &str = "design-candidate";
/// 08.1 审计标签（写路径）：4A 视图元素登记 / 改版 / 复核 / 联动链接。
pub const AUDIT_LABEL_DESIGN_ELEMENT: &str = "design-element";
/// 08.1 审计标签（写路径）：接口版本草稿登记 / 原地修改。
pub const AUDIT_LABEL_DESIGN_INTERFACE: &str = "design-interface";
/// 08.1 审计标签（写路径）：UI 原型登记。
pub const AUDIT_LABEL_DESIGN_PROTOTYPE: &str = "design-prototype";
/// 08.1 审计标签（写路径）：候选绑定登记 / 撤回。
pub const AUDIT_LABEL_DESIGN_BINDING: &str = "design-binding";
/// 08.1 审计标签（写路径）：构建 / 用例依赖登记。
pub const AUDIT_LABEL_DESIGN_DEPENDENCY: &str = "design-dependency";
/// 08.1 审计标签（写路径）：外部建模器回执登记。
pub const AUDIT_LABEL_DESIGN_RECEIPT: &str = "design-modeler-receipt";
/// 08.1 审计标签（写路径）：设计评审（驳回结论与一般校验失败）。
pub const AUDIT_LABEL_DESIGN_REVIEW: &str = "design-review";
/// 08.1 审计标签（写路径）：接口冻结（校验失败与一般登记）。
pub const AUDIT_LABEL_DESIGN_FREEZE: &str = "design-interface-freeze";
/// 08.1 审计标签（查询路径）：正反向追溯报告。
pub const AUDIT_LABEL_DESIGN_TRACE: &str = "design-trace";

pub const MAX_DESIGN_ID_BYTES: usize = 48;
pub const MAX_DESIGN_VERSION_BYTES: usize = 32;
pub const MAX_DESIGN_TEXT_BYTES: usize = 8192;
pub const MAX_DESIGN_FIELD_BYTES: usize = 1024;
pub const MAX_DESIGN_BASIS_BYTES: usize = 2048;
pub const MAX_DESIGN_DIGEST_BYTES: usize = 4096;
pub const MAX_ELEMENT_FIELD_BYTES: usize = 128;
pub const MAX_ANCHOR_BYTES: usize = 256;
pub const MAX_TRADEOFFS_PER_CANDIDATE: usize = 32;
pub const MAX_REQUIREMENT_REFS: usize = 512;
pub const MAX_DESIGN_BINDINGS: usize = 512;
pub const MAX_DESIGN_INTERFACES_PER_CANDIDATE: usize = 256;
pub const MAX_DESIGN_ELEMENTS_PER_SPACE: usize = 1024;
pub const MAX_DESIGN_INTERFACE_DEPS: usize = 64;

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
    if !is_safe_id(value, MAX_DESIGN_ID_BYTES) {
        return Err(format!(
            "{what}非法（须为小写字母数字与 . _ -，≤{MAX_DESIGN_ID_BYTES} 字节）: {value:?}"
        ));
    }
    Ok(())
}

fn check_version(what: &str, value: &str) -> Result<(), String> {
    if !is_safe_version(value, MAX_DESIGN_VERSION_BYTES) {
        return Err(format!(
            "{what}版本非法（须为字母数字与 . _ + -，≤{MAX_DESIGN_VERSION_BYTES} 字节）: {value:?}"
        ));
    }
    Ok(())
}

/// 需求条目在其所属组织（可限定空间）内的最高修订：返回 `(空间, 需求集 ID, 修订号)`。
fn requirement_ref(
    requirements: &RequirementStore,
    organization: &str,
    space_id: Option<&str>,
    item_id: &str,
) -> Option<(String, String, u64)> {
    requirements
        .sets
        .values()
        .filter(|set| {
            set.organization == organization
                && space_id.map_or(true, |space| set.space_id == space)
                && set.items.iter().any(|item| item.item_id == item_id)
        })
        .max_by_key(|set| set.rev)
        .map(|set| (set.space_id.clone(), set.set_id.clone(), set.rev))
}

/// 设计版本 + 所绑接口版本集合的组合摘要（SHA-256 十六进制；规范化 JSON 不含时刻与人）。
pub fn design_digest(candidate_id: &str, candidate_version: u64, interfaces: &[InterfaceRef]) -> String {
    #[derive(Serialize)]
    struct Normalized<'a> {
        candidate_id: &'a str,
        candidate_version: u64,
        interfaces: &'a [InterfaceRef],
    }
    use sha2::{Digest as _, Sha256};
    let normalized = serde_json::to_string(&Normalized { candidate_id, candidate_version, interfaces })
        .expect("规范化设计摘要可序列化");
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    format!("{:x}", hasher.finalize())
}

// —— 候选设计与取舍 ——

/// 一条取舍：选项 / 代价 / 选择理由。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Tradeoff {
    pub option: String,
    pub cost: String,
    pub rationale: String,
}

impl Tradeoff {
    pub fn validate(&self) -> Result<(), String> {
        check_text("取舍选项", &self.option, MAX_DESIGN_FIELD_BYTES)?;
        check_text("取舍代价", &self.cost, MAX_DESIGN_FIELD_BYTES)?;
        check_text("取舍理由", &self.rationale, MAX_DESIGN_FIELD_BYTES)?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CandidateStatus {
    #[default]
    Draft,
    InReview,
    Adopted,
    Rejected,
}

impl CandidateStatus {
    pub fn as_label(self) -> &'static str {
        match self {
            CandidateStatus::Draft => "draft",
            CandidateStatus::InReview => "in-review",
            CandidateStatus::Adopted => "adopted",
            CandidateStatus::Rejected => "rejected",
        }
    }
}

/// 候选旧版本快照（每次实质修改 +1，旧版本留存可追溯）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CandidateVersion {
    pub version: u64,
    pub requirement_items: Vec<String>,
    pub summary: String,
    pub tradeoffs: Vec<Tradeoff>,
    pub by: String,
    pub at_ms: u64,
}

/// 采纳 / 否决决定（显式动作，终态）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CandidateDecision {
    pub adopted: bool,
    pub reason: String,
    pub by: String,
    pub at_ms: u64,
}

/// 修改候选的内容（需求引用、摘要、取舍）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct CandidateContent {
    pub requirement_items: Vec<String>,
    pub summary: String,
    pub tradeoffs: Vec<Tradeoff>,
}

impl CandidateContent {
    pub fn validate(&self) -> Result<(), String> {
        if self.requirement_items.is_empty() {
            return Err("候选的需求引用列表不能为空".into());
        }
        if self.requirement_items.len() > MAX_REQUIREMENT_REFS {
            return Err(format!("候选的需求引用超过 {MAX_REQUIREMENT_REFS} 条上限"));
        }
        for pair in self.requirement_items.windows(2) {
            if pair[0] >= pair[1] {
                return Err(format!(
                    "需求引用须按条目 ID 升序且去重（{} 之后出现 {}）",
                    pair[0], pair[1]
                ));
            }
        }
        for item in &self.requirement_items {
            check_id("需求引用条目", item)?;
        }
        check_text("候选方案摘要", &self.summary, MAX_DESIGN_TEXT_BYTES)?;
        if self.tradeoffs.len() > MAX_TRADEOFFS_PER_CANDIDATE {
            return Err(format!("取舍列表超过 {MAX_TRADEOFFS_PER_CANDIDATE} 条上限"));
        }
        for tradeoff in &self.tradeoffs {
            tradeoff.validate()?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DesignCandidate {
    pub candidate_id: String,
    pub organization: String,
    pub space_id: String,
    /// 06 需求条目 ID（登记时逐条校验在同空间存在）
    pub requirement_items: Vec<String>,
    pub summary: String,
    pub tradeoffs: Vec<Tradeoff>,
    pub status: CandidateStatus,
    /// 当前版本的作者（= 登记/修改的认证调用方）
    pub author: String,
    /// 外部建模器实证要求的登记期声明（sticky：登记后不可由评审/冻结调用方取消）
    #[serde(default)]
    pub requires_external_receipt: bool,
    pub version: u64,
    pub at_ms: u64,
    pub history: Vec<CandidateVersion>,
    pub decision: Option<CandidateDecision>,
}

impl DesignCandidate {
    pub fn validate(&self) -> Result<(), String> {
        check_id("候选 ID", &self.candidate_id)?;
        check_id("候选所属组织", &self.organization)?;
        check_id("候选所属空间", &self.space_id)?;
        CandidateContent {
            requirement_items: self.requirement_items.clone(),
            summary: self.summary.clone(),
            tradeoffs: self.tradeoffs.clone(),
        }
        .validate()
        .map_err(|msg| format!("候选 {}: {msg}", self.candidate_id))?;
        check_text("候选作者", &self.author, MAX_DESIGN_FIELD_BYTES)?;
        if self.version == 0 {
            return Err(format!("候选 {} 的版本号从 1 起", self.candidate_id));
        }
        if self.status != CandidateStatus::Draft {
            return Err(format!("候选 {} 登记时状态须为草稿", self.candidate_id));
        }
        if !self.history.is_empty() {
            return Err(format!("候选 {} 登记时不得携带历史版本（历史由修改累积）", self.candidate_id));
        }
        if self.decision.is_some() {
            return Err(format!("候选 {} 登记时不得携带采纳/否决决定", self.candidate_id));
        }
        Ok(())
    }
}

// —— 4A 视图元素与跨视图联动 ——

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum ViewKind {
    #[default]
    Business,
    Application,
    Data,
    Technology,
}

impl ViewKind {
    pub const ALL: [ViewKind; 4] = [
        ViewKind::Business,
        ViewKind::Application,
        ViewKind::Data,
        ViewKind::Technology,
    ];

    pub fn as_label(self) -> &'static str {
        match self {
            ViewKind::Business => "business",
            ViewKind::Application => "application",
            ViewKind::Data => "data",
            ViewKind::Technology => "technology",
        }
    }
}

/// 元素旧版本快照。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ElementVersion {
    pub version: u64,
    pub element_type: String,
    pub anchor: String,
    pub at_ms: u64,
}

/// 需复核标记的清除记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ElementRecheck {
    pub by: String,
    pub at_ms: u64,
}

/// 联动元素需复核标记（显式状态，非静默）：对端元素 `because_element_id` 由
/// `from_version` 改到 `to_version` 后，经链接 `link_id` 联动到本元素。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ElementReviewMark {
    pub link_id: String,
    pub because_element_id: String,
    pub from_version: u64,
    pub to_version: u64,
    pub at_ms: u64,
    pub cleared: Option<ElementRecheck>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewElement {
    pub element_id: String,
    pub organization: String,
    pub space_id: String,
    pub view: ViewKind,
    pub element_type: String,
    /// 文本锚点（opaque 短串）
    pub anchor: String,
    pub version: u64,
    pub registered_by: String,
    pub at_ms: u64,
    pub history: Vec<ElementVersion>,
    pub review_marks: Vec<ElementReviewMark>,
}

impl ViewElement {
    pub fn validate(&self) -> Result<(), String> {
        check_id("元素 ID", &self.element_id)?;
        check_id("元素所属组织", &self.organization)?;
        check_id("元素所属空间", &self.space_id)?;
        check_text("元素类型", &self.element_type, MAX_ELEMENT_FIELD_BYTES)?;
        check_text("元素文本锚点", &self.anchor, MAX_ANCHOR_BYTES)?;
        check_text("元素登记人", &self.registered_by, MAX_DESIGN_FIELD_BYTES)?;
        if self.version == 0 {
            return Err(format!("元素 {} 的版本号从 1 起", self.element_id));
        }
        if !self.history.is_empty() || !self.review_marks.is_empty() {
            return Err(format!("元素 {} 登记时不得携带历史版本或复核标记", self.element_id));
        }
        Ok(())
    }
}

/// 跨视图联动链接（源元素 → 目标元素）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ElementLink {
    pub link_id: String,
    pub organization: String,
    pub space_id: String,
    pub source_element_id: String,
    pub target_element_id: String,
    pub registered_by: String,
    pub at_ms: u64,
}

impl ElementLink {
    pub fn validate(&self) -> Result<(), String> {
        check_id("链接 ID", &self.link_id)?;
        check_id("链接所属组织", &self.organization)?;
        check_id("链接所属空间", &self.space_id)?;
        check_id("链接源元素 ID", &self.source_element_id)?;
        check_id("链接目标元素 ID", &self.target_element_id)?;
        check_text("链接登记人", &self.registered_by, MAX_DESIGN_FIELD_BYTES)?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LinkDirection {
    Outbound,
    Inbound,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LinkEdge {
    pub link_id: String,
    pub direction: LinkDirection,
    pub peer_element_id: String,
    pub peer_view: ViewKind,
    pub peer_version: u64,
    pub peer_pending_review: bool,
}

/// 联动查询结果：该元素的全部链接（出向/入向）与自身未清除的需复核标记。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LinkageView {
    pub element_id: String,
    pub view: ViewKind,
    pub version: u64,
    pub links: Vec<LinkEdge>,
    pub pending_reviews: Vec<ElementReviewMark>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ElementSummary {
    pub element_id: String,
    pub version: u64,
    pub element_type: String,
    pub pending_review: bool,
}

/// 单个 4A 视图的元素列表。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ViewListing {
    pub view: ViewKind,
    pub elements: Vec<ElementSummary>,
}

// —— 接口与版本 ——

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum InterfaceDirection {
    #[default]
    Inbound,
    Outbound,
    Bidirectional,
}

impl InterfaceDirection {
    pub fn as_label(self) -> &'static str {
        match self {
            InterfaceDirection::Inbound => "inbound",
            InterfaceDirection::Outbound => "outbound",
            InterfaceDirection::Bidirectional => "bidirectional",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum InterfaceStatus {
    #[default]
    Draft,
    Controlled { by: String, at_ms: u64 },
}

impl InterfaceStatus {
    pub fn controlled(&self) -> bool {
        matches!(self, InterfaceStatus::Controlled { .. })
    }

    pub fn control_at_ms(&self) -> u64 {
        match self {
            InterfaceStatus::Controlled { at_ms, .. } => *at_ms,
            InterfaceStatus::Draft => 0,
        }
    }
}

/// 候选限定的接口引用：所属候选 + 接口 ID + 版本（绑定、原型关联、依赖、评审绑定、
/// 冻结集合、矛盾对都用它；同名接口在不同候选下各自独立，不以空间为命名空间）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct InterfaceRef {
    pub candidate_id: String,
    pub interface_id: String,
    pub version: String,
}

/// 接口草稿版本的原地修改记录（受控版本不可原地修改）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InterfaceRevision {
    pub direction: InterfaceDirection,
    pub protocol: String,
    pub endpoint_element_id: String,
    pub contract_digest: String,
    pub by: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceRecord {
    pub interface_id: String,
    pub version: String,
    pub organization: String,
    pub space_id: String,
    pub candidate_id: String,
    pub direction: InterfaceDirection,
    pub protocol: String,
    /// 声明端点（已登记元素）；同方向同端点的不同接口契约冲突可定位到该元素
    pub endpoint_element_id: String,
    /// 契约摘要（opaque）
    pub contract_digest: String,
    pub status: InterfaceStatus,
    pub registered_by: String,
    pub at_ms: u64,
    pub revisions: Vec<InterfaceRevision>,
    /// 外部建模器实证要求的登记期声明（sticky：不可由评审/冻结调用方取消）
    #[serde(default)]
    pub requires_external_receipt: bool,
}

impl InterfaceRecord {
    pub fn validate(&self) -> Result<(), String> {
        check_id("接口 ID", &self.interface_id)?;
        check_version("接口", &self.version)?;
        check_id("接口所属组织", &self.organization)?;
        check_id("接口所属空间", &self.space_id)?;
        check_id("接口所属候选", &self.candidate_id)?;
        check_text("接口协议", &self.protocol, MAX_ELEMENT_FIELD_BYTES)?;
        check_id("接口端点元素", &self.endpoint_element_id)?;
        check_text("接口契约摘要", &self.contract_digest, MAX_DESIGN_DIGEST_BYTES)?;
        check_text("接口登记人", &self.registered_by, MAX_DESIGN_FIELD_BYTES)?;
        if self.status != InterfaceStatus::Draft {
            return Err(format!(
                "接口 {}@{} 登记时状态须为草稿（受控须走版本变更登记）",
                self.interface_id, self.version
            ));
        }
        if !self.revisions.is_empty() {
            return Err(format!("接口 {}@{} 登记时不得携带修改历史", self.interface_id, self.version));
        }
        Ok(())
    }
}

/// 接口版本登记为受控的结果：失效传播的逐项清单。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InterfaceControlOutcome {
    pub record: InterfaceRecord,
    /// 变更前的现行受控版本（首次受控为 None）
    pub previous_version: Option<String>,
    /// 因绑定旧版本而失效的评审 ID（有序）
    pub invalidated_reviews: Vec<String>,
    /// 因依赖旧版本而失效的构建/用例 ID（有序）
    pub invalidated_dependents: Vec<String>,
    pub invalidated_freeze: bool,
}

/// 失效记录：原因 + 致失效的调用方 + 时刻。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DesignInvalidation {
    pub reason: String,
    pub by: String,
    pub at_ms: u64,
}

/// UI 原型（不可变版本记录，按 `prototype_id@version` 键）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct UiPrototype {
    pub prototype_id: String,
    pub version: String,
    pub organization: String,
    pub space_id: String,
    pub testable: bool,
    /// 关联接口版本
    pub interfaces: Vec<InterfaceRef>,
    pub registered_by: String,
    pub at_ms: u64,
}

impl UiPrototype {
    pub fn validate(&self) -> Result<(), String> {
        check_id("原型 ID", &self.prototype_id)?;
        check_version("原型", &self.version)?;
        check_id("原型所属组织", &self.organization)?;
        check_id("原型所属空间", &self.space_id)?;
        check_text("原型登记人", &self.registered_by, MAX_DESIGN_FIELD_BYTES)?;
        for reference in &self.interfaces {
            check_id("原型关联接口所属候选", &reference.candidate_id)?;
            check_id("原型关联接口 ID", &reference.interface_id)?;
            check_version("原型关联接口", &reference.version)?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrototypeRef {
    pub prototype_id: String,
    pub version: String,
}

// —— 构建 / 用例依赖与失效传播（08.2/08.3 的登记原语） ——

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DependentKind {
    #[default]
    Build,
    Case,
}

impl DependentKind {
    pub fn as_label(self) -> &'static str {
        match self {
            DependentKind::Build => "build",
            DependentKind::Case => "case",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DependencyStatus {
    #[default]
    Valid,
    Invalidated,
}

/// 依赖对象的一次失效：失效原因指向所属候选、接口 ID 与新旧版本。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DependencyInvalidation {
    #[serde(default)]
    pub candidate_id: String,
    pub interface_id: String,
    pub from_version: String,
    pub to_version: String,
    pub by: String,
    pub at_ms: u64,
}

/// 依赖对象的旧一代快照（重建后历史留存不覆盖）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DependentGeneration {
    pub generation: u64,
    pub interfaces: Vec<InterfaceRef>,
    pub by: String,
    pub at_ms: u64,
    pub invalidations: Vec<DependencyInvalidation>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DependentRecord {
    pub dependency_id: String,
    pub kind: DependentKind,
    pub organization: String,
    pub space_id: String,
    /// 第几代（1 起；失效后重建 +1）
    pub generation: u64,
    pub interfaces: Vec<InterfaceRef>,
    pub status: DependencyStatus,
    pub invalidations: Vec<DependencyInvalidation>,
    pub history: Vec<DependentGeneration>,
    pub registered_by: String,
    pub at_ms: u64,
}

impl DependentRecord {
    pub fn validate(&self) -> Result<(), String> {
        check_id("依赖对象 ID", &self.dependency_id)?;
        check_id("依赖对象所属组织", &self.organization)?;
        check_id("依赖对象所属空间", &self.space_id)?;
        check_text("依赖对象登记人", &self.registered_by, MAX_DESIGN_FIELD_BYTES)?;
        if self.generation != 1 {
            return Err(format!(
                "{} {} 登记时为第 1 代（换代只由重建产生）",
                self.kind.as_label(),
                self.dependency_id
            ));
        }
        if !self.history.is_empty() || !self.invalidations.is_empty() {
            return Err(format!(
                "{} {} 登记时不得携带历史代或失效记录",
                self.kind.as_label(),
                self.dependency_id
            ));
        }
        if self.status != DependencyStatus::Valid {
            return Err(format!("{} {} 登记时状态须为有效", self.kind.as_label(), self.dependency_id));
        }
        check_interface_ref_list(&self.interfaces, &format!("{} {}", self.kind.as_label(), self.dependency_id))?;
        Ok(())
    }
}

/// 接口引用列表：非空、≤上限、升序去重、各引用合法。
fn check_interface_ref_list(references: &[InterfaceRef], subject: &str) -> Result<(), String> {
    if references.is_empty() {
        return Err(format!("{subject} 的接口依赖列表不能为空"));
    }
    if references.len() > MAX_DESIGN_INTERFACE_DEPS {
        return Err(format!("{subject} 的接口依赖超过 {MAX_DESIGN_INTERFACE_DEPS} 条上限"));
    }
    for pair in references.windows(2) {
        if pair[0] >= pair[1] {
            return Err(format!(
                "{subject} 的接口依赖须升序且去重（{} 之后出现 {}）",
                pair[0].interface_id, pair[1].interface_id
            ));
        }
    }
    for reference in references {
        check_id("依赖接口所属候选", &reference.candidate_id)?;
        check_id("依赖接口 ID", &reference.interface_id)?;
        check_version("依赖接口", &reference.version)?;
    }
    Ok(())
}

// —— 绑定 ——

/// 候选绑定目标：需求条目 / 视图元素 / 接口 / UI 原型 / 用例。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum BindingTarget {
    Requirement { item_id: String },
    Element { element_id: String },
    /// 接口目标按候选限定（`candidate_id` 须与绑定所属候选一致）
    Interface { candidate_id: String, interface_id: String, version: String },
    Prototype { prototype_id: String, version: String },
    Case { case_id: String },
}

impl BindingTarget {
    /// 目标键（判重与展示用）。
    pub fn key(&self) -> String {
        match self {
            BindingTarget::Requirement { item_id } => format!("requirement:{item_id}"),
            BindingTarget::Element { element_id } => format!("element:{element_id}"),
            BindingTarget::Interface { candidate_id, interface_id, version } => {
                format!("interface:{candidate_id}@{interface_id}@{version}")
            }
            BindingTarget::Prototype { prototype_id, version } => format!("prototype:{prototype_id}@{version}"),
            BindingTarget::Case { case_id } => format!("case:{case_id}"),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BindingWithdrawal {
    pub reason: String,
    pub by: String,
    pub at_ms: u64,
}

/// 绑定记录：带绑定时刻的对方版本（评审/失效判定按绑定版本算）；撤回留痕不删除。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DesignBinding {
    pub binding_id: String,
    pub organization: String,
    pub space_id: String,
    pub candidate_id: String,
    pub target: BindingTarget,
    /// 绑定时刻的对方版本号（需求=修订号、元素=版本、接口=版本、原型=版本、用例=代）
    pub bound_version: String,
    pub bound_by: String,
    pub at_ms: u64,
    pub withdrawn: Option<BindingWithdrawal>,
}

/// 绑定版本落后于现行版本的条目（评审通过 / 冻结按绑定版本判定）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StaleBinding {
    pub binding_id: String,
    pub target: String,
    pub bound_version: String,
    pub current_version: String,
    /// 非版本号变化导致的落后原因（如用例已失效、原型关联接口已非现行）
    #[serde(default)]
    pub reason: String,
}

// —— 评审、冻结、回执 ——

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ReviewConclusion {
    Approved,
    Rejected,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ReviewStatus {
    Valid,
    Invalidated,
}

/// 设计评审记录：结论只对所绑定的设计版本（候选版本 + 接口版本集合）有效。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DesignReview {
    pub review_id: String,
    pub organization: String,
    pub space_id: String,
    pub candidate_id: String,
    pub candidate_version: u64,
    pub interfaces: Vec<InterfaceRef>,
    pub design_digest: String,
    pub conclusion: ReviewConclusion,
    pub comment: String,
    pub requires_external_receipt: bool,
    pub export_digest: Option<String>,
    pub reviewer: String,
    pub at_ms: u64,
    pub status: ReviewStatus,
    pub invalidations: Vec<DesignInvalidation>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FreezeStatus {
    Active,
    Invalidated,
}

/// 接口冻结记录：绑定的设计版本、接口集合、评审与可测试原型。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InterfaceFreeze {
    pub organization: String,
    pub space_id: String,
    pub candidate_id: String,
    pub candidate_version: u64,
    pub interfaces: Vec<InterfaceRef>,
    pub prototypes: Vec<PrototypeRef>,
    pub design_digest: String,
    pub review_id: String,
    pub requires_external_receipt: bool,
    pub export_digest: Option<String>,
    pub frozen_by: String,
    pub at_ms: u64,
    pub status: FreezeStatus,
    pub invalidation: Option<DesignInvalidation>,
}

/// 外部建模器回执（工具身份沿用 09.2 `ToolIdentity` 风格）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ModelerReceipt {
    pub receipt_id: String,
    pub organization: String,
    pub space_id: String,
    pub candidate_id: String,
    pub tool: ToolIdentity,
    pub export_digest: String,
    pub at_ms: u64,
    pub valid_until_ms: u64,
    pub registered_by: String,
}

impl ModelerReceipt {
    pub fn validate(&self) -> Result<(), String> {
        check_id("回执 ID", &self.receipt_id)?;
        check_id("回执所属组织", &self.organization)?;
        check_id("回执所属空间", &self.space_id)?;
        check_id("回执所属候选", &self.candidate_id)?;
        self.tool.validate()?;
        check_text("回执导出物摘要", &self.export_digest, MAX_DESIGN_DIGEST_BYTES)?;
        check_text("回执登记人", &self.registered_by, MAX_DESIGN_FIELD_BYTES)?;
        Ok(())
    }
}

// —— 矛盾与失效查询 ——

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum ContradictionRule {
    /// 同一候选内同名接口多版本同时被绑定
    MultiVersionBound,
    /// 同名接口契约摘要不一致
    ContractMismatch,
    /// 同一方向同一端点声明冲突
    EndpointConflict,
}

impl ContradictionRule {
    pub fn as_label(self) -> &'static str {
        match self {
            ContradictionRule::MultiVersionBound => "multi-version-bound",
            ContradictionRule::ContractMismatch => "contract-mismatch",
            ContradictionRule::EndpointConflict => "endpoint-conflict",
        }
    }
}

/// 接口矛盾对（含接口与端点元素引用，可定位到具体条目）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InterfaceContradiction {
    pub rule: ContradictionRule,
    pub candidate_id: String,
    pub left: InterfaceRef,
    pub right: InterfaceRef,
    pub endpoint_element_id: Option<String>,
    pub detail: String,
}

/// 失效对象清单条目。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InvalidatedObject {
    /// "review" | "freeze" | "build" | "case"
    pub kind: String,
    pub id: String,
    pub organization: String,
    pub space_id: String,
    pub reason: String,
    pub at_ms: u64,
    pub count: usize,
}

// —— 追溯 ——

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TraceHop {
    /// "requirement" | "candidate" | "element" | "interface" | "prototype" | "case"
    pub stage: String,
    pub id: String,
    pub version: String,
    /// 从上一跳沿哪条边到达（需求根为空串）
    pub via: String,
    pub organization: String,
    pub space_id: String,
}

/// 追溯缺口（逐项列出，不静默省略）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TraceGap {
    pub stage: String,
    pub subject: String,
    pub organization: String,
    pub space_id: String,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TraceReport {
    pub root: String,
    /// "forward" | "reverse"
    pub direction: String,
    pub hops: Vec<TraceHop>,
    pub gaps: Vec<TraceGap>,
}

// —— 状态存储 ——

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DesignStore {
    /// 需求条目 ID 跨版稳定。登记时单独钉住需求集与版本，旧快照缺失时不得猜测。
    #[serde(default)]
    pub(crate) requirement_pins: crate::change::impact::RequirementPins,
    pub candidates: BTreeMap<String, DesignCandidate>,
    pub elements: BTreeMap<String, ViewElement>,
    pub links: BTreeMap<String, ElementLink>,
    /// 键 `candidate_id@interface_id@version`
    pub interfaces: BTreeMap<String, InterfaceRecord>,
    /// 键 `prototype_id@version`
    pub prototypes: BTreeMap<String, UiPrototype>,
    pub bindings: BTreeMap<String, DesignBinding>,
    pub builds: BTreeMap<String, DependentRecord>,
    pub cases: BTreeMap<String, DependentRecord>,
    pub reviews: BTreeMap<String, DesignReview>,
    /// 按候选的当前冻结记录（历史在 `freeze_history`）
    pub freezes: BTreeMap<String, InterfaceFreeze>,
    pub freeze_history: Vec<InterfaceFreeze>,
    pub receipts: BTreeMap<String, ModelerReceipt>,
}

impl DesignStore {
    pub fn interface_key(candidate_id: &str, interface_id: &str, version: &str) -> String {
        format!("{candidate_id}@{interface_id}@{version}")
    }

    pub fn prototype_key(prototype_id: &str, version: &str) -> String {
        format!("{prototype_id}@{version}")
    }

    pub fn has_active_freeze(&self, candidate_id: &str) -> bool {
        self.freezes
            .get(candidate_id)
            .is_some_and(|freeze| freeze.status == FreezeStatus::Active)
    }

    // —— 候选设计与取舍 ——

    pub fn register_candidate(
        &mut self,
        requirements: &RequirementStore,
        record: DesignCandidate,
    ) -> Result<(), String> {
        record.validate()?;
        for item in &record.requirement_items {
            if requirement_ref(requirements, &record.organization, Some(&record.space_id), item).is_none() {
                return Err(format!(
                    "候选 {} 引用的需求条目 {item} 在组织 {} 空间 {} 内不存在（需求条目须在同空间存在）",
                    record.candidate_id, record.organization, record.space_id
                ));
            }
        }
        if self.candidates.contains_key(&record.candidate_id) {
            return Err(format!("候选 ID 已存在，拒绝重复登记: {}", record.candidate_id));
        }
        self.requirement_pins.insert(format!("{}@{}", record.candidate_id, record.version), crate::change::impact::pin_items(
            requirements, &record.organization, &record.space_id, &record.requirement_items,
        ));
        self.candidates.insert(record.candidate_id.clone(), record);
        Ok(())
    }

    pub fn revise_candidate(
        &mut self,
        requirements: &RequirementStore,
        organization: &str,
        candidate_id: &str,
        content: CandidateContent,
        by: &str,
        at_ms: u64,
    ) -> Result<DesignCandidate, String> {
        check_text("候选修改人", by, MAX_DESIGN_FIELD_BYTES)?;
        let candidate = self
            .candidates
            .get(candidate_id)
            .ok_or_else(|| format!("候选不存在: {candidate_id}"))?;
        if candidate.organization != organization {
            return Err(format!(
                "候选 {candidate_id} 不属于组织 {organization}（实际 {}）",
                candidate.organization
            ));
        }
        if self.has_active_freeze(candidate_id) {
            return Err(format!(
                "候选 {candidate_id} 的接口已冻结，冻结后候选只读；改动须登记新接口版本并重新评审"
            ));
        }
        if !matches!(candidate.status, CandidateStatus::Draft | CandidateStatus::InReview) {
            return Err(format!(
                "候选 {candidate_id} 状态为 {}，不得再修改（已采纳/已否决为终态）",
                candidate.status.as_label()
            ));
        }
        let space_id = candidate.space_id.clone();
        content.validate()?;
        for item in &content.requirement_items {
            if requirement_ref(requirements, organization, Some(&space_id), item).is_none() {
                return Err(format!(
                    "候选 {candidate_id} 引用的需求条目 {item} 在组织 {organization} 空间 {space_id} 内不存在"
                ));
            }
        }
        let unchanged = content.requirement_items == candidate.requirement_items
            && content.summary == candidate.summary
            && content.tradeoffs == candidate.tradeoffs;
        if unchanged {
            return Err(format!(
                "候选 {candidate_id} 的修改与当前版本 {} 无实质差异，拒绝（版本号只为实质修改递增）",
                candidate.version
            ));
        }
        let old_version = candidate.version;
        self.requirement_pins.insert(format!("{candidate_id}@{}", old_version + 1), crate::change::impact::pin_items(
            requirements, organization, &space_id, &content.requirement_items,
        ));
        {
            let candidate = self.candidates.get_mut(candidate_id).expect("候选已存在");
            candidate.history.push(CandidateVersion {
                version: old_version,
                requirement_items: std::mem::take(&mut candidate.requirement_items),
                summary: std::mem::take(&mut candidate.summary),
                tradeoffs: std::mem::take(&mut candidate.tradeoffs),
                by: candidate.author.clone(),
                at_ms: candidate.at_ms,
            });
            candidate.requirement_items = content.requirement_items;
            candidate.summary = content.summary;
            candidate.tradeoffs = content.tradeoffs;
            candidate.version = old_version + 1;
            candidate.author = by.to_string();
            candidate.at_ms = at_ms;
            candidate.status = CandidateStatus::Draft;
        }
        // 设计版本变化：绑定旧版本的评审失效
        let reason = format!("候选 {candidate_id} 设计版本 {old_version}→{}（候选版本变化）", old_version + 1);
        for review in self.reviews.values_mut() {
            if review.candidate_id == candidate_id
                && review.status == ReviewStatus::Valid
                && review.candidate_version == old_version
            {
                review.status = ReviewStatus::Invalidated;
                review.invalidations.push(DesignInvalidation {
                    reason: reason.clone(),
                    by: by.to_string(),
                    at_ms,
                });
            }
        }
        Ok(self.candidates[candidate_id].clone())
    }

    pub fn decide_candidate(
        &mut self,
        organization: &str,
        candidate_id: &str,
        adopt: bool,
        reason: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<DesignCandidate, String> {
        check_text("候选决定理由", reason, MAX_DESIGN_BASIS_BYTES)?;
        check_text("候选决定人", by, MAX_DESIGN_FIELD_BYTES)?;
        let candidate = self
            .candidates
            .get_mut(candidate_id)
            .ok_or_else(|| format!("候选不存在: {candidate_id}"))?;
        if candidate.organization != organization {
            return Err(format!(
                "候选 {candidate_id} 不属于组织 {organization}（实际 {}）",
                candidate.organization
            ));
        }
        match candidate.status {
            CandidateStatus::Draft | CandidateStatus::InReview => {}
            other => {
                return Err(format!(
                    "候选 {candidate_id} 状态为 {}，不得重复决定",
                    other.as_label()
                ));
            }
        }
        candidate.status = if adopt {
            CandidateStatus::Adopted
        } else {
            CandidateStatus::Rejected
        };
        candidate.decision = Some(CandidateDecision {
            adopted: adopt,
            reason: reason.to_string(),
            by: by.to_string(),
            at_ms,
        });
        Ok(candidate.clone())
    }

    // —— 4A 视图元素与跨视图联动 ——

    pub fn register_element(&mut self, record: ViewElement) -> Result<(), String> {
        record.validate()?;
        if self.elements.contains_key(&record.element_id) {
            return Err(format!("元素 ID 已存在，拒绝重复登记: {}", record.element_id));
        }
        let count = self
            .elements
            .values()
            .filter(|e| e.organization == record.organization && e.space_id == record.space_id)
            .count();
        if count >= MAX_DESIGN_ELEMENTS_PER_SPACE {
            return Err(format!(
                "空间 {} 的视图元素超过 {MAX_DESIGN_ELEMENTS_PER_SPACE} 条上限",
                record.space_id
            ));
        }
        self.elements.insert(record.element_id.clone(), record);
        Ok(())
    }

    pub fn revise_element(
        &mut self,
        organization: &str,
        element_id: &str,
        element_type: &str,
        anchor: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<ViewElement, String> {
        check_text("元素类型", element_type, MAX_ELEMENT_FIELD_BYTES)?;
        check_text("元素文本锚点", anchor, MAX_ANCHOR_BYTES)?;
        check_text("元素修改人", by, MAX_DESIGN_FIELD_BYTES)?;
        let element = self
            .elements
            .get(element_id)
            .ok_or_else(|| format!("元素不存在: {element_id}"))?;
        if element.organization != organization {
            return Err(format!(
                "元素 {element_id} 不属于组织 {organization}（实际 {}）",
                element.organization
            ));
        }
        if element.element_type == element_type && element.anchor == anchor {
            return Err(format!(
                "元素 {element_id} 的修改与当前版本 {} 无实质差异，拒绝",
                element.version
            ));
        }
        let old_version = element.version;
        let peers: Vec<(String, String)> = self
            .links
            .values()
            .filter(|link| link.source_element_id == element_id || link.target_element_id == element_id)
            .map(|link| {
                let peer = if link.source_element_id == element_id {
                    link.target_element_id.clone()
                } else {
                    link.source_element_id.clone()
                };
                (link.link_id.clone(), peer)
            })
            .collect();
        {
            let element = self.elements.get_mut(element_id).expect("元素已存在");
            element.history.push(ElementVersion {
                version: old_version,
                element_type: std::mem::take(&mut element.element_type),
                anchor: std::mem::take(&mut element.anchor),
                at_ms: element.at_ms,
            });
            element.element_type = element_type.to_string();
            element.anchor = anchor.to_string();
            element.version = old_version + 1;
            element.at_ms = at_ms;
        }
        // 联动元素标记为需复核（显式状态，非静默）
        for (link_id, peer) in peers {
            if let Some(peer_element) = self.elements.get_mut(&peer) {
                peer_element.review_marks.push(ElementReviewMark {
                    link_id,
                    because_element_id: element_id.to_string(),
                    from_version: old_version,
                    to_version: old_version + 1,
                    at_ms,
                    cleared: None,
                });
            }
        }
        Ok(self.elements[element_id].clone())
    }

    pub fn recheck_element(
        &mut self,
        organization: &str,
        element_id: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<ViewElement, String> {
        check_text("复核人", by, MAX_DESIGN_FIELD_BYTES)?;
        let element = self
            .elements
            .get_mut(element_id)
            .ok_or_else(|| format!("元素不存在: {element_id}"))?;
        if element.organization != organization {
            return Err(format!(
                "元素 {element_id} 不属于组织 {organization}（实际 {}）",
                element.organization
            ));
        }
        let mut cleared_any = false;
        for mark in element.review_marks.iter_mut().filter(|mark| mark.cleared.is_none()) {
            mark.cleared = Some(ElementRecheck { by: by.to_string(), at_ms });
            cleared_any = true;
        }
        if !cleared_any {
            return Err(format!("元素 {element_id} 没有待复核的联动标记，拒绝重复复核"));
        }
        Ok(element.clone())
    }

    /// 该元素未清除的需复核标记。
    pub fn pending_reviews(&self, element_id: &str) -> Vec<&ElementReviewMark> {
        self.elements
            .get(element_id)
            .map(|e| e.review_marks.iter().filter(|m| m.cleared.is_none()).collect())
            .unwrap_or_default()
    }

    pub fn register_link(&mut self, record: ElementLink) -> Result<(), String> {
        record.validate()?;
        if record.source_element_id == record.target_element_id {
            return Err(format!(
                "链接 {} 的源与目标相同（{}），拒绝自环",
                record.link_id, record.source_element_id
            ));
        }
        for (role, id) in [("源", &record.source_element_id), ("目标", &record.target_element_id)] {
            let element = self
                .elements
                .get(id)
                .ok_or_else(|| format!("链接 {} 的{role}元素不存在: {id}", record.link_id))?;
            if element.organization != record.organization || element.space_id != record.space_id {
                return Err(format!(
                    "链接 {} 的{role}元素 {id} 不在组织 {} 空间 {} 内，拒绝跨组织/跨空间链接",
                    record.link_id, record.organization, record.space_id
                ));
            }
        }
        if self.links.contains_key(&record.link_id) {
            return Err(format!("链接 ID 已存在，拒绝重复登记: {}", record.link_id));
        }
        if self.links.values().any(|l| {
            l.source_element_id == record.source_element_id && l.target_element_id == record.target_element_id
        }) {
            return Err(format!(
                "元素 {} 到 {} 的链接已存在，拒绝重复登记",
                record.source_element_id, record.target_element_id
            ));
        }
        self.links.insert(record.link_id.clone(), record);
        Ok(())
    }

    /// 四类视图各自的元素列表（业务/应用/数据/技术）。
    pub fn view_listings(&self, organization: &str, space_id: &str) -> Vec<ViewListing> {
        ViewKind::ALL
            .iter()
            .map(|&view| {
                let elements = self
                    .elements
                    .values()
                    .filter(|e| e.organization == organization && e.space_id == space_id && e.view == view)
                    .map(|e| ElementSummary {
                        element_id: e.element_id.clone(),
                        version: e.version,
                        element_type: e.element_type.clone(),
                        pending_review: e.review_marks.iter().any(|m| m.cleared.is_none()),
                    })
                    .collect();
                ViewListing { view, elements }
            })
            .collect()
    }

    pub fn linkage(&self, organization: &str, element_id: &str) -> Result<LinkageView, String> {
        let element = self
            .elements
            .get(element_id)
            .ok_or_else(|| format!("元素不存在: {element_id}"))?;
        if element.organization != organization {
            return Err(format!(
                "元素 {element_id} 不属于组织 {organization}（实际 {}）",
                element.organization
            ));
        }
        let mut links = Vec::new();
        for link in self.links.values() {
            let (direction, peer_id) = if link.source_element_id == element_id {
                (LinkDirection::Outbound, &link.target_element_id)
            } else if link.target_element_id == element_id {
                (LinkDirection::Inbound, &link.source_element_id)
            } else {
                continue;
            };
            if let Some(peer) = self.elements.get(peer_id) {
                links.push(LinkEdge {
                    link_id: link.link_id.clone(),
                    direction,
                    peer_element_id: peer.element_id.clone(),
                    peer_view: peer.view,
                    peer_version: peer.version,
                    peer_pending_review: peer.review_marks.iter().any(|m| m.cleared.is_none()),
                });
            }
        }
        links.sort_by(|a, b| a.link_id.cmp(&b.link_id));
        Ok(LinkageView {
            element_id: element.element_id.clone(),
            view: element.view,
            version: element.version,
            links,
            pending_reviews: element
                .review_marks
                .iter()
                .filter(|m| m.cleared.is_none())
                .cloned()
                .collect(),
        })
    }

    // —— 接口与版本 ——

    pub fn register_interface(&mut self, record: InterfaceRecord) -> Result<(), String> {
        record.validate()?;
        let candidate = self
            .candidates
            .get(&record.candidate_id)
            .ok_or_else(|| format!("接口 {}@{} 所属候选不存在: {}", record.interface_id, record.version, record.candidate_id))?;
        if candidate.organization != record.organization || candidate.space_id != record.space_id {
            return Err(format!(
                "接口 {}@{} 的所属候选 {} 不在组织 {} 空间 {} 内",
                record.interface_id, record.version, record.candidate_id, record.organization, record.space_id
            ));
        }
        let endpoint = self
            .elements
            .get(&record.endpoint_element_id)
            .ok_or_else(|| format!(
                "接口 {}@{} 的端点元素不存在: {}",
                record.interface_id, record.version, record.endpoint_element_id
            ))?;
        if endpoint.organization != record.organization || endpoint.space_id != record.space_id {
            return Err(format!(
                "接口 {}@{} 的端点元素 {} 不在组织 {} 空间 {} 内",
                record.interface_id, record.version, record.endpoint_element_id, record.organization, record.space_id
            ));
        }
        let count = self
            .interfaces
            .values()
            .filter(|r| r.candidate_id == record.candidate_id)
            .count();
        if count >= MAX_DESIGN_INTERFACES_PER_CANDIDATE {
            return Err(format!(
                "候选 {} 的接口版本超过 {MAX_DESIGN_INTERFACES_PER_CANDIDATE} 条上限",
                record.candidate_id
            ));
        }
        let key = Self::interface_key(&record.candidate_id, &record.interface_id, &record.version);
        if self.interfaces.contains_key(&key) {
            return Err(format!("接口版本已存在，拒绝重复登记: {key}"));
        }
        self.interfaces.insert(key, record);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revise_interface(
        &mut self,
        organization: &str,
        candidate_id: &str,
        interface_id: &str,
        version: &str,
        direction: InterfaceDirection,
        protocol: &str,
        endpoint_element_id: &str,
        contract_digest: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<InterfaceRecord, String> {
        check_text("接口协议", protocol, MAX_ELEMENT_FIELD_BYTES)?;
        check_text("接口契约摘要", contract_digest, MAX_DESIGN_DIGEST_BYTES)?;
        check_text("接口修改人", by, MAX_DESIGN_FIELD_BYTES)?;
        let key = Self::interface_key(candidate_id, interface_id, version);
        let record = self
            .interfaces
            .get(&key)
            .ok_or_else(|| format!("接口版本不存在: {key}"))?;
        if record.organization != organization {
            return Err(format!(
                "接口 {key} 不属于组织 {organization}（实际 {}）",
                record.organization
            ));
        }
        if record.status.controlled() {
            return Err(format!(
                "接口 {key} 已受控，不得原地修改；改动须登记新版本并重新评审"
            ));
        }
        if self.has_active_freeze(candidate_id) {
            return Err(format!(
                "候选 {candidate_id} 的接口已冻结，接口 {key} 不得原地修改；改动须登记新版本并重新评审"
            ));
        }
        let unchanged = record.direction == direction
            && record.protocol == protocol
            && record.endpoint_element_id == endpoint_element_id
            && record.contract_digest == contract_digest;
        if unchanged {
            return Err(format!("接口 {key} 的修改与当前内容无实质差异，拒绝"));
        }
        let endpoint = self
            .elements
            .get(endpoint_element_id)
            .ok_or_else(|| format!("接口 {key} 的端点元素不存在: {endpoint_element_id}"))?;
        if endpoint.organization != record.organization || endpoint.space_id != record.space_id {
            return Err(format!(
                "接口 {key} 的端点元素 {endpoint_element_id} 不在组织 {organization} 空间 {} 内",
                record.space_id
            ));
        }
        let record = self.interfaces.get_mut(&key).expect("接口存在");
        record.revisions.push(InterfaceRevision {
            direction: record.direction,
            protocol: std::mem::take(&mut record.protocol),
            endpoint_element_id: std::mem::take(&mut record.endpoint_element_id),
            contract_digest: std::mem::take(&mut record.contract_digest),
            by: by.to_string(),
            at_ms,
        });
        record.direction = direction;
        record.protocol = protocol.to_string();
        record.endpoint_element_id = endpoint_element_id.to_string();
        record.contract_digest = contract_digest.to_string();
        Ok(record.clone())
    }

    /// 候选内某接口的现行受控版本（控制时刻最晚；同刻按版本串）。接口现行版本按候选
    /// 计算（候选限定命名空间），不同候选的同名接口互不影响。
    pub fn current_interface(&self, candidate_id: &str, interface_id: &str) -> Option<&InterfaceRecord> {
        self.interfaces
            .values()
            .filter(|r| {
                r.candidate_id == candidate_id && r.interface_id == interface_id && r.status.controlled()
            })
            .max_by(|a, b| {
                (a.status.control_at_ms(), a.version.as_str()).cmp(&(b.status.control_at_ms(), b.version.as_str()))
            })
    }

    /// 接口草稿版本登记为受控。若此前已有现行受控版本，则视为接口版本变更：
    /// 绑定/依赖旧版本的构建、用例、评审与冻结一律标记失效（显式状态 + 原因指向
    /// 接口 ID 与新旧版本；历史留存不覆盖）。
    pub fn control_interface(
        &mut self,
        organization: &str,
        candidate_id: &str,
        interface_id: &str,
        version: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<InterfaceControlOutcome, String> {
        check_text("接口批准人", by, MAX_DESIGN_FIELD_BYTES)?;
        let key = Self::interface_key(candidate_id, interface_id, version);
        let record = self
            .interfaces
            .get(&key)
            .ok_or_else(|| format!("接口版本不存在: {key}"))?;
        if record.organization != organization {
            return Err(format!(
                "接口 {key} 不属于组织 {organization}（实际 {}）",
                record.organization
            ));
        }
        if let InterfaceStatus::Controlled { by: previous_by, .. } = &record.status {
            return Err(format!(
                "接口 {key} 已受控（批准人 {previous_by}），拒绝重复登记受控"
            ));
        }
        let space_id = record.space_id.clone();
        let previous = self.current_interface(candidate_id, interface_id).map(|r| r.version.clone());
        let updated = {
            let record = self.interfaces.get_mut(&key).expect("接口存在");
            record.status = InterfaceStatus::Controlled { by: by.to_string(), at_ms };
            record.clone()
        };
        let mut outcome = InterfaceControlOutcome {
            record: updated,
            previous_version: previous.clone(),
            invalidated_reviews: Vec::new(),
            invalidated_dependents: Vec::new(),
            invalidated_freeze: false,
        };
        let Some(previous) = previous else {
            return Ok(outcome);
        };
        let old_ref = InterfaceRef {
            candidate_id: candidate_id.to_string(),
            interface_id: interface_id.to_string(),
            version: previous.clone(),
        };
        let reason = format!(
            "接口 {interface_id} 版本 {previous}→{version}（新版本登记为受控）"
        );
        for review in self.reviews.values_mut() {
            if review.candidate_id == candidate_id
                && review.status == ReviewStatus::Valid
                && review.interfaces.contains(&old_ref)
            {
                review.status = ReviewStatus::Invalidated;
                review.invalidations.push(DesignInvalidation {
                    reason: reason.clone(),
                    by: by.to_string(),
                    at_ms,
                });
                outcome.invalidated_reviews.push(review.review_id.clone());
            }
        }
        for map in [&mut self.builds, &mut self.cases] {
            for dependent in map.values_mut() {
                if dependent.organization == organization
                    && dependent.space_id == space_id
                    && dependent.status == DependencyStatus::Valid
                    && dependent.interfaces.contains(&old_ref)
                {
                    dependent.status = DependencyStatus::Invalidated;
                    dependent.invalidations.push(DependencyInvalidation {
                        candidate_id: candidate_id.to_string(),
                        interface_id: interface_id.to_string(),
                        from_version: previous.clone(),
                        to_version: version.to_string(),
                        by: by.to_string(),
                        at_ms,
                    });
                    outcome.invalidated_dependents.push(dependent.dependency_id.clone());
                }
            }
        }
        if let Some(freeze) = self.freezes.get_mut(candidate_id) {
            if freeze.status == FreezeStatus::Active && freeze.interfaces.contains(&old_ref) {
                freeze.status = FreezeStatus::Invalidated;
                freeze.invalidation = Some(DesignInvalidation {
                    reason,
                    by: by.to_string(),
                    at_ms,
                });
                outcome.invalidated_freeze = true;
            }
        }
        outcome.invalidated_reviews.sort();
        outcome.invalidated_dependents.sort();
        Ok(outcome)
    }

    fn interface_record(&self, reference: &InterfaceRef) -> Option<&InterfaceRecord> {
        self.interfaces.get(&Self::interface_key(
            &reference.candidate_id,
            &reference.interface_id,
            &reference.version,
        ))
    }

    /// 同组织同空间内声明了 {interface_id}@{version} 的候选（升序去重；用于跨候选引用
    /// 时显式点名归属候选）。
    fn interface_owners(
        &self,
        organization: &str,
        space_id: &str,
        interface_id: &str,
        version: &str,
    ) -> Vec<String> {
        let mut owners: Vec<String> = self
            .interfaces
            .values()
            .filter(|r| {
                r.organization == organization
                    && r.space_id == space_id
                    && r.interface_id == interface_id
                    && r.version == version
            })
            .map(|r| r.candidate_id.clone())
            .collect();
        owners.sort();
        owners.dedup();
        owners
    }

    /// 确定性接口矛盾检测（只看候选当前生效的接口绑定）：
    /// A 同候选内同名接口多版本同时被绑定；B 同名接口契约摘要不一致；
    /// C 同一方向同一端点声明冲突。输出矛盾对（含接口/端点引用），按规则与引用排序。
    pub fn contradictions(&self, candidate_id: &str) -> Vec<InterfaceContradiction> {
        let mut refs: Vec<InterfaceRef> = self
            .bindings
            .values()
            .filter(|b| b.candidate_id == candidate_id && b.withdrawn.is_none())
            .filter_map(|b| match &b.target {
                BindingTarget::Interface { candidate_id, interface_id, version } => Some(InterfaceRef {
                    candidate_id: candidate_id.clone(),
                    interface_id: interface_id.clone(),
                    version: version.clone(),
                }),
                _ => None,
            })
            .collect();
        refs.sort();
        refs.dedup();
        let mut found = Vec::new();
        for (index, left) in refs.iter().enumerate() {
            for right in refs.iter().skip(index + 1) {
                if left.interface_id == right.interface_id {
                    // 规则 A
                    found.push(InterfaceContradiction {
                        rule: ContradictionRule::MultiVersionBound,
                        candidate_id: candidate_id.to_string(),
                        left: left.clone(),
                        right: right.clone(),
                        endpoint_element_id: None,
                        detail: format!(
                            "同一候选内接口 {} 同时绑定版本 {} 与 {}（仅可绑定一个版本）",
                            left.interface_id, left.version, right.version
                        ),
                    });
                    // 规则 B
                    let left_record = self.interface_record(left);
                    let right_record = self.interface_record(right);
                    if let (Some(lr), Some(rr)) = (left_record, right_record) {
                        if lr.contract_digest != rr.contract_digest {
                            found.push(InterfaceContradiction {
                                rule: ContradictionRule::ContractMismatch,
                                candidate_id: candidate_id.to_string(),
                                left: left.clone(),
                                right: right.clone(),
                                endpoint_element_id: Some(lr.endpoint_element_id.clone()),
                                detail: format!(
                                    "接口 {} 版本 {} 与 {} 的契约摘要不一致（{} ≠ {}）",
                                    left.interface_id, left.version, right.version, lr.contract_digest, rr.contract_digest
                                ),
                            });
                        }
                    }
                }
                // 规则 C
                if left.interface_id != right.interface_id {
                    let left_record = self.interface_record(left);
                    let right_record = self.interface_record(right);
                    if let (Some(lr), Some(rr)) = (left_record, right_record) {
                        if lr.direction == rr.direction
                            && lr.endpoint_element_id == rr.endpoint_element_id
                            && lr.contract_digest != rr.contract_digest
                        {
                            found.push(InterfaceContradiction {
                                rule: ContradictionRule::EndpointConflict,
                                candidate_id: candidate_id.to_string(),
                                left: left.clone(),
                                right: right.clone(),
                                endpoint_element_id: Some(lr.endpoint_element_id.clone()),
                                detail: format!(
                                    "端点 {} 上同方向（{}）的接口 {}@{} 与 {}@{} 契约冲突",
                                    lr.endpoint_element_id,
                                    lr.direction.as_label(),
                                    left.interface_id,
                                    left.version,
                                    right.interface_id,
                                    right.version
                                ),
                            });
                        }
                    }
                }
            }
        }
        found.sort_by(|a, b| (a.rule, &a.left, &a.right).cmp(&(b.rule, &b.left, &b.right)));
        found
    }

    // —— UI 原型 ——

    /// 接口引用须指向本空间内、引用所标候选名下已受控的接口版本（草稿不参与）；
    /// 引用所标候选与接口实际归属不一致时显式点名归属候选。
    fn check_interface_ref_in_space(
        &self,
        organization: &str,
        space_id: &str,
        reference: &InterfaceRef,
    ) -> Result<(), String> {
        let key = Self::interface_key(&reference.candidate_id, &reference.interface_id, &reference.version);
        let Some(record) = self.interfaces.get(&key) else {
            let owners = self.interface_owners(organization, space_id, &reference.interface_id, &reference.version);
            if !owners.is_empty() {
                return Err(format!(
                    "接口 {}@{} 归属于候选 {}，与引用所标候选 {} 不一致（候选限定接口引用须与所属候选一致）",
                    reference.interface_id,
                    reference.version,
                    owners.join("、"),
                    reference.candidate_id
                ));
            }
            return Err(format!(
                "接口 {}@{}（候选 {}）在组织 {organization} 空间 {space_id} 内不存在",
                reference.interface_id, reference.version, reference.candidate_id
            ));
        };
        if record.organization != organization || record.space_id != space_id {
            return Err(format!(
                "接口 {}@{}（候选 {}）不在组织 {organization} 空间 {space_id} 内",
                reference.interface_id, reference.version, reference.candidate_id
            ));
        }
        if !record.status.controlled() {
            return Err(format!(
                "接口 {}@{}（候选 {}）未受控（草稿不参与）",
                reference.interface_id, reference.version, reference.candidate_id
            ));
        }
        Ok(())
    }

    pub fn register_prototype(&mut self, record: UiPrototype) -> Result<(), String> {
        record.validate()?;
        for reference in &record.interfaces {
            self.check_interface_ref_in_space(&record.organization, &record.space_id, reference)?;
        }
        let key = Self::prototype_key(&record.prototype_id, &record.version);
        if self.prototypes.contains_key(&key) {
            return Err(format!("原型版本已存在，拒绝重复登记: {key}"));
        }
        self.prototypes.insert(key, record);
        Ok(())
    }

    /// 原型的现行版本号（登记时刻最晚；同刻按版本串）。
    pub fn current_prototype_version(
        &self,
        organization: &str,
        space_id: &str,
        prototype_id: &str,
    ) -> Option<String> {
        self.prototypes
            .values()
            .filter(|p| p.organization == organization && p.space_id == space_id && p.prototype_id == prototype_id)
            .max_by(|a, b| (a.at_ms, a.version.as_str()).cmp(&(b.at_ms, b.version.as_str())))
            .map(|p| p.version.clone())
    }

    // —— 绑定 ——

    fn resolve_binding_version(
        &self,
        requirements: &RequirementStore,
        organization: &str,
        space_id: &str,
        candidate_id: &str,
        target: &BindingTarget,
        binding_id: &str,
    ) -> Result<String, String> {
        match target {
            BindingTarget::Requirement { item_id } => {
                let (_, _, rev) = requirement_ref(requirements, organization, Some(space_id), item_id)
                    .ok_or_else(|| format!(
                        "绑定 {binding_id} 的需求条目 {item_id} 在组织 {organization} 空间 {space_id} 内不存在"
                    ))?;
                Ok(rev.to_string())
            }
            BindingTarget::Element { element_id } => {
                let element = self
                    .elements
                    .get(element_id)
                    .ok_or_else(|| format!("绑定 {binding_id} 的元素不存在: {element_id}"))?;
                if element.organization != organization || element.space_id != space_id {
                    return Err(format!(
                        "绑定 {binding_id} 的元素 {element_id} 不在组织 {organization} 空间 {space_id} 内"
                    ));
                }
                Ok(element.version.to_string())
            }
            BindingTarget::Interface { candidate_id: target_candidate, interface_id, version } => {
                if target_candidate != candidate_id {
                    let owners = self.interface_owners(organization, space_id, interface_id, version);
                    let owner_desc = if owners.is_empty() {
                        format!("未找到归属候选 {target_candidate}")
                    } else {
                        format!("归属于候选 {}", owners.join("、"))
                    };
                    return Err(format!(
                        "绑定 {binding_id} 的接口 {interface_id}@{version} 引用所标候选 {target_candidate} 与绑定所属候选 {candidate_id} 不一致（{owner_desc}，不得跨候选绑定接口）"
                    ));
                }
                let key = Self::interface_key(target_candidate, interface_id, version);
                let Some(record) = self.interfaces.get(&key) else {
                    let owners = self.interface_owners(organization, space_id, interface_id, version)
                        .into_iter()
                        .filter(|owner| owner != candidate_id)
                        .collect::<Vec<_>>();
                    if !owners.is_empty() {
                        return Err(format!(
                            "绑定 {binding_id} 的接口 {interface_id}@{version} 归属于候选 {}，不属于候选 {candidate_id}（不得跨候选绑定接口）",
                            owners.join("、")
                        ));
                    }
                    return Err(format!("绑定 {binding_id} 的接口不存在: {key}"));
                };
                if record.organization != organization || record.space_id != space_id {
                    return Err(format!("绑定 {binding_id} 的接口 {key} 不在候选 {candidate_id} 所在空间内"));
                }
                if !record.status.controlled() {
                    return Err(format!("绑定 {binding_id} 的接口 {key} 为草稿版本，未受控不得绑定"));
                }
                Ok(version.clone())
            }
            BindingTarget::Prototype { prototype_id, version } => {
                let key = Self::prototype_key(prototype_id, version);
                let record = self
                    .prototypes
                    .get(&key)
                    .ok_or_else(|| format!("绑定 {binding_id} 的原型不存在: {key}"))?;
                if record.organization != organization || record.space_id != space_id {
                    return Err(format!(
                        "绑定 {binding_id} 的原型 {key} 不在组织 {organization} 空间 {space_id} 内"
                    ));
                }
                Ok(version.clone())
            }
            BindingTarget::Case { case_id } => {
                let record = self
                    .cases
                    .get(case_id)
                    .ok_or_else(|| format!("绑定 {binding_id} 的用例不存在: {case_id}"))?;
                if record.organization != organization || record.space_id != space_id {
                    return Err(format!(
                        "绑定 {binding_id} 的用例 {case_id} 不在组织 {organization} 空间 {space_id} 内"
                    ));
                }
                Ok(record.generation.to_string())
            }
        }
    }

    pub fn bind(
        &mut self,
        requirements: &RequirementStore,
        organization: &str,
        candidate_id: &str,
        binding_id: &str,
        target: BindingTarget,
        by: &str,
        at_ms: u64,
    ) -> Result<DesignBinding, String> {
        check_id("绑定 ID", binding_id)?;
        check_text("绑定人", by, MAX_DESIGN_FIELD_BYTES)?;
        let candidate = self
            .candidates
            .get(candidate_id)
            .ok_or_else(|| format!("候选不存在: {candidate_id}"))?;
        if candidate.organization != organization {
            return Err(format!(
                "候选 {candidate_id} 不属于组织 {organization}（实际 {}）",
                candidate.organization
            ));
        }
        if self.has_active_freeze(candidate_id) {
            return Err(format!("候选 {candidate_id} 的接口已冻结，冻结后绑定不可增删"));
        }
        let space_id = candidate.space_id.clone();
        if self.bindings.contains_key(binding_id) {
            return Err(format!("绑定 ID 已存在（撤回后的 ID 亦不复用）: {binding_id}"));
        }
        let active_count = self
            .bindings
            .values()
            .filter(|b| b.candidate_id == candidate_id && b.withdrawn.is_none())
            .count();
        if active_count >= MAX_DESIGN_BINDINGS {
            return Err(format!("候选 {candidate_id} 的生效绑定超过 {MAX_DESIGN_BINDINGS} 条上限"));
        }
        let target_key = target.key();
        if self.bindings.values().any(|b| {
            b.candidate_id == candidate_id && b.withdrawn.is_none() && b.target.key() == target_key
        }) {
            return Err(format!(
                "候选 {candidate_id} 已绑定同一目标 {target_key}（显式撤回后方可改绑）"
            ));
        }
        let bound_version = self.resolve_binding_version(
            requirements, organization, &space_id, candidate_id, &target, binding_id,
        )?;
        let before = self.bound_interface_refs(candidate_id);
        let binding = DesignBinding {
            binding_id: binding_id.to_string(),
            organization: organization.to_string(),
            space_id,
            candidate_id: candidate_id.to_string(),
            target,
            bound_version,
            bound_by: by.to_string(),
            at_ms,
            withdrawn: None,
        };
        self.bindings.insert(binding_id.to_string(), binding.clone());
        let after = self.bound_interface_refs(candidate_id);
        if before != after {
            self.invalidate_reviews_for_interface_set_change(
                candidate_id,
                format!("候选 {candidate_id} 生效接口集合变化（绑定 {binding_id} 新增 {target_key}）"),
                by,
                at_ms,
            );
        }
        Ok(binding)
    }

    /// 生效接口集合变化：该候选全部 `Valid` 评审显式失效并追加原因（历史留存）。
    fn invalidate_reviews_for_interface_set_change(
        &mut self,
        candidate_id: &str,
        reason: String,
        by: &str,
        at_ms: u64,
    ) {
        for review in self.reviews.values_mut() {
            if review.candidate_id == candidate_id && review.status == ReviewStatus::Valid {
                review.status = ReviewStatus::Invalidated;
                review.invalidations.push(DesignInvalidation {
                    reason: reason.clone(),
                    by: by.to_string(),
                    at_ms,
                });
            }
        }
    }

    pub fn withdraw_binding(
        &mut self,
        organization: &str,
        candidate_id: &str,
        binding_id: &str,
        reason: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<DesignBinding, String> {
        check_text("撤回理由", reason, MAX_DESIGN_BASIS_BYTES)?;
        check_text("撤回人", by, MAX_DESIGN_FIELD_BYTES)?;
        let (binding_org, binding_candidate, already_withdrawn, target_key) = {
            let binding = self
                .bindings
                .get(binding_id)
                .ok_or_else(|| format!("绑定不存在: {binding_id}"))?;
            (
                binding.organization.clone(),
                binding.candidate_id.clone(),
                binding.withdrawn.is_some(),
                binding.target.key(),
            )
        };
        if binding_org != organization || binding_candidate != candidate_id {
            return Err(format!(
                "绑定 {binding_id} 不属于组织 {organization} 候选 {candidate_id}"
            ));
        }
        if already_withdrawn {
            return Err(format!("绑定 {binding_id} 已撤回，拒绝重复撤回"));
        }
        if self.has_active_freeze(candidate_id) {
            return Err(format!("候选 {candidate_id} 的接口已冻结，冻结后绑定不可增删"));
        }
        let before = self.bound_interface_refs(candidate_id);
        let binding = self.bindings.get_mut(binding_id).expect("绑定已存在");
        binding.withdrawn = Some(BindingWithdrawal {
            reason: reason.to_string(),
            by: by.to_string(),
            at_ms,
        });
        let withdrawn = binding.clone();
        let after = self.bound_interface_refs(candidate_id);
        if before != after {
            self.invalidate_reviews_for_interface_set_change(
                candidate_id,
                format!("候选 {candidate_id} 生效接口集合变化（撤回绑定 {binding_id} 移除 {target_key}）"),
                by,
                at_ms,
            );
        }
        Ok(withdrawn)
    }

    /// 候选当前生效的接口绑定引用的版本集合（升序去重）。
    pub fn bound_interface_refs(&self, candidate_id: &str) -> Vec<InterfaceRef> {
        let mut refs: Vec<InterfaceRef> = self
            .bindings
            .values()
            .filter(|b| b.candidate_id == candidate_id && b.withdrawn.is_none())
            .filter_map(|b| match &b.target {
                BindingTarget::Interface { candidate_id, interface_id, version } => Some(InterfaceRef {
                    candidate_id: candidate_id.clone(),
                    interface_id: interface_id.clone(),
                    version: version.clone(),
                }),
                _ => None,
            })
            .collect();
        refs.sort();
        refs.dedup();
        refs
    }

    fn current_target_version(
        &self,
        requirements: &RequirementStore,
        binding: &DesignBinding,
    ) -> Option<String> {
        match &binding.target {
            BindingTarget::Requirement { item_id } => {
                requirement_ref(requirements, &binding.organization, Some(&binding.space_id), item_id)
                    .map(|(_, _, rev)| rev.to_string())
            }
            BindingTarget::Element { element_id } => self
                .elements
                .get(element_id)
                .filter(|e| e.organization == binding.organization && e.space_id == binding.space_id)
                .map(|e| e.version.to_string()),
            BindingTarget::Interface { candidate_id, interface_id, .. } => self
                .current_interface(candidate_id, interface_id)
                .map(|r| r.version.clone()),
            BindingTarget::Prototype { prototype_id, .. } => self.current_prototype_version(
                &binding.organization,
                &binding.space_id,
                prototype_id,
            ),
            BindingTarget::Case { case_id } => self
                .cases
                .get(case_id)
                .filter(|c| c.organization == binding.organization && c.space_id == binding.space_id)
                .map(|c| c.generation.to_string()),
        }
    }

    /// 原型的关联接口引用须逐条等于所属候选的现行受控版本；非现行即判原型落后。
    fn prototype_stale_interface_reasons(&self, prototype: &UiPrototype) -> Vec<String> {
        let mut reasons = Vec::new();
        for reference in &prototype.interfaces {
            let current = self
                .current_interface(&reference.candidate_id, &reference.interface_id)
                .map(|r| r.version.as_str());
            if current != Some(reference.version.as_str()) {
                reasons.push(format!(
                    "关联接口 {}@{}（候选 {}）已非现行受控版本（现行 {}）",
                    reference.interface_id,
                    reference.version,
                    reference.candidate_id,
                    current.unwrap_or("无")
                ));
            }
        }
        reasons
    }

    /// 绑定版本落后于现行版本的条目：评审通过/冻结按绑定版本判定。已失效的已绑定用例
    /// （`status != Valid`）与关联接口引用非现行的原型均判落后。
    pub fn stale_bindings(&self, requirements: &RequirementStore, candidate_id: &str) -> Vec<StaleBinding> {
        let mut stale: Vec<StaleBinding> = Vec::new();
        for b in self
            .bindings
            .values()
            .filter(|b| b.candidate_id == candidate_id && b.withdrawn.is_none())
        {
            let current = self.current_target_version(requirements, b);
            let version_stale = current.as_deref() != Some(b.bound_version.as_str());
            let entry = |current_version: String, reason: String| StaleBinding {
                binding_id: b.binding_id.clone(),
                target: b.target.key(),
                bound_version: b.bound_version.clone(),
                current_version,
                reason,
            };
            match &b.target {
                BindingTarget::Case { case_id } => {
                    let record = self
                        .cases
                        .get(case_id)
                        .filter(|c| c.organization == b.organization && c.space_id == b.space_id);
                    match record {
                        None => stale.push(entry(
                            current.unwrap_or_else(|| "缺失".to_string()),
                            format!("用例 {case_id} 不存在"),
                        )),
                        Some(record) if record.status != DependencyStatus::Valid => {
                            let why = record
                                .invalidations
                                .last()
                                .map(|i| {
                                    format!(
                                        "接口 {} 版本 {}→{}（候选 {}，新版本登记为受控）",
                                        i.interface_id, i.from_version, i.to_version, i.candidate_id
                                    )
                                })
                                .unwrap_or_else(|| "未给出原因".to_string());
                            stale.push(entry(
                                record.generation.to_string(),
                                format!("用例 {case_id} 已失效：{why}"),
                            ));
                        }
                        Some(_) if version_stale => stale.push(entry(
                            current.unwrap_or_else(|| "缺失".to_string()),
                            String::new(),
                        )),
                        Some(_) => {}
                    }
                }
                BindingTarget::Prototype { prototype_id, version } => {
                    if version_stale {
                        stale.push(entry(
                            current.unwrap_or_else(|| "缺失".to_string()),
                            String::new(),
                        ));
                    } else if let Some(prototype) = self.prototypes.get(&Self::prototype_key(prototype_id, version)) {
                        let reasons = self.prototype_stale_interface_reasons(prototype);
                        if !reasons.is_empty() {
                            stale.push(entry(
                                version.clone(),
                                format!("原型 {prototype_id}@{version} {}", reasons.join("；")),
                            ));
                        }
                    }
                }
                _ => {
                    if version_stale {
                        stale.push(entry(
                            current.unwrap_or_else(|| "缺失".to_string()),
                            String::new(),
                        ));
                    }
                }
            }
        }
        stale.sort_by(|a, b| a.binding_id.cmp(&b.binding_id));
        stale
    }

    // —— 构建 / 用例依赖 ——

    pub fn dependent(&self, kind: DependentKind, dependency_id: &str) -> Option<&DependentRecord> {
        match kind {
            DependentKind::Build => self.builds.get(dependency_id),
            DependentKind::Case => self.cases.get(dependency_id),
        }
    }

    fn dependent_map_mut(&mut self, kind: DependentKind) -> &mut BTreeMap<String, DependentRecord> {
        match kind {
            DependentKind::Build => &mut self.builds,
            DependentKind::Case => &mut self.cases,
        }
    }

    fn check_current_interface(
        &self,
        organization: &str,
        space_id: &str,
        reference: &InterfaceRef,
        subject: &str,
    ) -> Result<(), String> {
        check_id("依赖接口所属候选", &reference.candidate_id)?;
        check_id("依赖接口 ID", &reference.interface_id)?;
        check_version("依赖接口", &reference.version)?;
        let key = Self::interface_key(&reference.candidate_id, &reference.interface_id, &reference.version);
        let Some(record) = self.interfaces.get(&key) else {
            let owners = self.interface_owners(organization, space_id, &reference.interface_id, &reference.version);
            if !owners.is_empty() {
                return Err(format!(
                    "{subject} 引用的接口 {}@{} 归属于候选 {}，与引用所标注的候选 {} 不一致（候选限定接口引用须与所属候选一致）",
                    reference.interface_id,
                    reference.version,
                    owners.join("、"),
                    reference.candidate_id
                ));
            }
            return Err(format!(
                "{subject} 依赖的接口 {}@{}（候选 {}）在组织 {organization} 空间 {space_id} 内不存在或未受控（草稿不参与）",
                reference.interface_id, reference.version, reference.candidate_id
            ));
        };
        if record.organization != organization || record.space_id != space_id {
            return Err(format!(
                "{subject} 依赖的接口 {}@{}（候选 {}）不在组织 {organization} 空间 {space_id} 内",
                reference.interface_id, reference.version, reference.candidate_id
            ));
        }
        if !record.status.controlled() {
            return Err(format!(
                "{subject} 依赖的接口 {}@{}（候选 {}）未受控（草稿不参与）",
                reference.interface_id, reference.version, reference.candidate_id
            ));
        }
        let current = self.current_interface(&reference.candidate_id, &reference.interface_id);
        let current_version = current.map(|r| r.version.as_str());
        if current_version == Some(reference.version.as_str()) {
            Ok(())
        } else {
            Err(format!(
                "{subject} 依赖的接口 {}（候选 {}）版本 {} 已非现行受控版本（候选 {} 现行 {}），不得登记新依赖",
                reference.interface_id,
                reference.candidate_id,
                reference.version,
                reference.candidate_id,
                current_version.unwrap_or("无")
            ))
        }
    }

    pub fn register_dependent(&mut self, record: DependentRecord) -> Result<(), String> {
        record.validate()?;
        let subject = format!("{} {}", record.kind.as_label(), record.dependency_id);
        for reference in &record.interfaces {
            self.check_current_interface(&record.organization, &record.space_id, reference, &subject)?;
        }
        if self.dependent(record.kind, &record.dependency_id).is_some() {
            return Err(format!("{subject} 已登记，拒绝重复登记（换代重塑走重建）"));
        }
        let count = match record.kind {
            DependentKind::Build => self.builds.len(),
            DependentKind::Case => self.cases.len(),
        };
        if count >= MAX_DESIGN_INTERFACES_PER_CANDIDATE {
            return Err(format!(
                "{} 登记数超过 {MAX_DESIGN_INTERFACES_PER_CANDIDATE} 条上限",
                record.kind.as_label()
            ));
        }
        let kind = record.kind;
        let id = record.dependency_id.clone();
        self.dependent_map_mut(kind).insert(id, record);
        Ok(())
    }

    /// 失效后的恢复路径：以现行受控接口版本重建为新一代（旧代与失效原因留存）。
    ///
    /// **构建依赖不得原地重建**：`DependentKind::Build` 一律拒绝——已失效构建的恢复只能经
    /// 08.2 新建隔离构建（`create_build` 强制有效接受确认 + 新运行与新报告 + `pass_build`）。
    /// 原地复活会让按旧接口版本产出的制品与报告冒充现行接口版本的身份，用例侧（`Case`）
    /// 重建照常（用例结果本来就靠 `case_is_current` 逐次判定，无制品身份可冒充）。
    pub fn rebuild_dependent(
        &mut self,
        organization: &str,
        kind: DependentKind,
        dependency_id: &str,
        interfaces: &[InterfaceRef],
        by: &str,
        at_ms: u64,
    ) -> Result<DependentRecord, String> {
        check_text("重建人", by, MAX_DESIGN_FIELD_BYTES)?;
        let subject = format!("{} {dependency_id}", kind.as_label());
        if kind == DependentKind::Build {
            return Err(format!(
                "{subject} 的 08.1 依赖不得原地重建——构建依赖只能随 08.2 新建隔离构建登记（create_build 强制有效接受确认、新运行与新报告、pass_build）；已失效构建 {dependency_id} 须新建隔离构建，新构建登记前旧构建保持失效"
            ));
        }
        let space_id = {
            let record = self
                .dependent(kind, dependency_id)
                .ok_or_else(|| format!("{subject} 不存在"))?;
            if record.organization != organization {
                return Err(format!(
                    "{subject} 不属于组织 {organization}（实际 {}）",
                    record.organization
                ));
            }
            if record.status != DependencyStatus::Invalidated {
                return Err(format!("{subject} 状态为有效，未失效无需重建（失效后才可重建）"));
            }
            record.space_id.clone()
        };
        check_interface_ref_list(interfaces, &subject)?;
        for reference in interfaces {
            self.check_current_interface(organization, &space_id, reference, &subject)?;
        }
        let record = self
            .dependent_map_mut(kind)
            .get_mut(dependency_id)
            .expect("依赖已存在");
        let previous = DependentGeneration {
            generation: record.generation,
            interfaces: std::mem::take(&mut record.interfaces),
            by: record.registered_by.clone(),
            at_ms: record.at_ms,
            invalidations: std::mem::take(&mut record.invalidations),
        };
        record.history.push(previous);
        record.generation += 1;
        record.interfaces = interfaces.to_vec();
        record.status = DependencyStatus::Valid;
        record.registered_by = by.to_string();
        record.at_ms = at_ms;
        Ok(record.clone())
    }

    /// 后续闸门准入：失效对象不得通过（须重建为最新代）。
    pub fn admit_dependent(&self, kind: DependentKind, dependency_id: &str) -> Result<&DependentRecord, String> {
        let record = self
            .dependent(kind, dependency_id)
            .ok_or_else(|| format!("{} {dependency_id} 不存在", kind.as_label()))?;
        if record.status != DependencyStatus::Valid {
            return Err(format!(
                "{} {dependency_id} 已失效，不能通过后续闸门（须重建为现行接口版本的新一代）",
                kind.as_label()
            ));
        }
        Ok(record)
    }

    // —— 评审 ——

    /// 候选设计是否已声明外部建模器实证要求：登记期声明（候选或该候选任一接口）为
    /// sticky 属性，评审/冻结调用方不得取消。
    pub fn requires_external_receipt(&self, candidate_id: &str) -> bool {
        self.candidates
            .get(candidate_id)
            .is_some_and(|c| c.requires_external_receipt)
            || self
                .interfaces
                .values()
                .any(|r| r.candidate_id == candidate_id && r.requires_external_receipt)
    }

    /// 外部建模器回执是否有效：None = 有未过期的匹配独立回执；Some(说明) = 无效原因。
    ///
    /// 显式 open item（专项规格）：回执的签署身份（建模器签名/信任根验签）尚未验证——
    /// 本册只校验本地可验证义务：工具身份须已在 09.2 `ProvenanceStore` 登记（先登记后
    /// 引用）；回执登记人不得为候选作者或消费该回执的评审人/冻结人；回执未过期且导出
    /// 物摘要匹配。真实建模器签名接入 09.2 签名策略/验签记录后须替换本闸门并加强此
    /// 义务，不得把本地回执登记当作"已附有效回执"。
    fn receipt_problem(
        &self,
        provenance: &ProvenanceStore,
        organization: &str,
        candidate_id: &str,
        candidate_author: &str,
        actor: &str,
        export_digest: &str,
        now: u64,
    ) -> Option<String> {
        let matching: Vec<&ModelerReceipt> = self
            .receipts
            .values()
            .filter(|r| {
                r.organization == organization && r.candidate_id == candidate_id && r.export_digest == export_digest
            })
            .collect();
        if matching.is_empty() {
            let mut others: Vec<&str> = self
                .receipts
                .values()
                .filter(|r| r.organization == organization && r.candidate_id == candidate_id)
                .map(|r| r.export_digest.as_str())
                .collect();
            others.sort();
            others.dedup();
            let hint = if others.is_empty() {
                "该候选无任何建模器回执".to_string()
            } else {
                format!("该候选已有回执的导出物摘要为 {}", others.join("、"))
            };
            return Some(format!(
                "缺少导出物摘要 {export_digest} 的外部建模器回执（{hint}）；第三方未连接时保持未验，不得以本地声明替代回执"
            ));
        }
        let mut unregistered: Vec<String> = Vec::new();
        let mut self_signed: Vec<String> = Vec::new();
        let mut independent_expiry: Vec<u64> = Vec::new();
        for record in &matching {
            let tool_key = record.tool.key();
            if !provenance.tools.contains_key(&tool_key) {
                unregistered.push(tool_key);
                continue;
            }
            if record.registered_by == candidate_author || record.registered_by == actor {
                self_signed.push(record.registered_by.clone());
                continue;
            }
            if record.valid_until_ms > now {
                return None;
            }
            independent_expiry.push(record.valid_until_ms);
        }
        if !independent_expiry.is_empty() {
            let latest = independent_expiry.into_iter().max().unwrap_or(0);
            return Some(format!(
                "导出物摘要 {export_digest} 的外部建模器回执已过期（有效期截止 {latest}，当前 {now}），保持未验"
            ));
        }
        if !self_signed.is_empty() {
            self_signed.sort();
            self_signed.dedup();
            return Some(format!(
                "导出物摘要 {export_digest} 的外部建模器回执由候选作者或本闸门执行人自签（{}），不满足独立性，保持未验",
                self_signed.join("、")
            ));
        }
        if !unregistered.is_empty() {
            unregistered.sort();
            unregistered.dedup();
            return Some(format!(
                "导出物摘要 {export_digest} 的外部建模器回执工具身份未在 09.2 工具登记中登记（{}），不满足先登记后引用，保持未验",
                unregistered.join("、")
            ));
        }
        None
    }

    pub fn register_receipt(&mut self, provenance: &ProvenanceStore, record: ModelerReceipt) -> Result<(), String> {
        record.validate()?;
        let tool_key = record.tool.key();
        if !provenance.tools.contains_key(&tool_key) {
            return Err(format!(
                "回执 {} 的工具身份 {} 未在 09.2 工具登记中登记（工具身份是数据，须先登记后引用）",
                record.receipt_id, tool_key
            ));
        }
        let candidate = self
            .candidates
            .get(&record.candidate_id)
            .ok_or_else(|| format!("回执 {} 所属候选不存在: {}", record.receipt_id, record.candidate_id))?;
        if candidate.organization != record.organization || candidate.space_id != record.space_id {
            return Err(format!(
                "回执 {} 的候选 {} 不在组织 {} 空间 {} 内",
                record.receipt_id, record.candidate_id, record.organization, record.space_id
            ));
        }
        if record.registered_by == candidate.author {
            return Err(format!(
                "回执 {} 的登记人 {} 不得为候选 {} 作者（回执须独立于设计作者，不得自签）",
                record.receipt_id, record.registered_by, record.candidate_id
            ));
        }
        if self.receipts.contains_key(&record.receipt_id) {
            return Err(format!("回执 ID 已存在，拒绝重复登记: {}", record.receipt_id));
        }
        if record.valid_until_ms <= record.at_ms {
            return Err(format!(
                "{AUDIT_LABEL_DESIGN_MISSING_REPORT}: 回执 {} 登记时已过期（有效期截止 {} ≤ 回执时刻 {}），保持未验",
                record.receipt_id, record.valid_until_ms, record.at_ms
            ));
        }
        self.receipts.insert(record.receipt_id.clone(), record);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_review(
        &mut self,
        provenance: &ProvenanceStore,
        requirements: &RequirementStore,
        organization: &str,
        candidate_id: &str,
        review_id: &str,
        conclusion: ReviewConclusion,
        comment: &str,
        export_digest: Option<String>,
        reviewer: &str,
        at_ms: u64,
    ) -> Result<DesignReview, String> {
        check_id("评审 ID", review_id)?;
        check_text("评审评语", comment, MAX_DESIGN_BASIS_BYTES)?;
        check_text("评审人", reviewer, MAX_DESIGN_FIELD_BYTES)?;
        let (space_id, candidate_version, candidate_status, candidate_author) = {
            let candidate = self
                .candidates
                .get(candidate_id)
                .ok_or_else(|| format!("候选不存在: {candidate_id}"))?;
            if candidate.organization != organization {
                return Err(format!(
                    "候选 {candidate_id} 不属于组织 {organization}（实际 {}）",
                    candidate.organization
                ));
            }
            (
                candidate.space_id.clone(),
                candidate.version,
                candidate.status,
                candidate.author.clone(),
            )
        };
        if candidate_status == CandidateStatus::Rejected {
            return Err(format!("候选 {candidate_id} 已否决，不再接受评审"));
        }
        if self.reviews.contains_key(review_id) {
            return Err(format!("评审 ID 已存在，拒绝重复登记: {review_id}"));
        }
        if reviewer == candidate_author {
            return Err(format!(
                "评审人 {reviewer} 不得为候选 {candidate_id} 当前版本作者（作者基准取最后一次登记/修订的调用方，自审无效）"
            ));
        }
        let declared = self.requires_external_receipt(candidate_id);
        if !declared {
            if let Some(digest) = export_digest.as_deref() {
                return Err(format!(
                    "候选 {candidate_id} 未在候选/接口登记时声明外部建模器实证要求，评审 {review_id} 不得附带导出物摘要 {digest}（不得以调用方声明替代登记期声明）"
                ));
            }
        }
        let mut stored_digest = None;
        if conclusion == ReviewConclusion::Approved {
            let contradictions = self.contradictions(candidate_id);
            if !contradictions.is_empty() {
                return Err(format!(
                    "{AUDIT_LABEL_DESIGN_CONFLICT}: 评审 {review_id} 通过被拒——候选 {candidate_id} 存在 {} 对接口矛盾未解决: {}",
                    contradictions.len(),
                    contradictions
                        .iter()
                        .map(|c| format!("[{}] {}", c.rule.as_label(), c.detail))
                        .collect::<Vec<_>>()
                        .join("；")
                ));
            }
            let stale = self.stale_bindings(requirements, candidate_id);
            if !stale.is_empty() {
                return Err(format!(
                    "评审 {review_id} 通过被拒——候选 {candidate_id} 的绑定版本落后于现行版本: {}（评审按绑定版本判定，须先改绑/重建到现行版本）",
                    stale
                        .iter()
                        .map(|s| {
                            let why = if s.reason.is_empty() {
                                String::new()
                            } else {
                                format!("：{}", s.reason)
                            };
                            format!("{} 绑定 {}（现行 {}）{}", s.target, s.bound_version, s.current_version, why)
                        })
                        .collect::<Vec<_>>()
                        .join("；")
                ));
            }
            if declared {
                let Some(digest) = export_digest.as_deref() else {
                    return Err(format!(
                        "{AUDIT_LABEL_DESIGN_MISSING_REPORT}: 评审 {review_id} 通过被拒——候选 {candidate_id} 已声明需外部建模器实证（登记期声明）但未给出导出物摘要；不得以本地声明替代回执"
                    ));
                };
                if digest.trim().is_empty() {
                    return Err(format!(
                        "{AUDIT_LABEL_DESIGN_MISSING_REPORT}: 评审 {review_id} 的导出物摘要为空；不得以本地声明替代回执"
                    ));
                }
                if let Some(problem) = self.receipt_problem(
                    provenance,
                    organization,
                    candidate_id,
                    &candidate_author,
                    reviewer,
                    digest,
                    at_ms,
                ) {
                    return Err(format!("{AUDIT_LABEL_DESIGN_MISSING_REPORT}: 评审 {review_id} {problem}"));
                }
                stored_digest = Some(digest.to_string());
            }
        }
        let interfaces = self.bound_interface_refs(candidate_id);
        let review = DesignReview {
            review_id: review_id.to_string(),
            organization: organization.to_string(),
            space_id,
            candidate_id: candidate_id.to_string(),
            candidate_version,
            design_digest: design_digest(candidate_id, candidate_version, &interfaces),
            interfaces,
            conclusion,
            comment: comment.to_string(),
            requires_external_receipt: declared,
            export_digest: stored_digest,
            reviewer: reviewer.to_string(),
            at_ms,
            status: ReviewStatus::Valid,
            invalidations: Vec::new(),
        };
        self.reviews.insert(review_id.to_string(), review.clone());
        let candidate = self.candidates.get_mut(candidate_id).expect("候选已存在");
        if candidate.status == CandidateStatus::Draft {
            candidate.status = CandidateStatus::InReview;
        }
        Ok(review)
    }

    /// 后续闸门准入：失效的评审不得通过。
    pub fn admit_review(&self, review_id: &str) -> Result<&DesignReview, String> {
        let review = self
            .reviews
            .get(review_id)
            .ok_or_else(|| format!("评审不存在: {review_id}"))?;
        if review.status != ReviewStatus::Valid {
            return Err(format!(
                "评审 {review_id} 已失效，不能通过后续闸门（须重新评审）"
            ));
        }
        Ok(review)
    }

    // —— 冻结 ——

    /// 冻结接口：须有对当前设计版本与当前接口集合的有效通过评审、至少一个可测试
    /// 且关联接口均为现行受控版本的原型绑定，且无未解决接口矛盾、无落后绑定；
    /// 设计已在登记期声明需外部实证时须有独立有效回执（调用方不得临时声明或取消）。
    pub fn freeze_interfaces(
        &mut self,
        provenance: &ProvenanceStore,
        requirements: &RequirementStore,
        organization: &str,
        candidate_id: &str,
        export_digest: Option<String>,
        by: &str,
        at_ms: u64,
    ) -> Result<InterfaceFreeze, String> {
        check_text("冻结人", by, MAX_DESIGN_FIELD_BYTES)?;
        let (space_id, candidate_version, candidate_status, candidate_author) = {
            let candidate = self
                .candidates
                .get(candidate_id)
                .ok_or_else(|| format!("候选不存在: {candidate_id}"))?;
            if candidate.organization != organization {
                return Err(format!(
                    "候选 {candidate_id} 不属于组织 {organization}（实际 {}）",
                    candidate.organization
                ));
            }
            (
                candidate.space_id.clone(),
                candidate.version,
                candidate.status,
                candidate.author.clone(),
            )
        };
        if candidate_status == CandidateStatus::Rejected {
            return Err(format!("候选 {candidate_id} 已否决，不得冻结接口"));
        }
        if by == candidate_author {
            return Err(format!(
                "冻结人 {by} 不得为候选 {candidate_id} 当前版本作者（作者基准取最后一次登记/修订的调用方，自冻无效）"
            ));
        }
        if let Some(active) = self
            .freezes
            .get(candidate_id)
            .filter(|f| f.status == FreezeStatus::Active)
        {
            return Err(format!(
                "候选 {candidate_id} 的接口已冻结（{} 冻结，评审 {}），拒绝重复冻结",
                active.frozen_by, active.review_id
            ));
        }
        let bound = self.bound_interface_refs(candidate_id);
        if bound.is_empty() {
            return Err(format!("候选 {candidate_id} 没有绑定任何接口，无可冻结的接口"));
        }
        let declared = self.requires_external_receipt(candidate_id);
        if !declared {
            if let Some(digest) = export_digest.as_deref() {
                return Err(format!(
                    "候选 {candidate_id} 未在候选/接口登记时声明外部建模器实证要求，冻结不得附带导出物摘要 {digest}（不得以调用方声明替代登记期声明）"
                ));
            }
        }
        let contradictions = self.contradictions(candidate_id);
        if !contradictions.is_empty() {
            return Err(format!(
                "{AUDIT_LABEL_DESIGN_CONFLICT}: 候选 {candidate_id} 冻结被拒——存在 {} 对接口矛盾未解决: {}",
                contradictions.len(),
                contradictions
                    .iter()
                    .map(|c| format!("[{}] {}", c.rule.as_label(), c.detail))
                    .collect::<Vec<_>>()
                    .join("；")
            ));
        }
        // 有效评审报告：绑定当前设计版本与当前接口版本集合
        let valid_review = self
            .reviews
            .values()
            .filter(|r| {
                r.candidate_id == candidate_id
                    && r.status == ReviewStatus::Valid
                    && r.conclusion == ReviewConclusion::Approved
                    && r.candidate_version == candidate_version
                    && r.interfaces == bound
            })
            .max_by(|a, b| (a.at_ms, a.review_id.as_str()).cmp(&(b.at_ms, b.review_id.as_str())))
            .cloned();
        let Some(review) = valid_review else {
            let mut stale_reviews: Vec<String> = self
                .reviews
                .values()
                .filter(|r| {
                    r.candidate_id == candidate_id
                        && r.conclusion == ReviewConclusion::Approved
                        && (r.status != ReviewStatus::Valid
                            || r.candidate_version != candidate_version
                            || r.interfaces != bound)
                })
                .map(|r| {
                    let why = if r.status != ReviewStatus::Valid {
                        "已失效"
                    } else {
                        "所绑设计版本或接口集合已变"
                    };
                    format!("{}（{why}）", r.review_id)
                })
                .collect();
            stale_reviews.sort();
            let hint = if stale_reviews.is_empty() {
                "无任何通过的评审".to_string()
            } else {
                format!("已登记但不适用: {}", stale_reviews.join("、"))
            };
            return Err(format!(
                "{AUDIT_LABEL_DESIGN_MISSING_REPORT}: 候选 {candidate_id} 缺少对当前设计版本 {candidate_version} 与当前接口集合的有效评审报告（{hint}），不得冻结/晋升"
            ));
        };
        let stale = self.stale_bindings(requirements, candidate_id);
        if !stale.is_empty() {
            return Err(format!(
                "候选 {candidate_id} 冻结被拒——绑定版本落后于现行版本: {}（冻结按绑定版本判定，须先改绑/重建到现行版本）",
                stale
                    .iter()
                    .map(|s| {
                        let why = if s.reason.is_empty() {
                            String::new()
                        } else {
                            format!("：{}", s.reason)
                        };
                        format!("{} 绑定 {}（现行 {}）{}", s.target, s.bound_version, s.current_version, why)
                    })
                    .collect::<Vec<_>>()
                    .join("；")
            ));
        }
        let mut prototypes: Vec<PrototypeRef> = self
            .bindings
            .values()
            .filter(|b| b.candidate_id == candidate_id && b.withdrawn.is_none())
            .filter_map(|b| match &b.target {
                BindingTarget::Prototype { prototype_id, version } => Some(PrototypeRef {
                    prototype_id: prototype_id.clone(),
                    version: version.clone(),
                }),
                _ => None,
            })
            .collect();
        prototypes.sort();
        let testable: Vec<PrototypeRef> = prototypes
            .iter()
            .filter(|p| {
                self.prototypes
                    .get(&Self::prototype_key(&p.prototype_id, &p.version))
                    .is_some_and(|record| {
                        record.testable && self.prototype_stale_interface_reasons(record).is_empty()
                    })
            })
            .cloned()
            .collect();
        if testable.is_empty() {
            return Err(format!(
                "候选 {candidate_id} 冻结被拒——缺少可测试原型绑定（原型记录 testable 须为真且已绑定到候选，且关联接口须为所属候选现行受控版本）；6.06 要求冻结接口并产生可测试原型"
            ));
        }
        let mut stored_digest = None;
        if declared {
            let Some(digest) = export_digest.as_deref() else {
                return Err(format!(
                    "{AUDIT_LABEL_DESIGN_MISSING_REPORT}: 候选 {candidate_id} 的冻结已声明需外部建模器实证（登记期声明）但未给出导出物摘要；不得以本地声明替代回执"
                ));
            };
            if digest.trim().is_empty() {
                return Err(format!(
                    "{AUDIT_LABEL_DESIGN_MISSING_REPORT}: 候选 {candidate_id} 的冻结导出物摘要为空；不得以本地声明替代回执"
                ));
            }
            if let Some(problem) = self.receipt_problem(
                provenance,
                organization,
                candidate_id,
                &candidate_author,
                by,
                digest,
                at_ms,
            ) {
                return Err(format!("{AUDIT_LABEL_DESIGN_MISSING_REPORT}: 候选 {candidate_id} 的冻结{problem}"));
            }
            stored_digest = Some(digest.to_string());
        }
        let freeze = InterfaceFreeze {
            organization: organization.to_string(),
            space_id,
            candidate_id: candidate_id.to_string(),
            candidate_version,
            design_digest: design_digest(candidate_id, candidate_version, &bound),
            interfaces: bound,
            prototypes: testable,
            review_id: review.review_id,
            requires_external_receipt: declared,
            export_digest: stored_digest,
            frozen_by: by.to_string(),
            at_ms,
            status: FreezeStatus::Active,
            invalidation: None,
        };
        self.freezes.insert(candidate_id.to_string(), freeze.clone());
        self.freeze_history.push(freeze.clone());
        Ok(freeze)
    }

    /// 该候选是否经历过失效并已恢复（存在失效的评审，或有已重建代的已绑定用例）。
    /// 用于归档标签：恢复路径落 `rebuilt`，正常通过落 `covered`。
    pub fn recovered(&self, candidate_id: &str) -> bool {
        if self
            .reviews
            .values()
            .any(|r| r.candidate_id == candidate_id && r.status == ReviewStatus::Invalidated)
        {
            return true;
        }
        self.bindings
            .values()
            .filter(|b| b.candidate_id == candidate_id && b.withdrawn.is_none())
            .filter_map(|b| match &b.target {
                BindingTarget::Case { case_id } => self.cases.get(case_id),
                _ => None,
            })
            .any(|record| !record.history.is_empty())
    }

    // —— 失效查询 ——

    pub fn invalidated_objects(&self, organization: &str, candidate_id: Option<&str>) -> Vec<InvalidatedObject> {
        let candidate_space = candidate_id
            .and_then(|id| self.candidates.get(id))
            .filter(|c| c.organization == organization)
            .map(|c| c.space_id.clone());
        let mut out = Vec::new();
        for review in self.reviews.values() {
            if review.organization == organization
                && review.status == ReviewStatus::Invalidated
                && candidate_id.map_or(true, |c| review.candidate_id == c)
            {
                if let Some(last) = review.invalidations.last() {
                    out.push(InvalidatedObject {
                        kind: "review".into(),
                        id: review.review_id.clone(),
                        organization: review.organization.clone(),
                        space_id: review.space_id.clone(),
                        reason: last.reason.clone(),
                        at_ms: last.at_ms,
                        count: review.invalidations.len(),
                    });
                }
            }
        }
        for freeze in self.freezes.values() {
            if freeze.organization == organization
                && freeze.status == FreezeStatus::Invalidated
                && candidate_id.map_or(true, |c| freeze.candidate_id == c)
            {
                if let Some(last) = &freeze.invalidation {
                    out.push(InvalidatedObject {
                        kind: "freeze".into(),
                        id: freeze.candidate_id.clone(),
                        organization: freeze.organization.clone(),
                        space_id: freeze.space_id.clone(),
                        reason: last.reason.clone(),
                        at_ms: last.at_ms,
                        count: 1,
                    });
                }
            }
        }
        for (kind, map) in [("build", &self.builds), ("case", &self.cases)] {
            for record in map.values() {
                if record.organization != organization || record.status != DependencyStatus::Invalidated {
                    continue;
                }
                let related = match candidate_id {
                    None => true,
                    Some(id) => {
                        candidate_space.as_deref() == Some(record.space_id.as_str())
                            && record.invalidations.iter().any(|inv| inv.candidate_id == id)
                    }
                };
                if !related {
                    continue;
                }
                if let Some(last) = record.invalidations.last() {
                    out.push(InvalidatedObject {
                        kind: kind.into(),
                        id: record.dependency_id.clone(),
                        organization: record.organization.clone(),
                        space_id: record.space_id.clone(),
                        reason: format!(
                            "接口 {} 版本 {}→{}（新版本登记为受控）",
                            last.interface_id, last.from_version, last.to_version
                        ),
                        at_ms: last.at_ms,
                        count: record.invalidations.len(),
                    });
                }
            }
        }
        out.sort_by(|a, b| (a.kind.as_str(), a.id.as_str()).cmp(&(b.kind.as_str(), b.id.as_str())));
        out
    }

    // —— 追溯 ——

    fn binding_candidates(
        &self,
        organization: &str,
        predicate: impl Fn(&BindingTarget) -> bool,
    ) -> Vec<String> {
        let mut owners: Vec<String> = self
            .bindings
            .values()
            .filter(|b| b.organization == organization && b.withdrawn.is_none() && predicate(&b.target))
            .map(|b| b.candidate_id.clone())
            .collect();
        owners.sort();
        owners.dedup();
        owners
    }

    /// 正向追溯：需求条目 → 候选 → 视图元素 → 接口 → 原型 → 用例；缺口逐项列出。
    pub fn trace_from_requirement(
        &self,
        requirements: &RequirementStore,
        organization: &str,
        item_id: &str,
    ) -> TraceReport {
        let mut hops = Vec::new();
        let mut gaps = Vec::new();
        let Some((req_space, _, rev)) = requirement_ref(requirements, organization, None, item_id) else {
            gaps.push(TraceGap {
                stage: "requirement".into(),
                subject: item_id.into(),
                organization: organization.into(),
                space_id: String::new(),
                detail: format!("需求条目 {item_id} 在组织 {organization} 内不存在（尚未导入需求集）"),
            });
            return TraceReport {
                root: item_id.to_string(),
                direction: "forward".into(),
                hops,
                gaps,
            };
        };
        hops.push(TraceHop {
            stage: "requirement".into(),
            id: item_id.into(),
            version: rev.to_string(),
            via: String::new(),
            organization: organization.into(),
            space_id: req_space.clone(),
        });
        let mut candidates: Vec<&DesignCandidate> = self
            .candidates
            .values()
            .filter(|c| c.organization == organization && c.requirement_items.iter().any(|r| r == item_id))
            .collect();
        candidates.sort_by(|a, b| a.candidate_id.cmp(&b.candidate_id));
        if candidates.is_empty() {
            gaps.push(TraceGap {
                stage: "candidate".into(),
                subject: item_id.into(),
                organization: organization.into(),
                space_id: req_space,
                detail: format!("需求条目 {item_id} 尚未登记任何设计候选"),
            });
        }
        for candidate in candidates {
            let space = candidate.space_id.clone();
            hops.push(TraceHop {
                stage: "candidate".into(),
                id: candidate.candidate_id.clone(),
                version: candidate.version.to_string(),
                via: item_id.into(),
                organization: organization.into(),
                space_id: space.clone(),
            });
            let mut active: Vec<&DesignBinding> = self
                .bindings
                .values()
                .filter(|b| b.candidate_id == candidate.candidate_id && b.withdrawn.is_none())
                .collect();
            active.sort_by(|a, b| a.target.key().cmp(&b.target.key()));

            // 视图元素
            let element_bindings: Vec<&&DesignBinding> = active
                .iter()
                .filter(|b| matches!(&b.target, BindingTarget::Element { .. }))
                .collect();
            if element_bindings.is_empty() {
                gaps.push(TraceGap {
                    stage: "element".into(),
                    subject: candidate.candidate_id.clone(),
                    organization: organization.into(),
                    space_id: space.clone(),
                    detail: format!("候选 {} 未绑定任何视图元素", candidate.candidate_id),
                });
            }
            for binding in element_bindings {
                if let BindingTarget::Element { element_id } = &binding.target {
                    let current = self.elements.get(element_id).map(|e| e.version.to_string());
                    hops.push(TraceHop {
                        stage: "element".into(),
                        id: element_id.clone(),
                        version: binding.bound_version.clone(),
                        via: candidate.candidate_id.clone(),
                        organization: organization.into(),
                        space_id: space.clone(),
                    });
                    if current.as_deref() != Some(binding.bound_version.as_str()) {
                        gaps.push(TraceGap {
                            stage: "element".into(),
                            subject: element_id.clone(),
                            organization: organization.into(),
                            space_id: space.clone(),
                            detail: format!(
                                "元素 {element_id} 绑定版本 {} 落后于现行版本 {}",
                                binding.bound_version,
                                current.as_deref().unwrap_or("缺失")
                            ),
                        });
                    }
                    if let Some(element) = self.elements.get(element_id) {
                        let pending: Vec<&ElementReviewMark> = element
                            .review_marks
                            .iter()
                            .filter(|m| m.cleared.is_none())
                            .collect();
                        if !pending.is_empty() {
                            gaps.push(TraceGap {
                                stage: "element".into(),
                                subject: element_id.clone(),
                                organization: organization.into(),
                                space_id: space.clone(),
                                detail: format!(
                                    "元素 {element_id} 有 {} 条联动需复核未清除（因 {} 版本 {}→{}）",
                                    pending.len(),
                                    pending[0].because_element_id,
                                    pending[0].from_version,
                                    pending[0].to_version
                                ),
                            });
                        }
                    }
                }
            }
            // 接口
            let interface_bindings: Vec<&&DesignBinding> = active
                .iter()
                .filter(|b| matches!(&b.target, BindingTarget::Interface { .. }))
                .collect();
            if interface_bindings.is_empty() {
                gaps.push(TraceGap {
                    stage: "interface".into(),
                    subject: candidate.candidate_id.clone(),
                    organization: organization.into(),
                    space_id: space.clone(),
                    detail: format!("候选 {} 未绑定任何接口", candidate.candidate_id),
                });
            }
            for binding in interface_bindings {
                if let BindingTarget::Interface { candidate_id: target_candidate, interface_id, version } = &binding.target {
                    hops.push(TraceHop {
                        stage: "interface".into(),
                        id: interface_id.clone(),
                        version: version.clone(),
                        via: candidate.candidate_id.clone(),
                        organization: organization.into(),
                        space_id: space.clone(),
                    });
                    let current = self
                        .current_interface(target_candidate, interface_id)
                        .map(|r| r.version.as_str());
                    if current != Some(version.as_str()) {
                        gaps.push(TraceGap {
                            stage: "interface".into(),
                            subject: interface_id.clone(),
                            organization: organization.into(),
                            space_id: space.clone(),
                            detail: format!(
                                "接口 {interface_id}（候选 {target_candidate}）绑定版本 {version} 落后于现行受控版本 {}（绑定版本已失效）",
                                current.unwrap_or("无")
                            ),
                        });
                    }
                }
            }
            // 原型
            let prototype_bindings: Vec<&&DesignBinding> = active
                .iter()
                .filter(|b| matches!(&b.target, BindingTarget::Prototype { .. }))
                .collect();
            if prototype_bindings.is_empty() {
                gaps.push(TraceGap {
                    stage: "prototype".into(),
                    subject: candidate.candidate_id.clone(),
                    organization: organization.into(),
                    space_id: space.clone(),
                    detail: format!("候选 {} 未绑定任何 UI 原型", candidate.candidate_id),
                });
            }
            for binding in prototype_bindings {
                if let BindingTarget::Prototype { prototype_id, version } = &binding.target {
                    hops.push(TraceHop {
                        stage: "prototype".into(),
                        id: prototype_id.clone(),
                        version: version.clone(),
                        via: candidate.candidate_id.clone(),
                        organization: organization.into(),
                        space_id: space.clone(),
                    });
                    let key = Self::prototype_key(prototype_id, version);
                    match self.prototypes.get(&key) {
                        None => gaps.push(TraceGap {
                            stage: "prototype".into(),
                            subject: prototype_id.clone(),
                            organization: organization.into(),
                            space_id: space.clone(),
                            detail: format!("原型 {key} 不存在"),
                        }),
                        Some(prototype) => {
                            if !prototype.testable {
                                gaps.push(TraceGap {
                                    stage: "prototype".into(),
                                    subject: prototype_id.clone(),
                                    organization: organization.into(),
                                    space_id: space.clone(),
                                    detail: format!("原型 {key} 不可测试（testable 为假）"),
                                });
                            }
                            let current = self.current_prototype_version(organization, &space, prototype_id);
                            if current.as_deref() != Some(version.as_str()) {
                                gaps.push(TraceGap {
                                    stage: "prototype".into(),
                                    subject: prototype_id.clone(),
                                    organization: organization.into(),
                                    space_id: space.clone(),
                                    detail: format!(
                                        "原型 {prototype_id} 绑定版本 {version} 落后于现行版本 {}",
                                        current.as_deref().unwrap_or("缺失")
                                    ),
                                });
                            }
                            for reference in &prototype.interfaces {
                                let cur = self
                                    .current_interface(&reference.candidate_id, &reference.interface_id)
                                    .map(|r| r.version.as_str());
                                if cur != Some(reference.version.as_str()) {
                                    gaps.push(TraceGap {
                                        stage: "prototype".into(),
                                        subject: prototype_id.clone(),
                                        organization: organization.into(),
                                        space_id: space.clone(),
                                        detail: format!(
                                            "原型 {prototype_id}@{version} 关联的接口 {}（候选 {}）版本 {} 已失效（现行受控版本 {}）",
                                            reference.interface_id,
                                            reference.candidate_id,
                                            reference.version,
                                            cur.unwrap_or("无")
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
            }
            // 用例
            let case_bindings: Vec<&&DesignBinding> = active
                .iter()
                .filter(|b| matches!(&b.target, BindingTarget::Case { .. }))
                .collect();
            if case_bindings.is_empty() {
                gaps.push(TraceGap {
                    stage: "case".into(),
                    subject: candidate.candidate_id.clone(),
                    organization: organization.into(),
                    space_id: space.clone(),
                    detail: format!("候选 {} 未绑定任何用例", candidate.candidate_id),
                });
            }
            for binding in case_bindings {
                if let BindingTarget::Case { case_id } = &binding.target {
                    hops.push(TraceHop {
                        stage: "case".into(),
                        id: case_id.clone(),
                        version: binding.bound_version.clone(),
                        via: candidate.candidate_id.clone(),
                        organization: organization.into(),
                        space_id: space.clone(),
                    });
                    match self.cases.get(case_id) {
                        None => gaps.push(TraceGap {
                            stage: "case".into(),
                            subject: case_id.clone(),
                            organization: organization.into(),
                            space_id: space.clone(),
                            detail: format!("用例 {case_id} 不存在"),
                        }),
                        Some(record) => {
                            if record.status != DependencyStatus::Valid {
                                let why = record
                                    .invalidations
                                    .last()
                                    .map(|i| {
                                        format!(
                                            "接口 {} 版本 {}→{}（新版本登记为受控）",
                                            i.interface_id, i.from_version, i.to_version
                                        )
                                    })
                                    .unwrap_or_else(|| "未给出原因".to_string());
                                gaps.push(TraceGap {
                                    stage: "case".into(),
                                    subject: case_id.clone(),
                                    organization: organization.into(),
                                    space_id: space.clone(),
                                    detail: format!("用例 {case_id} 已失效：{why}"),
                                });
                            }
                            if record.generation.to_string() != binding.bound_version {
                                gaps.push(TraceGap {
                                    stage: "case".into(),
                                    subject: case_id.clone(),
                                    organization: organization.into(),
                                    space_id: space.clone(),
                                    detail: format!(
                                        "用例 {case_id} 绑定代 {} 落后于现行第 {} 代",
                                        binding.bound_version, record.generation
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
        TraceReport {
            root: item_id.to_string(),
            direction: "forward".into(),
            hops,
            gaps,
        }
    }

    /// 反向追溯：用例/原型/接口/元素/候选 → 候选 → 需求条目；缺口逐项列出。
    pub fn trace_to_requirement(
        &self,
        organization: &str,
        stage: &str,
        object_id: &str,
    ) -> Result<TraceReport, String> {
        let mut hops = Vec::new();
        let mut gaps = Vec::new();
        let (space, owners): (String, Vec<String>) = match stage {
            "candidate" => {
                let candidate = self
                    .candidates
                    .get(object_id)
                    .filter(|c| c.organization == organization)
                    .ok_or_else(|| format!("候选不存在或不属于组织 {organization}: {object_id}"))?;
                hops.push(TraceHop {
                    stage: "candidate".into(),
                    id: candidate.candidate_id.clone(),
                    version: candidate.version.to_string(),
                    via: String::new(),
                    organization: organization.into(),
                    space_id: candidate.space_id.clone(),
                });
                (candidate.space_id.clone(), vec![candidate.candidate_id.clone()])
            }
            "element" => {
                let element = self
                    .elements
                    .get(object_id)
                    .filter(|e| e.organization == organization)
                    .ok_or_else(|| format!("元素不存在或不属于组织 {organization}: {object_id}"))?;
                hops.push(TraceHop {
                    stage: "element".into(),
                    id: element.element_id.clone(),
                    version: element.version.to_string(),
                    via: String::new(),
                    organization: organization.into(),
                    space_id: element.space_id.clone(),
                });
                let owners = self.binding_candidates(organization, |t| {
                    matches!(t, BindingTarget::Element { element_id } if element_id == object_id)
                });
                (element.space_id.clone(), owners)
            }
            "interface" => {
                let (want_candidate, interface_id) = match object_id.split_once('@') {
                    Some((candidate, iface)) => (Some(candidate), iface),
                    None => (None, object_id),
                };
                let records: Vec<&InterfaceRecord> = self
                    .interfaces
                    .values()
                    .filter(|r| {
                        r.organization == organization
                            && r.interface_id == interface_id
                            && r.status.controlled()
                            && want_candidate.map_or(true, |c| r.candidate_id == c)
                    })
                    .collect();
                if records.is_empty() {
                    return Err(format!("接口不存在或尚未受控（无法定位所属候选）: {object_id}"));
                }
                if want_candidate.is_none() {
                    let mut candidates: Vec<&str> = records.iter().map(|r| r.candidate_id.as_str()).collect();
                    candidates.sort();
                    candidates.dedup();
                    if candidates.len() > 1 {
                        return Err(format!(
                            "接口 {interface_id} 被多个候选定义（{}），反向追溯须以 候选@interface 指明所属候选",
                            candidates.join("、")
                        ));
                    }
                }
                let current = records
                    .iter()
                    .max_by(|a, b| {
                        (a.status.control_at_ms(), a.version.as_str())
                            .cmp(&(b.status.control_at_ms(), b.version.as_str()))
                    })
                    .expect("records 非空");
                hops.push(TraceHop {
                    stage: "interface".into(),
                    id: interface_id.to_string(),
                    version: current.version.clone(),
                    via: String::new(),
                    organization: organization.into(),
                    space_id: current.space_id.clone(),
                });
                let mut owners = self.binding_candidates(organization, |t| match t {
                    BindingTarget::Interface { candidate_id, interface_id: bound_iface, .. } => {
                        bound_iface == interface_id
                            && want_candidate.map_or(true, |c| candidate_id == c)
                            && (want_candidate.is_some() || candidate_id == &current.candidate_id)
                    }
                    _ => false,
                });
                if !owners.contains(&current.candidate_id) {
                    owners.push(current.candidate_id.clone());
                    owners.sort();
                }
                (current.space_id.clone(), owners)
            }
            "prototype" => {
                let records: Vec<&UiPrototype> = self
                    .prototypes
                    .values()
                    .filter(|p| p.organization == organization && p.prototype_id == object_id)
                    .collect();
                if records.is_empty() {
                    return Err(format!("原型不存在或不属于组织 {organization}: {object_id}"));
                }
                let current = records
                    .iter()
                    .max_by(|a, b| (a.at_ms, a.version.as_str()).cmp(&(b.at_ms, b.version.as_str())))
                    .expect("records 非空");
                hops.push(TraceHop {
                    stage: "prototype".into(),
                    id: object_id.to_string(),
                    version: current.version.clone(),
                    via: String::new(),
                    organization: organization.into(),
                    space_id: current.space_id.clone(),
                });
                let owners = self.binding_candidates(organization, |t| {
                    matches!(t, BindingTarget::Prototype { prototype_id, .. } if prototype_id == object_id)
                });
                (current.space_id.clone(), owners)
            }
            "case" => {
                let record = self
                    .cases
                    .get(object_id)
                    .filter(|c| c.organization == organization)
                    .ok_or_else(|| format!("用例不存在或不属于组织 {organization}: {object_id}"))?;
                hops.push(TraceHop {
                    stage: "case".into(),
                    id: record.dependency_id.clone(),
                    version: record.generation.to_string(),
                    via: String::new(),
                    organization: organization.into(),
                    space_id: record.space_id.clone(),
                });
                let owners = self.binding_candidates(organization, |t| {
                    matches!(t, BindingTarget::Case { case_id } if case_id == object_id)
                });
                (record.space_id.clone(), owners)
            }
            other => {
                return Err(format!(
                    "不支持的追溯起点阶段: {other}（须为 candidate/element/interface/prototype/case）"
                ));
            }
        };
        if owners.is_empty() {
            gaps.push(TraceGap {
                stage: "candidate".into(),
                subject: object_id.to_string(),
                organization: organization.to_string(),
                space_id: space.clone(),
                detail: format!("{stage} {object_id} 未绑定任何设计候选，无法反向追溯到需求"),
            });
        }
        for candidate_id in &owners {
            let Some(candidate) = self.candidates.get(candidate_id) else {
                gaps.push(TraceGap {
                    stage: "candidate".into(),
                    subject: candidate_id.clone(),
                    organization: organization.to_string(),
                    space_id: space.clone(),
                    detail: format!("绑定的候选 {candidate_id} 不存在"),
                });
                continue;
            };
            hops.push(TraceHop {
                stage: "candidate".into(),
                id: candidate.candidate_id.clone(),
                version: candidate.version.to_string(),
                via: object_id.to_string(),
                organization: organization.into(),
                space_id: candidate.space_id.clone(),
            });
            let mut items: BTreeMap<String, String> = BTreeMap::new();
            for binding in self.bindings.values() {
                if binding.candidate_id == candidate.candidate_id && binding.withdrawn.is_none() {
                    if let BindingTarget::Requirement { item_id } = &binding.target {
                        items.insert(item_id.clone(), binding.bound_version.clone());
                    }
                }
            }
            for item in &candidate.requirement_items {
                items.entry(item.clone()).or_insert_with(String::new);
            }
            if items.is_empty() {
                gaps.push(TraceGap {
                    stage: "requirement".into(),
                    subject: candidate.candidate_id.clone(),
                    organization: organization.to_string(),
                    space_id: candidate.space_id.clone(),
                    detail: format!("候选 {} 未绑定或引用任何需求条目，反向追溯止于候选", candidate.candidate_id),
                });
            }
            for (item_id, version) in items {
                hops.push(TraceHop {
                    stage: "requirement".into(),
                    id: item_id,
                    version,
                    via: candidate.candidate_id.clone(),
                    organization: organization.into(),
                    space_id: candidate.space_id.clone(),
                });
            }
        }
        Ok(TraceReport {
            root: object_id.to_string(),
            direction: "reverse".into(),
            hops,
            gaps,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requirements::{build_requirement_set, RequirementStore};

    const ORG: &str = "alpha";
    const SPACE: &str = "proj-a";

    /// 需求集：set-a 两个版本（条目 set-a-0001/0002，rev 2 多一条 0003），
    /// set-b 在同组织的另一个空间（条目 set-b-0001）。
    fn requirements() -> RequirementStore {
        let mut store = RequirementStore::default();
        for (rev, text) in [
            (1, "网关须离线推理\n网关须断网冷启"),
            (2, "网关须离线推理\n网关须断网冷启\n网关须记录审计"),
        ] {
            store
                .import(
                    build_requirement_set(ORG, SPACE, "set-a", rev, "src-1", "p1#1", text, &[], "alice", 1_000 + rev)
                        .unwrap(),
                )
                .unwrap();
        }
        store
            .import(
                build_requirement_set(ORG, "proj-b", "set-b", 1, "src-2", "p3#1", "他空间条目", &[], "bob", 1_200)
                    .unwrap(),
            )
            .unwrap();
        store
    }

    fn tradeoff() -> Tradeoff {
        Tradeoff { option: "本地推理".into(), cost: "算力翻倍".into(), rationale: "断网可用".into() }
    }

    fn candidate(id: &str, items: &[&str]) -> DesignCandidate {
        DesignCandidate {
            candidate_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            requirement_items: items.iter().map(|s| s.to_string()).collect(),
            summary: format!("方案 {id}"),
            tradeoffs: vec![tradeoff()],
            status: CandidateStatus::Draft,
            author: "alice".into(),
            requires_external_receipt: false,
            version: 1,
            at_ms: 2_000,
            history: Vec::new(),
            decision: None,
        }
    }

    fn element(id: &str, view: ViewKind) -> ViewElement {
        ViewElement {
            element_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            view,
            element_type: "block".into(),
            anchor: format!("{id}#a1"),
            version: 1,
            registered_by: "alice".into(),
            at_ms: 2_100,
            history: Vec::new(),
            review_marks: Vec::new(),
        }
    }

    fn link(id: &str, source: &str, target: &str) -> ElementLink {
        ElementLink {
            link_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            source_element_id: source.into(),
            target_element_id: target.into(),
            registered_by: "alice".into(),
            at_ms: 2_150,
        }
    }

    fn interface(candidate_id: &str, id: &str, version: &str, endpoint: &str, digest: &str) -> InterfaceRecord {
        InterfaceRecord {
            interface_id: id.into(),
            version: version.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            candidate_id: candidate_id.into(),
            direction: InterfaceDirection::Inbound,
            protocol: "grpc".into(),
            endpoint_element_id: endpoint.into(),
            contract_digest: digest.into(),
            status: InterfaceStatus::Draft,
            registered_by: "alice".into(),
            at_ms: 2_200,
            revisions: Vec::new(),
            requires_external_receipt: false,
        }
    }

    fn receipt_tool() -> ToolIdentity {
        ToolIdentity { vendor: "vendor-m".into(), tool_id: "sysml-modeler".into(), version: "1.0".into() }
    }

    fn provenance() -> ProvenanceStore {
        let mut provenance = ProvenanceStore::default();
        provenance.register_tool(receipt_tool()).unwrap();
        provenance
    }

    fn prototype(id: &str, version: &str, testable: bool, interfaces: &[(&str, &str, &str)]) -> UiPrototype {
        UiPrototype {
            prototype_id: id.into(),
            version: version.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            testable,
            interfaces: interfaces
                .iter()
                .map(|(candidate_id, id, version)| InterfaceRef {
                    candidate_id: candidate_id.to_string(),
                    interface_id: id.to_string(),
                    version: version.to_string(),
                })
                .collect(),
            registered_by: "alice".into(),
            at_ms: 2_500,
        }
    }

    fn dependent(kind: DependentKind, id: &str, interfaces: &[(&str, &str, &str)]) -> DependentRecord {
        DependentRecord {
            dependency_id: id.into(),
            kind,
            organization: ORG.into(),
            space_id: SPACE.into(),
            generation: 1,
            interfaces: interfaces
                .iter()
                .map(|(candidate_id, id, version)| InterfaceRef {
                    candidate_id: candidate_id.to_string(),
                    interface_id: id.to_string(),
                    version: version.to_string(),
                })
                .collect(),
            status: DependencyStatus::Valid,
            invalidations: Vec::new(),
            history: Vec::new(),
            registered_by: "alice".into(),
            at_ms: 2_600,
        }
    }

    fn receipt(id: &str, candidate_id: &str, digest: &str, at: u64, until: u64) -> ModelerReceipt {
        ModelerReceipt {
            receipt_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            candidate_id: candidate_id.into(),
            tool: receipt_tool(),
            export_digest: digest.into(),
            at_ms: at,
            valid_until_ms: until,
            registered_by: "dave".into(),
        }
    }

    fn iface(candidate_id: &str, id: &str, version: &str) -> BindingTarget {
        BindingTarget::Interface { candidate_id: candidate_id.into(), interface_id: id.into(), version: version.into() }
    }

    fn proto(id: &str, version: &str) -> BindingTarget {
        BindingTarget::Prototype { prototype_id: id.into(), version: version.into() }
    }

    /// 已声明需外部建模器实证的设计（候选登记期声明为 sticky）。
    fn declared_design(reqs: &RequirementStore, candidate_id: &str) -> DesignStore {
        let mut store = DesignStore::default();
        let mut declared = candidate(candidate_id, &["set-a-0001"]);
        declared.requires_external_receipt = true;
        store.register_candidate(reqs, declared).unwrap();
        store.register_element(element("el-app", ViewKind::Application)).unwrap();
        store.register_element(element("el-tech", ViewKind::Technology)).unwrap();
        store.register_interface(interface(candidate_id, "ifc-a", "v1", "el-app", "d-a1")).unwrap();
        store.control_interface(ORG, candidate_id, "ifc-a", "v1", "carol", 2_300).unwrap();
        store.bind(reqs, ORG, candidate_id, "bnd-ifc-a", iface(candidate_id, "ifc-a", "v1"), "alice", 2_400).unwrap();
        store
    }

    /// 候选 + 两个视图元素 + 受控接口 ifc-a@v1（已绑定）。
    fn ready_design(reqs: &RequirementStore, candidate_id: &str) -> DesignStore {
        let mut store = DesignStore::default();
        store.register_candidate(reqs, candidate(candidate_id, &["set-a-0001"])).unwrap();
        store.register_element(element("el-app", ViewKind::Application)).unwrap();
        store.register_element(element("el-tech", ViewKind::Technology)).unwrap();
        store.register_interface(interface(candidate_id, "ifc-a", "v1", "el-app", "d-a1")).unwrap();
        store.control_interface(ORG, candidate_id, "ifc-a", "v1", "carol", 2_300).unwrap();
        store.bind(reqs, ORG, candidate_id, "bnd-ifc-a", iface(candidate_id, "ifc-a", "v1"), "alice", 2_400).unwrap();
        store
    }

    /// 6.06 多种方案：同一需求可登记多个候选，取舍逐条记录；需求引用逐条校验在同空间
    /// 存在；采纳一个候选不自动否决其他候选（否决是显式动作）；实质修改版本 +1 且
    /// 旧版本留存。
    #[test]
    fn candidates_keep_multiple_options_tradeoffs_and_validated_requirement_refs() {
        let reqs = requirements();
        let mut store = DesignStore::default();
        store.register_candidate(&reqs, candidate("cand-a", &["set-a-0001", "set-a-0002"])).unwrap();
        store.register_candidate(&reqs, candidate("cand-b", &["set-a-0001"])).unwrap();
        assert!(store.register_candidate(&reqs, candidate("cand-a", &["set-a-0001"])).is_err(), "候选 ID 幂等");

        // 需求引用逐条校验：未知条目、他空间条目、他组织条目一律拒绝并点名条目
        for bad in ["set-a-0009", "set-b-0001"] {
            let err = store.register_candidate(&reqs, candidate("cand-x", &[bad])).unwrap_err();
            assert!(err.contains(bad), "错误须点名条目: {err}");
        }
        let mut foreign = candidate("cand-y", &["set-a-0001"]);
        foreign.organization = "beta".into();
        assert!(store.register_candidate(&reqs, foreign).is_err(), "他组织不得引用本组织条目");
        // 引用须升序去重且非空
        assert!(store.register_candidate(&reqs, candidate("cand-z", &["set-a-0002", "set-a-0001"])).is_err());
        assert!(store.register_candidate(&reqs, candidate("cand-z", &["set-a-0001", "set-a-0001"])).is_err());
        assert!(store.register_candidate(&reqs, candidate("cand-z", &[])).is_err());
        assert!(store.candidates.len() == 2, "被拒候选不得落状态");

        let a = store.candidates["cand-a"].clone();
        assert_eq!((a.status.clone(), a.version, a.author.as_str()), (CandidateStatus::Draft, 1, "alice"));
        assert_eq!(
            (a.tradeoffs[0].option.as_str(), a.tradeoffs[0].cost.as_str(), a.tradeoffs[0].rationale.as_str()),
            ("本地推理", "算力翻倍", "断网可用")
        );

        // 实质修改：版本 +1，旧版本留存；无实质修改拒绝
        let content = CandidateContent {
            requirement_items: vec!["set-a-0001".into(), "set-a-0002".into(), "set-a-0003".into()],
            summary: "方案 A 修订".into(),
            tradeoffs: vec![tradeoff()],
        };
        let revised = store.revise_candidate(&reqs, ORG, "cand-a", content.clone(), "bob", 3_000).unwrap();
        assert_eq!((revised.version, revised.author.as_str()), (2, "bob"));
        assert_eq!(revised.history.len(), 1);
        assert_eq!((revised.history[0].version, revised.history[0].summary.as_str()), (1, "方案 cand-a"));
        assert_eq!(revised.history[0].requirement_items, vec!["set-a-0001".to_string(), "set-a-0002".to_string()]);
        assert!(store.revise_candidate(&reqs, ORG, "cand-a", content, "bob", 3_050).is_err(), "无实质修改拒绝");
        assert!(store.revise_candidate(&reqs, "beta", "cand-a", CandidateContent {
            requirement_items: vec!["set-a-0001".into()],
            summary: "x".into(),
            tradeoffs: vec![],
        }, "bob", 3_060).is_err(), "组织不一致拒绝");

        // 采纳一个候选不自动否决其他候选；否决是显式动作
        let adopted = store.decide_candidate(ORG, "cand-a", true, "评审通过后采纳", "carol", 3_100).unwrap();
        assert_eq!(adopted.status, CandidateStatus::Adopted);
        assert_eq!(adopted.decision.as_ref().unwrap().by, "carol");
        assert_eq!(store.candidates["cand-b"].status, CandidateStatus::Draft, "采纳不得自动否决其他候选");
        let rejected = store.decide_candidate(ORG, "cand-b", false, "算力超预算", "carol", 3_200).unwrap();
        assert_eq!(rejected.status, CandidateStatus::Rejected);
        // 终态不得重复决定、不得再改
        assert!(store.decide_candidate(ORG, "cand-a", true, "再采纳", "carol", 3_300).is_err());
        assert!(store.decide_candidate(ORG, "cand-b", true, "翻案", "carol", 3_400).is_err());
        assert!(store.revise_candidate(&reqs, ORG, "cand-a", CandidateContent {
            requirement_items: vec!["set-a-0001".into()],
            summary: "终态改不得".into(),
            tradeoffs: vec![],
        }, "bob", 3_500).is_err());
        assert!(store.decide_candidate(ORG, "cand-a", true, "", "carol", 3_600).is_err(), "决定须带理由");
    }

    /// 1.12 四视图联动：四类视图各含元素列表；元素版本变更时联动元素标记为需复核
    /// （显式状态，非静默）；联动查询双向可见；复核清除标记并留痕。
    #[test]
    fn four_views_link_elements_and_version_change_marks_linked_elements() {
        let mut store = DesignStore::default();
        for (id, view) in [
            ("el-biz", ViewKind::Business),
            ("el-app", ViewKind::Application),
            ("el-data", ViewKind::Data),
            ("el-tech", ViewKind::Technology),
        ] {
            store.register_element(element(id, view)).unwrap();
        }
        assert!(store.register_element(element("el-biz", ViewKind::Business)).is_err(), "元素 ID 幂等");
        let mut dup = element("el-biz", ViewKind::Business);
        dup.space_id = "proj-b".into();
        assert!(store.register_element(dup).is_err(), "他空间同名元素拒绝");

        store.register_link(link("lnk-1", "el-biz", "el-app")).unwrap();
        store.register_link(link("lnk-2", "el-app", "el-data")).unwrap();
        store.register_link(link("lnk-3", "el-data", "el-tech")).unwrap();
        assert!(store.register_link(link("lnk-x", "el-biz", "el-biz")).is_err(), "自环拒绝");
        assert!(store.register_link(link("lnk-x", "el-biz", "el-app")).is_err(), "重复链接拒绝");
        assert!(store.register_link(link("lnk-x", "el-biz", "nope")).is_err(), "未知元素拒绝");
        let mut cross = link("lnk-x", "el-biz", "el-app");
        cross.space_id = "proj-b".into();
        assert!(store.register_link(cross).is_err(), "跨空间链接拒绝");

        let views = store.view_listings(ORG, SPACE);
        assert_eq!(
            views.iter().map(|v| (v.view, v.elements.iter().map(|e| e.element_id.as_str()).collect::<Vec<_>>())).collect::<Vec<_>>(),
            vec![
                (ViewKind::Business, vec!["el-biz"]),
                (ViewKind::Application, vec!["el-app"]),
                (ViewKind::Data, vec!["el-data"]),
                (ViewKind::Technology, vec!["el-tech"]),
            ],
            "四类视图各含元素列表: {views:?}"
        );

        // 元素版本变更：联动元素标记为需复核，变更元素自身与未联动元素不标记
        let revised = store.revise_element(ORG, "el-app", "block", "el-app#a2", "alice", 4_000).unwrap();
        assert_eq!((revised.version, revised.history.len()), (2, 1));
        assert!(store.pending_reviews("el-app").is_empty());
        assert!(store.pending_reviews("el-tech").is_empty(), "未联动元素不受影响");
        assert_eq!(store.pending_reviews("el-biz").len(), 1, "入向联动元素待复核");
        assert_eq!(store.pending_reviews("el-data").len(), 1, "出向联动元素待复核");
        let mark = &store.elements["el-biz"].review_marks[0];
        assert_eq!(
            (mark.because_element_id.as_str(), mark.from_version, mark.to_version, mark.link_id.as_str()),
            ("el-app", 1, 2, "lnk-1")
        );
        assert!(store.revise_element(ORG, "el-app", "block", "el-app#a2", "alice", 4_050).is_err(), "无实质修改拒绝");

        // 联动查询：双向边 + 对端待复核状态
        let view = store.linkage(ORG, "el-app").unwrap();
        assert_eq!((view.element_id.as_str(), view.view, view.version), ("el-app", ViewKind::Application, 2));
        assert_eq!(view.links.len(), 2);
        let outbound = view.links.iter().find(|l| l.link_id == "lnk-2").unwrap();
        assert_eq!(
            (outbound.direction, outbound.peer_element_id.as_str(), outbound.peer_view, outbound.peer_pending_review),
            (LinkDirection::Outbound, "el-data", ViewKind::Data, true)
        );
        let inbound = view.links.iter().find(|l| l.link_id == "lnk-1").unwrap();
        assert_eq!(
            (inbound.direction, inbound.peer_element_id.as_str(), inbound.peer_view, inbound.peer_pending_review),
            (LinkDirection::Inbound, "el-biz", ViewKind::Business, true)
        );
        assert!(store.linkage(ORG, "nope").is_err());

        // 复核：清除待复核标记并留痕；无待复核标记时拒绝
        let cleared = store.recheck_element(ORG, "el-biz", "carol", 4_100).unwrap();
        assert!(store.pending_reviews("el-biz").is_empty());
        assert_eq!(cleared.review_marks[0].cleared.as_ref().unwrap().by, "carol");
        assert!(store.recheck_element(ORG, "el-biz", "carol", 4_200).is_err());
        assert!(store.pending_reviews("el-data").len() == 1, "未复核的联动元素保持待复核");
    }

    /// 1.12 接口矛盾能定位：同名接口多版本同时被绑定、同名接口契约摘要不一致、同一
    /// 方向同一端点声明冲突三条确定性规则；矛盾对带接口/元素引用可定位到具体条目；
    /// 矛盾未解决时评审通过与冻结被拒；撤回冲突绑定后解决。
    #[test]
    fn interface_contradictions_are_detected_locatable_and_block_review_and_freeze() {
        let reqs = requirements();
        let mut store = ready_design(&reqs, "cand-a");
        assert!(store.contradictions("cand-a").is_empty());

        // 规则 A/B：同名接口多版本同时被绑定 + 契约摘要不一致
        store.register_interface(interface("cand-a", "ifc-a", "v2", "el-app", "d-a2")).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 5_000).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-ifc-a2", iface("cand-a", "ifc-a", "v2"), "alice", 5_100).unwrap();
        let found = store.contradictions("cand-a");
        assert_eq!(
            found.iter().map(|c| c.rule).collect::<Vec<_>>(),
            vec![ContradictionRule::MultiVersionBound, ContradictionRule::ContractMismatch]
        );
        let first = &found[0];
        assert_eq!(first.candidate_id, "cand-a");
        assert_eq!(
            (first.left.interface_id.as_str(), first.left.version.as_str(), first.right.version.as_str()),
            ("ifc-a", "v1", "v2")
        );
        assert!(first.detail.contains("ifc-a"), "矛盾对须可定位: {:?}", first);

        // 规则 C：同一方向同一端点声明冲突（端点元素引用可定位）
        store.register_interface(interface("cand-a", "ifc-b", "v1", "el-app", "d-b1")).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-b", "v1", "carol", 5_200).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-ifc-b", iface("cand-a", "ifc-b", "v1"), "alice", 5_300).unwrap();
        let found = store.contradictions("cand-a");
        let conflict = found
            .iter()
            .find(|c| c.rule == ContradictionRule::EndpointConflict)
            .expect("同方向同端点不同契约须报矛盾");
        assert_eq!(conflict.endpoint_element_id.as_deref(), Some("el-app"));
        assert_eq!((conflict.left.interface_id.as_str(), conflict.right.interface_id.as_str()), ("ifc-a", "ifc-b"));
        // 不同端点不算；同端点同契约不算
        store.register_interface(interface("cand-a", "ifc-c", "v1", "el-tech", "d-c1")).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-c", "v1", "carol", 5_400).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-ifc-c", iface("cand-a", "ifc-c", "v1"), "alice", 5_500).unwrap();
        let found = store.contradictions("cand-a");
        assert_eq!(found.iter().filter(|c| c.rule == ContradictionRule::EndpointConflict).count(), 2);
        assert!(!found.iter().any(|c| c.left.interface_id == "ifc-c" || c.right.interface_id == "ifc-c"));

        // 矛盾未解决：评审通过与冻结被拒（错误点名矛盾）
        let err = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", None, "carol", 5_600)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_CONFLICT) && err.contains("ifc-a"), "{err}");
        assert!(store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 5_700).is_err());
        // 结论为驳回的评审可记录（矛盾进评语）
        let rejected = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-r", ReviewConclusion::Rejected, "接口矛盾未解决", None, "carol", 5_800)
            .unwrap();
        assert_eq!(rejected.conclusion, ReviewConclusion::Rejected);

        // 撤回冲突绑定 = 解决矛盾（显式动作，留痕不删除）；保留现行版本 v2
        store.withdraw_binding(ORG, "cand-a", "bnd-ifc-a", "接口升版到 v2", "alice", 5_900).unwrap();
        store.withdraw_binding(ORG, "cand-a", "bnd-ifc-b", "端点冲突", "alice", 6_000).unwrap();
        assert!(store.contradictions("cand-a").is_empty(), "{:?}", store.contradictions("cand-a"));
        assert!(store.bindings["bnd-ifc-a"].withdrawn.is_some(), "撤回留痕不删除");
        assert!(store.withdraw_binding(ORG, "cand-a", "bnd-ifc-a", "重复撤回", "alice", 6_100).is_err());
        assert!(store.bind(&reqs, ORG, "cand-a", "bnd-dup", iface("cand-a", "ifc-a", "v2"), "alice", 6_200).is_err(), "同一目标不得重复绑定");
        // 草稿版本不得绑定
        store.register_interface(interface("cand-a", "ifc-d", "v1", "el-tech", "d-d1")).unwrap();
        assert!(store.bind(&reqs, ORG, "cand-a", "bnd-d", iface("cand-a", "ifc-d", "v1"), "alice", 6_300).is_err());

        // 解决后评审通过可落
        let approved = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", None, "carol", 6_400)
            .unwrap();
        assert_eq!(
            approved.interfaces,
            vec![
                InterfaceRef { candidate_id: "cand-a".into(), interface_id: "ifc-a".into(), version: "v2".into() },
                InterfaceRef { candidate_id: "cand-a".into(), interface_id: "ifc-c".into(), version: "v1".into() },
            ],
            "评审绑定当前生效的接口版本集合（升序）"
        );
    }

    /// 接口版本变更使相关构建、用例和评审失效：显式状态 + 失效原因指向接口 ID 与
    /// 新旧版本，历史留存不覆盖；失效对象不能通过任何后续闸门；重建/重新评审后恢复
    /// （rebuilt 路径）。
    #[test]
    fn interface_version_change_invalidates_builds_cases_and_reviews_and_rebuilt_recovers() {
        let reqs = requirements();
        let mut store = ready_design(&reqs, "cand-a");
        store.register_dependent(dependent(DependentKind::Build, "build-1", &[("cand-a", "ifc-a", "v1")])).unwrap();
        store.register_dependent(dependent(DependentKind::Case, "case-1", &[("cand-a", "ifc-a", "v1")])).unwrap();
        assert!(store.register_dependent(dependent(DependentKind::Build, "build-1", &[("cand-a", "ifc-a", "v1")])).is_err(), "依赖 ID 幂等");
        assert!(store.register_dependent(dependent(DependentKind::Build, "build-x", &[("cand-a", "ifc-a", "v9")])).is_err(), "未知版本拒绝");
        store.register_interface(interface("cand-a", "ifc-e", "v1", "el-tech", "d-e1")).unwrap();
        assert!(store.register_dependent(dependent(DependentKind::Build, "build-y", &[("cand-a", "ifc-e", "v1")])).is_err(), "草稿版本不得作依赖");

        let review = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", None, "carol", 6_000)
            .unwrap();
        let v1 = InterfaceRef { candidate_id: "cand-a".into(), interface_id: "ifc-a".into(), version: "v1".into() };
        assert_eq!((review.candidate_version, review.interfaces.clone()), (1, vec![v1.clone()]));
        assert_eq!(review.design_digest, design_digest("cand-a", 1, &[v1.clone()]));
        store.register_prototype(prototype("proto-1", "1", true, &[("cand-a", "ifc-a", "v1")])).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-proto", proto("proto-1", "1"), "alice", 6_050).unwrap();
        let frozen = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 6_100).unwrap();
        assert_eq!(frozen.status, FreezeStatus::Active);
        assert!(!store.recovered("cand-a"), "正常通过不是恢复");

        // 接口版本变更：新版本登记为受控 → 绑定旧版本的构建、用例、评审与冻结标记失效
        store.register_interface(interface("cand-a", "ifc-a", "v2", "el-app", "d-a2")).unwrap();
        let outcome = store.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 6_200).unwrap();
        assert_eq!(outcome.previous_version.as_deref(), Some("v1"));
        assert_eq!(outcome.invalidated_reviews, vec!["rev-1".to_string()]);
        assert_eq!(outcome.invalidated_dependents, vec!["build-1".to_string(), "case-1".to_string()]);
        assert!(outcome.invalidated_freeze);
        for (kind, id) in [(DependentKind::Build, "build-1"), (DependentKind::Case, "case-1")] {
            let record = store.dependent(kind, id).unwrap();
            assert_eq!(record.status, DependencyStatus::Invalidated);
            let invalidation = &record.invalidations[0];
            assert_eq!(
                (invalidation.interface_id.as_str(), invalidation.from_version.as_str(), invalidation.to_version.as_str(), invalidation.by.as_str()),
                ("ifc-a", "v1", "v2", "carol")
            );
        }
        let stale = &store.reviews["rev-1"];
        assert_eq!(stale.status, ReviewStatus::Invalidated);
        let reason = &stale.invalidations[0].reason;
        assert!(reason.contains("ifc-a") && reason.contains("v1") && reason.contains("v2"), "{reason}");
        assert_eq!(stale.interfaces, vec![v1.clone()], "失效评审保留所绑版本（历史不覆盖）");
        assert_eq!(store.freezes["cand-a"].status, FreezeStatus::Invalidated);
        // 失效对象不能通过任何后续闸门
        assert!(store.admit_dependent(DependentKind::Build, "build-1").is_err());
        assert!(store.admit_dependent(DependentKind::Case, "case-1").is_err());
        assert!(store.admit_review("rev-1").is_err());
        let err = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 6_300).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT) && err.contains("rev-1"), "{err}");
        // 失效查询逐项列出
        let listed = store.invalidated_objects(ORG, Some("cand-a"));
        let keys: Vec<(&str, &str)> = listed.iter().map(|o| (o.kind.as_str(), o.id.as_str())).collect();
        assert_eq!(
            keys,
            vec![("build", "build-1"), ("case", "case-1"), ("freeze", "cand-a"), ("review", "rev-1")]
        );
        let all = store.invalidated_objects(ORG, None);
        assert_eq!(all.len(), 4, "组织内全部失效对象: {:?}", all.iter().map(|o| (&o.kind, &o.id)).collect::<Vec<_>>());

        // 恢复路径：重新绑定现行版本 + 重建 + 重新评审
        assert!(
            store
                .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-2", ReviewConclusion::Approved, "复评", None, "carol", 6_400)
                .is_err(),
            "绑定版本落后时不得通过评审"
        );
        store.withdraw_binding(ORG, "cand-a", "bnd-ifc-a", "接口升版", "alice", 6_500).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-ifc-a2", iface("cand-a", "ifc-a", "v2"), "alice", 6_600).unwrap();
        let v2 = InterfaceRef { candidate_id: "cand-a".into(), interface_id: "ifc-a".into(), version: "v2".into() };
        // I-1：构建依赖不得原地重建（须由 08.2 新建隔离构建登记）；状态/接口声明/代次原样保留
        let err = store
            .rebuild_dependent(ORG, DependentKind::Build, "build-1", &[v2.clone()], "alice", 6_700)
            .unwrap_err();
        assert!(err.contains("build-1") && err.contains("新建隔离构建"), "{err}");
        let kept = store.dependent(DependentKind::Build, "build-1").unwrap();
        assert_eq!((kept.generation, kept.status.clone()), (1, DependencyStatus::Invalidated));
        assert_eq!(kept.interfaces, vec![v1.clone()], "被拒的重建不得改写依赖声明");
        assert!(kept.history.is_empty(), "被拒的重建不得写入旧代");
        assert!(store.admit_dependent(DependentKind::Build, "build-1").is_err(), "失效构建不得复活");
        // 恢复只能靠新建构建：依赖现行受控 v2 的新构建登记后，旧构建仍保持失效
        store.register_dependent(dependent(DependentKind::Build, "build-2", &[("cand-a", "ifc-a", "v2")])).unwrap();
        assert!(store.admit_dependent(DependentKind::Build, "build-2").is_ok());
        assert!(store.admit_dependent(DependentKind::Build, "build-1").is_err());
        // 用例侧重建照常（换代 + 旧代与失效原因留存；不得重建到已非现行的版本）
        assert!(
            store
                .rebuild_dependent(ORG, DependentKind::Case, "case-1", &[v1.clone()], "alice", 6_750)
                .unwrap_err()
                .contains("已非现行受控版本"),
            "不得重建到已非现行的版本"
        );
        let rebuilt = store.rebuild_dependent(ORG, DependentKind::Case, "case-1", &[v2.clone()], "alice", 6_800).unwrap();
        assert_eq!((rebuilt.generation, rebuilt.status.clone()), (2, DependencyStatus::Valid));
        assert_eq!(rebuilt.history.len(), 1);
        assert_eq!(rebuilt.history[0].generation, 1);
        assert_eq!(rebuilt.history[0].invalidations.len(), 1, "旧代的失效原因留存");
        assert!(store.rebuild_dependent(ORG, DependentKind::Case, "case-1", &[v2.clone()], "alice", 6_900).is_err(), "未失效不得重建");
        store.register_prototype(prototype("proto-1", "2", true, &[("cand-a", "ifc-a", "v2")])).unwrap();
        store.withdraw_binding(ORG, "cand-a", "bnd-proto", "改绑新版原型", "alice", 7_000).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-proto-2", proto("proto-1", "2"), "alice", 7_100).unwrap();
        let rereview = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-2", ReviewConclusion::Approved, "复评通过", None, "carol", 7_200)
            .unwrap();
        assert_eq!((rereview.status.clone(), rereview.interfaces.clone()), (ReviewStatus::Valid, vec![v2]));
        assert_eq!(store.reviews["rev-1"].status, ReviewStatus::Invalidated, "旧评审不复活");
        let refrozen = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 7_300).unwrap();
        assert_eq!((refrozen.status.clone(), refrozen.review_id.as_str()), (FreezeStatus::Active, "rev-2"));
        assert!(store.recovered("cand-a"), "失效后经重建/重新评审恢复");
        assert_eq!(store.freeze_history.len(), 2, "两次冻结均留存");
    }

    /// 1.12 评审绑定设计版本 + 6.06 冻结接口并产生可测试原型：评审结论只对所绑定的
    /// 设计版本有效（候选版本或绑定集合变化即不再有效）；冻结须有可测试原型绑定；
    /// 冻结后接口版本不可原地修改，改动须登记新版本并重新评审。
    #[test]
    fn review_binds_design_version_and_freeze_needs_a_testable_prototype() {
        let reqs = requirements();
        let mut store = ready_design(&reqs, "cand-a");
        // 无评审报告：冻结被拒（missing-report）
        let err = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 7_000).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT), "{err}");
        store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-r", ReviewConclusion::Rejected, "取舍不充分", None, "carol", 7_100)
            .unwrap();
        assert!(store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 7_200).unwrap_err().starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT));
        assert!(
            store.submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-e", ReviewConclusion::Rejected, "", None, "carol", 7_250).is_err(),
            "驳回结论须带评语"
        );
        let review = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", None, "carol", 7_300)
            .unwrap();
        assert_eq!(store.candidates["cand-a"].status, CandidateStatus::InReview, "评审登记后候选进入评审中");
        assert_eq!(review.reviewer, "carol");

        // 冻结前：草稿版本可原地修改（留痕）；受控版本不可原地修改
        store.register_interface(interface("cand-a", "ifc-b", "v1", "el-tech", "d-b1")).unwrap();
        let revised = store
            .revise_interface(ORG, "cand-a", "ifc-b", "v1", InterfaceDirection::Outbound, "rest", "el-tech", "d-b2", "alice", 7_350)
            .unwrap();
        assert_eq!((revised.direction, revised.contract_digest.as_str(), revised.revisions.len()), (InterfaceDirection::Outbound, "d-b2", 1));
        assert!(store
            .revise_interface(ORG, "cand-a", "ifc-a", "v1", InterfaceDirection::Inbound, "grpc", "el-app", "d-x", "alice", 7_360)
            .is_err());

        // 评审通过但无可测试原型：冻结被拒
        store.register_prototype(prototype("proto-1", "1", false, &[("cand-a", "ifc-a", "v1")])).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-proto", proto("proto-1", "1"), "alice", 7_400).unwrap();
        let err = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 7_500).unwrap_err();
        assert!(err.contains("可测试原型"), "{err}");

        // 登记可测试原型新版本（旧版本留存）；绑定版本落后时冻结按绑定版本判定
        store.register_prototype(prototype("proto-1", "2", true, &[("cand-a", "ifc-a", "v1")])).unwrap();
        assert!(store.register_prototype(prototype("proto-1", "2", true, &[("cand-a", "ifc-a", "v1")])).is_err(), "原型版本幂等");
        let err = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 7_600).unwrap_err();
        assert!(err.contains("proto-1"), "{err}");
        store.withdraw_binding(ORG, "cand-a", "bnd-proto", "改绑可测试原型", "alice", 7_700).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-proto-2", proto("proto-1", "2"), "alice", 7_800).unwrap();
        let frozen = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 7_900).unwrap();
        assert_eq!((frozen.status.clone(), frozen.review_id.as_str(), frozen.candidate_version), (FreezeStatus::Active, "rev-1", 1));
        assert_eq!(frozen.prototypes, vec![PrototypeRef { prototype_id: "proto-1".into(), version: "2".into() }]);
        assert!(!store.recovered("cand-a"), "正常通过不是恢复");
        assert!(store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 7_950).is_err(), "拒绝重复冻结");

        // 冻结后：接口版本不可原地修改；候选只读；绑定不可增删
        store.register_interface(interface("cand-a", "ifc-c", "v1", "el-tech", "d-c1")).unwrap();
        assert!(store
            .revise_interface(ORG, "cand-a", "ifc-c", "v1", InterfaceDirection::Inbound, "grpc", "el-tech", "d-c2", "alice", 8_000)
            .is_err());
        assert!(store.revise_candidate(&reqs, ORG, "cand-a", CandidateContent {
            requirement_items: vec!["set-a-0001".into()],
            summary: "冻结后改不得".into(),
            tradeoffs: vec![],
        }, "alice", 8_100).is_err());
        assert!(store.bind(&reqs, ORG, "cand-a", "bnd-el", BindingTarget::Element { element_id: "el-app".into() }, "alice", 8_200).is_err());
        assert!(store.withdraw_binding(ORG, "cand-a", "bnd-proto-2", "冻结后撤回", "alice", 8_300).is_err());

        // 候选版本变化即失效：评审只对所绑定的设计版本有效
        let mut other = ready_design(&reqs, "cand-b");
        other
            .submit_review(&provenance(), &reqs, ORG, "cand-b", "rev-b1", ReviewConclusion::Approved, "通过", None, "carol", 9_000)
            .unwrap();
        let revised = other.revise_candidate(&reqs, ORG, "cand-b", CandidateContent {
            requirement_items: vec!["set-a-0001".into()],
            summary: "方案 cand-b 修订".into(),
            tradeoffs: vec![],
        }, "alice", 9_100).unwrap();
        assert_eq!(revised.version, 2);
        let stale = &other.reviews["rev-b1"];
        assert_eq!(stale.status, ReviewStatus::Invalidated);
        assert!(stale.invalidations[0].reason.contains("cand-b"), "{}", stale.invalidations[0].reason);
        assert!(other.admit_review("rev-b1").is_err());
        // 绑定集合变化也使旧评审不再对当前设计版本有效（记录本身保持原状）
        other
            .submit_review(&provenance(), &reqs, ORG, "cand-b", "rev-b2", ReviewConclusion::Approved, "复评", None, "carol", 9_200)
            .unwrap();
        other.register_interface(interface("cand-b", "ifc-z", "v1", "el-app", "d-z1")).unwrap();
        other.control_interface(ORG, "cand-b", "ifc-z", "v1", "carol", 9_300).unwrap();
        other.bind(&reqs, ORG, "cand-b", "bnd-z", iface("cand-b", "ifc-z", "v1"), "alice", 9_400).unwrap();
        assert_eq!(other.reviews["rev-b2"].status, ReviewStatus::Invalidated, "绑定集合变化使原有效评审显式失效");
        let reason = &other.reviews["rev-b2"].invalidations[0].reason;
        assert!(reason.contains("ifc-z") && reason.contains("bnd-z") && reason.contains("集合"), "{reason}");
        assert!(other.admit_review("rev-b2").is_err());
        assert!(other.freeze_interfaces(&provenance(), &reqs, ORG, "cand-b", None, "carol", 9_500).is_err(), "评审所绑接口集合已变");
    }

    /// 外部建模器实证要求为登记期 sticky 声明：未声明不得附加导出物摘要，声明后
    /// 评审通过与冻结均须有独立有效回执；工具身份须先在 09.2 工具登记中登记；
    /// 回执缺失/摘要不匹配/过期/他候选均拒（missing-report，点名缺哪一份）。
    #[test]
    fn modeler_receipt_missing_mismatched_or_expired_blocks_declared_steps() {
        let reqs = requirements();
        // —— 未声明：无回执义务；调用方不得临时以导出物摘要替代登记期声明 ——
        let mut plain = ready_design(&reqs, "cand-p");
        let err = plain
            .submit_review(&provenance(), &reqs, ORG, "cand-p", "rev-p", ReviewConclusion::Approved, "通过", Some("exp-p".into()), "carol", 9_000)
            .unwrap_err();
        assert!(err.contains("未在候选/接口登记时声明"), "{err}");
        let plain_review = plain
            .submit_review(&provenance(), &reqs, ORG, "cand-p", "rev-p", ReviewConclusion::Approved, "通过", None, "carol", 9_050)
            .unwrap();
        assert!(!plain_review.requires_external_receipt);
        plain.register_prototype(prototype("proto-p", "1", true, &[("cand-p", "ifc-a", "v1")])).unwrap();
        plain.bind(&reqs, ORG, "cand-p", "bnd-proto-p", proto("proto-p", "1"), "alice", 9_100).unwrap();
        let err = plain.freeze_interfaces(&provenance(), &reqs, ORG, "cand-p", Some("exp-p".into()), "carol", 9_150).unwrap_err();
        assert!(err.contains("冻结不得附带"), "{err}");
        let plain_freeze = plain.freeze_interfaces(&provenance(), &reqs, ORG, "cand-p", None, "carol", 9_200).unwrap();
        assert!(!plain_freeze.requires_external_receipt);

        // —— 候选登记期声明：回执缺失/不匹配/过期/他候选均拒 ——
        let mut store = declared_design(&reqs, "cand-a");
        store.register_candidate(&reqs, candidate("cand-b", &["set-a-0001"])).unwrap();
        // 声明需要回执却不给导出物摘要：拒绝（不得以本地声明替代回执）
        let err = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", None, "carol", 10_050)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT) && err.contains("未给出导出物摘要"), "{err}");
        // 缺回执：拒绝并点名缺哪一份（第三方未连接时保持未验）
        let err = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", Some("exp-1".into()), "carol", 10_090)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT) && err.contains("exp-1"), "{err}");
        // 登记即过期的回执拒绝
        assert!(store.register_receipt(&provenance(), receipt("rcpt-x", "cand-a", "exp-1", 10_100, 10_000)).unwrap_err().starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT));
        store.register_receipt(&provenance(), receipt("rcpt-1", "cand-a", "exp-1", 10_150, 12_000)).unwrap();
        assert!(store.register_receipt(&provenance(), receipt("rcpt-1", "cand-a", "exp-1", 10_150, 12_000)).is_err(), "回执 ID 幂等");
        // 摘要不匹配：有回执但不是本次导出物
        let err = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", Some("exp-2".into()), "carol", 10_200)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT) && err.contains("exp-2") && err.contains("exp-1"), "{err}");
        // 有效独立回执：评审通过（sticky 声明记录在评审上）
        let review = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", Some("exp-1".into()), "carol", 10_300)
            .unwrap();
        assert!(review.requires_external_receipt);
        assert_eq!(review.export_digest.as_deref(), Some("exp-1"));
        // 过期：截止等于现在即无效（严格大于）
        let err = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-late", ReviewConclusion::Approved, "通过", Some("exp-1".into()), "carol", 12_000)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT) && err.contains("过期"), "{err}");
        // 他候选的回执不得交叉放行
        store.register_receipt(&provenance(), receipt("rcpt-b", "cand-b", "exp-3", 10_500, 12_000)).unwrap();
        let err = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-x", ReviewConclusion::Approved, "通过", Some("exp-3".into()), "carol", 10_600)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT) && err.contains("exp-3"), "{err}");
        // 回执须属于同一空间
        let mut foreign = receipt("rcpt-f", "cand-a", "exp-4", 10_700, 12_000);
        foreign.space_id = "proj-b".into();
        assert!(store.register_receipt(&provenance(), foreign).is_err());

        // 冻结同样按登记期声明：缺回执即拒，有效回执通过
        store.register_prototype(prototype("proto-1", "1", true, &[("cand-a", "ifc-a", "v1")])).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-proto", proto("proto-1", "1"), "alice", 10_800).unwrap();
        let err = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", Some("exp-9".into()), "carol", 10_900).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT) && err.contains("exp-9"), "{err}");
        let frozen = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", Some("exp-1".into()), "carol", 11_000).unwrap();
        assert!(frozen.requires_external_receipt);
        assert_eq!(frozen.export_digest.as_deref(), Some("exp-1"));

        // —— 接口登记期声明同样为 sticky：任一接口声明即整设计需回执 ——
        let mut other = ready_design(&reqs, "cand-b");
        let mut declared_ifc = interface("cand-b", "ifc-b", "v1", "el-tech", "d-b1");
        declared_ifc.requires_external_receipt = true;
        other.register_interface(declared_ifc).unwrap();
        other.control_interface(ORG, "cand-b", "ifc-b", "v1", "carol", 5_000).unwrap();
        other.bind(&reqs, ORG, "cand-b", "bnd-ifc-b", iface("cand-b", "ifc-b", "v1"), "alice", 5_050).unwrap();
        let err = other
            .submit_review(&provenance(), &reqs, ORG, "cand-b", "rev-b", ReviewConclusion::Approved, "通过", None, "carol", 5_100)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT) && err.contains("未给出导出物摘要"), "{err}");
        other.register_receipt(&provenance(), receipt("rcpt-i", "cand-b", "exp-i", 5_120, 20_000)).unwrap();
        other.register_prototype(prototype("proto-b", "1", true, &[("cand-b", "ifc-b", "v1")])).unwrap();
        other.bind(&reqs, ORG, "cand-b", "bnd-proto-b", proto("proto-b", "1"), "alice", 5_130).unwrap();
        other
            .submit_review(&provenance(), &reqs, ORG, "cand-b", "rev-b", ReviewConclusion::Approved, "通过", Some("exp-i".into()), "carol", 5_150)
            .unwrap();
        let frozen = other.freeze_interfaces(&provenance(), &reqs, ORG, "cand-b", Some("exp-i".into()), "carol", 5_200).unwrap();
        assert!(frozen.requires_external_receipt);
    }

    /// 2.05 反向可查：需求 ID → 候选 → 视图元素 → 接口 → 原型 → 用例正向可查，用例
    /// → 候选 → 需求反向可查；缺口逐项列出（不静默省略）。
    #[test]
    fn trace_runs_forward_and_reverse_and_lists_every_gap() {
        let reqs = requirements();
        let mut store = ready_design(&reqs, "cand-a");
        store.bind(&reqs, ORG, "cand-a", "bnd-el", BindingTarget::Element { element_id: "el-app".into() }, "alice", 13_000).unwrap();
        store.register_prototype(prototype("proto-1", "1", true, &[("cand-a", "ifc-a", "v1")])).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-proto", proto("proto-1", "1"), "alice", 13_100).unwrap();
        store.register_dependent(dependent(DependentKind::Case, "case-1", &[("cand-a", "ifc-a", "v1")])).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-case", BindingTarget::Case { case_id: "case-1".into() }, "alice", 13_200).unwrap();

        let forward = store.trace_from_requirement(&reqs, ORG, "set-a-0001");
        assert_eq!((forward.root.as_str(), forward.direction.as_str()), ("set-a-0001", "forward"));
        assert_eq!(
            forward.hops.iter().map(|h| (h.stage.as_str(), h.id.as_str(), h.via.as_str())).collect::<Vec<_>>(),
            vec![
                ("requirement", "set-a-0001", ""),
                ("candidate", "cand-a", "set-a-0001"),
                ("element", "el-app", "cand-a"),
                ("interface", "ifc-a", "cand-a"),
                ("prototype", "proto-1", "cand-a"),
                ("case", "case-1", "cand-a"),
            ]
        );
        assert_eq!(forward.hops[0].version, "2", "需求版本取同空间最高修订");
        assert!(forward.gaps.is_empty(), "完整链无缺口: {:?}", forward.gaps);

        let reverse = store.trace_to_requirement(ORG, "case", "case-1").unwrap();
        assert_eq!(reverse.direction.as_str(), "reverse");
        assert_eq!(
            reverse.hops.iter().map(|h| (h.stage.as_str(), h.id.as_str())).collect::<Vec<_>>(),
            vec![("case", "case-1"), ("candidate", "cand-a"), ("requirement", "set-a-0001")]
        );
        assert!(reverse.gaps.is_empty(), "{:?}", reverse.gaps);
        let from_interface = store.trace_to_requirement(ORG, "interface", "ifc-a").unwrap();
        assert_eq!(from_interface.hops[1].id, "cand-a", "接口反查其所属候选");

        // 缺口逐项列出：候选缺元素/接口/原型/用例
        let mut sparse = DesignStore::default();
        sparse.register_candidate(&reqs, candidate("cand-s", &["set-a-0002"])).unwrap();
        let report = sparse.trace_from_requirement(&reqs, ORG, "set-a-0002");
        assert_eq!(report.gaps.iter().map(|g| (g.stage.as_str(), g.subject.as_str())).collect::<Vec<_>>(), vec![
            ("element", "cand-s"),
            ("interface", "cand-s"),
            ("prototype", "cand-s"),
            ("case", "cand-s"),
        ]);
        // 需求条目存在但无候选
        let none = sparse.trace_from_requirement(&reqs, ORG, "set-b-0001");
        assert_eq!(none.gaps.len(), 1);
        assert_eq!((none.gaps[0].stage.as_str(), none.gaps[0].subject.as_str()), ("candidate", "set-b-0001"));
        assert_eq!(none.hops.len(), 1, "需求条目本身可定位");
        // 未知条目
        let unknown = sparse.trace_from_requirement(&reqs, ORG, "set-z-0001");
        assert_eq!(unknown.gaps.len(), 1);
        assert_eq!(unknown.gaps[0].stage, "requirement");
        // 反向：对象未绑定任何候选
        let unbound = sparse.trace_to_requirement(ORG, "element", "nope");
        assert!(unbound.is_err());
        sparse.register_element(element("el-lonely", ViewKind::Data)).unwrap();
        let unbound = sparse.trace_to_requirement(ORG, "element", "el-lonely").unwrap();
        assert_eq!(unbound.gaps.iter().map(|g| g.stage.as_str()).collect::<Vec<_>>(), vec!["candidate"]);

        // 绑定版本落后与失效作为缺口列出
        store.revise_element(ORG, "el-app", "block", "el-app#a2", "alice", 13_300).unwrap();
        store.register_interface(interface("cand-a", "ifc-a", "v2", "el-app", "d-a2")).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 13_400).unwrap();
        let report = store.trace_from_requirement(&reqs, ORG, "set-a-0001");
        let gaps: Vec<(&str, &str)> = report.gaps.iter().map(|g| (g.stage.as_str(), g.subject.as_str())).collect();
        assert_eq!(gaps, vec![("element", "el-app"), ("interface", "ifc-a"), ("prototype", "proto-1"), ("case", "case-1")]);
        assert!(report.gaps.iter().all(|g| g.detail.contains("落后") || g.detail.contains("失效")), "{:?}", report.gaps);
        assert!(store.trace_to_requirement(ORG, "bogus", "x").is_err());
    }

    /// I-1：评审人不得等于候选当前版本作者；冻结人不得等于作者（作者基准取最后一次
    /// 登记/修订的调用方）。
    #[test]
    fn author_cannot_review_or_freeze_own_candidate() {
        let reqs = requirements();
        let mut store = ready_design(&reqs, "cand-a");
        store.register_prototype(prototype("proto-1", "1", true, &[("cand-a", "ifc-a", "v1")])).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-proto", proto("proto-1", "1"), "alice", 3_000).unwrap();
        let err = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-self", ReviewConclusion::Approved, "自审", None, "alice", 3_100)
            .unwrap_err();
        assert!(err.contains("作者") || err.contains("自审"), "{err}");
        store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", None, "carol", 3_200)
            .unwrap();
        let err = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "alice", 3_300).unwrap_err();
        assert!(err.contains("作者") || err.contains("自审"), "{err}");
        // 修订后作者基准随最后一次修订调用方变化（bob 修订则 bob 不得再自评）
        let mut other = ready_design(&reqs, "cand-b");
        other
            .revise_candidate(
                &reqs,
                ORG,
                "cand-b",
                CandidateContent {
                    requirement_items: vec!["set-a-0001".into()],
                    summary: "方案 cand-b 修订".into(),
                    tradeoffs: vec![],
                },
                "bob",
                3_400,
            )
            .unwrap();
        let err = other
            .submit_review(&provenance(), &reqs, ORG, "cand-b", "rev-b", ReviewConclusion::Approved, "作者自审", None, "bob", 3_500)
            .unwrap_err();
        assert!(err.contains("作者") || err.contains("自审"), "{err}");
    }

    /// I-2：回执工具身份须已在 09.2 工具登记中登记；回执登记人不得是候选作者，
    /// 也不得是消费回执的评审人/冻结人（自签不放行）；独立登记人可正常通过。
    #[test]
    fn modeler_receipt_must_be_independent_of_author_and_gate_actor() {
        let reqs = requirements();
        let mut store = declared_design(&reqs, "cand-a");
        // 候选作者自签回执：登记即拒
        let mut by_author = receipt("rcpt-author", "cand-a", "exp-1", 10_000, 20_000);
        by_author.registered_by = "alice".into();
        let err = store.register_receipt(&provenance(), by_author).unwrap_err();
        assert!(err.contains("作者") || err.contains("独立") || err.contains("自签"), "{err}");
        // 未在 09.2 工具登记中登记的工具身份：登记即拒（工具身份是数据，须先登记后引用）
        let mut unregistered = receipt("rcpt-unreg", "cand-a", "exp-1", 10_000, 20_000);
        unregistered.tool = ToolIdentity { vendor: "vendor-x".into(), tool_id: "sysml-modeler".into(), version: "9.9".into() };
        let err = store.register_receipt(&ProvenanceStore::default(), unregistered).unwrap_err();
        assert!(err.contains("工具身份") && err.contains("先登记后引用"), "{err}");
        // 评审人自签回执：可登记，但评审闸门拒绝（不得自签）
        let mut by_reviewer = receipt("rcpt-reviewer", "cand-a", "exp-2", 10_000, 20_000);
        by_reviewer.registered_by = "carol".into();
        store.register_receipt(&provenance(), by_reviewer).unwrap();
        let err = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", Some("exp-2".into()), "carol", 10_100)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT) && (err.contains("自签") || err.contains("独立性")), "{err}");
        // 独立登记人 dave 的回执：评审通过
        store.register_receipt(&provenance(), receipt("rcpt-ok", "cand-a", "exp-3", 10_000, 20_000)).unwrap();
        let review = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", Some("exp-3".into()), "carol", 10_200)
            .unwrap();
        assert!(review.requires_external_receipt);
        // 冻结人自签回执：冻结闸门拒绝
        let mut by_freezer = receipt("rcpt-freezer", "cand-a", "exp-4", 10_000, 20_000);
        by_freezer.registered_by = "carol".into();
        store.register_receipt(&provenance(), by_freezer).unwrap();
        store.register_prototype(prototype("proto-1", "1", true, &[("cand-a", "ifc-a", "v1")])).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-proto", proto("proto-1", "1"), "alice", 10_250).unwrap();
        let err = store
            .freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", Some("exp-4".into()), "carol", 10_300)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_DESIGN_MISSING_REPORT) && (err.contains("自签") || err.contains("独立性")), "{err}");
        // 独立冻结人 erin 消费 dave 登记的回执：冻结通过
        let frozen = store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", Some("exp-3".into()), "erin", 10_400).unwrap();
        assert!(frozen.requires_external_receipt);
    }

    /// I-3：失效的已绑定用例与指向非现行接口版本的原型均判为落后绑定，阻断评审通过与
    /// 冻结（冻结选可测试原型时同口径）。
    #[test]
    fn invalidated_bound_case_and_stale_prototype_block_approval_and_freeze() {
        let reqs = requirements();
        let mut store = ready_design(&reqs, "cand-a");
        store.register_dependent(dependent(DependentKind::Case, "case-1", &[("cand-a", "ifc-a", "v1")])).unwrap();
        store
            .bind(&reqs, ORG, "cand-a", "bnd-case", BindingTarget::Case { case_id: "case-1".into() }, "alice", 6_000)
            .unwrap();
        store.register_prototype(prototype("proto-1", "1", true, &[("cand-a", "ifc-a", "v1")])).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-proto", proto("proto-1", "1"), "alice", 6_050).unwrap();
        store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", None, "carol", 6_100)
            .unwrap();
        store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 6_150).unwrap();

        store.register_interface(interface("cand-a", "ifc-a", "v2", "el-app", "d-a2")).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 6_200).unwrap();
        // 恢复时只撤回并改绑接口到 v2，不动已失效用例、不换原型
        store.withdraw_binding(ORG, "cand-a", "bnd-ifc-a", "接口升版", "alice", 6_300).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-ifc-a2", iface("cand-a", "ifc-a", "v2"), "alice", 6_400).unwrap();
        let stale = store.stale_bindings(&reqs, "cand-a");
        assert!(stale.iter().any(|s| s.binding_id == "bnd-case"), "失效用例须判落后: {stale:?}");
        assert!(stale.iter().any(|s| s.binding_id == "bnd-proto"), "原型指向旧接口须判落后: {stale:?}");
        let err = store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-2", ReviewConclusion::Approved, "复评", None, "carol", 6_500)
            .unwrap_err();
        assert!(err.contains("case-1") && (err.contains("失效") || err.contains("落后")), "{err}");
        assert!(err.contains("proto-1"), "{err}");

        // 冻结选可测试原型同口径：评审仍有效，但绑定的原型关联旧接口版本 → 冻结被拒
        let mut other = ready_design(&reqs, "cand-b");
        other.register_interface(interface("cand-b", "ifc-z", "v1", "el-tech", "d-z1")).unwrap();
        other.control_interface(ORG, "cand-b", "ifc-z", "v1", "carol", 7_000).unwrap();
        other.register_prototype(prototype("proto-z", "1", true, &[("cand-b", "ifc-z", "v1")])).unwrap();
        other.bind(&reqs, ORG, "cand-b", "bnd-proto-z", proto("proto-z", "1"), "alice", 7_100).unwrap();
        other
            .submit_review(&provenance(), &reqs, ORG, "cand-b", "rev-b", ReviewConclusion::Approved, "通过", None, "carol", 7_200)
            .unwrap();
        other.register_interface(interface("cand-b", "ifc-z", "2", "el-tech", "d-z2")).unwrap();
        other.control_interface(ORG, "cand-b", "ifc-z", "2", "carol", 7_300).unwrap();
        assert_eq!(other.reviews["rev-b"].status, ReviewStatus::Valid, "评审未绑定 ifc-z，保持有效");
        let err = other.freeze_interfaces(&provenance(), &reqs, ORG, "cand-b", None, "carol", 7_400).unwrap_err();
        assert!(err.contains("proto-z") && err.contains("ifc-z"), "冻结须拒绝关联旧接口的原型: {err}");
    }

    /// I-4（旧口径复现）：同名接口按候选限定；跨候选控制版本不得阻断/回滚另一候选，
    /// 两候选同名同版本不产生引用歧义死锁。
    #[test]
    fn interface_namespace_is_candidate_qualified_across_candidates() {
        let reqs = requirements();
        // (1) 跨候选阻断：cand-b 受控同名接口 v2 不得使 cand-a 的绑定落后或冻结被拒
        let mut store = ready_design(&reqs, "cand-a");
        store.register_prototype(prototype("proto-1", "1", true, &[("cand-a", "ifc-a", "v1")])).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-proto", proto("proto-1", "1"), "alice", 3_000).unwrap();
        store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-a1", ReviewConclusion::Approved, "通过", None, "carol", 3_100)
            .unwrap();
        store.register_candidate(&reqs, candidate("cand-b", &["set-a-0001"])).unwrap();
        store.register_interface(interface("cand-b", "ifc-a", "v2", "el-app", "d-b2")).unwrap();
        store.control_interface(ORG, "cand-b", "ifc-a", "v2", "carol", 3_200).unwrap();
        assert_eq!(store.reviews["rev-a1"].status, ReviewStatus::Valid, "跨候选不得使 cand-a 评审失效");
        assert!(store.stale_bindings(&reqs, "cand-a").is_empty(), "{:?}", store.stale_bindings(&reqs, "cand-a"));
        // 跨候选绑定/依赖引用显式拒绝并点名所属候选
        let err = store.bind(&reqs, ORG, "cand-a", "bnd-cross", iface("cand-b", "ifc-a", "v2"), "alice", 3_250).unwrap_err();
        assert!(err.contains("归属于候选 cand-b") && err.contains("不得跨候选绑定接口"), "{err}");
        let err = store
            .register_dependent(dependent(DependentKind::Build, "build-wrong-owner", &[("cand-b", "ifc-a", "v1")]))
            .unwrap_err();
        assert!(err.contains("归属于候选 cand-a") && err.contains("不一致"), "{err}");
        store.freeze_interfaces(&provenance(), &reqs, ORG, "cand-a", None, "carol", 3_300).unwrap();

        // (2) 回滚不失效：cand-a 的新构建依赖现行 ifc-a@v2，cand-b 首次受控 ifc-a@v1 不得回滚
        let mut rb = ready_design(&reqs, "cand-a");
        rb.register_dependent(dependent(DependentKind::Build, "build-1", &[("cand-a", "ifc-a", "v1")])).unwrap();
        rb.register_interface(interface("cand-a", "ifc-a", "v2", "el-app", "d-a2")).unwrap();
        rb.control_interface(ORG, "cand-a", "ifc-a", "v2", "carol", 4_000).unwrap();
        let v2 = InterfaceRef { candidate_id: "cand-a".into(), interface_id: "ifc-a".into(), version: "v2".into() };
        // I-1：构建依赖不得原地重建；恢复只能登记依赖现行版本的新构建
        assert!(
            rb.rebuild_dependent(ORG, DependentKind::Build, "build-1", &[v2.clone()], "alice", 4_100)
                .unwrap_err()
                .contains("新建隔离构建"),
            "构建依赖不得原地重建"
        );
        rb.register_dependent(dependent(DependentKind::Build, "build-1b", &[("cand-a", "ifc-a", "v2")])).unwrap();
        rb.register_candidate(&reqs, candidate("cand-b", &["set-a-0001"])).unwrap();
        rb.register_interface(interface("cand-b", "ifc-a", "v1", "el-app", "d-b1")).unwrap();
        let outcome = rb.control_interface(ORG, "cand-b", "ifc-a", "v1", "carol", 4_200).unwrap();
        assert!(outcome.invalidated_dependents.is_empty(), "{outcome:?}");
        let late = rb.register_dependent(dependent(DependentKind::Build, "build-2", &[("cand-a", "ifc-a", "v2")]));
        assert!(late.is_ok(), "cand-a 的现行版本不得被 cand-b 回滚: {late:?}");
        assert!(rb.admit_dependent(DependentKind::Build, "build-1").is_err(), "失效构建不得复活");
        assert_eq!(rb.admit_dependent(DependentKind::Build, "build-1b").unwrap().generation, 1);

        // (3) 歧义死锁：两候选各受控同名同版本后，依赖登记仍可用（按候选限定）
        let mut amb = DesignStore::default();
        amb.register_candidate(&reqs, candidate("cand-a", &["set-a-0001"])).unwrap();
        amb.register_candidate(&reqs, candidate("cand-b", &["set-a-0001"])).unwrap();
        amb.register_element(element("el-app", ViewKind::Application)).unwrap();
        for cand in ["cand-a", "cand-b"] {
            amb.register_interface(interface(cand, "ifc-a", "v1", "el-app", "d-1")).unwrap();
            amb.control_interface(ORG, cand, "ifc-a", "v1", "carol", 5_000).unwrap();
        }
        let registered = amb.register_dependent(dependent(DependentKind::Build, "build-a", &[("cand-a", "ifc-a", "v1")]));
        assert!(registered.is_ok(), "同名同版本多候选不得歧义死锁: {registered:?}");
        amb.bind(&reqs, ORG, "cand-a", "bnd-a", iface("cand-a", "ifc-a", "v1"), "alice", 5_100).unwrap();
        amb.bind(&reqs, ORG, "cand-b", "bnd-b", iface("cand-b", "ifc-a", "v1"), "alice", 5_110).unwrap();
        let err = amb.trace_to_requirement(ORG, "interface", "ifc-a").unwrap_err();
        assert!(err.contains("cand-a") && err.contains("cand-b") && err.contains("候选@interface"), "{err}");
        let report = amb.trace_to_requirement(ORG, "interface", "cand-a@ifc-a").unwrap();
        assert_eq!(report.hops[0].id, "ifc-a");
        assert!(report.hops.iter().any(|h| h.stage == "candidate" && h.id == "cand-a"), "{:?}", report.hops);
        assert!(!report.hops.iter().any(|h| h.stage == "candidate" && h.id == "cand-b"), "{:?}", report.hops);
    }

    /// I-5：绑定/撤回改变候选生效接口集合时，该候选 Valid 评审显式失效并注明变化；
    /// 非接口绑定不触发失效。
    #[test]
    fn interface_set_change_invalidates_valid_reviews_explicitly() {
        let reqs = requirements();
        let mut store = ready_design(&reqs, "cand-a");
        store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-1", ReviewConclusion::Approved, "通过", None, "carol", 3_000)
            .unwrap();
        assert_eq!(store.reviews["rev-1"].status, ReviewStatus::Valid);
        assert!(store.admit_review("rev-1").is_ok());
        store.register_interface(interface("cand-a", "ifc-b", "v1", "el-tech", "d-b1")).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-b", "v1", "carol", 3_100).unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-ifc-b", iface("cand-a", "ifc-b", "v1"), "alice", 3_200).unwrap();
        let rev = &store.reviews["rev-1"];
        assert_eq!(rev.status, ReviewStatus::Invalidated);
        let reason = &rev.invalidations[0].reason;
        assert!(
            reason.contains("ifc-b")
                && reason.contains("bnd-ifc-b")
                && (reason.contains("新增") || reason.contains("集合")),
            "{reason}"
        );
        assert!(store.admit_review("rev-1").is_err());
        // 非接口绑定不改变接口集合：新评审保持有效
        store
            .submit_review(&provenance(), &reqs, ORG, "cand-a", "rev-2", ReviewConclusion::Approved, "通过", None, "carol", 3_300)
            .unwrap();
        store.bind(&reqs, ORG, "cand-a", "bnd-el", BindingTarget::Element { element_id: "el-app".into() }, "alice", 3_400).unwrap();
        assert_eq!(store.reviews["rev-2"].status, ReviewStatus::Valid);
        // 撤回接口绑定同样失效并注明移除
        store.withdraw_binding(ORG, "cand-a", "bnd-ifc-b", "不再使用", "alice", 3_500).unwrap();
        let rev2 = &store.reviews["rev-2"];
        assert_eq!(rev2.status, ReviewStatus::Invalidated);
        let reason = &rev2.invalidations[0].reason;
        assert!(reason.contains("ifc-b") && reason.contains("bnd-ifc-b") && reason.contains("移除"), "{reason}");
        assert!(store.admit_review("rev-2").is_err());
    }
}
