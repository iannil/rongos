//! 09.3 审批/晋升重核、分级与跨域、未评定显示与制度钉版（分册 09 产品接入第三步）。
//!
//! - 晋升链路（1.14）：开发库 → 受控库 → 产品库三级；**同一摘要逐级晋升**，越级发布
//!   被拒、不得回退或重复晋升；每次晋升追加台账，源库记录与被取代的旧版全部留存可查。
//! - 晋升/审批重核（09.3 核心）：适用范围、分级、跨域授权、签署独立性、例外期限五项
//!   **在决策时刻重算**（不缓存旧判定）；另加主管方测评结论维度。任一失效即显式拒绝并
//!   指明哪一项；过期豁免/过期例外不豁免（严格大于截止语义）。
//! - 未评定显示：缺受控制度版本（无适用标准）或缺主管方测评结论 → 显式 `Unassessed`
//!   （既不是通过也不是静默失败），晋升被拒，审计导出仍可用并带未评定标志。
//! - 质量门禁（1.06 P0）：达标只从**测试结果记录**推导（测试项逐条结果）；进程退出码
//!   只入档不作判据——退出码 0 但有失败用例或无记录一律阻断发布；核查结果回写评价记录。
//! - 分保/分级（6.14 P0）：先确认适用制度和范围（受控制度版本 + 范围匹配），未确认拒绝
//!   进入后续核查；再逐项验分级标记、跨域审批、审计材料与测评材料，缺项逐项列出。
//! - 制度钉版（9.03）：制度修订出新版本后新工单钉最新受控版本；旧工单只能在有效授权下
//!   重放其钉死的原版，未授权重放被拒。
//!
//! 边界（计划册）：不做真实测评/主管方结论录入的机构对接（测评结论与材料为数据面）；
//! 不做真实分级标准全文；不重写 09.1/09.2 已交付语义（复用其原语）。

use crate::clause_check;
use crate::ids::{is_safe_id, is_safe_version};
use crate::provenance::ProvenanceStore;
use crate::review_scope::may_sign;
use crate::standards::{Adjudication, ClauseApplicability, ClauseCompliance, StandardsStore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 09.3 归档标签：正常归档（晋升/登记/核查入档）——逐字写在 `GovernanceAudit.reason` 开头。
pub const AUDIT_LABEL_QUALITY_EVIDENCE: &str = "evidence";
/// 09.3 归档标签：过期拒绝（例外/豁免/跨域授权/测评结论过期）。
pub const AUDIT_LABEL_QUALITY_EXPIRED: &str = "expired";
/// 09.3 归档标签：恢复（过期项经重新审签/重新授权后恢复；历史版本保留）。
pub const AUDIT_LABEL_QUALITY_REVIEWED: &str = "reviewed";
/// 09.3 拒绝标签：晋升被重核拒绝（非过期原因）。
pub const AUDIT_LABEL_PROMOTION_REJECTED: &str = "promotion-rejected";
/// 09.3 拒绝标签：审批被审批时刻重核拒绝（非过期原因）。
pub const AUDIT_LABEL_APPROVAL_REJECTED: &str = "approval-rejected";
/// 09.3 拒绝标签：审批/晋升重核未通过。
pub const AUDIT_LABEL_RECHECK_FAILED: &str = "recheck-failed";
/// 09.3 归档标签：未评定（缺制度版本或缺主管方测评结论）。
pub const AUDIT_LABEL_UNASSESSED: &str = "unassessed";
/// 09.3 拒绝标签：测试门禁未达标阻断发布（1.06）。
pub const AUDIT_LABEL_TEST_GATE_BLOCKED: &str = "test-gate-blocked";
/// 09.3 拒绝标签：分保/分级核查未通过（6.14）。
pub const AUDIT_LABEL_ASSURANCE_REJECTED: &str = "assurance-rejected";
/// 09.3 拒绝标签：旧工单未获授权重放原版（9.03）。
pub const AUDIT_LABEL_REPLAY_DENIED: &str = "replay-denied";

/// 未评定的显示口径（显式枚举值对应的展示文本）。
pub const UNASSESSED_LABEL: &str = "未评定";

/// 晋升 ID / 制品记录 ID / 授权 ID / 评价 ID 等标识的字节上限
pub const MAX_PROMOTION_ID_BYTES: usize = 48;
/// 制度版本的字节上限
pub const MAX_PROMOTION_VERSION_BYTES: usize = 32;
/// 摘要串的字节上限——防呆护栏（同 09.1/09.2 口径）
pub const MAX_PROMOTION_DIGEST_BYTES: usize = 8 * 1024;
/// 短文本（工具身份/构建 ID/来源引用/材料引用）的字节上限
pub const MAX_PROMOTION_TEXT_BYTES: usize = 256;
/// 原因/依据文本的字节上限
pub const MAX_PROMOTION_REASON_BYTES: usize = 2048;
/// 单次晋升判定所依据的 QA（主体, 空间）对上限
pub const MAX_QA_PAIRS: usize = 64;
/// 单次分保确认所列制度版本数上限
pub const MAX_STANDARDS_PER_CONFIRMATION: usize = 64;
/// 单条测试结果记录的测试项数上限
pub const MAX_CASES_PER_RESULT: usize = 1024;

/// 库阶段（1.14）：开发库 → 受控库 → 产品库。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum LibraryStage {
    Dev,
    Controlled,
    Product,
}

impl LibraryStage {
    pub fn as_label(self) -> &'static str {
        match self {
            LibraryStage::Dev => "dev",
            LibraryStage::Controlled => "controlled",
            LibraryStage::Product => "product",
        }
    }

    /// 阶段序（0/1/2）；逐级晋升即序 +1。
    pub fn rank(self) -> u8 {
        match self {
            LibraryStage::Dev => 0,
            LibraryStage::Controlled => 1,
            LibraryStage::Product => 2,
        }
    }

    /// 下一级（产品库为末级）。
    pub fn next(self) -> Option<LibraryStage> {
        match self {
            LibraryStage::Dev => Some(LibraryStage::Controlled),
            LibraryStage::Controlled => Some(LibraryStage::Product),
            LibraryStage::Product => None,
        }
    }

    /// 阶段标签解析：未知标签一律拒绝。
    pub fn parse(label: &str) -> Result<LibraryStage, String> {
        match label {
            "dev" => Ok(LibraryStage::Dev),
            "controlled" => Ok(LibraryStage::Controlled),
            "product" => Ok(LibraryStage::Product),
            other => Err(format!(
                "未知库阶段 {other:?}（仅接受 dev/controlled/product）——阶段标签不静默兜底"
            )),
        }
    }
}

/// 制品在某个库的登记记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StageEntry {
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    pub stage: LibraryStage,
    /// 制品作者（签署独立性比对的基准；晋升时取此值，不采信调用方）
    pub author: String,
    pub registered_by: String,
    pub at_ms: u64,
}

impl StageEntry {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("库登记 {}@{}", self.space_id, self.artifact_digest);
        if !is_safe_id(&self.organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间 ID 非法"));
        }
        check_digest(&who, &self.artifact_digest)?;
        check_actor(&who, &self.author)?;
        check_actor(&who, &self.registered_by)?;
        Ok(())
    }
}

/// 一次晋升的请求（判定输入；`qa` 由服务端的成员关系派生，不采信调用方）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PromotionRequest {
    pub promotion_id: String,
    pub organization: String,
    /// 源空间（制品当前所在库）
    pub space_id: String,
    /// 目标空间（等于源空间 = 域内晋升；不同 = 跨域发布，须跨域授权）
    pub target_space_id: String,
    pub artifact_digest: String,
    pub to_stage: LibraryStage,
    /// 本次晋升核查所按的对象类型
    pub object_type: String,
    /// 晋升签署人（认证调用方）
    pub signer: String,
    /// 判定用的（主体, 空间）QA 对
    pub qa: Vec<(String, String)>,
    pub at_ms: u64,
}

impl PromotionRequest {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("晋升 {}", self.promotion_id);
        if !is_safe_id(&self.promotion_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的晋升 ID 非法: {:?}", self.promotion_id));
        }
        if !is_safe_id(&self.organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.target_space_id, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间 ID 非法"));
        }
        check_digest(&who, &self.artifact_digest)?;
        if !is_safe_id(&self.object_type, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的对象类型非法: {:?}", self.object_type));
        }
        check_actor(&who, &self.signer)?;
        if self.qa.len() > MAX_QA_PAIRS {
            return Err(format!("{who} 的 QA 判定输入 {} 对超过上限 {MAX_QA_PAIRS}", self.qa.len()));
        }
        for (principal, space) in &self.qa {
            check_actor(&who, principal)?;
            if !is_safe_id(space, MAX_PROMOTION_ID_BYTES) {
                return Err(format!("{who} 的 QA 判定输入空间非法: {space:?}"));
            }
        }
        Ok(())
    }
}

/// 晋升台账记录（追加保留；旧版可追溯）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PromotionRecord {
    pub promotion_id: String,
    pub organization: String,
    pub space_id: String,
    pub target_space_id: String,
    pub artifact_digest: String,
    pub from_stage: LibraryStage,
    pub to_stage: LibraryStage,
    pub object_type: String,
    pub author: String,
    pub signer: String,
    /// 本次晋升是否跨域（源空间 ≠ 目标空间）
    pub cross_domain: bool,
    pub at_ms: u64,
}

/// 09.3 审批请求（带制品摘要的审批入口；判定输入，`qa` 由服务端的成员关系派生，不采信
/// 调用方）。审批时刻与晋升时刻调用同一 `recheck`。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub approval_id: String,
    pub organization: String,
    /// 审批对象所在空间（制品所在库）
    pub space_id: String,
    /// 目标空间（等于源空间 = 域内审批；不同 = 跨域，须跨域授权）
    pub target_space_id: String,
    /// 本次审批核查所按的对象类型
    pub object_type: String,
    pub artifact_digest: String,
    /// 审批事项（记入审批记录）
    pub subject: String,
    /// 审批签署人（认证调用方）
    pub signer: String,
    /// 判定用的（主体, 空间）QA 对
    pub qa: Vec<(String, String)>,
    pub at_ms: u64,
}

impl ApprovalRequest {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("审批 {}", self.approval_id);
        if !is_safe_id(&self.approval_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的审批 ID 非法: {:?}", self.approval_id));
        }
        if !is_safe_id(&self.organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.target_space_id, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间 ID 非法"));
        }
        check_digest(&who, &self.artifact_digest)?;
        if !is_safe_id(&self.object_type, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的对象类型非法: {:?}", self.object_type));
        }
        check_text(&who, "审批事项", &self.subject, MAX_PROMOTION_TEXT_BYTES)?;
        check_actor(&who, &self.signer)?;
        if self.qa.len() > MAX_QA_PAIRS {
            return Err(format!("{who} 的 QA 判定输入 {} 对超过上限 {MAX_QA_PAIRS}", self.qa.len()));
        }
        for (principal, space) in &self.qa {
            check_actor(&who, principal)?;
            if !is_safe_id(space, MAX_PROMOTION_ID_BYTES) {
                return Err(format!("{who} 的 QA 判定输入空间非法: {space:?}"));
            }
        }
        Ok(())
    }
}

/// 09.3 审批记录（追加保留；决策时刻重核的结论与时刻随记录留存，审计上可区分
/// 「审批时重核过」与「没重核」）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRecord {
    pub approval_id: String,
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    pub object_type: String,
    pub subject: String,
    /// 制品作者（取入库登记，不采信调用方）
    pub author: String,
    /// 审批签署人（认证调用方）
    pub approver: String,
    /// 决策时刻重核的逐项摘要
    pub recheck_summary: String,
    pub at_ms: u64,
}

/// 审批对象种类：05 工单门禁 / 07 模板审批节点。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalObjectKind {
    WorkflowGate,
    TemplateNode,
}

impl ApprovalObjectKind {
    pub fn as_label(self) -> &'static str {
        match self {
            ApprovalObjectKind::WorkflowGate => "工单门禁",
            ApprovalObjectKind::TemplateNode => "模板审批节点",
        }
    }

    /// 绑定键前缀（安全标识，不含 `:` 与 `#`）。
    pub fn as_key(self) -> &'static str {
        match self {
            ApprovalObjectKind::WorkflowGate => "workflow-gate",
            ApprovalObjectKind::TemplateNode => "template-node",
        }
    }
}

/// 审批对象 → 制品摘要绑定（09.3）：绑定存在时，该对象的审批在**决策时刻**强制重核；
/// 无绑定时 05/07 既有语义不变。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ApprovalBinding {
    pub kind: ApprovalObjectKind,
    pub object_id: String,
    /// 模板审批节点的步骤（工单门禁不得带步骤）
    #[serde(default)]
    pub step_id: Option<String>,
    pub organization: String,
    pub space_id: String,
    pub object_type: String,
    pub artifact_digest: String,
    pub bound_by: String,
    pub at_ms: u64,
}

impl ApprovalBinding {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("审批对象绑定 {} {}", self.kind.as_label(), self.object_id);
        if !is_safe_id(&self.object_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的对象 ID 非法: {:?}", self.object_id));
        }
        match (&self.kind, &self.step_id) {
            (ApprovalObjectKind::WorkflowGate, Some(step)) => {
                return Err(format!("{who} 不得带步骤 {step:?}——工单门禁按工单 ID 绑定"))
            }
            (ApprovalObjectKind::TemplateNode, None) => {
                return Err(format!("{who} 必须指定审批步骤——模板审批节点按（实例, 步骤）绑定"))
            }
            (ApprovalObjectKind::TemplateNode, Some(step)) if !is_safe_id(step, MAX_PROMOTION_ID_BYTES) => {
                return Err(format!("{who} 的步骤 ID 非法: {step:?}"))
            }
            _ => {}
        }
        if !is_safe_id(&self.organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.object_type, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间/对象类型非法"));
        }
        check_digest(&who, &self.artifact_digest)?;
        check_actor(&who, &self.bound_by)?;
        Ok(())
    }
}

/// 数据分级（6.14）：密级越高，发布/访问越需要跨域授权。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationLevel {
    Public,
    Internal,
    Confidential,
    Secret,
}

impl ClassificationLevel {
    pub fn as_label(self) -> &'static str {
        match self {
            ClassificationLevel::Public => "public",
            ClassificationLevel::Internal => "internal",
            ClassificationLevel::Confidential => "confidential",
            ClassificationLevel::Secret => "secret",
        }
    }

    /// 密级及以上（confidential/secret）要求跨域授权记录在有效期内。
    pub fn requires_cross_domain(self) -> bool {
        self >= ClassificationLevel::Confidential
    }
}

/// 制品/证据的分级标记。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ClassificationMark {
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    pub level: ClassificationLevel,
    pub marked_by: String,
    pub at_ms: u64,
}

impl ClassificationMark {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("分级标记 {}", self.artifact_digest);
        if !is_safe_id(&self.organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间 ID 非法"));
        }
        check_digest(&who, &self.artifact_digest)?;
        check_actor(&who, &self.marked_by)?;
        Ok(())
    }
}

/// 跨域授权记录（带期限；过期不授权）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CrossDomainApproval {
    pub approval_id: String,
    pub organization: String,
    /// 授权覆盖的目标空间
    pub space_id: String,
    /// 源空间
    pub from_space_id: String,
    pub artifact_digest: String,
    pub approved_by: String,
    pub reason: String,
    /// 授权期限（`valid_until_ms > now` 才有效，严格大于）
    pub valid_until_ms: u64,
    pub at_ms: u64,
}

impl CrossDomainApproval {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("跨域授权 {}", self.approval_id);
        if !is_safe_id(&self.approval_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的授权 ID 非法: {:?}", self.approval_id));
        }
        if !is_safe_id(&self.organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.from_space_id, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间 ID 非法"));
        }
        check_digest(&who, &self.artifact_digest)?;
        check_actor(&who, &self.approved_by)?;
        check_text(&who, "授权原因", &self.reason, MAX_PROMOTION_REASON_BYTES)?;
        Ok(())
    }
}

/// 主管方测评结论。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentConclusion {
    Passed,
    Failed,
}

impl AssessmentConclusion {
    pub fn as_label(self) -> &'static str {
        match self {
            AssessmentConclusion::Passed => "passed",
            AssessmentConclusion::Failed => "failed",
        }
    }
}

/// 主管方测评结论记录（带期限；过期视为未评定）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssessmentRecord {
    pub assessment_id: String,
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    /// 主管方
    pub authority: String,
    pub conclusion: AssessmentConclusion,
    /// 测评材料引用
    pub materials_ref: String,
    pub valid_until_ms: u64,
    pub at_ms: u64,
}

impl AssessmentRecord {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("测评结论 {}", self.assessment_id);
        if !is_safe_id(&self.assessment_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的记录 ID 非法: {:?}", self.assessment_id));
        }
        if !is_safe_id(&self.organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间 ID 非法"));
        }
        check_digest(&who, &self.artifact_digest)?;
        check_text(&who, "主管方", &self.authority, MAX_PROMOTION_TEXT_BYTES)?;
        check_text(&who, "测评材料引用", &self.materials_ref, MAX_PROMOTION_TEXT_BYTES)?;
        Ok(())
    }
}

/// 一个测试项的结果。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TestCase {
    pub case_id: String,
    pub passed: bool,
}

/// 测试结果记录（1.06）：达标只从测试项结果推导；进程退出码只入档不作判据。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TestResultRecord {
    pub result_id: String,
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    pub tool_identity: String,
    pub build_id: String,
    /// 进程退出码（**仅供参考**，不作为达标判据）
    pub process_exit_code: i32,
    /// 测试项结果（须非空、ID 唯一）
    pub cases: Vec<TestCase>,
    pub source_ref: String,
    pub at_ms: u64,
}

impl TestResultRecord {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("测试结果 {}", self.result_id);
        if !is_safe_id(&self.result_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的记录 ID 非法: {:?}", self.result_id));
        }
        if !is_safe_id(&self.organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间 ID 非法"));
        }
        check_digest(&who, &self.artifact_digest)?;
        check_text(&who, "工具身份", &self.tool_identity, MAX_PROMOTION_TEXT_BYTES)?;
        check_text(&who, "构建 ID", &self.build_id, MAX_PROMOTION_TEXT_BYTES)?;
        check_text(&who, "来源引用", &self.source_ref, MAX_PROMOTION_TEXT_BYTES)?;
        if self.cases.is_empty() {
            return Err(format!("{who} 须至少含一个测试项（空结果记录不得冒充达标依据）"));
        }
        if self.cases.len() > MAX_CASES_PER_RESULT {
            return Err(format!(
                "{who} 的测试项 {} 条超过上限 {MAX_CASES_PER_RESULT}",
                self.cases.len()
            ));
        }
        let mut ids: Vec<&str> = self.cases.iter().map(|c| c.case_id.as_str()).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(format!("{who} 的测试项 ID 重复"));
        }
        for case in &self.cases {
            if !is_safe_id(&case.case_id, MAX_PROMOTION_ID_BYTES) {
                return Err(format!("{who} 的测试项 ID 非法: {:?}", case.case_id));
            }
        }
        Ok(())
    }

    pub fn total(&self) -> u64 {
        self.cases.len() as u64
    }

    pub fn passed(&self) -> u64 {
        self.cases.iter().filter(|c| c.passed).count() as u64
    }

    pub fn failed(&self) -> u64 {
        self.cases.iter().filter(|c| !c.passed).count() as u64
    }

    /// 达标：测试项非空且零失败（**不看进程退出码**）。
    pub fn met(&self) -> bool {
        !self.cases.is_empty() && self.failed() == 0
    }
}

/// 评价记录（核查结果回写；追加保留）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EvaluationRecord {
    pub evaluation_id: String,
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    /// 评价条目
    pub subject: String,
    /// 达标/未达标
    pub met: bool,
    /// 证据引用（测试结果记录 ID；无记录时为空串）
    pub evidence_ref: String,
    pub detail: String,
    pub by: String,
    pub at_ms: u64,
}

/// 发布前质量门禁报告（1.06）：达标从测试结果记录推导；结果回写评价。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReleaseGateReport {
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    pub subject: String,
    /// 参与推导的测试结果记录（无则 None——无记录视为未达标）
    pub result: Option<TestResultRecord>,
    pub process_exit_code: Option<i32>,
    pub total: u64,
    pub passed: u64,
    pub failed: u64,
    pub met: bool,
    pub reason: String,
    /// 本次核查回写的评价记录
    pub evaluation: EvaluationRecord,
}

/// 分保适用制度与范围确认记录（6.14 的前置）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssuranceScopeConfirmation {
    pub confirmation_id: String,
    pub organization: String,
    pub space_id: String,
    pub object_type: String,
    pub artifact_digest: String,
    /// 已确认的受控制度版本（`标准 ID@版本`）
    pub standards: Vec<String>,
    pub confirmed_by: String,
    pub at_ms: u64,
}

impl AssuranceScopeConfirmation {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("分保范围确认 {}", self.confirmation_id);
        if !is_safe_id(&self.confirmation_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的确认 ID 非法: {:?}", self.confirmation_id));
        }
        if !is_safe_id(&self.organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.object_type, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间/对象类型非法"));
        }
        check_digest(&who, &self.artifact_digest)?;
        check_actor(&who, &self.confirmed_by)?;
        if self.standards.is_empty() {
            return Err(format!("{who} 未列任何制度版本——适用制度未确认不得进入后续核查"));
        }
        if self.standards.len() > MAX_STANDARDS_PER_CONFIRMATION {
            return Err(format!(
                "{who} 的制度版本 {} 个超过上限 {MAX_STANDARDS_PER_CONFIRMATION}",
                self.standards.len()
            ));
        }
        let mut keys: Vec<&str> = self.standards.iter().map(String::as_str).collect();
        keys.sort_unstable();
        if keys.windows(2).any(|w| w[0] == w[1]) {
            return Err(format!("{who} 的制度版本重复"));
        }
        Ok(())
    }
}

/// 分保材料登记（6.14）：审计材料与测评材料的引用。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssuranceMaterials {
    pub materials_id: String,
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    /// 审计材料引用
    pub audit_ref: String,
    /// 测评材料引用
    pub assessment_ref: String,
    pub registered_by: String,
    pub at_ms: u64,
}

impl AssuranceMaterials {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("分保材料 {}", self.materials_id);
        if !is_safe_id(&self.materials_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的材料 ID 非法: {:?}", self.materials_id));
        }
        if !is_safe_id(&self.organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间 ID 非法"));
        }
        check_digest(&who, &self.artifact_digest)?;
        check_text(&who, "审计材料引用", &self.audit_ref, MAX_PROMOTION_TEXT_BYTES)?;
        check_text(&who, "测评材料引用", &self.assessment_ref, MAX_PROMOTION_TEXT_BYTES)?;
        check_actor(&who, &self.registered_by)?;
        Ok(())
    }
}

/// 分保/分级核查项（6.14）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceItem {
    Classification,
    CrossDomain,
    Audit,
    AssessmentMaterials,
}

impl AssuranceItem {
    pub fn as_label(self) -> &'static str {
        match self {
            AssuranceItem::Classification => "分级标记",
            AssuranceItem::CrossDomain => "跨域审批",
            AssuranceItem::Audit => "审计材料",
            AssuranceItem::AssessmentMaterials => "测评材料",
        }
    }

    pub const ALL: [AssuranceItem; 4] = [
        AssuranceItem::Classification,
        AssuranceItem::CrossDomain,
        AssuranceItem::Audit,
        AssuranceItem::AssessmentMaterials,
    ];
}

/// 分保/分级核查的一项结论。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssuranceEntry {
    pub item: AssuranceItem,
    pub status: RecheckStatus,
    /// 本项是否因过期而失效
    pub expired: bool,
    pub detail: String,
}

fn assurance_entry(
    item: AssuranceItem,
    status: RecheckStatus,
    expired: bool,
    detail: String,
) -> AssuranceEntry {
    AssuranceEntry { item, status, expired, detail }
}

/// 分保/分级核查报告（逐项列出；缺项不静默）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssuranceReport {
    pub organization: String,
    pub space_id: String,
    pub object_type: String,
    pub artifact_digest: String,
    pub confirmed_standards: Vec<String>,
    pub entries: Vec<AssuranceEntry>,
    pub outcome: RecheckOutcome,
    pub unassessed: bool,
    pub expired: bool,
}

/// 重核项（09.3 五项 + 主管方测评结论维度）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecheckItem {
    /// 适用范围（受控制度版本在范围内，适用条款签署齐备、未决冲突清零）
    Applicability,
    /// 分级（制品/证据分级标记）
    Classification,
    /// 跨域授权（跨空间发布或密级要求时须有有效期内的授权）
    CrossDomain,
    /// 签署独立性（复用 05 `may_sign`：签署人 ≠ 作者且为在岗 QA）
    SignerIndependence,
    /// 例外期限（09.1 豁免 / 09.2 例外：过期不豁免）
    ExceptionDeadline,
    /// 主管方测评结论（缺失/过期 → 未评定）
    Assessment,
}

impl RecheckItem {
    pub fn as_label(self) -> &'static str {
        match self {
            RecheckItem::Applicability => "适用范围",
            RecheckItem::Classification => "分级",
            RecheckItem::CrossDomain => "跨域授权",
            RecheckItem::SignerIndependence => "签署独立性",
            RecheckItem::ExceptionDeadline => "例外期限",
            RecheckItem::Assessment => "测评结论",
        }
    }

    pub const ALL: [RecheckItem; 6] = [
        RecheckItem::Applicability,
        RecheckItem::Classification,
        RecheckItem::CrossDomain,
        RecheckItem::SignerIndependence,
        RecheckItem::ExceptionDeadline,
        RecheckItem::Assessment,
    ];
}

/// 单项重核结论：通过 / 未通过 / 未评定（未评定既不是通过也不是失败）/ 待签署人判定
/// （只读显示面上尚无签署记录时，签署独立性不在读者身份下判定）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecheckStatus {
    Passed,
    Failed,
    Unassessed,
    /// 待签署人判定：尚无审批/晋升签署记录，签署独立性在签署（决策）时刻强制判定
    PendingSigner,
}

impl RecheckStatus {
    pub fn as_label(self) -> &'static str {
        match self {
            RecheckStatus::Passed => "通过",
            RecheckStatus::Failed => "未通过",
            RecheckStatus::Unassessed => UNASSESSED_LABEL,
            RecheckStatus::PendingSigner => "待签署人判定",
        }
    }
}

/// 整体重核结论。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecheckOutcome {
    Passed,
    Failed,
    Unassessed,
}

impl RecheckOutcome {
    pub fn as_label(self) -> &'static str {
        match self {
            RecheckOutcome::Passed => "通过",
            RecheckOutcome::Failed => "未通过",
            RecheckOutcome::Unassessed => UNASSESSED_LABEL,
        }
    }
}

/// 一项重核的结论与依据。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RecheckEntry {
    pub item: RecheckItem,
    pub status: RecheckStatus,
    /// 本项是否因过期而失效
    pub expired: bool,
    pub detail: String,
}

/// 重核报告（五项 + 测评结论维度逐项列出）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RecheckReport {
    pub organization: String,
    pub space_id: String,
    pub object_type: String,
    pub artifact_digest: String,
    pub entries: Vec<RecheckEntry>,
    pub outcome: RecheckOutcome,
    /// 显式未评定：**任一条目未评定**（缺制度版本或缺测评结论）——与聚合 `outcome` 解耦，
    /// 硬失败与未评定并存时整体结论是未通过，但未评定标志仍须显式给出。
    pub unassessed: bool,
    /// 任一项因过期失效
    pub expired: bool,
    /// 签署独立性待签署人判定（只读显示面：尚无签署记录；决策时刻强制判定）
    #[serde(default)]
    pub pending_signer: bool,
}

impl RecheckReport {
    /// 逐项摘要（错误与审计里指明哪一项失效）。
    pub fn summary(&self) -> String {
        self.entries
            .iter()
            .map(|e| {
                format!(
                    "{}={}{}",
                    e.item.as_label(),
                    e.status.as_label(),
                    if e.expired { "（过期）" } else { "" }
                )
            })
            .collect::<Vec<_>>()
            .join("、")
    }

    /// 未通过或未评定的项（按固定次序；待签署人判定不计入——它不是结论）。
    pub fn failed_items(&self) -> Vec<&'static str> {
        self.entries
            .iter()
            .filter(|e| matches!(e.status, RecheckStatus::Failed | RecheckStatus::Unassessed))
            .map(|e| e.item.as_label())
            .collect()
    }

    /// 未通过或未评定项的明细（`项：原因`），用于拒绝错误与审计。
    pub fn failed_details(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| matches!(e.status, RecheckStatus::Failed | RecheckStatus::Unassessed))
            .map(|e| format!("{}：{}", e.item.as_label(), e.detail))
            .collect()
    }
}

/// 重核输入（决策时刻的全部判定输入；不缓存任何旧判定）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RecheckContext {
    pub organization: String,
    pub space_id: String,
    pub target_space_id: String,
    pub object_type: String,
    pub artifact_digest: String,
    pub author: String,
    pub signer: String,
    /// 判定用的（主体, 空间）QA 对（服务端成员关系派生）
    pub qa: Vec<(String, String)>,
    pub now: u64,
}

/// 审计导出（未评定状态下仍可用，带未评定标志）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct QualityStatusExport {
    pub organization: String,
    pub space_id: String,
    pub object_type: String,
    pub artifact_digest: String,
    pub outcome: RecheckOutcome,
    pub unassessed: bool,
    pub expired: bool,
    pub entries: Vec<RecheckEntry>,
    /// 该制品的晋升历史（旧版可追溯）
    pub promotions: Vec<PromotionRecord>,
    /// 该制品的评价记录（核查结果回写）
    pub evaluations: Vec<EvaluationRecord>,
    pub note: String,
}

/// 制度版本状态：草稿（不参与钉版）或受控。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyVersionStatus {
    #[default]
    Draft,
    Controlled {
        by: String,
        at_ms: u64,
    },
}

/// 制度版本记录（一个（制度 ID × 版本）一代）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PolicyVersionRecord {
    pub policy_id: String,
    pub version: String,
    pub status: PolicyVersionStatus,
    pub source: String,
    pub registered_by: String,
    pub at_ms: u64,
}

impl PolicyVersionRecord {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("制度 {}@{}", self.policy_id, self.version);
        if !is_safe_id(&self.policy_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("{who} 的制度 ID 非法: {:?}", self.policy_id));
        }
        if !is_safe_version(&self.version, MAX_PROMOTION_VERSION_BYTES) {
            return Err(format!("{who} 的版本非法: {:?}", self.version));
        }
        check_text(&who, "来源", &self.source, MAX_PROMOTION_TEXT_BYTES)?;
        check_actor(&who, &self.registered_by)?;
        if !matches!(self.status, PolicyVersionStatus::Draft) {
            return Err(format!("{who} 登记时状态必须是草稿（受控走显式批准动作）"));
        }
        Ok(())
    }

    pub fn controlled(&self) -> bool {
        matches!(self.status, PolicyVersionStatus::Controlled { .. })
    }
}

/// 工单钉版记录（创建时钉最新受控版本；工单只钉一次）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WorkOrderPin {
    pub work_order_id: String,
    pub organization: String,
    pub space_id: String,
    pub policy_id: String,
    pub pinned_version: String,
    pub pinned_by: String,
    pub at_ms: u64,
}

/// 旧工单重放授权（带期限；须指向该工单钉死的版本）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReplayAuthorization {
    pub authorization_id: String,
    pub work_order_id: String,
    pub policy_id: String,
    pub version: String,
    pub authorized_by: String,
    pub valid_until_ms: u64,
    pub at_ms: u64,
}

/// 一次授权重放的执行记录（追加保留）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PolicyReplayRecord {
    pub replay_id: String,
    pub work_order_id: String,
    pub policy_id: String,
    /// 本次重放执行的版本（= 工单钉死的原版）
    pub version: String,
    /// 当前最新受控版本（新版并存可见）
    pub latest_version: Option<String>,
    pub authorized_by: String,
    pub by: String,
    pub at_ms: u64,
}

fn check_digest(who: &str, digest: &str) -> Result<(), String> {
    if digest.is_empty() || digest.len() > MAX_PROMOTION_DIGEST_BYTES {
        return Err(format!("{who} 缺制品摘要或摘要超长"));
    }
    Ok(())
}

fn check_actor(who: &str, actor: &str) -> Result<(), String> {
    if actor.trim().is_empty() || actor.len() > 64 {
        return Err(format!("{who} 的主体名非法: {actor:?}"));
    }
    Ok(())
}

fn check_text(who: &str, label: &str, text: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.len() > max {
        return Err(format!("{who} 的{label}为空或超过 {max} 字节"));
    }
    Ok(())
}

fn outcome_of(entries: &[RecheckEntry]) -> RecheckOutcome {
    if entries.iter().any(|e| e.status == RecheckStatus::Failed) {
        RecheckOutcome::Failed
    } else if entries.iter().any(|e| e.status == RecheckStatus::Unassessed) {
        RecheckOutcome::Unassessed
    } else {
        RecheckOutcome::Passed
    }
}

fn entry(item: RecheckItem, status: RecheckStatus, expired: bool, detail: String) -> RecheckEntry {
    RecheckEntry { item, status, expired, detail }
}

/// 09.3 质量证据中心存储：库阶段登记与晋升台账、分级标记、跨域授权、测评结论、
/// 测试结果与评价回写、分保范围确认与材料、制度版本与工单钉版重放。
/// 所有写方法登记与 WAL 重放共用同一校验。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PromotionStore {
    /// 库阶段登记（按 `组织/空间/摘要` 键保存）
    pub stage_entries: BTreeMap<String, StageEntry>,
    /// 晋升台账（按晋升序追加；历史保留）
    pub promotions: Vec<PromotionRecord>,
    /// 审批记录（追加保留；决策时刻重核结论与时刻随记录留存）
    #[serde(default)]
    pub approvals: Vec<ApprovalRecord>,
    /// 审批对象 → 制品摘要绑定（按 `种类:对象[#步骤]` 键保存）
    #[serde(default)]
    pub approval_bindings: BTreeMap<String, ApprovalBinding>,
    /// 分级标记（按 `组织/空间/摘要` 键保存，取最新一条）
    pub classifications: BTreeMap<String, ClassificationMark>,
    /// 分级标记历史（追加保留）
    pub classification_history: Vec<ClassificationMark>,
    /// 跨域授权（按授权 ID 保存）
    pub cross_domain: BTreeMap<String, CrossDomainApproval>,
    /// 主管方测评结论（按记录 ID 保存）
    pub assessments: BTreeMap<String, AssessmentRecord>,
    #[serde(default)]
    pub last_assessment_ids: BTreeMap<String, String>,
    /// 审批时可见的现行构建，空串代表当时没有可签构建。
    #[serde(default)]
    pub approval_builds: BTreeMap<String, String>,
    /// 测试登记时同一构建的全部运行水位，含覆盖采用但非本类末条的运行。
    #[serde(default)]
    pub tested_run_counts: BTreeMap<String, usize>,
    /// 测试结果记录（按记录 ID 保存）
    pub test_results: BTreeMap<String, TestResultRecord>,
    /// 每个组织/空间/摘要最后登记的结果。记录 ID 由调用方提供，不能决定同毫秒先后。
    #[serde(default)]
    pub last_test_ids: BTreeMap<String, String>,
    /// 评价记录（追加保留）
    pub evaluations: Vec<EvaluationRecord>,
    /// 分保适用制度与范围确认（按确认 ID 保存）
    pub assurance_scopes: BTreeMap<String, AssuranceScopeConfirmation>,
    /// 分保材料（按材料 ID 保存）
    pub assurance_materials: BTreeMap<String, AssuranceMaterials>,
    /// 制度版本（按 `制度 ID@版本` 键保存）
    pub policy_versions: BTreeMap<String, PolicyVersionRecord>,
    /// 工单钉版（按工单 ID 保存）
    pub work_order_pins: BTreeMap<String, WorkOrderPin>,
    /// 重放授权（按授权 ID 保存）
    pub replay_authorizations: BTreeMap<String, ReplayAuthorization>,
    /// 授权重放执行记录（追加保留）
    pub replays: Vec<PolicyReplayRecord>,
}

mod product;

impl PromotionStore {
    /// 复合键：`组织/空间/摘要`（组织与空间是安全标识，不含 `/`，编码无歧义）。
    pub fn stage_key(organization: &str, space_id: &str, artifact_digest: &str) -> String {
        format!("{organization}/{space_id}/{artifact_digest}")
    }

    /// 制度版本复合键：`制度 ID@版本`。
    pub fn policy_key(policy_id: &str, version: &str) -> String {
        format!("{policy_id}@{version}")
    }

    /// 制品入库登记（开发库）：键已存在拒绝。**作者基准取入库登记人（认证调用方）**，
    /// 不接受自报作者——否则 QA 把自己写成别人再自签，独立签署形同自签。
    pub fn register_stage(&mut self, entry: StageEntry) -> Result<(), String> {
        self.register_stage_inner(entry, None)
    }

    pub(crate) fn register_stage_inner(&mut self, entry: StageEntry, history: Option<crate::wal::LegacyReplay>) -> Result<(), String> {
        if history.is_none() && entry.stage != LibraryStage::Dev {
            return Err("首次登记必须是开发库，受控库和产品库须逐级晋升".into());
        }
        entry.validate()?;
        if entry.author != entry.registered_by {
            return Err(format!(
                "制品 {} 的作者基准必须是入库登记人 {}（认证调用方），不接受自报作者 {:?}——自报作者会让独立签署形同自签",
                entry.artifact_digest, entry.registered_by, entry.author
            ));
        }
        let key = Self::stage_key(&entry.organization, &entry.space_id, &entry.artifact_digest);
        if self.stage_entries.contains_key(&key) {
            return Err(format!(
                "制品 {} 在空间 {} 已登记入库，拒绝重复入库",
                entry.artifact_digest, entry.space_id
            ));
        }
        self.stage_entries.insert(key, entry);
        Ok(())
    }

    /// 审批对象绑定键：`种类:对象[#步骤]`。
    pub fn approval_binding_key(kind: ApprovalObjectKind, object_id: &str, step_id: Option<&str>) -> String {
        match step_id {
            Some(step) => format!("{}:{object_id}#{step}", kind.as_key()),
            None => format!("{}:{object_id}", kind.as_key()),
        }
    }

    /// 审批对象 → 制品摘要绑定登记（09.3）：键唯一；绑定存在时该对象的审批在决策时刻
    /// 强制重核。
    pub fn bind_approval_object(&mut self, binding: ApprovalBinding) -> Result<(), String> {
        binding.validate()?;
        let key = Self::approval_binding_key(binding.kind, &binding.object_id, binding.step_id.as_deref());
        if self.approval_bindings.contains_key(&key) {
            return Err(format!("审批对象 {key} 已绑定制品摘要，拒绝重复绑定"));
        }
        self.approval_bindings.insert(key, binding);
        Ok(())
    }

    /// 审批对象绑定的制品摘要（无绑定返回 `None`——05/07 既有语义不变）。
    pub fn approval_binding(
        &self,
        kind: ApprovalObjectKind,
        object_id: &str,
        step_id: Option<&str>,
    ) -> Option<&ApprovalBinding> {
        self.approval_bindings
            .get(&Self::approval_binding_key(kind, object_id, step_id))
    }

    /// 该（组织/空间/摘要）**已记录的实际签署人**：最近一条晋升或审批记录的签署人
    /// （按（时刻, 记录 ID）取最大，同刻优先审批）。只读显示面的签署独立性按此判定，
    /// 不按读者身份。返回（签署人, 来源说明）。
    pub fn recorded_signer(&self, organization: &str, space_id: &str, artifact_digest: &str) -> Option<(String, String)> {
        let best = self
            .promotions
            .iter()
            .filter(|p| {
                p.organization == organization && p.space_id == space_id && p.artifact_digest == artifact_digest
            })
            .map(|p| (p.at_ms, 0u8, p.promotion_id.as_str(), p.signer.as_str(), "晋升"))
            .chain(
                self.approvals
                    .iter()
                    .filter(|a| {
                        a.organization == organization
                            && a.space_id == space_id
                            && a.artifact_digest == artifact_digest
                    })
                    .map(|a| (a.at_ms, 1u8, a.approval_id.as_str(), a.approver.as_str(), "审批")),
            )
            .max_by_key(|(at, rank, id, _, _)| (*at, *rank, *id));
        best.map(|(_, _, id, signer, kind)| (signer.to_string(), format!("{kind} {id}")))
    }

    /// 制品当前所在库阶段。
    pub fn stage_of(&self, organization: &str, space_id: &str, artifact_digest: &str) -> Option<&StageEntry> {
        self.stage_entries
            .get(&Self::stage_key(organization, space_id, artifact_digest))
    }

    /// 分级标记登记：与当前标记完全相同拒绝（无变化）；变更时旧标记进历史。
    pub fn set_classification(&mut self, mark: ClassificationMark) -> Result<(), String> {
        mark.validate()?;
        let key = Self::stage_key(&mark.organization, &mark.space_id, &mark.artifact_digest);
        if self.classifications.get(&key) == Some(&mark) {
            return Err(format!("分级标记未变化，拒绝重复登记: {key}"));
        }
        self.classification_history.push(mark.clone());
        self.classifications.insert(key, mark);
        Ok(())
    }

    /// 跨域授权登记：授权 ID 唯一；登记时已过期拒绝（`expired`）。
    pub fn register_cross_domain_approval(&mut self, approval: CrossDomainApproval) -> Result<(), String> {
        approval.validate()?;
        if approval.valid_until_ms <= approval.at_ms {
            return Err(format!(
                "{AUDIT_LABEL_QUALITY_EXPIRED}: 跨域授权 {} 登记时已过期（截止 {} ≤ 登记 {}），过期授权不得冒充在档",
                approval.approval_id, approval.valid_until_ms, approval.at_ms
            ));
        }
        if self.cross_domain.contains_key(&approval.approval_id) {
            return Err(format!("跨域授权已存在，拒绝重复登记: {}", approval.approval_id));
        }
        self.cross_domain.insert(approval.approval_id.clone(), approval);
        Ok(())
    }

    /// 主管方测评结论登记：记录 ID 唯一；登记时已过期拒绝（`expired`）。
    pub fn register_assessment(&mut self, record: AssessmentRecord) -> Result<(), String> {
        record.validate()?;
        if record.valid_until_ms <= record.at_ms {
            return Err(format!(
                "{AUDIT_LABEL_QUALITY_EXPIRED}: 测评结论 {} 登记时已过期（截止 {} ≤ 登记 {}），拒绝登记",
                record.assessment_id, record.valid_until_ms, record.at_ms
            ));
        }
        if self.assessments.contains_key(&record.assessment_id) {
            return Err(format!("测评结论已存在，拒绝重复登记: {}", record.assessment_id));
        }
        let key = Self::stage_key(&record.organization, &record.space_id, &record.artifact_digest);
        self.last_assessment_ids.insert(key, record.assessment_id.clone());
        self.assessments.insert(record.assessment_id.clone(), record);
        Ok(())
    }

    /// 测试结果记录登记：记录 ID 唯一；测试项须非空且 ID 唯一。
    pub fn register_test_result(&mut self, record: TestResultRecord) -> Result<(), String> {
        record.validate()?;
        if self.test_results.contains_key(&record.result_id) {
            return Err(format!("测试结果已存在，拒绝重复登记: {}", record.result_id));
        }
        let key = Self::stage_key(&record.organization, &record.space_id, &record.artifact_digest);
        self.last_test_ids.insert(key, record.result_id.clone());
        self.test_results.insert(record.result_id.clone(), record);
        Ok(())
    }

    /// 该制品最后登记的结果。旧快照缺顺序时保留原查询口径，准出另拒绝歧义。
    pub fn latest_test_result(
        &self,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
    ) -> Option<&TestResultRecord> {
        let key = Self::stage_key(organization, space_id, artifact_digest);
        if let Some(id) = self.last_test_ids.get(&key) {
            return self.test_results.get(id).filter(|r| r.organization == organization
                && r.space_id == space_id && r.artifact_digest == artifact_digest);
        }
        self.test_results
            .values()
            .filter(|r| {
                r.organization == organization
                    && r.space_id == space_id
                    && r.artifact_digest == artifact_digest
            })
            .max_by_key(|r| (r.at_ms, r.result_id.as_str()))
    }

    /// 该制品最近一条评价记录。
    pub fn latest_evaluation(
        &self,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
    ) -> Option<&EvaluationRecord> {
        self.evaluations
            .iter().rev()
            .find(|e| {
                e.organization == organization
                    && e.space_id == space_id
                    && e.artifact_digest == artifact_digest
            })
    }

    /// 发布前质量门禁（1.06）：达标只从测试结果记录推导（进程退出码不作判据）；
    /// 无记录视为未达标；核查结果回写评价记录（追加保留）。评价 ID 唯一。
    pub fn release_quality_gate(
        &mut self,
        evaluation_id: &str,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        subject: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<ReleaseGateReport, String> {
        if !is_safe_id(evaluation_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("评价 ID 非法: {evaluation_id:?}"));
        }
        if !is_safe_id(organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(space_id, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("评价 {evaluation_id} 的组织/空间 ID 非法"));
        }
        check_digest(&format!("评价 {evaluation_id}"), artifact_digest)?;
        check_text(&format!("评价 {evaluation_id}"), "评价条目", subject, MAX_PROMOTION_TEXT_BYTES)?;
        check_actor(&format!("评价 {evaluation_id}"), by)?;
        if self.evaluations.iter().any(|e| e.evaluation_id == evaluation_id) {
            return Err(format!("评价已存在，拒绝重复回写: {evaluation_id}"));
        }
        let result = self
            .latest_test_result(organization, space_id, artifact_digest)
            .cloned();
        let (total, passed, failed, met, reason, evidence_ref, exit) = match &result {
            None => (
                0,
                0,
                0,
                false,
                format!("无测试结果记录——发布前须有测试结果记录（无记录视为未达标）"),
                String::new(),
                None,
            ),
            Some(r) => {
                let met = r.met();
                let reason = if met {
                    format!(
                        "测试结果 {} 达标：{} 项全部通过（进程退出码 {} 仅入档，不作判据）",
                        r.result_id,
                        r.total(),
                        r.process_exit_code
                    )
                } else {
                    format!(
                        "测试结果 {} 未达标：{} 项中失败 {} 项（进程退出码 {} 不作判据——退出码 0 也不能放行）",
                        r.result_id,
                        r.total(),
                        r.failed(),
                        r.process_exit_code
                    )
                };
                (r.total(), r.passed(), r.failed(), met, reason, r.result_id.clone(), Some(r.process_exit_code))
            }
        };
        let evaluation = EvaluationRecord {
            evaluation_id: evaluation_id.to_string(),
            organization: organization.to_string(),
            space_id: space_id.to_string(),
            artifact_digest: artifact_digest.to_string(),
            subject: subject.to_string(),
            met,
            evidence_ref,
            detail: reason.clone(),
            by: by.to_string(),
            at_ms,
        };
        self.evaluations.push(evaluation.clone());
        Ok(ReleaseGateReport {
            organization: organization.to_string(),
            space_id: space_id.to_string(),
            artifact_digest: artifact_digest.to_string(),
            subject: subject.to_string(),
            result,
            process_exit_code: exit,
            total,
            passed,
            failed,
            met,
            reason,
            evaluation,
        })
    }

    /// 分保适用制度与范围确认（6.14 前置）：所列制度版本必须存在、受控且适用范围
    /// 匹配本次（组织/空间/对象类型）；确认 ID 唯一。
    pub fn confirm_assurance_scope(
        &mut self,
        confirmation: AssuranceScopeConfirmation,
        standards: &StandardsStore,
    ) -> Result<(), String> {
        confirmation.validate()?;
        if self.assurance_scopes.contains_key(&confirmation.confirmation_id) {
            return Err(format!(
                "分保范围确认已存在，拒绝重复确认: {}",
                confirmation.confirmation_id
            ));
        }
        for key in &confirmation.standards {
            let Some(record) = standards.standards.get(key) else {
                return Err(format!(
                    "分保范围确认 {} 引用的制度版本不存在: {key}",
                    confirmation.confirmation_id
                ));
            };
            if !record.controlled() {
                return Err(format!(
                    "分保范围确认 {} 引用的制度版本 {key} 未受控（草稿不参与核查）",
                    confirmation.confirmation_id
                ));
            }
            if !record.scope.matches(
                &confirmation.organization,
                &confirmation.space_id,
                &confirmation.object_type,
            ) {
                return Err(format!(
                    "分保范围确认 {} 引用的制度版本 {key} 适用范围不匹配（组织 {}/空间 {}/对象类型 {}）",
                    confirmation.confirmation_id,
                    confirmation.organization,
                    confirmation.space_id,
                    confirmation.object_type
                ));
            }
        }
        self.assurance_scopes
            .insert(confirmation.confirmation_id.clone(), confirmation);
        Ok(())
    }

    /// 分保材料登记：材料 ID 唯一；审计与测评材料引用须非空。
    pub fn register_assurance_materials(&mut self, materials: AssuranceMaterials) -> Result<(), String> {
        materials.validate()?;
        if self.assurance_materials.contains_key(&materials.materials_id) {
            return Err(format!("分保材料已存在，拒绝重复登记: {}", materials.materials_id));
        }
        self.assurance_materials
            .insert(materials.materials_id.clone(), materials);
        Ok(())
    }

    /// 该（组织/空间/对象类型/摘要）的分保范围确认（最近一条）。
    pub fn assurance_confirmation(
        &self,
        organization: &str,
        space_id: &str,
        object_type: &str,
        artifact_digest: &str,
    ) -> Option<&AssuranceScopeConfirmation> {
        self.assurance_scopes
            .values()
            .filter(|c| {
                c.organization == organization
                    && c.space_id == space_id
                    && c.object_type == object_type
                    && c.artifact_digest == artifact_digest
            })
            .max_by_key(|c| (c.at_ms, c.confirmation_id.as_str()))
    }

    /// 分保/分级核查（6.14）：**先确认适用制度和范围**，未确认拒绝进入后续核查；
    /// 确认后逐项验分级标记、跨域审批、审计材料与测评材料，缺项逐项列出。
    pub fn assurance_check(
        &self,
        organization: &str,
        space_id: &str,
        object_type: &str,
        artifact_digest: &str,
        standards: &StandardsStore,
        now: u64,
    ) -> Result<AssuranceReport, String> {
        if !is_safe_id(organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(space_id, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(object_type, MAX_PROMOTION_ID_BYTES)
        {
            return Err("分保核查的组织/空间/对象类型非法".into());
        }
        check_digest("分保核查", artifact_digest)?;
        let Some(confirmation) = self.assurance_confirmation(organization, space_id, object_type, artifact_digest)
        else {
            return Err(format!(
                "未确认适用制度和范围：{organization}/{space_id}/{object_type} 上的制品 {artifact_digest} 没有分保范围确认记录——先确认适用制度与范围，再进入后续核查"
            ));
        };
        // 确认过的制度版本在核查时刻仍须受控且适用（不缓存确认时的判定）
        for key in &confirmation.standards {
            match standards.standards.get(key) {
                Some(record) if record.controlled() => {
                    if !record.scope.matches(organization, space_id, object_type) {
                        return Err(format!(
                            "分保核查被拒：已确认的制度版本 {key} 适用范围与本次核查范围不一致"
                        ));
                    }
                }
                _ => {
                    return Err(format!(
                        "分保核查被拒：已确认的制度版本 {key} 不存在或已不受控——须重新确认适用制度和范围"
                    ))
                }
            }
        }
        let mark = self
            .classifications
            .get(&Self::stage_key(organization, space_id, artifact_digest));
        let mut entries = Vec::new();
        // ① 分级标记
        entries.push(match mark {
            Some(mark) => assurance_entry(
                AssuranceItem::Classification,
                RecheckStatus::Passed,
                false,
                format!("分级标记 {}（标记人 {}，时刻 {}）", mark.level.as_label(), mark.marked_by, mark.at_ms),
            ),
            None => assurance_entry(
                AssuranceItem::Classification,
                RecheckStatus::Failed,
                false,
                format!("缺分级标记：制品 {artifact_digest} 在空间 {space_id} 未登记数据分级"),
            ),
        });
        // ② 跨域审批（密级要求时须有有效期内的授权）
        let required = mark.is_some_and(|m| m.level.requires_cross_domain());
        entries.push(if !required {
            assurance_entry(
                AssuranceItem::CrossDomain,
                RecheckStatus::Passed,
                false,
                "该分级不要求跨域审批".to_string(),
            )
        } else {
            let approval = self
                .cross_domain
                .values()
                .filter(|a| {
                    a.organization == organization
                        && a.space_id == space_id
                        && a.from_space_id == space_id
                        && a.artifact_digest == artifact_digest
                })
                .max_by_key(|a| (a.at_ms, a.approval_id.as_str()));
            match approval {
                Some(a) if a.valid_until_ms > now => assurance_entry(
                    AssuranceItem::CrossDomain,
                    RecheckStatus::Passed,
                    false,
                    format!("跨域审批 {} 在有效期内（截止 {} > 现在 {now}）", a.approval_id, a.valid_until_ms),
                ),
                Some(a) => assurance_entry(
                    AssuranceItem::CrossDomain,
                    RecheckStatus::Failed,
                    true,
                    format!(
                        "跨域审批 {} 已过期（截止 {} ≤ 现在 {now}），过期不授权",
                        a.approval_id, a.valid_until_ms
                    ),
                ),
                None => assurance_entry(
                    AssuranceItem::CrossDomain,
                    RecheckStatus::Failed,
                    false,
                    format!("缺跨域审批：该分级要求跨域授权，制品 {artifact_digest} 无授权记录"),
                ),
            }
        });
        // ③ 审计材料 / ④ 测评材料
        let materials = self
            .assurance_materials
            .values()
            .filter(|m| {
                m.organization == organization
                    && m.space_id == space_id
                    && m.artifact_digest == artifact_digest
            })
            .max_by_key(|m| (m.at_ms, m.materials_id.as_str()));
        entries.push(match materials {
            Some(m) if !m.audit_ref.trim().is_empty() => assurance_entry(
                AssuranceItem::Audit,
                RecheckStatus::Passed,
                false,
                format!("审计材料 {}（登记 {}）", m.audit_ref, m.materials_id),
            ),
            _ => assurance_entry(
                AssuranceItem::Audit,
                RecheckStatus::Failed,
                false,
                format!("缺审计材料：制品 {artifact_digest} 没有审计材料登记"),
            ),
        });
        entries.push(match materials {
            Some(m) if !m.assessment_ref.trim().is_empty() => assurance_entry(
                AssuranceItem::AssessmentMaterials,
                RecheckStatus::Passed,
                false,
                format!("测评材料 {}（登记 {}）", m.assessment_ref, m.materials_id),
            ),
            _ => assurance_entry(
                AssuranceItem::AssessmentMaterials,
                RecheckStatus::Unassessed,
                false,
                format!("{UNASSESSED_LABEL}：缺测评材料，制品 {artifact_digest} 没有测评材料登记"),
            ),
        });
        let outcome = if entries.iter().any(|e| e.status == RecheckStatus::Failed) {
            RecheckOutcome::Failed
        } else if entries.iter().any(|e| e.status == RecheckStatus::Unassessed) {
            RecheckOutcome::Unassessed
        } else {
            RecheckOutcome::Passed
        };
        Ok(AssuranceReport {
            organization: organization.to_string(),
            space_id: space_id.to_string(),
            object_type: object_type.to_string(),
            artifact_digest: artifact_digest.to_string(),
            confirmed_standards: confirmation.standards.clone(),
            entries,
            outcome,
            unassessed: outcome == RecheckOutcome::Unassessed,
            expired: outcome != RecheckOutcome::Passed
                && self
                    .cross_domain
                    .values()
                    .any(|a| a.artifact_digest == artifact_digest && a.valid_until_ms <= now),
        })
    }

    /// 制度版本登记（草稿态）：键已存在拒绝。
    pub fn register_policy_version(&mut self, record: PolicyVersionRecord) -> Result<(), String> {
        record.validate()?;
        let key = Self::policy_key(&record.policy_id, &record.version);
        if self.policy_versions.contains_key(&key) {
            return Err(format!("制度版本已存在，拒绝重复登记: {key}"));
        }
        self.policy_versions.insert(key, record);
        Ok(())
    }

    /// 制度版本受控：草稿 → 受控；已受控拒绝重复批准。
    pub fn control_policy_version(
        &mut self,
        policy_id: &str,
        version: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<PolicyVersionRecord, String> {
        if by.trim().is_empty() {
            return Err(format!("制度 {policy_id}@{version} 的批准人不能为空"));
        }
        let key = Self::policy_key(policy_id, version);
        let record = self
            .policy_versions
            .get_mut(&key)
            .ok_or_else(|| format!("制度版本不存在: {key}"))?;
        if let PolicyVersionStatus::Controlled { by: prev, .. } = &record.status {
            return Err(format!("制度版本 {key} 已受控（批准人 {prev}），拒绝重复批准"));
        }
        record.status = PolicyVersionStatus::Controlled { by: by.to_string(), at_ms };
        Ok(record.clone())
    }

    /// 该制度当前最新受控版本（按（受控时刻, 版本）取最大）。
    pub fn latest_controlled_policy_version(&self, policy_id: &str) -> Option<&PolicyVersionRecord> {
        self.policy_versions
            .values()
            .filter(|r| r.policy_id == policy_id && r.controlled())
            .max_by_key(|r| {
                let at = match &r.status {
                    PolicyVersionStatus::Controlled { at_ms, .. } => *at_ms,
                    PolicyVersionStatus::Draft => 0,
                };
                (at, r.version.as_str())
            })
    }

    /// 工单钉版（9.03）：创建时钉该制度**最新受控版本**；工单只钉一次。
    pub fn pin_work_order(
        &mut self,
        work_order_id: &str,
        organization: &str,
        space_id: &str,
        policy_id: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<WorkOrderPin, String> {
        if !is_safe_id(work_order_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("工单 ID 非法: {work_order_id:?}"));
        }
        if !is_safe_id(organization, MAX_PROMOTION_ID_BYTES)
            || !is_safe_id(space_id, MAX_PROMOTION_ID_BYTES)
        {
            return Err(format!("工单 {work_order_id} 的组织/空间 ID 非法"));
        }
        if !is_safe_id(policy_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("工单 {work_order_id} 的制度 ID 非法: {policy_id:?}"));
        }
        check_actor(&format!("工单 {work_order_id}"), by)?;
        if self.work_order_pins.contains_key(work_order_id) {
            return Err(format!("工单 {work_order_id} 已钉版，拒绝重复钉版"));
        }
        let Some(latest) = self.latest_controlled_policy_version(policy_id).cloned() else {
            return Err(format!(
                "制度 {policy_id} 没有受控版本，工单 {work_order_id} 无法钉版（草稿不参与钉版）"
            ));
        };
        let pin = WorkOrderPin {
            work_order_id: work_order_id.to_string(),
            organization: organization.to_string(),
            space_id: space_id.to_string(),
            policy_id: policy_id.to_string(),
            pinned_version: latest.version,
            pinned_by: by.to_string(),
            at_ms,
        };
        self.work_order_pins.insert(work_order_id.to_string(), pin.clone());
        Ok(pin)
    }

    /// 重放授权登记：授权 ID 唯一；须指向该工单钉死的制度版本；登记时已过期拒绝。
    pub fn register_replay_authorization(&mut self, auth: ReplayAuthorization) -> Result<(), String> {
        if !is_safe_id(&auth.authorization_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("重放授权 ID 非法: {:?}", auth.authorization_id));
        }
        if !is_safe_id(&auth.work_order_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("重放授权的工单 ID 非法: {:?}", auth.work_order_id));
        }
        if !is_safe_id(&auth.policy_id, MAX_PROMOTION_ID_BYTES)
            || !is_safe_version(&auth.version, MAX_PROMOTION_VERSION_BYTES)
        {
            return Err(format!("重放授权 {} 的制度 ID/版本非法", auth.authorization_id));
        }
        check_actor(&format!("重放授权 {}", auth.authorization_id), &auth.authorized_by)?;
        if auth.valid_until_ms <= auth.at_ms {
            return Err(format!(
                "{AUDIT_LABEL_QUALITY_EXPIRED}: 重放授权 {} 登记时已过期（截止 {} ≤ 登记 {}），拒绝登记",
                auth.authorization_id, auth.valid_until_ms, auth.at_ms
            ));
        }
        if self.replay_authorizations.contains_key(&auth.authorization_id) {
            return Err(format!("重放授权已存在，拒绝重复登记: {}", auth.authorization_id));
        }
        let Some(pin) = self.work_order_pins.get(&auth.work_order_id) else {
            return Err(format!(
                "重放授权 {} 的工单 {} 未钉版，无原版可重放",
                auth.authorization_id, auth.work_order_id
            ));
        };
        if pin.policy_id != auth.policy_id || pin.pinned_version != auth.version {
            return Err(format!(
                "重放授权 {} 只能授权该工单钉死的原版 {}@{}（请求 {}@{}）",
                auth.authorization_id, pin.policy_id, pin.pinned_version, auth.policy_id, auth.version
            ));
        }
        self.replay_authorizations
            .insert(auth.authorization_id.clone(), auth);
        Ok(())
    }

    /// 旧工单在授权下重放原版（9.03）：未授权/授权过期一律拒绝（`replay-denied`）；
    /// 重放执行的是工单钉死的版本，不随新版改变。重放 ID 唯一。
    pub fn replay_work_order(
        &mut self,
        replay_id: &str,
        work_order_id: &str,
        by: &str,
        now: u64,
    ) -> Result<PolicyReplayRecord, String> {
        if !is_safe_id(replay_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("重放 ID 非法: {replay_id:?}"));
        }
        if !is_safe_id(work_order_id, MAX_PROMOTION_ID_BYTES) {
            return Err(format!("重放 ID {replay_id} 的工单 ID 非法: {work_order_id:?}"));
        }
        check_actor(&format!("重放 {replay_id}"), by)?;
        if self.replays.iter().any(|r| r.replay_id == replay_id) {
            return Err(format!("重放记录已存在，拒绝重复重放: {replay_id}"));
        }
        let Some(pin) = self.work_order_pins.get(work_order_id).cloned() else {
            return Err(format!(
                "{AUDIT_LABEL_REPLAY_DENIED}: 工单 {work_order_id} 未钉版，无原版可重放"
            ));
        };
        let authorization = self
            .replay_authorizations
            .values()
            .filter(|a| a.work_order_id == work_order_id && a.valid_until_ms > now)
            .max_by_key(|a| (a.at_ms, a.authorization_id.as_str()))
            .cloned();
        let Some(authorization) = authorization else {
            let expired = self
                .replay_authorizations
                .values()
                .filter(|a| a.work_order_id == work_order_id)
                .max_by_key(|a| (a.at_ms, a.authorization_id.as_str()));
            return Err(match expired {
                Some(a) => format!(
                    "{AUDIT_LABEL_REPLAY_DENIED}: 工单 {work_order_id} 的重放授权 {} 已过期（截止 {} ≤ 现在 {now}），未授权重放被拒",
                    a.authorization_id, a.valid_until_ms
                ),
                None => format!(
                    "{AUDIT_LABEL_REPLAY_DENIED}: 工单 {work_order_id} 没有重放授权，未授权重放被拒——旧工单只能在授权下重放原版"
                ),
            });
        };
        let latest_version = self
            .latest_controlled_policy_version(&pin.policy_id)
            .map(|r| r.version.clone());
        let record = PolicyReplayRecord {
            replay_id: replay_id.to_string(),
            work_order_id: work_order_id.to_string(),
            policy_id: pin.policy_id.clone(),
            version: pin.pinned_version.clone(),
            latest_version,
            authorized_by: authorization.authorized_by.clone(),
            by: by.to_string(),
            at_ms: now,
        };
        self.replays.push(record.clone());
        Ok(record)
    }

    /// 晋升/审批重核（09.3 核心，**决策时刻**）：五项 + 测评结论维度逐项重算，不缓存任何
    /// 旧判定；签署独立性按本次签署人 `ctx.signer`（认证调用方）判定。
    pub fn recheck(
        &self,
        ctx: &RecheckContext,
        standards: &StandardsStore,
        provenance: &ProvenanceStore,
    ) -> RecheckReport {
        self.recheck_inner(ctx, Some(ctx.signer.as_str()), standards, provenance)
    }

    /// 只读显示/导出的重核：签署独立性按**已记录的实际签署人**（最近一条晋升或审批记录）
    /// 判定，不按读者身份；尚无签署记录时该项为 `PendingSigner`（待签署人判定），不参与
    /// 整体结论（签署时刻在晋升/审批路径强制判定）。
    pub fn recheck_display(
        &self,
        ctx: &RecheckContext,
        standards: &StandardsStore,
        provenance: &ProvenanceStore,
    ) -> RecheckReport {
        let recorded = self.recorded_signer(&ctx.organization, &ctx.space_id, &ctx.artifact_digest);
        self.recheck_inner(ctx, recorded.as_ref().map(|(signer, _)| signer.as_str()), standards, provenance)
    }

    fn recheck_inner(
        &self,
        ctx: &RecheckContext,
        signer: Option<&str>,
        standards: &StandardsStore,
        provenance: &ProvenanceStore,
    ) -> RecheckReport {
        let mut entries = Vec::new();
        let listing = standards.applicability(&ctx.organization, &ctx.space_id, &ctx.object_type, ctx.now);
        let applied: Vec<&ClauseApplicability> = listing
            .iter()
            .filter(|a| matches!(a.status, ClauseCompliance::Applied))
            .collect();

        // ① 适用范围：受控制度版本在范围内 + 适用条款签署齐备 + 未决冲突清零
        entries.push(if listing.is_empty() {
            entry(
                RecheckItem::Applicability,
                RecheckStatus::Unassessed,
                false,
                format!(
                    "{UNASSESSED_LABEL}：缺制度版本——组织 {}/空间 {}/对象类型 {} 没有受控标准版本适用（草稿标准不参与核查）",
                    ctx.organization, ctx.space_id, ctx.object_type
                ),
            )
        } else {
            let clause_refs: Vec<&str> = applied.iter().map(|a| a.clause_id.as_str()).collect();
            let proofs: Vec<(&str, &str, u64)> = standards
                .signoffs
                .iter()
                .map(|s| (s.clause_id.as_str(), s.digest.as_str(), s.valid_until_ms))
                .collect();
            let missing: Vec<String> = applied
                .iter()
                .filter(|a| {
                    !standards.signoffs.iter().any(|s| {
                        s.clause_id == a.clause_id
                            && s.digest == ctx.artifact_digest
                            && s.valid_until_ms > ctx.now
                    })
                })
                .map(|a| a.clause_id.clone())
                .collect();
            let open_conflicts: Vec<String> = standards
                .open_conflicts()
                .into_iter()
                .filter(|p| clause_refs.contains(&p.left.as_str()) && clause_refs.contains(&p.right.as_str()))
                .map(|p| format!("{}/{}", p.left, p.right))
                .collect();
            if !missing.is_empty() || !open_conflicts.is_empty() {
                entry(
                    RecheckItem::Applicability,
                    RecheckStatus::Failed,
                    false,
                    format!(
                        "适用范围核查未通过：适用条款缺有效签署 {}（核查摘要 {}）；未裁决冲突 {}",
                        if missing.is_empty() { "无".to_string() } else { missing.join("、") },
                        ctx.artifact_digest,
                        if open_conflicts.is_empty() { "无".to_string() } else { open_conflicts.join("、") },
                    ),
                )
            } else if clause_refs.is_empty() {
                entry(
                    RecheckItem::Applicability,
                    RecheckStatus::Passed,
                    false,
                    "适用条款全部经未过期豁免，条款面无缺项".to_string(),
                )
            } else if clause_check::supported(&clause_refs, &ctx.artifact_digest, ctx.now, &proofs) {
                entry(
                    RecheckItem::Applicability,
                    RecheckStatus::Passed,
                    false,
                    format!(
                        "适用条款 {} 条签署齐备（核查摘要 {}）",
                        clause_refs.len(),
                        ctx.artifact_digest
                    ),
                )
            } else {
                entry(
                    RecheckItem::Applicability,
                    RecheckStatus::Failed,
                    false,
                    format!("适用条款签署不齐备（核查摘要 {}）", ctx.artifact_digest),
                )
            }
        });

        // ② 分级标记
        let mark = self
            .classifications
            .get(&Self::stage_key(&ctx.organization, &ctx.space_id, &ctx.artifact_digest));
        entries.push(match mark {
            Some(mark) => entry(
                RecheckItem::Classification,
                RecheckStatus::Passed,
                false,
                format!("分级标记 {}（标记人 {}）", mark.level.as_label(), mark.marked_by),
            ),
            None => entry(
                RecheckItem::Classification,
                RecheckStatus::Failed,
                false,
                format!(
                    "缺分级标记：制品 {} 在空间 {} 未登记数据分级",
                    ctx.artifact_digest, ctx.space_id
                ),
            ),
        });

        // ③ 跨域授权：跨空间发布或密级要求时须有有效期内的授权
        let cross_domain_needed =
            ctx.target_space_id != ctx.space_id || mark.is_some_and(|m| m.level.requires_cross_domain());
        entries.push(if !cross_domain_needed {
            entry(
                RecheckItem::CrossDomain,
                RecheckStatus::Passed,
                false,
                "域内晋升且该分级不要求跨域授权".to_string(),
            )
        } else {
            let approval = self
                .cross_domain
                .values()
                .filter(|a| {
                    a.organization == ctx.organization
                        && a.space_id == ctx.target_space_id
                        && a.from_space_id == ctx.space_id
                        && a.artifact_digest == ctx.artifact_digest
                })
                .max_by_key(|a| (a.at_ms, a.approval_id.as_str()));
            match approval {
                Some(a) if a.valid_until_ms > ctx.now => entry(
                    RecheckItem::CrossDomain,
                    RecheckStatus::Passed,
                    false,
                    format!(
                        "跨域授权 {} 在有效期内（截止 {} > 现在 {}）",
                        a.approval_id, a.valid_until_ms, ctx.now
                    ),
                ),
                Some(a) => entry(
                    RecheckItem::CrossDomain,
                    RecheckStatus::Failed,
                    true,
                    format!(
                        "跨域授权 {} 已过期（截止 {} ≤ 现在 {}），过期不授权",
                        a.approval_id, a.valid_until_ms, ctx.now
                    ),
                ),
                None => entry(
                    RecheckItem::CrossDomain,
                    RecheckStatus::Failed,
                    false,
                    format!(
                        "缺跨域授权：{} → {} 的发布（制品 {}）没有授权记录",
                        ctx.space_id, ctx.target_space_id, ctx.artifact_digest
                    ),
                ),
            }
        });

        // ④ 签署独立性（复用 05 may_sign：签署人 ≠ 作者且为源空间在岗 QA）。决策路径按本次
        // 签署人判定；只读显示面按已记录的实际签署人判定，尚无签署记录则待签署人判定。
        let qa: Vec<(&str, &str)> = ctx.qa.iter().map(|(p, s)| (p.as_str(), s.as_str())).collect();
        entries.push(match signer {
            None => entry(
                RecheckItem::SignerIndependence,
                RecheckStatus::PendingSigner,
                false,
                format!(
                    "待签署人判定：制品 {} 在空间 {} 尚无审批/晋升签署记录——签署独立性在签署时刻强制判定（不按读者身份）",
                    ctx.artifact_digest, ctx.space_id
                ),
            ),
            Some(signer) => {
                if may_sign(signer, &ctx.author, &ctx.space_id, &qa) {
                    entry(
                        RecheckItem::SignerIndependence,
                        RecheckStatus::Passed,
                        false,
                        format!("签署人 {signer} 独立于作者 {}（在岗 QA）", ctx.author),
                    )
                } else {
                    let detail = if signer == ctx.author {
                        format!("签署人 {signer} 不得签署自己提交的制品")
                    } else if !qa.contains(&(signer, ctx.space_id.as_str())) {
                        format!("签署人 {signer} 不是空间 {} 的在岗 QA", ctx.space_id)
                    } else {
                        format!("签署人 {signer} 不满足独立签署的必要条件")
                    };
                    entry(RecheckItem::SignerIndependence, RecheckStatus::Failed, false, detail)
                }
            }
        });

        // ⑤ 例外期限：09.1 过期豁免不豁免、09.2 过期例外不豁免
        let mut failures: Vec<String> = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        let mut expired = false;
        for adjudication in &standards.adjudications {
            let Adjudication::Exempt { clause, valid_until_ms, .. } = &adjudication.outcome else {
                continue;
            };
            if *valid_until_ms > ctx.now || !listing.iter().any(|a| a.clause_id == *clause) {
                continue;
            }
            let proved = standards.signoffs.iter().any(|s| {
                s.clause_id == *clause && s.digest == ctx.artifact_digest && s.valid_until_ms > ctx.now
            });
            if proved {
                notes.push(format!(
                    "条款 {clause} 的豁免已过期（截止 {valid_until_ms} ≤ 现在 {}），但该条款已有有效签署，过期豁免不被依赖",
                    ctx.now
                ));
            } else {
                expired = true;
                failures.push(format!(
                    "条款 {clause} 的豁免已过期（截止 {valid_until_ms} ≤ 现在 {}）且无有效签署——过期豁免不豁免",
                    ctx.now
                ));
            }
        }
        let expired_exceptions: Vec<&crate::provenance::ProvenanceException> = provenance
            .exceptions
            .values()
            .filter(|e| {
                e.organization == ctx.organization
                    && e.space_id == ctx.space_id
                    && e.artifact_digest == ctx.artifact_digest
                    && e.valid_until_ms <= ctx.now
            })
            .collect();
        if !expired_exceptions.is_empty() {
            match provenance.release_gate(&ctx.organization, &ctx.space_id, &ctx.artifact_digest, &[], ctx.now) {
                Ok(report) => {
                    for exception in &expired_exceptions {
                        let relied = report
                            .gaps
                            .iter()
                            .any(|g| g.requirement == exception.requirement && g.waived_by.is_none());
                        if relied {
                            expired = true;
                            failures.push(format!(
                                "例外 {} 已过期（截止 {} ≤ 现在 {}），其覆盖的缺项 {} 仍未满足——过期例外不豁免",
                                exception.exception_id, exception.valid_until_ms, ctx.now, exception.requirement
                            ));
                        } else {
                            notes.push(format!(
                                "例外 {} 已过期（截止 {}），但缺项 {} 已由其他依据满足，过期例外不豁免也不影响结论",
                                exception.exception_id, exception.valid_until_ms, exception.requirement
                            ));
                        }
                    }
                }
                Err(msg) => failures.push(format!("来源准出核查失败，无法确认过期例外是否仍被依赖: {msg}")),
            }
        }
        entries.push(if !failures.is_empty() {
            entry(
                RecheckItem::ExceptionDeadline,
                RecheckStatus::Failed,
                expired,
                failures.join("；"),
            )
        } else if !notes.is_empty() {
            entry(
                RecheckItem::ExceptionDeadline,
                RecheckStatus::Passed,
                false,
                notes.join("；"),
            )
        } else {
            entry(
                RecheckItem::ExceptionDeadline,
                RecheckStatus::Passed,
                false,
                "无过期豁免/过期例外".to_string(),
            )
        });

        // 测评结论维度：缺失/过期 → 未评定；结论不通过 → 未通过
        let key = Self::stage_key(&ctx.organization, &ctx.space_id, &ctx.artifact_digest);
        let assessment = if let Some(id) = self.last_assessment_ids.get(&key) {
            self.assessments.get(id).filter(|a| a.organization == ctx.organization
                && a.space_id == ctx.space_id && a.artifact_digest == ctx.artifact_digest)
        } else {
            self.assessments.values().filter(|a| a.organization == ctx.organization
                && a.space_id == ctx.space_id && a.artifact_digest == ctx.artifact_digest)
                .max_by_key(|a| (a.at_ms, a.assessment_id.as_str()))
        };
        entries.push(match assessment {
            None => entry(
                RecheckItem::Assessment,
                RecheckStatus::Unassessed,
                false,
                format!(
                    "{UNASSESSED_LABEL}：缺主管方测评结论——制品 {} 在空间 {} 没有测评结论记录",
                    ctx.artifact_digest, ctx.space_id
                ),
            ),
            Some(a) if a.valid_until_ms <= ctx.now => entry(
                RecheckItem::Assessment,
                RecheckStatus::Unassessed,
                true,
                format!(
                    "{UNASSESSED_LABEL}：主管方测评结论 {} 已过期（截止 {} ≤ 现在 {}）",
                    a.assessment_id, a.valid_until_ms, ctx.now
                ),
            ),
            Some(a) if a.conclusion == AssessmentConclusion::Failed => entry(
                RecheckItem::Assessment,
                RecheckStatus::Failed,
                false,
                format!("主管方测评结论 {} 为不通过（主管方 {}）", a.assessment_id, a.authority),
            ),
            Some(a) => entry(
                RecheckItem::Assessment,
                RecheckStatus::Passed,
                false,
                format!("主管方测评结论 {} 通过（主管方 {}）", a.assessment_id, a.authority),
            ),
        });

        let outcome = outcome_of(&entries);
        RecheckReport {
            organization: ctx.organization.clone(),
            space_id: ctx.space_id.clone(),
            object_type: ctx.object_type.clone(),
            artifact_digest: ctx.artifact_digest.clone(),
            unassessed: entries.iter().any(|e| e.status == RecheckStatus::Unassessed),
            expired: entries.iter().any(|e| e.expired),
            pending_signer: entries.iter().any(|e| e.status == RecheckStatus::PendingSigner),
            entries,
            outcome,
        }
    }

    /// 审计导出：未评定状态下仍可用，带未评定标志与晋升/评价历史。签署独立性按已记录的
    /// 实际签署人判定（不按读者身份）。
    pub fn status_export(
        &self,
        ctx: &RecheckContext,
        standards: &StandardsStore,
        provenance: &ProvenanceStore,
    ) -> QualityStatusExport {
        let report = self.recheck_display(ctx, standards, provenance);
        let promotions: Vec<PromotionRecord> = self
            .promotion_history(&ctx.organization, &ctx.artifact_digest)
            .into_iter()
            .cloned()
            .collect();
        let evaluations: Vec<EvaluationRecord> = self
            .evaluations
            .iter()
            .filter(|e| {
                e.organization == ctx.organization
                    && e.space_id == ctx.space_id
                    && e.artifact_digest == ctx.artifact_digest
            })
            .cloned()
            .collect();
        let note = if report.unassessed {
            format!(
                "{UNASSESSED_LABEL}：{}（审计导出保留，未评定既不是通过也不是失败）",
                report.summary()
            )
        } else if report.pending_signer {
            format!(
                "{}（签署独立性待签署人判定——尚无签署记录，签署时刻强制判定）",
                report.summary()
            )
        } else {
            report.summary()
        };
        QualityStatusExport {
            organization: ctx.organization.clone(),
            space_id: ctx.space_id.clone(),
            object_type: ctx.object_type.clone(),
            artifact_digest: ctx.artifact_digest.clone(),
            outcome: report.outcome,
            unassessed: report.unassessed,
            expired: report.expired,
            entries: report.entries,
            promotions,
            evaluations,
            note,
        }
    }

    /// 该制品的晋升历史（旧版可追溯）。
    pub fn promotion_history(&self, organization: &str, artifact_digest: &str) -> Vec<&PromotionRecord> {
        self.promotions
            .iter()
            .filter(|p| p.organization == organization && p.artifact_digest == artifact_digest)
            .collect()
    }

    /// 逐级晋升（1.14 + 09.3）：制品摘要必须在当前阶段；同一摘要逐级晋升（越级被拒、
    /// 不得回退或重复）；五项重核在决策时刻重算，任一失效显式拒绝；产品库发布前须有
    /// 达标评价（1.06）。晋升记录追加保留，源库记录与旧版留存可查。
    pub fn promote(
        &mut self,
        req: &PromotionRequest,
        standards: &StandardsStore,
        provenance: &ProvenanceStore,
    ) -> Result<(PromotionRecord, RecheckReport), String> {
        self.promote_bound(req, standards, provenance, None, None)
            .map(|(record, report, _)| (record, report))
    }

    /// 直接晋升同样消费现行构建和报告，但不登记报告闸门台账，不能据此发布。
    pub fn promote_for_build(&mut self, req: &PromotionRequest, standards: &StandardsStore,
        provenance: &ProvenanceStore, builds: &crate::build::BuildStore,
        designs: &crate::design::DesignStore, requirements: &crate::requirements::RequirementStore,
    ) -> Result<(PromotionRecord, RecheckReport), String> {
        let inputs = (req.to_stage == LibraryStage::Product).then_some(crate::release::ReportInputs {
            gated: false, builds, designs, requirements,
        });
        self.promote_bound(req, standards, provenance, inputs, None)
            .map(|(record, report, _)| (record, report))
    }

    pub(crate) fn promote_bound(
        &mut self,
        req: &PromotionRequest,
        standards: &StandardsStore,
        provenance: &ProvenanceStore,
        reports: Option<crate::release::ReportInputs<'_>>,
        history: Option<crate::wal::LegacyReplay>,
    ) -> Result<(PromotionRecord, RecheckReport, Option<crate::release::ReportGateReport>), String> {
        req.validate()?;
        let who = format!("晋升 {}", req.promotion_id);
        if self.promotions.iter().any(|p| p.promotion_id == req.promotion_id) {
            return Err(format!("{who} 的晋升 ID 已存在，拒绝重复晋升"));
        }
        let Some(entry) = self.stage_of(&req.organization, &req.space_id, &req.artifact_digest).cloned() else {
            return Err(format!(
                "{who} 被拒：制品 {} 在空间 {} 未登记入库——制品摘要必须在当前阶段",
                req.artifact_digest, req.space_id
            ));
        };
        // 旧跨域 Product 不授予本地发布权。只允许报告入口按受控基线重新鉴定一次，
        // 不改写旧记录，所有同空间证据缺一不可；普通 Product 仍拒绝重复晋升。
        let requalify = history.is_none() && reports.as_ref().is_some_and(|i| i.gated)
            && entry.stage == LibraryStage::Product && req.to_stage == LibraryStage::Product
            && req.space_id == req.target_space_id && req.at_ms > entry.at_ms
            && self.promotions.iter().rev().find(|p| p.organization == req.organization
                && p.target_space_id == req.space_id && p.artifact_digest == req.artifact_digest
                && p.to_stage == LibraryStage::Product).is_some_and(|p| p.cross_domain
                    && p.space_id != req.space_id && p.from_stage == LibraryStage::Controlled
                    && p.at_ms == entry.at_ms && p.author == entry.author);
        let from_stage = if requalify { LibraryStage::Controlled } else { entry.stage };
        if req.to_stage.rank() > from_stage.rank() + 1 {
            return Err(format!(
                "{who} 越级发布被拒：制品当前在 {} 库，请求直接晋升到 {} 库——同一摘要须逐级晋升（dev→controlled→product）",
                from_stage.as_label(),
                req.to_stage.as_label()
            ));
        }
        if req.to_stage.rank() <= from_stage.rank() {
            return Err(format!(
                "{who} 被拒：制品当前在 {} 库，请求晋升到 {} 库——不得回退或重复晋升",
                from_stage.as_label(),
                req.to_stage.as_label()
            ));
        }
        if self.promotions.iter().any(|p| {
            p.organization == req.organization
                && p.space_id == req.space_id
                && p.artifact_digest == req.artifact_digest
                && p.from_stage == from_stage
                // 仅旧跨域库存本地复核时，先前出向另一空间的历史不算本地复核。
                && (!requalify || !p.cross_domain || p.target_space_id == req.target_space_id)
        }) {
            return Err(format!(
                "{who} 被拒：该制品已从该阶段晋升过（{} 库）——同一摘要逐级晋升，不重复",
                from_stage.as_label()
            ));
        }
        // 目标库阶段冲突前置检查（1.14）：跨空间晋升不得覆盖目标库已有的阶段条目——
        // 目标库已在更高的阶段是回退（不得静默降级），目标库差一级以上是目标库越级。
        let target_key = Self::stage_key(&req.organization, &req.target_space_id, &req.artifact_digest);
        if let Some(existing) = self.stage_entries.get(&target_key).filter(|_| !requalify) {
            if req.to_stage.rank() <= existing.stage.rank() {
                return Err(format!(
                    "{who} 被拒：目标库阶段冲突——制品 {} 在目标空间 {} 已在 {} 库，请求写入 {} 库，不得回退或重复",
                    req.artifact_digest,
                    req.target_space_id,
                    existing.stage.as_label(),
                    req.to_stage.as_label()
                ));
            }
            if req.to_stage.rank() > existing.stage.rank() + 1 {
                return Err(format!(
                    "{who} 越级发布被拒：制品 {} 在目标空间 {} 在 {} 库，请求直接写入 {} 库——目标库同一摘要须逐级晋升（dev→controlled→product）",
                    req.artifact_digest,
                    req.target_space_id,
                    existing.stage.as_label(),
                    req.to_stage.as_label()
                ));
            }
        }
        if req.to_stage == LibraryStage::Product {
            self.require_quality(&req.organization, &req.space_id, &req.artifact_digest, &who, req.at_ms, history.is_some())?;
        }
        let ctx = RecheckContext {
            organization: req.organization.clone(),
            space_id: req.space_id.clone(),
            target_space_id: req.target_space_id.clone(),
            object_type: req.object_type.clone(),
            artifact_digest: req.artifact_digest.clone(),
            author: entry.author.clone(),
            signer: req.signer.clone(),
            qa: req.qa.clone(),
            now: req.at_ms,
        };
        let report = self.recheck(&ctx, standards, provenance);
        if report.outcome != RecheckOutcome::Passed {
            let label = Self::decision_rejection_label(&report, AUDIT_LABEL_PROMOTION_REJECTED);
            return Err(format!(
                "{label}: {who} 被拒（重核未通过，逐项：{}）——失效项：{}；明细：{}",
                report.summary(),
                report.failed_items().join("、"),
                report.failed_details().join("；")
            ));
        }
        if req.to_stage == LibraryStage::Product && history.is_none() {
            if req.space_id != req.target_space_id {
                return Err(format!("{AUDIT_LABEL_PROMOTION_REJECTED}: 产品库须在同空间晋升，请先跨域转受控库"));
            }
            if reports.is_none() {
                return Err(format!("{AUDIT_LABEL_PROMOTION_REJECTED}: 直晋产品须提供现行构建与报告依据"));
            }
        }
        // 保持 09.3 → 报告 → 独立 QA → 来源的拒绝顺序，全部通过才改台账。
        use crate::release::ReportDecision;
        let decision = match &history {
            Some(replay) => ReportDecision::Legacy(replay),
            None if req.to_stage == LibraryStage::Product => ReportDecision::Product,
            None => ReportDecision::Current,
        };
        let gate = reports.as_ref().map(|inputs| crate::release::report_gate_for_decision(
            inputs.builds, inputs.designs, inputs.requirements,
            &req.organization, &req.space_id, &req.artifact_digest, decision,
        )).transpose()?;
        let build = reports.as_ref().zip(gate.as_ref()).map(|(inputs, gate)| &inputs.builds.builds[&gate.build_id]);
        if req.to_stage == LibraryStage::Product {
            if let (Some(inputs), Some(gate), None) = (&reports, &gate, &history) {
                gate.check_product_reports(inputs.builds, self)?;
            }
            if build.is_some() || history.is_none() {
                let approval = crate::release::qa_signoff_gate(self, standards, provenance, &req.organization,
                    &req.space_id, &req.target_space_id, &req.object_type, &req.artifact_digest, &req.qa, req.at_ms)?;
                if let (None, Some(build)) = (&history, build) {
                    self.check_product_approval(&approval, build, req.at_ms)?;
                }
            }
            if history.is_none() {
                self.require_product_source(provenance, &req.organization, &req.space_id,
                    &req.artifact_digest, build, req.at_ms)?;
            }
        }
        let record = PromotionRecord {
            promotion_id: req.promotion_id.clone(),
            organization: req.organization.clone(),
            space_id: req.space_id.clone(),
            target_space_id: req.target_space_id.clone(),
            artifact_digest: req.artifact_digest.clone(),
            from_stage,
            to_stage: req.to_stage,
            object_type: req.object_type.clone(),
            author: entry.author.clone(),
            signer: req.signer.clone(),
            cross_domain: req.target_space_id != req.space_id,
            at_ms: req.at_ms,
        };
        self.promotions.push(record.clone());
        self.stage_entries.insert(
            target_key,
            StageEntry {
                organization: req.organization.clone(),
                space_id: req.target_space_id.clone(),
                artifact_digest: req.artifact_digest.clone(),
                stage: req.to_stage,
                author: entry.author,
                registered_by: req.signer.clone(),
                at_ms: req.at_ms,
            },
        );
        Ok((record, report, gate))
    }

    /// 决策路径（晋升/审批）的拒绝标签：过期 → 未评定（整体结论为未评定时）→ 各自的拒绝
    /// 标签。硬失败与未评定并存时按硬失败归类（整体结论未通过），未评定在逐项明细里显式。
    fn decision_rejection_label(report: &RecheckReport, fallback: &'static str) -> &'static str {
        if report.expired {
            AUDIT_LABEL_QUALITY_EXPIRED
        } else if report.outcome == RecheckOutcome::Unassessed {
            AUDIT_LABEL_UNASSESSED
        } else {
            fallback
        }
    }

    /// 审批时刻重核（09.3）：带制品摘要的审批在**决策时刻**调用同一 `recheck`（签署人 =
    /// 认证调用方，作者取入库登记），任一不满足即拒绝审批并列明失效项，不落审批记录。
    pub fn approve(
        &mut self,
        req: &ApprovalRequest,
        standards: &StandardsStore,
        provenance: &ProvenanceStore,
    ) -> Result<(ApprovalRecord, RecheckReport), String> {
        req.validate()?;
        let who = format!("审批 {}", req.approval_id);
        if self.approvals.iter().any(|a| a.approval_id == req.approval_id) {
            return Err(format!("{who} 的审批 ID 已存在，拒绝重复审批"));
        }
        let Some(entry) = self.stage_of(&req.organization, &req.space_id, &req.artifact_digest).cloned() else {
            return Err(format!(
                "{who} 被拒：制品 {} 在空间 {} 未登记入库——缺作者基准，无法比对签署独立性",
                req.artifact_digest, req.space_id
            ));
        };
        let ctx = RecheckContext {
            organization: req.organization.clone(),
            space_id: req.space_id.clone(),
            target_space_id: req.target_space_id.clone(),
            object_type: req.object_type.clone(),
            artifact_digest: req.artifact_digest.clone(),
            author: entry.author.clone(),
            signer: req.signer.clone(),
            qa: req.qa.clone(),
            now: req.at_ms,
        };
        let report = self.recheck(&ctx, standards, provenance);
        if report.outcome != RecheckOutcome::Passed {
            let label = Self::decision_rejection_label(&report, AUDIT_LABEL_APPROVAL_REJECTED);
            return Err(format!(
                "{label}: {who} 被拒（审批时刻重核未通过，逐项：{}）——失效项：{}；明细：{}",
                report.summary(),
                report.failed_items().join("、"),
                report.failed_details().join("；")
            ));
        }
        let record = ApprovalRecord {
            approval_id: req.approval_id.clone(),
            organization: req.organization.clone(),
            space_id: req.space_id.clone(),
            artifact_digest: req.artifact_digest.clone(),
            object_type: req.object_type.clone(),
            subject: req.subject.clone(),
            author: entry.author,
            approver: req.signer.clone(),
            recheck_summary: report.summary(),
            at_ms: req.at_ms,
        };
        // 普通对象审批不声明构建，不能替代产品所需的构建审批。
        self.approval_builds.insert(record.approval_id.clone(), String::new());
        self.approvals.push(record.clone());
        Ok((record, report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance::{ProvenanceException, ProvenanceStore, GAP_SOURCE_COMMIT};
    use crate::standards::{
        Adjudication, Clause, ClauseSignoff, StandardCategory, StandardRecord, StandardScope,
        StandardStatus, StandardsStore,
    };

    const D: &str = "sha256:artifact-a";
    const NOW: u64 = 5_000;

    fn scope(orgs: &[&str], spaces: &[&str], objects: &[&str]) -> StandardScope {
        StandardScope {
            organizations: orgs.iter().map(|s| s.to_string()).collect(),
            spaces: spaces.iter().map(|s| s.to_string()).collect(),
            object_types: objects.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn controlled_standard(store: &mut StandardsStore) {
        store
            .register_standard(StandardRecord {
                standard_id: "gjb-1".into(),
                category: StandardCategory::Gjb,
                version: "2024".into(),
                status: StandardStatus::Draft,
                scope: scope(&["alpha"], &["proj-a"], &[]),
                source: "src-formal".into(),
                registered_by: "alice".into(),
                at_ms: 1_000,
            })
            .unwrap();
        store.control_standard("gjb-1", "2024", "carol", 1_100).unwrap();
        store
            .register_clause(Clause {
                clause_id: "c-sec".into(),
                standard_id: "gjb-1".into(),
                standard_version: "2024".into(),
                topic: "secret".into(),
                anchor: "p1#1".into(),
                rule_version: "r1".into(),
            })
            .unwrap();
    }

    fn sign_clause(store: &mut StandardsStore, clause_id: &str, digest: &str, valid_until: u64) {
        store
            .register_signoff(ClauseSignoff {
                clause_id: clause_id.into(),
                digest: digest.into(),
                valid_until_ms: valid_until,
                signed_by: "carol".into(),
                at_ms: 1_200,
            })
            .unwrap();
    }

    /// 第二个受控标准 + 同主题条款（与 gjb-1 范围重叠 → 冲突对，可裁决豁免）。
    fn conflicting_standard(store: &mut StandardsStore) {
        store
            .register_standard(StandardRecord {
                standard_id: "gb-2".into(),
                category: StandardCategory::National,
                version: "v1".into(),
                status: StandardStatus::Draft,
                scope: scope(&["alpha"], &["proj-a"], &[]),
                source: "src-formal".into(),
                registered_by: "alice".into(),
                at_ms: 1_000,
            })
            .unwrap();
        store.control_standard("gb-2", "v1", "carol", 1_100).unwrap();
        store
            .register_clause(Clause {
                clause_id: "c-sec2".into(),
                standard_id: "gb-2".into(),
                standard_version: "v1".into(),
                topic: "secret".into(),
                anchor: "p2#1".into(),
                rule_version: "r1".into(),
            })
            .unwrap();
    }

    fn stage_entry() -> StageEntry {
        StageEntry {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: D.into(),
            stage: LibraryStage::Dev,
            // 作者基准 = 入库登记人（认证调用方），登记时不接受自报作者
            author: "erin".into(),
            registered_by: "erin".into(),
            at_ms: 1_300,
        }
    }

    fn mark(level: ClassificationLevel) -> ClassificationMark {
        ClassificationMark {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: D.into(),
            level,
            marked_by: "carol".into(),
            at_ms: 1_400,
        }
    }

    fn assessment(id: &str, valid_until: u64) -> AssessmentRecord {
        AssessmentRecord {
            assessment_id: id.into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: D.into(),
            authority: "authority-1".into(),
            conclusion: AssessmentConclusion::Passed,
            materials_ref: "mat-1".into(),
            valid_until_ms: valid_until,
            at_ms: 1_500,
        }
    }

    /// 齐备基线：受控标准 + 条款签署 + 分级标记 + 测评结论，制品已入开发库。
    fn ready() -> (PromotionStore, StandardsStore, ProvenanceStore) {
        let mut standards = StandardsStore::default();
        controlled_standard(&mut standards);
        sign_clause(&mut standards, "c-sec", D, 9_000);
        let mut store = PromotionStore::default();
        store.register_stage(stage_entry()).unwrap();
        store.set_classification(mark(ClassificationLevel::Internal)).unwrap();
        store.register_assessment(assessment("as-1", 9_000)).unwrap();
        (store, standards, ProvenanceStore::default())
    }

    fn approval_req(id: &str) -> ApprovalRequest {
        ApprovalRequest {
            approval_id: id.into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            target_space_id: "proj-a".into(),
            object_type: "release".into(),
            artifact_digest: D.into(),
            subject: "设计门禁审批".into(),
            signer: "carol".into(),
            qa: vec![("carol".into(), "proj-a".into())],
            at_ms: NOW,
        }
    }

    fn promotion(id: &str, to_stage: LibraryStage) -> PromotionRequest {
        PromotionRequest {
            promotion_id: id.into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            target_space_id: "proj-a".into(),
            artifact_digest: D.into(),
            to_stage,
            object_type: "release".into(),
            signer: "carol".into(),
            qa: vec![("carol".into(), "proj-a".into())],
            at_ms: NOW,
        }
    }

    fn result(id: &str, exit: i32, cases: &[(&str, bool)], at: u64) -> TestResultRecord {
        TestResultRecord {
            result_id: id.into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: D.into(),
            tool_identity: "tool-ci".into(),
            build_id: "build-7".into(),
            process_exit_code: exit,
            cases: cases
                .iter()
                .map(|(case_id, passed)| TestCase { case_id: case_id.to_string(), passed: *passed })
                .collect(),
            source_ref: "wf-a".into(),
            at_ms: at,
        }
    }

    fn passing_result(id: &str, at: u64) -> TestResultRecord {
        result(id, 0, &[("t1", true), ("t2", true)], at)
    }

    fn entry_of(entries: &[RecheckEntry], item: RecheckItem) -> &RecheckEntry {
        entries
            .iter()
            .find(|e| e.item == item)
            .unwrap_or_else(|| panic!("缺重核项 {item:?}: {:?}", entries))
    }

    /// 1.14：同一摘要逐级晋升（dev→controlled→product），越级发布被拒，重复晋升被拒，
    /// 每次晋升保留历史（旧版可追溯）。
    #[test]
    fn stage_promotion_is_stepwise_and_history_is_retained() {
        let (mut store, standards, provenance) = ready();

        // 未入库的摘要不得晋升
        let mut ghost = promotion("pr-ghost", LibraryStage::Controlled);
        ghost.artifact_digest = "sha256:unknown".into();
        assert!(store.promote(&ghost, &standards, &provenance).unwrap_err().contains("未登记入库"));

        // 越级：dev → product 直接拒绝
        let skip = store
            .promote(&promotion("pr-skip", LibraryStage::Product), &standards, &provenance)
            .unwrap_err();
        assert!(skip.contains("越级"), "{skip}");

        // 逐级：dev → controlled
        let (record, report) = store
            .promote(&promotion("pr-1", LibraryStage::Controlled), &standards, &provenance)
            .unwrap();
        assert_eq!((record.from_stage, record.to_stage), (LibraryStage::Dev, LibraryStage::Controlled));
        assert_eq!(report.outcome, RecheckOutcome::Passed);
        assert!(!report.unassessed && !report.expired);
        assert_eq!(record.author, "erin", "作者取入库登记（不采信调用方）");
        assert_eq!(store.stage_of("alpha", "proj-a", D).unwrap().stage, LibraryStage::Controlled);

        // 不得回退/重复晋升
        let back = store
            .promote(&promotion("pr-back", LibraryStage::Controlled), &standards, &provenance)
            .unwrap_err();
        assert!(back.contains("不得回退"), "{back}");

        // 产品库发布前须有达标评价（1.06）
        let blocked = store
            .promote(&promotion("pr-2", LibraryStage::Product), &standards, &provenance)
            .unwrap_err();
        assert!(blocked.starts_with(AUDIT_LABEL_TEST_GATE_BLOCKED), "{blocked}");

        store.register_test_result(passing_result("tr-1", 2_000)).unwrap();
        let gate = store
            .release_quality_gate("ev-1", "alpha", "proj-a", D, "release", "carol", 2_100)
            .unwrap();
        assert!(gate.met, "{gate:?}");
        let provenance = crate::provenance::tests::signed_product(D, "p1");
        let (builds, designs, requirements) = crate::release::tests::direct_product_build();
        store.approve_for_build(&approval_req("ap-product"), &standards, &provenance, &builds, &designs).unwrap();
        let (record, _) = store
            .promote_for_build(&promotion("pr-2", LibraryStage::Product), &standards, &provenance, &builds, &designs, &requirements)
            .unwrap();
        assert_eq!((record.from_stage, record.to_stage), (LibraryStage::Controlled, LibraryStage::Product));
        assert_eq!(store.stage_of("alpha", "proj-a", D).unwrap().stage, LibraryStage::Product);

        // 晋升 ID 幂等
        assert!(store
            .promote(&promotion("pr-1", LibraryStage::Controlled), &standards, &provenance)
            .is_err());

        // 旧版可追溯：同摘要多阶段记录全部保留
        let history = store.promotion_history("alpha", D);
        assert_eq!(
            history.iter().map(|p| (p.from_stage, p.to_stage)).collect::<Vec<_>>(),
            vec![
                (LibraryStage::Dev, LibraryStage::Controlled),
                (LibraryStage::Controlled, LibraryStage::Product),
            ]
        );
        assert!(store.promotion_history("alpha", "sha256:other").is_empty());

        // 登记校验：非法 ID / 非法阶段标签 / 重复入库
        let mut bad = stage_entry();
        bad.organization = "Alpha".into();
        assert!(store.register_stage(bad).is_err());
        assert!(store.register_stage(stage_entry()).is_err(), "同摘要同空间重复入库拒绝");
        assert!(LibraryStage::parse("archive").is_err());
        assert_eq!(LibraryStage::parse("product").unwrap(), LibraryStage::Product);
    }

    /// 09.3 核心：五项（适用范围/分级/跨域授权/签署独立性/例外期限）在晋升时逐项重算，
    /// 任一失效即显式拒绝并指明哪一项；过期例外不豁免。
    #[test]
    fn five_recheck_items_each_block_promotion() {
        // 基线通过
        let (store, standards, provenance) = ready();
        let baseline = store.recheck(&ctx_of(&promotion("pr-0", LibraryStage::Controlled)), &standards, &provenance);
        assert_eq!(baseline.outcome, RecheckOutcome::Passed, "{baseline:?}");
        assert_eq!(baseline.entries.len(), 6, "五项重核 + 测评结论维度");

        // ① 适用范围：条款签署过期（严格大于）→ 失败
        let (mut store, mut standards, provenance) = ready();
        standards.signoffs.clear();
        sign_clause(&mut standards, "c-sec", D, NOW);
        let report = store.recheck(&ctx_of(&promotion("pr-1", LibraryStage::Controlled)), &standards, &provenance);
        let entry = entry_of(&report.entries, RecheckItem::Applicability);
        assert_eq!(entry.status, RecheckStatus::Failed);
        assert!(entry.detail.contains("c-sec"), "{}", entry.detail);
        assert_eq!(report.outcome, RecheckOutcome::Failed);
        assert!(store
            .promote(&promotion("pr-1", LibraryStage::Controlled), &standards, &provenance)
            .unwrap_err()
            .contains("适用范围"));

        // ① 适用范围：摘要不一致的签署不算
        let (store, mut standards, provenance) = ready();
        standards.signoffs.clear();
        sign_clause(&mut standards, "c-sec", "sha256:other", 9_000);
        let report = store.recheck(&ctx_of(&promotion("pr-2", LibraryStage::Controlled)), &standards, &provenance);
        assert_eq!(entry_of(&report.entries, RecheckItem::Applicability).status, RecheckStatus::Failed);

        // ② 分级：缺分级标记 → 失败
        let (mut store, standards, provenance) = ready();
        store.classifications.clear();
        let report = store.recheck(&ctx_of(&promotion("pr-3", LibraryStage::Controlled)), &standards, &provenance);
        assert_eq!(entry_of(&report.entries, RecheckItem::Classification).status, RecheckStatus::Failed);
        assert!(entry_of(&report.entries, RecheckItem::Classification).detail.contains("缺分级标记"));

        // ③ 跨域授权：跨空间晋升无授权 → 失败；过期授权 → 失败且 expired
        let (mut store, standards, provenance) = ready();
        let mut cross = promotion("pr-4", LibraryStage::Controlled);
        cross.target_space_id = "rel-a".into();
        let report = store.recheck(&ctx_of(&cross), &standards, &provenance);
        assert_eq!(entry_of(&report.entries, RecheckItem::CrossDomain).status, RecheckStatus::Failed);
        assert!(!report.expired, "无授权不是过期");
        store
            .register_cross_domain_approval(CrossDomainApproval {
                approval_id: "cd-1".into(),
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                from_space_id: "proj-a".into(),
                artifact_digest: D.into(),
                approved_by: "carol".into(),
                reason: "跨域发布授权".into(),
                valid_until_ms: NOW,
                at_ms: 1_600,
            })
            .unwrap();
        let report = store.recheck(&ctx_of(&cross), &standards, &provenance);
        let entry = entry_of(&report.entries, RecheckItem::CrossDomain);
        assert_eq!(entry.status, RecheckStatus::Failed, "截止等于现在即过期（严格大于）");
        assert!(entry.expired && report.expired, "{}", entry.detail);
        let err = store.promote(&cross, &standards, &provenance).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_QUALITY_EXPIRED), "{err}");
        // 授权登记时已过期 → 拒绝入台账
        assert!(store
            .register_cross_domain_approval(CrossDomainApproval {
                approval_id: "cd-dead".into(),
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                from_space_id: "proj-a".into(),
                artifact_digest: D.into(),
                approved_by: "carol".into(),
                reason: "死授权".into(),
                valid_until_ms: 1_600,
                at_ms: 1_600,
            })
            .unwrap_err()
            .starts_with(AUDIT_LABEL_QUALITY_EXPIRED));
        // 有效授权 → 通过
        store
            .register_cross_domain_approval(CrossDomainApproval {
                approval_id: "cd-2".into(),
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                from_space_id: "proj-a".into(),
                artifact_digest: D.into(),
                approved_by: "carol".into(),
                reason: "跨域发布授权".into(),
                valid_until_ms: 9_000,
                at_ms: 1_700,
            })
            .unwrap();
        let report = store.recheck(&ctx_of(&cross), &standards, &provenance);
        assert_eq!(entry_of(&report.entries, RecheckItem::CrossDomain).status, RecheckStatus::Passed);
        let (record, _) = store.promote(&cross, &standards, &provenance).unwrap();
        assert!(record.cross_domain);
        assert_eq!(store.stage_of("alpha", "rel-a", D).unwrap().stage, LibraryStage::Controlled);
        assert_eq!(store.stage_of("alpha", "proj-a", D).unwrap().stage, LibraryStage::Dev, "源库记录保留");
        assert!(store
            .promote(&promotion("pr-4b", LibraryStage::Controlled), &standards, &provenance)
            .unwrap_err()
            .contains("已从该阶段晋升"));

        // ③ 密级标记同样要求跨域授权（域内晋升也要求）
        let (mut store, standards, provenance) = ready();
        store.set_classification(mark(ClassificationLevel::Secret)).unwrap();
        let report = store.recheck(&ctx_of(&promotion("pr-5", LibraryStage::Controlled)), &standards, &provenance);
        assert_eq!(entry_of(&report.entries, RecheckItem::CrossDomain).status, RecheckStatus::Failed);
        assert!(ClassificationLevel::Secret.requires_cross_domain());
        assert!(!ClassificationLevel::Internal.requires_cross_domain());

        // ④ 签署独立性：自签被拒；非在岗 QA 被拒
        let (mut store, standards, provenance) = ready();
        let mut self_sign = promotion("pr-6", LibraryStage::Controlled);
        self_sign.signer = "erin".into();
        self_sign.qa = vec![("erin".into(), "proj-a".into())];
        let report = store.recheck(&ctx_of(&self_sign), &standards, &provenance);
        let entry = entry_of(&report.entries, RecheckItem::SignerIndependence);
        assert_eq!(entry.status, RecheckStatus::Failed);
        assert!(entry.detail.contains("自己提交"), "{}", entry.detail);
        let mut not_qa = promotion("pr-7", LibraryStage::Controlled);
        not_qa.signer = "dave".into();
        not_qa.qa = vec![("carol".into(), "proj-a".into())];
        let report = store.recheck(&ctx_of(&not_qa), &standards, &provenance);
        assert_eq!(entry_of(&report.entries, RecheckItem::SignerIndependence).status, RecheckStatus::Failed);
        assert!(store.promote(&not_qa, &standards, &provenance).is_err());

        // ⑤ 例外期限：09.1 过期豁免不豁免（条款无有效签署 → 失败且 expired）
        let (store, mut standards, provenance) = ready();
        conflicting_standard(&mut standards);
        standards
            .adjudicate(
                "c-sec",
                "c-sec2",
                Adjudication::Exempt {
                    clause: "c-sec2".into(),
                    reason: "集团基线已覆盖".into(),
                    valid_until_ms: 2_000,
                },
                "carol",
                "豁免依据",
                1_500,
            )
            .unwrap();
        let report = store.recheck(&ctx_of(&promotion("pr-8", LibraryStage::Controlled)), &standards, &provenance);
        let entry = entry_of(&report.entries, RecheckItem::ExceptionDeadline);
        assert_eq!(entry.status, RecheckStatus::Failed, "{}", entry.detail);
        assert!(entry.expired && report.expired, "{}", entry.detail);
        // 补上有效签署后：过期豁免不被依赖，例外期限项通过（过期不豁免但也不影响结论）
        sign_clause(&mut standards, "c-sec2", D, 9_000);
        let report = store.recheck(&ctx_of(&promotion("pr-8", LibraryStage::Controlled)), &standards, &provenance);
        let entry = entry_of(&report.entries, RecheckItem::ExceptionDeadline);
        assert_eq!(entry.status, RecheckStatus::Passed, "{}", entry.detail);
        assert!(entry.detail.contains("过期"), "{}", entry.detail);
        assert_eq!(report.outcome, RecheckOutcome::Passed, "{report:?}");

        // ⑤ 例外期限：09.2 过期例外不豁免（其覆盖的缺项仍未满足 → 失败且 expired）
        let (store, standards, mut provenance) = ready();
        provenance
            .register_exception(ProvenanceException {
                exception_id: "ex-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: D.into(),
                requirement: GAP_SOURCE_COMMIT.into(),
                reason: "临时例外".into(),
                approved_by: "carol".into(),
                valid_until_ms: 2_000,
                at_ms: 1_500,
            })
            .unwrap();
        let report = store.recheck(&ctx_of(&promotion("pr-9", LibraryStage::Controlled)), &standards, &provenance);
        let entry = entry_of(&report.entries, RecheckItem::ExceptionDeadline);
        assert_eq!(entry.status, RecheckStatus::Failed, "{}", entry.detail);
        assert!(entry.expired, "{}", entry.detail);
        assert!(entry.detail.contains(GAP_SOURCE_COMMIT), "{}", entry.detail);
    }

    fn ctx_of(req: &PromotionRequest) -> RecheckContext {
        // 测试辅助：作者取入库登记（与 promote 同源），qa 由调用方给出
        RecheckContext {
            organization: req.organization.clone(),
            space_id: req.space_id.clone(),
            target_space_id: req.target_space_id.clone(),
            object_type: req.object_type.clone(),
            artifact_digest: req.artifact_digest.clone(),
            author: "erin".into(),
            signer: req.signer.clone(),
            qa: req.qa.clone(),
            now: req.at_ms,
        }
    }

    /// 未评定显示：缺制度版本或缺主管方测评结论 → 显式未评定（既不是通过也不是静默失败），
    /// 晋升被拒，审计导出仍可用并带未评定标志。
    #[test]
    fn unassessed_status_is_explicit_and_export_survives() {
        // 缺制度版本（该空间没有任何受控标准适用）
        let (mut store, standards, provenance) = ready();
        store
            .set_classification(ClassificationMark {
                organization: "alpha".into(),
                space_id: "proj-b".into(),
                artifact_digest: D.into(),
                level: ClassificationLevel::Internal,
                marked_by: "carol".into(),
                at_ms: 1_400,
            })
            .unwrap();
        store
            .register_assessment(AssessmentRecord {
                assessment_id: "as-b".into(),
                organization: "alpha".into(),
                space_id: "proj-b".into(),
                artifact_digest: D.into(),
                authority: "authority-1".into(),
                conclusion: AssessmentConclusion::Passed,
                materials_ref: "mat-1".into(),
                valid_until_ms: 9_000,
                at_ms: 1_500,
            })
            .unwrap();
        let report = store.recheck(
            &RecheckContext {
                organization: "alpha".into(),
                space_id: "proj-b".into(),
                target_space_id: "proj-b".into(),
                object_type: "release".into(),
                artifact_digest: D.into(),
                author: "erin".into(),
                signer: "carol".into(),
                qa: vec![("carol".into(), "proj-b".into())],
                now: NOW,
            },
            &standards,
            &provenance,
        );
        assert_eq!(report.outcome, RecheckOutcome::Unassessed);
        assert!(report.unassessed && !report.expired);
        let entry = entry_of(&report.entries, RecheckItem::Applicability);
        assert_eq!(entry.status, RecheckStatus::Unassessed);
        assert!(entry.detail.contains(UNASSESSED_LABEL), "{}", entry.detail);

        // 缺测评结论
        let (mut store2, standards2, provenance2) = ready();
        store2.assessments.clear();
        let report = store2.recheck(&ctx_of(&promotion("pr-u", LibraryStage::Controlled)), &standards2, &provenance2);
        assert_eq!(report.outcome, RecheckOutcome::Unassessed, "{report:?}");
        assert_eq!(entry_of(&report.entries, RecheckItem::Assessment).status, RecheckStatus::Unassessed);

        // 未评定不得晋升（显式拒绝，带未评定标签）
        let err = store2
            .promote(&promotion("pr-u", LibraryStage::Controlled), &standards2, &provenance2)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_UNASSESSED), "{err}");
        assert!(err.contains(UNASSESSED_LABEL), "{err}");
        assert!(store2.promotions.is_empty(), "未评定不得落晋升记录");
        assert_eq!(store2.stage_of("alpha", "proj-a", D).unwrap().stage, LibraryStage::Dev);

        // 测评结论过期 → 未评定 + expired；结论不通过 → 失败
        let (mut store3, standards3, provenance3) = ready();
        store3.assessments.clear();
        store3.register_assessment(assessment("as-exp", NOW)).unwrap();
        let report = store3.recheck(&ctx_of(&promotion("pr-x", LibraryStage::Controlled)), &standards3, &provenance3);
        assert_eq!(report.outcome, RecheckOutcome::Unassessed);
        assert!(report.expired, "测评结论过期须标 expired");
        let mut failed = assessment("as-fail", 9_000);
        failed.conclusion = AssessmentConclusion::Failed;
        store3.assessments.clear();
        store3.register_assessment(failed).unwrap();
        let report = store3.recheck(&ctx_of(&promotion("pr-x", LibraryStage::Controlled)), &standards3, &provenance3);
        assert_eq!(report.outcome, RecheckOutcome::Failed);
        assert_eq!(entry_of(&report.entries, RecheckItem::Assessment).status, RecheckStatus::Failed);

        // 审计导出保留：未评定状态下导出面仍可用，带未评定标志与历史
        let export = store2.status_export(&ctx_of(&promotion("pr-u", LibraryStage::Controlled)), &standards2, &provenance2);
        assert_eq!(export.outcome, RecheckOutcome::Unassessed);
        assert!(export.unassessed);
        assert_eq!(export.entries.len(), 6);
        assert!(export.note.contains(UNASSESSED_LABEL), "{}", export.note);
        assert!(export.promotions.is_empty());
    }

    /// 1.06：质量门禁从测试结果记录推导达标，进程退出码不作为判据——
    /// 退出码 0 但结果未达标（失败用例/无记录）阻断发布；核查结果回写评价。
    #[test]
    fn test_gate_derives_from_results_not_exit_code() {
        let (mut store, standards, provenance) = ready();

        // 无记录：视为未达标（显式），评价照样回写
        let gate = store
            .release_quality_gate("ev-none", "alpha", "proj-a", D, "release", "carol", 2_000)
            .unwrap();
        assert!(!gate.met);
        assert!(gate.result.is_none());
        assert!(gate.reason.contains("无测试结果记录"), "{}", gate.reason);
        assert!(!gate.evaluation.met && gate.evaluation.evidence_ref.is_empty());
        assert_eq!(store.evaluations.len(), 1);

        // 进程退出码 0 但有失败用例：未达标（退出码不作判据）
        store
            .register_test_result(result("tr-fail", 0, &[("t1", true), ("t2", false)], 2_100))
            .unwrap();
        let gate = store
            .release_quality_gate("ev-fail", "alpha", "proj-a", D, "release", "carol", 2_200)
            .unwrap();
        assert!(!gate.met);
        assert_eq!(gate.process_exit_code, Some(0));
        assert_eq!((gate.total, gate.passed, gate.failed), (2, 1, 1));
        assert!(gate.reason.contains("退出码"), "{}", gate.reason);
        assert_eq!(gate.evaluation.evidence_ref, "tr-fail");
        assert!(!store.latest_evaluation("alpha", "proj-a", D).unwrap().met);

        // 未达标评价阻断产品库发布（先逐级晋升到受控库）
        store
            .promote(&promotion("pr-c", LibraryStage::Controlled), &standards, &provenance)
            .unwrap();
        let blocked = store
            .promote(&promotion("pr-blocked", LibraryStage::Product), &standards, &provenance)
            .unwrap_err();
        assert!(blocked.starts_with(AUDIT_LABEL_TEST_GATE_BLOCKED), "{blocked}");

        // 全部通过（哪怕退出码非 0 也不看退出码——只从结果记录推导）
        store.register_test_result(passing_result("tr-ok", 2_300)).unwrap();
        let gate = store
            .release_quality_gate("ev-ok", "alpha", "proj-a", D, "release", "carol", 2_400)
            .unwrap();
        assert!(gate.met, "{gate:?}");
        assert_eq!((gate.total, gate.passed, gate.failed), (2, 2, 0));
        assert!(store.latest_evaluation("alpha", "proj-a", D).unwrap().met);

        // 评价 ID 幂等；测试结果记录校验
        assert!(store
            .release_quality_gate("ev-ok", "alpha", "proj-a", D, "release", "carol", 2_500)
            .is_err());
        assert!(store.register_test_result(passing_result("tr-ok", 2_600)).is_err());
        let mut empty = passing_result("tr-empty", 2_600);
        empty.cases.clear();
        assert!(store.register_test_result(empty).is_err(), "空测试项列表不得入台账");
        let mut dup_case = passing_result("tr-dup", 2_600);
        dup_case.cases = vec![
            TestCase { case_id: "t1".into(), passed: true },
            TestCase { case_id: "t1".into(), passed: true },
        ];
        assert!(store.register_test_result(dup_case).is_err(), "测试项 ID 须唯一");
    }

    /// 6.14：先确认适用制度和范围（受控制度版本 + 范围），未确认拒绝进入后续核查；
    /// 再逐项验分级标记、跨域审批、审计与测评材料，缺项逐项列出。
    #[test]
    fn assurance_requires_scope_confirmation_then_itemized_checks() {
        let (mut store, standards, _) = ready();

        // 未确认适用制度和范围 → 拒绝进入后续核查
        let err = store
            .assurance_check("alpha", "proj-a", "release", D, &standards, NOW)
            .unwrap_err();
        assert!(err.contains("未确认适用制度和范围"), "{err}");

        // 确认时：制度版本必须存在、受控且适用该范围
        let confirm = |id: &str, space: &str, object_type: &str, standards_list: Vec<String>| {
            AssuranceScopeConfirmation {
                confirmation_id: id.into(),
                organization: "alpha".into(),
                space_id: space.into(),
                object_type: object_type.into(),
                artifact_digest: D.into(),
                standards: standards_list,
                confirmed_by: "carol".into(),
                at_ms: 1_600,
            }
        };
        assert!(store
            .confirm_assurance_scope(confirm("cf-ghost", "proj-a", "srs", vec!["gjb-1@1999".into()]), &standards)
            .is_err());
        assert!(store
            .confirm_assurance_scope(confirm("cf-scope", "proj-b", "srs", vec!["gjb-1@2024".into()]), &standards)
            .is_err(), "空间不在该制度版本的适用范围内");
        assert!(store
            .confirm_assurance_scope(confirm("cf-empty", "proj-a", "srs", vec![]), &standards)
            .is_err());

        let ok = confirm("cf-1", "proj-a", "srs", vec!["gjb-1@2024".into()]);
        store.confirm_assurance_scope(ok.clone(), &standards).unwrap();
        assert!(store.confirm_assurance_scope(ok, &standards).is_err(), "确认 ID 幂等");

        // 逐项核查：缺审计材料与测评材料 → 逐项列出（审计拒绝、测评未评定）
        let report = store.assurance_check("alpha", "proj-a", "srs", D, &standards, NOW).unwrap();
        assert_eq!(report.confirmed_standards, vec!["gjb-1@2024".to_string()]);
        let item = |i: AssuranceItem| {
            report
                .entries
                .iter()
                .find(|e| e.item == i)
                .unwrap_or_else(|| panic!("缺分保核查项 {i:?}: {:?}", report.entries))
        };
        assert_eq!(item(AssuranceItem::Classification).status, RecheckStatus::Passed);
        assert_eq!(item(AssuranceItem::CrossDomain).status, RecheckStatus::Passed);
        assert_eq!(item(AssuranceItem::Audit).status, RecheckStatus::Failed);
        assert_eq!(item(AssuranceItem::AssessmentMaterials).status, RecheckStatus::Unassessed);
        assert_eq!(report.outcome, RecheckOutcome::Failed);
        assert_eq!(report.entries.len(), 4);

        // 补齐材料 → 全部通过
        store
            .register_assurance_materials(AssuranceMaterials {
                materials_id: "mt-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: D.into(),
                audit_ref: "audit-2024-1".into(),
                assessment_ref: "mat-1".into(),
                registered_by: "carol".into(),
                at_ms: 1_700,
            })
            .unwrap();
        let report = store.assurance_check("alpha", "proj-a", "srs", D, &standards, NOW).unwrap();
        assert_eq!(report.outcome, RecheckOutcome::Passed, "{report:?}");
        assert!(!report.unassessed && !report.expired);

        // 密级 + 过期跨域审批 → 该项失败且 expired
        store.set_classification(mark(ClassificationLevel::Confidential)).unwrap();
        store
            .register_cross_domain_approval(CrossDomainApproval {
                approval_id: "cd-a".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                from_space_id: "proj-a".into(),
                artifact_digest: D.into(),
                approved_by: "carol".into(),
                reason: "分保跨域".into(),
                valid_until_ms: 2_000,
                at_ms: 1_800,
            })
            .unwrap();
        let report = store.assurance_check("alpha", "proj-a", "srs", D, &standards, NOW).unwrap();
        let entry = report.entries.iter().find(|e| e.item == AssuranceItem::CrossDomain).unwrap();
        assert_eq!(entry.status, RecheckStatus::Failed);
        assert!(entry.expired && report.expired, "{}", entry.detail);

        // 确认后制度被撤销受控状态不可得——范围漂移由确认时校验兜底；材料登记校验
        let mut bad = AssuranceMaterials {
            materials_id: "mt-bad".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: D.into(),
            audit_ref: " ".into(),
            assessment_ref: "mat-1".into(),
            registered_by: "carol".into(),
            at_ms: 1_900,
        };
        assert!(store.register_assurance_materials(bad.clone()).is_err());
        bad.audit_ref = "audit-2".into();
        store.register_assurance_materials(bad.clone()).unwrap();
        assert!(store.register_assurance_materials(bad).is_err(), "材料 ID 幂等");
    }

    /// 9.03：制度修订出新版本后新工单钉新版；旧工单只能在授权下重放原版，未授权重放被拒。
    #[test]
    fn policy_versions_pin_latest_and_replay_requires_authorization() {
        let mut store = PromotionStore::default();
        let policy = |version: &str| PolicyVersionRecord {
            policy_id: "proc-1".into(),
            version: version.into(),
            status: PolicyVersionStatus::Draft,
            source: "src-formal".into(),
            registered_by: "alice".into(),
            at_ms: 1_000,
        };
        store.register_policy_version(policy("1")).unwrap();
        store.register_policy_version(policy("2")).unwrap();
        assert!(store.register_policy_version(policy("1")).is_err(), "（制度 ID × 版本）幂等");

        // 草稿不参与钉版
        assert!(store.pin_work_order("wo-a", "alpha", "proj-a", "proc-1", "alice", 1_100).is_err());

        store.control_policy_version("proc-1", "1", "carol", 1_200).unwrap();
        assert!(store.control_policy_version("proc-1", "1", "carol", 1_250).is_err(), "已受控拒绝重复批准");
        let pin_a = store.pin_work_order("wo-a", "alpha", "proj-a", "proc-1", "alice", 1_300).unwrap();
        assert_eq!(pin_a.pinned_version, "1");
        assert!(store.pin_work_order("wo-a", "alpha", "proj-a", "proc-1", "alice", 1_350).is_err(), "工单只钉一次");

        // 制度修订出新版本：新工单执行新版
        store.control_policy_version("proc-1", "2", "carol", 2_000).unwrap();
        let pin_b = store.pin_work_order("wo-b", "alpha", "proj-a", "proc-1", "alice", 2_100).unwrap();
        assert_eq!(pin_b.pinned_version, "2");

        // 旧工单未授权重放被拒
        let denied = store.replay_work_order("rp-1", "wo-a", "alice", 3_000).unwrap_err();
        assert!(denied.starts_with(AUDIT_LABEL_REPLAY_DENIED), "{denied}");

        // 授权必须指向该工单钉死的版本
        let auth = |id: &str, version: &str, until: u64| ReplayAuthorization {
            authorization_id: id.into(),
            work_order_id: "wo-a".into(),
            policy_id: "proc-1".into(),
            version: version.into(),
            authorized_by: "carol".into(),
            valid_until_ms: until,
            at_ms: 3_100,
        };
        assert!(store.register_replay_authorization(auth("ra-x", "2", 9_000)).is_err());
        assert!(store
            .register_replay_authorization(auth("ra-dead", "1", 3_100))
            .unwrap_err()
            .starts_with(AUDIT_LABEL_QUALITY_EXPIRED));

        store.register_replay_authorization(auth("ra-1", "1", 9_000)).unwrap();
        let replay = store.replay_work_order("rp-1", "wo-a", "alice", 3_200).unwrap();
        assert_eq!(replay.version, "1", "旧工单重放原版");
        assert_eq!(replay.latest_version.as_deref(), Some("2"), "新版并存可见");
        assert_eq!(replay.authorized_by, "carol");
        assert_eq!(store.replays.len(), 1);
        assert!(store.replay_work_order("rp-1", "wo-a", "alice", 3_300).is_err(), "重放 ID 幂等");

        // 授权过期后重放被拒
        let expired = store.replay_work_order("rp-2", "wo-a", "alice", 9_500).unwrap_err();
        assert!(expired.starts_with(AUDIT_LABEL_REPLAY_DENIED), "{expired}");

        // 未钉版工单 / 不存在的工单
        assert!(store.replay_work_order("rp-3", "wo-ghost", "alice", 3_400).is_err());
    }

    /// I-4：作者基准取入库登记人（认证调用方），不接受自报作者——否则 QA 把自己写成
    /// 别人再自签，独立签署形同自签。
    #[test]
    fn stage_author_basis_is_the_registering_actor() {
        let mut store = PromotionStore::default();
        let mut forged = stage_entry();
        forged.author = "alice".into();
        forged.registered_by = "erin".into();
        let err = store.register_stage(forged).unwrap_err();
        assert!(err.contains("作者"), "{err}");
        assert!(store.stage_entries.is_empty(), "伪造作者不得入库");

        // 登记人即作者：入库后晋升的独立性基准就是登记人（不采信请求里的签署人自报）
        let mut mine = stage_entry();
        mine.registered_by = mine.author.clone();
        store.register_stage(mine).unwrap();
        let (standards, provenance) = (StandardsStore::default(), ProvenanceStore::default());
        let mut self_sign = promotion("pr-self", LibraryStage::Controlled);
        self_sign.signer = "erin".into();
        self_sign.qa = vec![("erin".into(), "proj-a".into())];
        assert!(store
            .promote(&self_sign, &standards, &provenance)
            .unwrap_err()
            .contains("签署独立性=未通过"));
    }

    /// I-3（1.06 P0）：产品库发布在**决策时刻**从最新测试结果重新推导——达标评价之后
    /// 登记了更新的失败结果而未重跑门禁，陈旧达标评价不得放行。
    #[test]
    fn stale_passing_evaluation_does_not_release_to_product() {
        let (mut store, standards, provenance) = ready();
        store.register_test_result(passing_result("tr-1", 2_000)).unwrap();
        let gate = store
            .release_quality_gate("ev-1", "alpha", "proj-a", D, "release", "carol", 2_100)
            .unwrap();
        assert!(gate.met);
        store
            .promote(&promotion("pr-1", LibraryStage::Controlled), &standards, &provenance)
            .unwrap();

        // 复测发现回归：登记更新的失败结果（退出码 0）但未重跑门禁
        store
            .register_test_result(result("tr-2", 0, &[("t1", true), ("t2", false)], 3_000))
            .unwrap();
        let err = store
            .promote(&promotion("pr-2", LibraryStage::Product), &standards, &provenance)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_TEST_GATE_BLOCKED), "{err}");
        assert!(err.contains("tr-2"), "拒绝须指明最新测试结果 ID：{err}");
        assert_eq!(
            store.stage_of("alpha", "proj-a", D).unwrap().stage,
            LibraryStage::Controlled,
            "陈旧达标评价不得放行产品库"
        );
        assert!(store.promotions.iter().all(|p| p.promotion_id != "pr-2"), "拒绝不得落晋升记录");

        // 重跑门禁：最新结果仍失败 → 评价未达标，仍阻断
        let gate = store
            .release_quality_gate("ev-2", "alpha", "proj-a", D, "release", "carol", 3_100)
            .unwrap();
        assert!(!gate.met);
        assert!(store
            .promote(&promotion("pr-2", LibraryStage::Product), &standards, &provenance)
            .unwrap_err()
            .starts_with(AUDIT_LABEL_TEST_GATE_BLOCKED));

        // 新的全过结果 + 重跑门禁（评价证据引用 = 最新结果）→ 放行
        store.register_test_result(passing_result("tr-3", 4_000)).unwrap();
        let gate = store
            .release_quality_gate("ev-3", "alpha", "proj-a", D, "release", "carol", 4_100)
            .unwrap();
        assert!(gate.met);
        let provenance = crate::provenance::tests::signed_product(D, "p1");
        let (builds, designs, requirements) = crate::release::tests::direct_product_build();
        store.approve_for_build(&approval_req("ap-product"), &standards, &provenance, &builds, &designs).unwrap();
        let (record, _) = store
            .promote_for_build(&promotion("pr-2", LibraryStage::Product), &standards, &provenance, &builds, &designs, &requirements)
            .unwrap();
        assert_eq!(record.to_stage, LibraryStage::Product);

        // 达标评价之后又登记更新的结果（哪怕全过）但未重跑门禁：评价证据引用已陈旧，仍阻断
        let (mut store, standards, provenance) = ready();
        store.register_test_result(passing_result("tr-a", 2_000)).unwrap();
        store
            .release_quality_gate("ev-a", "alpha", "proj-a", D, "release", "carol", 2_100)
            .unwrap();
        store
            .promote(&promotion("pr-a", LibraryStage::Controlled), &standards, &provenance)
            .unwrap();
        store.register_test_result(passing_result("tr-b", 3_000)).unwrap();
        let err = store
            .promote(&promotion("pr-b", LibraryStage::Product), &standards, &provenance)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_TEST_GATE_BLOCKED), "{err}");
        assert!(err.contains("tr-b") && err.contains("ev-a"), "须指明最新结果与陈旧评价：{err}");
    }

    /// I-5（1.14）：跨空间晋升不得覆盖目标库的阶段条目——目标库已更高的阶段是回退
    /// （拒绝，不得静默降级），目标库在更低的阶段而请求跨级是越级（拒绝）。
    #[test]
    fn cross_space_promotion_never_demotes_or_skips_target_stage() {
        let (mut store, standards, provenance) = ready();
        store
            .register_cross_domain_approval(CrossDomainApproval {
                approval_id: "cd-1".into(),
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                from_space_id: "proj-a".into(),
                artifact_digest: D.into(),
                approved_by: "carol".into(),
                reason: "跨域发布授权".into(),
                valid_until_ms: 9_000,
                at_ms: 1_600,
            })
            .unwrap();
        let cross = |id: &str, to_stage: LibraryStage| {
            let mut req = promotion(id, to_stage);
            req.target_space_id = "rel-a".into();
            req
        };
        let target_key = PromotionStore::stage_key("alpha", "rel-a", D);

        // 场景 A（回退）：目标空间 rel-a 的该制品已在产品库
        store.stage_entries.insert(
            target_key.clone(),
            StageEntry {
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                artifact_digest: D.into(),
                stage: LibraryStage::Product,
                author: "erin".into(),
                registered_by: "carol".into(),
                at_ms: 1_700,
            },
        );
        let err = store
            .promote(&cross("pr-demote", LibraryStage::Controlled), &standards, &provenance)
            .unwrap_err();
        assert!(err.contains("不得回退"), "{err}");
        assert_eq!(
            store.stage_of("alpha", "rel-a", D).unwrap().stage,
            LibraryStage::Product,
            "产品库条目不得被静默降级"
        );
        assert!(
            store.promotions.iter().all(|p| p.promotion_id != "pr-demote"),
            "拒绝不得落晋升记录"
        );

        // 场景 B（越级）：目标空间 rel-a 的该制品在开发库；源空间已到受控库且评价达标
        assert!(store.stage_entries.remove(&target_key).is_some(), "场景 A 的目标库条目仍在（未被降级）");
        store
            .register_stage(StageEntry {
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                artifact_digest: D.into(),
                stage: LibraryStage::Dev,
                author: "erin".into(),
                registered_by: "erin".into(),
                at_ms: 1_650,
            })
            .unwrap();
        store
            .promote(&promotion("pr-src", LibraryStage::Controlled), &standards, &provenance)
            .unwrap();
        store.register_test_result(passing_result("tr-1", 2_000)).unwrap();
        let gate = store
            .release_quality_gate("ev-1", "alpha", "proj-a", D, "release", "carol", 2_100)
            .unwrap();
        assert!(gate.met);
        let err = store
            .promote(&cross("pr-skip", LibraryStage::Product), &standards, &provenance)
            .unwrap_err();
        assert!(err.contains("越级"), "{err}");
        assert_eq!(
            store.stage_of("alpha", "rel-a", D).unwrap().stage,
            LibraryStage::Dev,
            "目标库不得跳过受控库"
        );
        assert!(store.promotions.iter().all(|p| p.promotion_id != "pr-skip"));

        // 正常逐级：源库在开发库、目标库也在开发库 → 受控库放行（目标库逐级，不跳级）
        let (mut store, standards, provenance) = ready();
        store
            .register_cross_domain_approval(CrossDomainApproval {
                approval_id: "cd-ok".into(),
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                from_space_id: "proj-a".into(),
                artifact_digest: D.into(),
                approved_by: "carol".into(),
                reason: "跨域发布授权".into(),
                valid_until_ms: 9_000,
                at_ms: 1_600,
            })
            .unwrap();
        store
            .register_stage(StageEntry {
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                artifact_digest: D.into(),
                stage: LibraryStage::Dev,
                author: "erin".into(),
                registered_by: "erin".into(),
                at_ms: 1_650,
            })
            .unwrap();
        let (record, _) = store
            .promote(&cross("pr-ok", LibraryStage::Controlled), &standards, &provenance)
            .unwrap();
        assert!(record.cross_domain);
        assert_eq!(store.stage_of("alpha", "rel-a", D).unwrap().stage, LibraryStage::Controlled);
        assert_eq!(store.stage_of("alpha", "proj-a", D).unwrap().stage, LibraryStage::Dev, "源库记录保留");
    }

    /// I-2：只读显示/导出不得让「读者能否签署」主导结论——签署独立性按**已记录的实际
    /// 签署人**判定（尚无签署记录则待签署人判定），未评定不得被读者身份掩盖。
    #[test]
    fn display_is_reader_independent_and_unassessed_surfaces() {
        // 缺测评结论 + 读者是非在岗 QA：显示仍须未评定（不是未通过）
        let (mut store, standards, provenance) = ready();
        store.assessments.clear();
        let mut reader = ctx_of(&promotion("pr-d", LibraryStage::Controlled));
        reader.signer = "dave".into();
        let export = store.status_export(&reader, &standards, &provenance);
        assert!(export.unassessed, "未评定不得被读者身份掩盖：{}", export.note);
        assert!(export.note.contains(UNASSESSED_LABEL), "{}", export.note);
        assert!(
            !export
                .entries
                .iter()
                .any(|e| e.item == RecheckItem::SignerIndependence && e.status == RecheckStatus::Failed),
            "读者不能签署不得主导显示结论：{}",
            export.note
        );
        assert_eq!(export.outcome, RecheckOutcome::Unassessed, "{}", export.note);

        // 硬失败 + 未评定并存：整体结论是未通过，但未评定标志仍须显式给出
        store.classifications.clear();
        let export = store.status_export(&reader, &standards, &provenance);
        assert_eq!(export.outcome, RecheckOutcome::Failed);
        assert!(export.unassessed, "未评定与失败并存时未评定标志仍须显式：{}", export.note);

        // 已有签署记录（carol 晋升签署）：按实际签署人判定，不按读者 dave
        let (mut store, standards, provenance) = ready();
        store
            .promote(&promotion("pr-1", LibraryStage::Controlled), &standards, &provenance)
            .unwrap();
        let mut reader = ctx_of(&promotion("pr-d2", LibraryStage::Controlled));
        reader.signer = "dave".into();
        let export = store.status_export(&reader, &standards, &provenance);
        let entry = entry_of(&export.entries, RecheckItem::SignerIndependence);
        assert_eq!(entry.status, RecheckStatus::Passed, "按已记录签署人判定：{}", entry.detail);
        assert!(entry.detail.contains("carol") && entry.detail.contains("erin"), "{}", entry.detail);
        assert_eq!(export.outcome, RecheckOutcome::Passed, "{}", export.note);
    }

    /// I-1：审批时刻重核——带摘要的审批在**决策时刻**调用同一 `recheck`，任一不满足即
    /// 拒绝审批（列明失效项）且不落审批记录；审批对象绑定制品摘要后，05 工单门禁 /
    /// 07 模板审批节点在绑定存在时强制重核（无绑定保持既有语义）。
    #[test]
    fn approval_rechecks_at_decision_time_and_rejects_when_items_fail() {
        // 基线通过：审批记录落账（重核结论与时刻随记录留存）
        let (mut store, standards, provenance) = ready();
        let (record, report) = store.approve(&approval_req("ap-1"), &standards, &provenance).unwrap();
        assert_eq!(record.approver, "carol");
        assert_eq!(record.author, "erin", "作者取入库登记，不采信调用方");
        assert_eq!(record.recheck_summary, report.summary());
        assert_eq!(report.outcome, RecheckOutcome::Passed);
        assert_eq!(store.approvals.len(), 1);
        assert!(store.approve(&approval_req("ap-1"), &standards, &provenance).is_err(), "审批 ID 幂等");

        // 缺分级标记 → 拒绝审批（不落记录）
        let (mut store, standards, provenance) = ready();
        store.classifications.clear();
        let err = store.approve(&approval_req("ap-cls"), &standards, &provenance).unwrap_err();
        assert!(err.contains("重核未通过") && err.contains("分级"), "{err}");
        assert!(store.approvals.is_empty(), "拒绝不得落审批记录");

        // 过期例外不豁免 → 拒绝审批，标签 expired
        let (mut store, standards, mut provenance) = ready();
        provenance
            .register_exception(ProvenanceException {
                exception_id: "ex-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: D.into(),
                requirement: GAP_SOURCE_COMMIT.into(),
                reason: "临时例外".into(),
                approved_by: "carol".into(),
                valid_until_ms: 2_000,
                at_ms: 1_500,
            })
            .unwrap();
        let err = store.approve(&approval_req("ap-exp"), &standards, &provenance).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_QUALITY_EXPIRED), "{err}");
        assert!(err.contains("例外期限"), "{err}");

        // 缺制度版本（未评定）→ 拒绝审批，标签 unassessed
        let mut store = PromotionStore::default();
        store
            .register_stage(StageEntry {
                organization: "alpha".into(),
                space_id: "proj-b".into(),
                artifact_digest: D.into(),
                stage: LibraryStage::Dev,
                author: "erin".into(),
                registered_by: "erin".into(),
                at_ms: 1_300,
            })
            .unwrap();
        store
            .set_classification(ClassificationMark {
                organization: "alpha".into(),
                space_id: "proj-b".into(),
                artifact_digest: D.into(),
                level: ClassificationLevel::Internal,
                marked_by: "carol".into(),
                at_ms: 1_400,
            })
            .unwrap();
        let mut no_policy = approval_req("ap-un");
        no_policy.space_id = "proj-b".into();
        no_policy.target_space_id = "proj-b".into();
        no_policy.qa = vec![("carol".into(), "proj-b".into())];
        let standards = StandardsStore::default();
        let err = store
            .approve(&no_policy, &standards, &ProvenanceStore::default())
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_UNASSESSED), "{err}");
        assert!(err.contains(UNASSESSED_LABEL), "{err}");
        assert!(store.approvals.is_empty());

        // 自签（签署人 = 作者）→ 拒绝；非在岗 QA → 拒绝
        let (mut store, standards, provenance) = ready();
        let mut self_sign = approval_req("ap-self");
        self_sign.signer = "erin".into();
        self_sign.qa = vec![("erin".into(), "proj-a".into())];
        let err = store.approve(&self_sign, &standards, &provenance).unwrap_err();
        assert!(err.contains("签署独立性=未通过"), "{err}");
        let mut not_qa = approval_req("ap-pm");
        not_qa.signer = "dave".into();
        assert!(store
            .approve(&not_qa, &standards, &provenance)
            .unwrap_err()
            .contains("签署独立性=未通过"));
        assert!(store.approvals.is_empty());

        // 未入库摘要 → 拒绝（缺作者基准）
        let mut ghost = approval_req("ap-ghost");
        ghost.artifact_digest = "sha256:unknown".into();
        assert!(store
            .approve(&ghost, &standards, &provenance)
            .unwrap_err()
            .contains("未登记入库"));

        // 审批对象绑定：键唯一、按（种类, 对象, 步骤）可查
        let bind = |kind: ApprovalObjectKind, object_id: &str, step_id: Option<&str>| ApprovalBinding {
            kind,
            object_id: object_id.into(),
            step_id: step_id.map(str::to_string),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            object_type: "release".into(),
            artifact_digest: D.into(),
            bound_by: "alice".into(),
            at_ms: 1_800,
        };
        store
            .bind_approval_object(bind(ApprovalObjectKind::WorkflowGate, "wf-1", None))
            .unwrap();
        assert!(
            store
                .bind_approval_object(bind(ApprovalObjectKind::WorkflowGate, "wf-1", None))
                .is_err(),
            "绑定键唯一"
        );
        store
            .bind_approval_object(bind(ApprovalObjectKind::TemplateNode, "inst-1", Some("review")))
            .unwrap();
        assert_eq!(
            store
                .approval_binding(ApprovalObjectKind::WorkflowGate, "wf-1", None)
                .unwrap()
                .artifact_digest,
            D
        );
        assert!(store
            .approval_binding(ApprovalObjectKind::TemplateNode, "inst-1", Some("review"))
            .is_some());
        assert!(store
            .approval_binding(ApprovalObjectKind::TemplateNode, "inst-1", Some("final"))
            .is_none());
        assert!(store.approval_binding(ApprovalObjectKind::WorkflowGate, "wf-2", None).is_none());
        // 模板审批节点绑定必须带步骤；工单门禁绑定不得带步骤
        assert!(store
            .bind_approval_object(bind(ApprovalObjectKind::TemplateNode, "inst-2", None))
            .is_err());
        assert!(store
            .bind_approval_object(bind(ApprovalObjectKind::WorkflowGate, "wf-3", Some("x")))
            .is_err());
    }
}
