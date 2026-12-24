//! 09.1 质量证据中心核心域：适用标准目录、冲突裁决、438C 受控导出与 5000B 证据化。
//!
//! - 标准目录（9.02）：国标/国军标/行标/集团/开发/岗位六类标准多版本并存——同 ID 多版本
//!   共存、受控（标准管理员批准生效）才参与核查、草稿不参与；适用范围按组织/空间/
//!   对象类型三维过滤，可逐条输出适用清单。
//! - 冲突裁决（9.02）：跨标准条款同主题标签且适用范围重叠 → 冲突对（确定性规则）；
//!   裁决枚举钉死（采纳某条款/两者并存按优先序/豁免），裁决后冲突对不再阻塞；
//!   豁免带例外期限（对齐 `clause_check::supported` 的严格大于截止语义），过期豁免
//!   不豁免。出口为逐条适用与豁免依据清单。
//! - 438C 受控导出（6.13）：受控模板（授权模板才可导出）下产出结构化导出物——
//!   模板版本、正文（复用 `gjb438c_outline` 语义）、引用清单（回链 ID）与可审计
//!   缺项清单（输入缺失与适用条款缺签署逐项列出）；同输入同导出（沿 06 册草案的
//!   确定性重建语义）。
//! - 5000B 证据化（6.12，P0）：六类过程证据各为独立登记记录（工具身份、构建 ID、
//!   制品摘要、时间戳、来源引用）；`Gjb5000bEvidence` 六布尔只从登记记录推导
//!   （存在 + 未过期 + 制品摘要匹配），证据缺失/过期/摘要不匹配 → false 进缺项。
//!   准出核查接口的输入是登记记录，不接受调用方直接提交布尔；`gjb5000b_audit`
//!   保留为推导后布尔的报告器。
//! - 技术齐备性核查（`clause_check::supported` 接线）：适用条款 + 制品摘要 +
//!   条款签署（条款, 摘要, 截止时间）→ 齐备性结论；输出与审计均注明
//!   「技术资料齐备性核查，不授予合规认证」。本册技术验收不能代替正式合规评定。
//!
//! 边界（计划册）：不做真实标准全文/真实工具对接（条款锚点、工具身份、来源等用
//! 短串 opaque 测试标识；生产必须关联完整摘要、签署身份和版本——字段建模到位，
//! 内容用短串测试）；不做签名策略与验签（09.2）与审批/晋升重核（09.3）。

use crate::clause_check;
use crate::compliance::{gjb438c_outline, gjb5000b_audit, Gjb5000bEvidence, Gjb5000bReport, SrsInput};
use crate::ids::{is_safe_id, is_safe_version};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 09.1 归档标签：标准管理员批准标准生效（受控）。逐字写在 `GovernanceAudit.reason` 开头。
pub const AUDIT_LABEL_STANDARD_CONTROLLED: &str = "standard-controlled";
/// 09.1 归档标签：冲突对已裁决（采纳/并存/豁免）。
pub const AUDIT_LABEL_CONFLICT_ADJUDICATED: &str = "conflict-adjudicated";
/// 09.1 归档标签：条款被裁决豁免（带例外期限）。
pub const AUDIT_LABEL_CLAUSE_EXEMPTED: &str = "clause-exempted";
/// 09.1 归档标签：438C 受控导出已产生（授权模板下）。
pub const AUDIT_LABEL_GJB438C_EXPORTED: &str = "gjb438c-exported";
/// 09.1 归档标签：5000B 证据记录登记成功。
pub const AUDIT_LABEL_EVIDENCE_REGISTERED: &str = "evidence-registered";
/// 09.1 归档标签：证据过期拒绝（登记时已过期，或核查时因过期不计入）。
pub const AUDIT_LABEL_EVIDENCE_EXPIRED: &str = "expired";
/// 09.1 归档标签：技术资料齐备性核查已出具（结论随 reason 携带）。
pub const AUDIT_LABEL_READINESS_CHECKED: &str = "readiness-checked";

/// 技术验收口径钉死：本册输出是技术资料齐备性核查，不授予任何合规认证。
pub const READINESS_NOTE: &str = "技术资料齐备性核查，不授予合规认证";

/// 标准 ID / 条款 ID / 模板 ID / 导出 ID / 证据记录 ID 的字节上限（与工单 ID 同量级）
pub const MAX_QUALITY_ID_BYTES: usize = 48;
/// 标准版本 / 条款规则版本 / 模板版本的字节上限
pub const MAX_QUALITY_VERSION_BYTES: usize = 32;
/// 主题标签（冲突检测键）的字节上限
pub const MAX_TOPIC_BYTES: usize = 64;
/// 文本锚点（短串 opaque）的字节上限
pub const MAX_ANCHOR_BYTES: usize = 128;
/// 标准来源标识（正式来源；示例用短串）的字节上限
pub const MAX_SOURCE_BYTES: usize = 128;
/// 适用范围每一维的取值数上限与单值字节上限
pub const MAX_SCOPE_VALUES: usize = 64;
pub const MAX_SCOPE_VALUE_BYTES: usize = 48;
/// 裁决依据文本 / 豁免原因的字节上限（同 06.1 报告摘要量级）
pub const MAX_BASIS_BYTES: usize = 2048;
/// 工具身份的字节上限（真实工具标识；示例用短串）
pub const MAX_TOOL_IDENTITY_BYTES: usize = 128;
/// 构建 ID 的字节上限
pub const MAX_BUILD_ID_BYTES: usize = 64;
/// 来源引用（回链）的字节上限
pub const MAX_SOURCE_REF_BYTES: usize = 256;
/// 摘要串（digest）的字节上限——防呆护栏（同 06.1 `MAX_DIGEST_BYTES` 口径）
pub const MAX_QUALITY_DIGEST_BYTES: usize = 8 * 1024;
/// 单个标准的条款数上限（同 `MAX_ITEMS_PER_SET` 量级）
pub const MAX_CLAUSES_PER_STANDARD: usize = 512;
/// 单次导出的引用（回链 ID）数上限
pub const MAX_REFERENCES_PER_EXPORT: usize = 256;
/// SRS 输入的接口/验收条目数上限与单条字节上限
pub const MAX_SRS_ITEMS: usize = 64;
pub const MAX_SRS_INTERFACE_BYTES: usize = 256;
pub const MAX_SRS_ACCEPTANCE_BYTES: usize = 1024;
pub const MAX_SRS_TITLE_BYTES: usize = 512;
pub const MAX_SRS_DESCRIPTION_BYTES: usize = 8 * 1024;

/// 标准类别（9.02：国标、国军标、行标、集团、开发、岗位六类）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StandardCategory {
    National,
    Gjb,
    Industry,
    Group,
    Dev,
    Post,
}

impl StandardCategory {
    pub fn as_label(self) -> &'static str {
        match self {
            StandardCategory::National => "national",
            StandardCategory::Gjb => "gjb",
            StandardCategory::Industry => "industry",
            StandardCategory::Group => "group",
            StandardCategory::Dev => "dev",
            StandardCategory::Post => "post",
        }
    }
}

/// 适用范围（组织/空间/对象类型三维过滤；空 = 该维不限）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct StandardScope {
    #[serde(default)]
    pub organizations: Vec<String>,
    #[serde(default)]
    pub spaces: Vec<String>,
    #[serde(default)]
    pub object_types: Vec<String>,
}

impl StandardScope {
    /// 三维匹配：非空维须包含目标值，空维不限。
    pub fn matches(&self, organization: &str, space_id: &str, object_type: &str) -> bool {
        (self.organizations.is_empty() || self.organizations.iter().any(|o| o == organization))
            && (self.spaces.is_empty() || self.spaces.iter().any(|s| s == space_id))
            && (self.object_types.is_empty() || self.object_types.iter().any(|t| t == object_type))
    }

    /// 范围重叠（冲突检测用）：每一维各自重叠（空 = 全域，与任何范围重叠）。
    pub fn overlaps(&self, other: &StandardScope) -> bool {
        fn dim(a: &[String], b: &[String]) -> bool {
            a.is_empty() || b.is_empty() || a.iter().any(|x| b.contains(x))
        }
        dim(&self.organizations, &other.organizations)
            && dim(&self.spaces, &other.spaces)
            && dim(&self.object_types, &other.object_types)
    }

    /// 结构自洽校验：每维取值都是安全标识、按字典序升序且不重复（确定性输入）。
    pub fn validate(&self, who: &str) -> Result<(), String> {
        let dims = [
            ("组织", &self.organizations),
            ("空间", &self.spaces),
            ("对象类型", &self.object_types),
        ];
        for (label, values) in dims {
            if values.len() > MAX_SCOPE_VALUES {
                return Err(format!("{who} 的适用范围{label}取值数 {} 超过上限 {MAX_SCOPE_VALUES}", values.len()));
            }
            for v in values {
                if !is_safe_id(v, MAX_SCOPE_VALUE_BYTES) {
                    return Err(format!("{who} 的适用范围{label}取值非法: {v:?}"));
                }
            }
            if values.windows(2).any(|w| w[0] >= w[1]) {
                return Err(format!("{who} 的适用范围{label}取值须按字典序升序且不重复"));
            }
        }
        Ok(())
    }
}

/// 标准状态：草稿（不参与核查）或受控（标准管理员批准生效）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StandardStatus {
    #[default]
    Draft,
    Controlled {
        by: String,
        at_ms: u64,
    },
}

/// 标准记录（一个（标准 ID × 版本）一代；同 ID 多版本共存）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StandardRecord {
    pub standard_id: String,
    pub category: StandardCategory,
    pub version: String,
    pub status: StandardStatus,
    pub scope: StandardScope,
    /// 来源（正式来源标识；示例用短串 opaque 测试标识）
    pub source: String,
    pub registered_by: String,
    pub at_ms: u64,
}

impl StandardRecord {
    /// 结构自洽校验（登记与 WAL 重放共用）：标识/上限/范围形状；登记态必须是草稿
    /// （受控走显式批准动作，不允许随登记夹带生效）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("标准 {}@{}", self.standard_id, self.version);
        if !is_safe_id(&self.standard_id, MAX_QUALITY_ID_BYTES) {
            return Err(format!("{who} 的标准 ID 非法: {:?}", self.standard_id));
        }
        if !is_safe_version(&self.version, MAX_QUALITY_VERSION_BYTES) {
            return Err(format!("{who} 的版本非法: {:?}", self.version));
        }
        if self.source.trim().is_empty() || self.source.len() > MAX_SOURCE_BYTES {
            return Err(format!("{who} 的来源为空或超过 {MAX_SOURCE_BYTES} 字节"));
        }
        if self.registered_by.trim().is_empty() {
            return Err(format!("{who} 缺登记人"));
        }
        if !matches!(self.status, StandardStatus::Draft) {
            return Err(format!("{who} 登记时状态必须是草稿（受控走显式批准动作）"));
        }
        self.scope.validate(&who)?;
        Ok(())
    }

    /// 是否受控（受控标准才参与核查）。
    pub fn controlled(&self) -> bool {
        matches!(self.status, StandardStatus::Controlled { .. })
    }
}

/// 条款：隶属（标准 × 版本），带主题标签（冲突检测键）、文本锚点与条款级规则版本。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Clause {
    pub clause_id: String,
    pub standard_id: String,
    pub standard_version: String,
    /// 主题标签：跨标准同主题且范围重叠 → 冲突对
    pub topic: String,
    /// 文本锚点（短串 opaque；生产关联完整摘要）
    pub anchor: String,
    /// 条款级规则版本
    pub rule_version: String,
}

impl Clause {
    /// 结构自洽校验（登记与 WAL 重放共用）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("条款 {}", self.clause_id);
        if !is_safe_id(&self.clause_id, MAX_QUALITY_ID_BYTES) {
            return Err(format!("{who} 的条款 ID 非法: {:?}", self.clause_id));
        }
        if !is_safe_id(&self.standard_id, MAX_QUALITY_ID_BYTES) {
            return Err(format!("{who} 的标准 ID 非法: {:?}", self.standard_id));
        }
        if !is_safe_version(&self.standard_version, MAX_QUALITY_VERSION_BYTES) {
            return Err(format!("{who} 的标准版本非法: {:?}", self.standard_version));
        }
        if self.topic.trim().is_empty() || self.topic.len() > MAX_TOPIC_BYTES {
            return Err(format!("{who} 的主题标签为空或超过 {MAX_TOPIC_BYTES} 字节"));
        }
        if self.anchor.trim().is_empty() || self.anchor.len() > MAX_ANCHOR_BYTES {
            return Err(format!("{who} 的文本锚点为空或超过 {MAX_ANCHOR_BYTES} 字节"));
        }
        if !is_safe_version(&self.rule_version, MAX_QUALITY_VERSION_BYTES) {
            return Err(format!("{who} 的条款级规则版本非法: {:?}", self.rule_version));
        }
        Ok(())
    }
}

/// 冲突对（确定性输出：left < right 按条款 ID 字典序）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConflictPair {
    pub left: String,
    pub right: String,
    pub topic: String,
}

/// 裁决（枚举钉死）：采纳某条款 / 两者并存按优先序 / 豁免（带例外期限）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Adjudication {
    /// 采纳胜出条款（该冲突对内按胜出条款执行）
    Adopt { winner: String },
    /// 两者并存：按优先序（first 优先于 second）
    Coexist { first: String, second: String },
    /// 豁免条款：原因 + 例外期限（`valid_until_ms > now` 才豁免；过期豁免不豁免，
    /// 对齐 `clause_check::supported` 的严格大于截止语义）
    Exempt { clause: String, reason: String, valid_until_ms: u64 },
}

/// 冲突裁决记录：冲突对 + 裁决 + 裁决人 + 依据文本。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ConflictAdjudication {
    /// 甲方条款 ID（按字典序升序的规范序）
    pub left: String,
    pub right: String,
    pub outcome: Adjudication,
    pub adjudicator: String,
    /// 依据文本
    pub basis: String,
    pub at_ms: u64,
}

/// 条款签署（技术核查的 proof 来源）：条款 × 制品摘要 × 截止时间（严格大于语义）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ClauseSignoff {
    pub clause_id: String,
    /// 签署覆盖的制品摘要
    pub digest: String,
    /// 有效期截止（`valid_until_ms > now` 才有效）
    pub valid_until_ms: u64,
    pub signed_by: String,
    pub at_ms: u64,
}

/// 5000B 六类过程证据（6.12）：每条由真实工具登记。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// 需求评审结论
    ReqReview,
    /// 设计评审结论
    DesignReview,
    /// 自动化测试通过
    TestsPassed,
    /// 密钥扫描零命中
    SecretScanClean,
    /// SBOM 生成
    SbomGenerated,
    /// 回滚演练
    RollbackVerified,
}

impl EvidenceKind {
    pub fn as_label(self) -> &'static str {
        match self {
            EvidenceKind::ReqReview => "req_review",
            EvidenceKind::DesignReview => "design_review",
            EvidenceKind::TestsPassed => "tests_passed",
            EvidenceKind::SecretScanClean => "secret_scan_clean",
            EvidenceKind::SbomGenerated => "sbom_generated",
            EvidenceKind::RollbackVerified => "rollback_verified",
        }
    }
}

/// 5000B 证据记录：工具身份、构建 ID、制品摘要、时间戳、来源引用一应俱全——
/// 准出布尔只从这类登记记录推导，不接受调用方提交布尔。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EvidenceRecord {
    pub record_id: String,
    pub organization: String,
    pub space_id: String,
    pub kind: EvidenceKind,
    /// 工具身份（真实工具标识；示例用短串）
    pub tool_identity: String,
    pub build_id: String,
    /// 制品摘要（与准出对象摘要匹配才计数）
    pub artifact_digest: String,
    pub at_ms: u64,
    /// 有效期截止（`expires_at_ms > now` 才有效，严格大于）
    pub expires_at_ms: u64,
    /// 来源引用（回链：工单/条目/报告 ID）
    pub source_ref: String,
}

impl EvidenceRecord {
    /// 结构自洽校验（登记与 WAL 重放共用）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("证据 {}", self.record_id);
        if !is_safe_id(&self.record_id, MAX_QUALITY_ID_BYTES) {
            return Err(format!("{who} 的记录 ID 非法: {:?}", self.record_id));
        }
        if !is_safe_id(&self.organization, MAX_SCOPE_VALUE_BYTES) {
            return Err(format!("{who} 的组织 ID 非法: {:?}", self.organization));
        }
        if !is_safe_id(&self.space_id, MAX_SCOPE_VALUE_BYTES) {
            return Err(format!("{who} 的空间 ID 非法: {:?}", self.space_id));
        }
        if self.tool_identity.trim().is_empty() || self.tool_identity.len() > MAX_TOOL_IDENTITY_BYTES {
            return Err(format!("{who} 的工具身份为空或超过 {MAX_TOOL_IDENTITY_BYTES} 字节"));
        }
        if self.build_id.trim().is_empty() || self.build_id.len() > MAX_BUILD_ID_BYTES {
            return Err(format!("{who} 的构建 ID 为空或超过 {MAX_BUILD_ID_BYTES} 字节"));
        }
        if self.artifact_digest.is_empty() || self.artifact_digest.len() > MAX_QUALITY_DIGEST_BYTES {
            return Err(format!("{who} 缺制品摘要或摘要超长"));
        }
        if self.source_ref.trim().is_empty() || self.source_ref.len() > MAX_SOURCE_REF_BYTES {
            return Err(format!("{who} 的来源引用为空或超过 {MAX_SOURCE_REF_BYTES} 字节"));
        }
        Ok(())
    }

    /// 是否对（组织、空间、制品摘要、当前时刻）有效：未过期（严格大于）且摘要匹配。
    pub fn effective_for(&self, organization: &str, space_id: &str, artifact_digest: &str, now: u64) -> bool {
        self.organization == organization
            && self.space_id == space_id
            && self.artifact_digest == artifact_digest
            && self.expires_at_ms > now
    }
}

/// 438C 导出模板授权记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TemplateAuthorization {
    pub by: String,
    pub at_ms: u64,
}

/// 438C 受控导出模板：授权模板才可导出。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ExportTemplate {
    pub template_id: String,
    pub version: String,
    /// None = 未授权；Some = 已授权（授权人 + 时刻）
    pub authorized: Option<TemplateAuthorization>,
}

impl ExportTemplate {
    /// 结构自洽校验（登记与 WAL 重放共用）：登记时授权态必须为空（授权走显式动作）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("导出模板 {}@{}", self.template_id, self.version);
        if !is_safe_id(&self.template_id, MAX_QUALITY_ID_BYTES) {
            return Err(format!("{who} 的模板 ID 非法: {:?}", self.template_id));
        }
        if !is_safe_version(&self.version, MAX_QUALITY_VERSION_BYTES) {
            return Err(format!("{who} 的版本非法: {:?}", self.version));
        }
        if self.authorized.is_some() {
            return Err(format!("{who} 登记时不得自带授权（授权走显式批准动作）"));
        }
        Ok(())
    }
}

/// 导出缺项（可审计）：哪个输入/条款要求缺失、为什么。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ExportGap {
    /// 缺失项标识（如 `interfaces` / `acceptance_criteria` / `clause:<条款 ID>`）
    pub requirement: String,
    pub detail: String,
}

/// 438C 导出物（结构化，替换裸字符串）：模板版本 + 正文 + 引用清单 + 可审计缺项清单。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Gjb438cExport {
    pub export_id: String,
    pub template_id: String,
    pub template_version: String,
    pub organization: String,
    pub space_id: String,
    /// 本次导出核查所按的对象类型（如 `srs`）
    pub object_type: String,
    /// 本次导出所依据的制品/基线摘要（条款签署须与该摘要一致）
    pub artifact_digest: String,
    /// 正文（`gjb438c_outline` 语义的确定性重建）
    pub body: String,
    /// 引用清单（来源条目/证据的回链 ID；按字典序升序去重）
    pub references: Vec<String>,
    /// 可审计缺项清单（输入缺失与适用条款缺签署逐项列出）
    pub missing: Vec<ExportGap>,
    pub by: String,
    pub at_ms: u64,
}

/// 条款适用状态：适用，或豁免（裁决豁免且未过期）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClauseCompliance {
    Applied,
    Exempted {
        reason: String,
        approved_by: String,
        valid_until_ms: u64,
    },
}

/// 逐条适用与豁免清单的一个条目（出口：每条款的适用标准版本/豁免状态/依据）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ClauseApplicability {
    pub clause_id: String,
    /// 所属标准（`标准 ID@版本`）
    pub standard: String,
    pub topic: String,
    pub status: ClauseCompliance,
    /// 依据（适用依据或豁免依据；过期豁免恢复适用时注明）
    pub basis: String,
}

/// 技术资料齐备性核查报告（6.12）：六布尔推导 + 条款签署核查 + 未决冲突。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReadinessReport {
    /// 六布尔（从登记证据推导，非调用方提交）
    pub evidence: Gjb5000bEvidence,
    /// 5000B 摘要报告（`gjb5000b_audit` 对推导布尔的报告形态）
    pub report: Gjb5000bReport,
    /// 适用条款（受控、在范围内且未被有效豁免）
    pub clauses: Vec<String>,
    /// 缺有效签署的适用条款（签署摘要不一致或已过期）
    pub missing_clause_proofs: Vec<String>,
    /// 适用范围内的未裁决冲突对
    pub open_conflicts: Vec<ConflictPair>,
    /// 技术资料齐备性：六项证据齐备 + 条款签署齐备 + 未决冲突清零
    pub passed: bool,
    /// 口径钉死：技术资料齐备性核查，不授予合规认证
    pub note: String,
}

/// 09.1 质量证据中心存储：标准目录、条款、冲突裁决、条款签署、导出模板与导出物、
/// 5000B 证据记录。所有写方法登记与 WAL 重放共用同一校验。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct StandardsStore {
    /// 标准（按 `标准 ID@版本` 键保存——同 ID 多版本共存）
    pub standards: BTreeMap<String, StandardRecord>,
    /// 条款（按条款 ID 保存，全局唯一）
    pub clauses: BTreeMap<String, Clause>,
    /// 冲突裁决台账（按裁决序）
    pub adjudications: Vec<ConflictAdjudication>,
    /// 条款签署（按签署序）
    pub signoffs: Vec<ClauseSignoff>,
    /// 438C 导出模板（按 `模板 ID@版本` 键保存）
    pub templates: BTreeMap<String, ExportTemplate>,
    /// 已生成的 438C 导出物（按导出 ID 保存）
    pub exports: BTreeMap<String, Gjb438cExport>,
    /// 5000B 证据记录（按记录 ID 保存）
    pub evidence: BTreeMap<String, EvidenceRecord>,
}

/// 六布尔推导（6.12）：对应类证据记录存在、未过期（`expires_at_ms > now` 严格大于）
/// 且制品摘要匹配 → true；证据缺失/过期/摘要不匹配 → false（进缺项）。
pub fn derive_gjb5000b_evidence(
    records: &[EvidenceRecord],
    artifact_digest: &str,
    now: u64,
) -> Gjb5000bEvidence {
    let has = |kind: EvidenceKind| {
        records
            .iter()
            .any(|r| r.kind == kind && r.artifact_digest == artifact_digest && r.expires_at_ms > now)
    };
    Gjb5000bEvidence {
        req_reviewed: has(EvidenceKind::ReqReview),
        design_reviewed: has(EvidenceKind::DesignReview),
        tests_passed: has(EvidenceKind::TestsPassed),
        secret_scan_clean: has(EvidenceKind::SecretScanClean),
        sbom_generated: has(EvidenceKind::SbomGenerated),
        rollback_verified: has(EvidenceKind::RollbackVerified),
    }
}

impl StandardsStore {
    /// 复合键：`标准 ID@版本`（两字段字符集不含 `@`，编码无歧义）。
    pub fn key(id: &str, version: &str) -> String {
        format!("{id}@{version}")
    }

    /// 标准登记（草稿态）：键已存在拒绝（幂等键 = 标准 ID × 版本）。
    pub fn register_standard(&mut self, record: StandardRecord) -> Result<(), String> {
        record.validate()?;
        let key = Self::key(&record.standard_id, &record.version);
        if self.standards.contains_key(&key) {
            return Err(format!("标准已存在，拒绝重复登记: {key}"));
        }
        self.standards.insert(key, record);
        Ok(())
    }

    /// 标准受控（标准管理员批准生效）：草稿 → 受控；已受控拒绝重复批准。
    pub fn control_standard(
        &mut self,
        standard_id: &str,
        version: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<StandardRecord, String> {
        if by.trim().is_empty() {
            return Err(format!("标准 {}@{version} 的批准人不能为空", standard_id));
        }
        let key = Self::key(standard_id, version);
        let record = self
            .standards
            .get_mut(&key)
            .ok_or_else(|| format!("标准不存在: {key}"))?;
        if let StandardStatus::Controlled { by: prev, .. } = &record.status {
            return Err(format!("标准 {key} 已受控（批准人 {prev}），拒绝重复批准"));
        }
        record.status = StandardStatus::Controlled { by: by.to_string(), at_ms };
        Ok(record.clone())
    }

    /// 条款登记：标准（× 版本）必须存在，条款 ID 全局唯一。
    pub fn register_clause(&mut self, clause: Clause) -> Result<(), String> {
        clause.validate()?;
        let skey = Self::key(&clause.standard_id, &clause.standard_version);
        if !self.standards.contains_key(&skey) {
            return Err(format!("条款 {} 引用的标准不存在: {skey}", clause.clause_id));
        }
        if self.clauses.contains_key(&clause.clause_id) {
            return Err(format!("条款 ID 已存在，拒绝重复登记: {}", clause.clause_id));
        }
        let same = self
            .clauses
            .values()
            .filter(|c| c.standard_id == clause.standard_id && c.standard_version == clause.standard_version)
            .count();
        if same + 1 > MAX_CLAUSES_PER_STANDARD {
            return Err(format!(
                "标准 {skey} 的条款数 {} 超过上限 {MAX_CLAUSES_PER_STANDARD}",
                same + 1
            ));
        }
        self.clauses.insert(clause.clause_id.clone(), clause);
        Ok(())
    }

    /// 条款所属标准的记录（若有）。
    fn standard_of(&self, clause: &Clause) -> Option<&StandardRecord> {
        self.standards.get(&Self::key(&clause.standard_id, &clause.standard_version))
    }

    /// 受控标准的条款（草稿标准的条款不参与核查；按条款 ID 字典序）。
    pub fn controlled_clauses(&self) -> Vec<&Clause> {
        self.clauses
            .values()
            .filter(|c| self.standard_of(c).is_some_and(|s| s.controlled()))
            .collect()
    }

    /// 冲突检测（9.02 确定性规则）：跨标准（不同标准 ID）条款同主题标签且所属标准
    /// 适用范围重叠 → 冲突对；输出按（left, right, topic）排序。
    pub fn detect_conflicts(&self) -> Vec<ConflictPair> {
        let mut out = Vec::new();
        let clauses = self.controlled_clauses();
        for (i, a) in clauses.iter().enumerate() {
            for b in &clauses[i + 1..] {
                if a.standard_id == b.standard_id || a.topic != b.topic {
                    continue;
                }
                let (Some(sa), Some(sb)) = (self.standard_of(a), self.standard_of(b)) else {
                    continue;
                };
                if !sa.scope.overlaps(&sb.scope) {
                    continue;
                }
                let (left, right) = if a.clause_id < b.clause_id {
                    (&a.clause_id, &b.clause_id)
                } else {
                    (&b.clause_id, &a.clause_id)
                };
                out.push(ConflictPair { left: left.clone(), right: right.clone(), topic: a.topic.clone() });
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// 冲突对是否已有裁决（任一方向）。
    fn adjudicated(&self, left: &str, right: &str) -> bool {
        self.adjudications.iter().any(|a| {
            (a.left == left && a.right == right) || (a.left == right && a.right == left)
        })
    }

    /// 未裁决冲突对（裁决后不再阻塞）。
    pub fn open_conflicts(&self) -> Vec<ConflictPair> {
        self.detect_conflicts()
            .into_iter()
            .filter(|p| !self.adjudicated(&p.left, &p.right))
            .collect()
    }

    /// 冲突裁决：对必须在冲突检测输出内（规范化顺序）且未裁决过；裁决引用的条款
    /// 必须属于该对；豁免须带原因与未来截止。
    pub fn adjudicate(
        &mut self,
        left: &str,
        right: &str,
        outcome: Adjudication,
        adjudicator: &str,
        basis: &str,
        at_ms: u64,
    ) -> Result<ConflictAdjudication, String> {
        if adjudicator.trim().is_empty() {
            return Err("冲突裁决的裁决人不能为空".into());
        }
        if basis.trim().is_empty() || basis.len() > MAX_BASIS_BYTES {
            return Err(format!("冲突裁决的依据文本为空或超过 {MAX_BASIS_BYTES} 字节"));
        }
        let (left, right) = if left <= right { (left.to_string(), right.to_string()) } else { (right.to_string(), left.to_string()) };
        let in_pair = |id: &str| id == left || id == right;
        match &outcome {
            Adjudication::Adopt { winner } => {
                if !in_pair(winner) {
                    return Err(format!("裁决 {left}/{right} 采纳的条款 {winner} 不在该冲突对内"));
                }
            }
            Adjudication::Coexist { first, second } => {
                if !in_pair(first) || !in_pair(second) || first == second {
                    return Err(format!(
                        "裁决 {left}/{right} 的并存优先序必须恰好由该对两条条款组成（first 优先）: {first}/{second}"
                    ));
                }
            }
            Adjudication::Exempt { clause, reason, valid_until_ms } => {
                if !in_pair(clause) {
                    return Err(format!("裁决 {left}/{right} 豁免的条款 {clause} 不在该冲突对内"));
                }
                if reason.trim().is_empty() {
                    return Err(format!("条款 {clause} 的豁免原因不能为空"));
                }
                if *valid_until_ms <= at_ms {
                    return Err(format!(
                        "条款 {clause} 的豁免例外期限 {valid_until_ms} 须晚于裁决时刻 {at_ms}（登记已过期的豁免没有意义）"
                    ));
                }
            }
        }
        if !self
            .detect_conflicts()
            .iter()
            .any(|p| p.left == left && p.right == right)
        {
            return Err(format!(
                "条款对 {left}/{right} 不在冲突检测输出内（非冲突对、范围不重叠或标准未受控），不予裁决"
            ));
        }
        if self.adjudicated(&left, &right) {
            return Err(format!("冲突对 {left}/{right} 已裁决，不重复裁决"));
        }
        let record = ConflictAdjudication {
            left,
            right,
            outcome,
            adjudicator: adjudicator.to_string(),
            basis: basis.to_string(),
            at_ms,
        };
        self.adjudications.push(record.clone());
        Ok(record)
    }

    /// 条款签署登记：条款必须存在且受控；截止须晚于签署时刻；完全相同的签署
    /// （条款 × 摘要 × 截止 × 签署人）拒绝重复登记。
    pub fn register_signoff(&mut self, signoff: ClauseSignoff) -> Result<(), String> {
        if signoff.signed_by.trim().is_empty() {
            return Err(format!("条款 {} 的签署人不能为空", signoff.clause_id));
        }
        if signoff.digest.is_empty() || signoff.digest.len() > MAX_QUALITY_DIGEST_BYTES {
            return Err(format!("条款 {} 的签署摘要为空或超长", signoff.clause_id));
        }
        if signoff.valid_until_ms <= signoff.at_ms {
            return Err(format!(
                "条款 {} 的签署截止 {} 须晚于签署时刻 {}（登记即过期的签署没有意义）",
                signoff.clause_id, signoff.valid_until_ms, signoff.at_ms
            ));
        }
        let Some(clause) = self.clauses.get(&signoff.clause_id) else {
            return Err(format!("条款不存在: {}", signoff.clause_id));
        };
        if !self.standard_of(clause).is_some_and(|s| s.controlled()) {
            return Err(format!(
                "条款 {} 所属标准 {} 未受控，不接受签署（草稿不参与核查）",
                signoff.clause_id,
                Self::key(&clause.standard_id, &clause.standard_version)
            ));
        }
        if self.signoffs.iter().any(|s| {
            s.clause_id == signoff.clause_id
                && s.digest == signoff.digest
                && s.valid_until_ms == signoff.valid_until_ms
                && s.signed_by == signoff.signed_by
        }) {
            return Err(format!(
                "条款 {} 的签署已登记（摘要 {}、截止 {}、签署人 {}），拒绝重复登记",
                signoff.clause_id, signoff.digest, signoff.valid_until_ms, signoff.signed_by
            ));
        }
        self.signoffs.push(signoff);
        Ok(())
    }

    /// 逐条适用与豁免清单（出口，按对象类型/空间过滤）：受控标准在范围内的条款
    /// 逐条给出适用/豁免状态与依据；豁免过期恢复适用（依据注明）。
    pub fn applicability(
        &self,
        organization: &str,
        space_id: &str,
        object_type: &str,
        now: u64,
    ) -> Vec<ClauseApplicability> {
        let mut out = Vec::new();
        for clause in self.controlled_clauses() {
            let standard = self
                .standard_of(clause)
                .expect("受控条款必有所属标准记录");
            let skey = Self::key(&clause.standard_id, &clause.standard_version);
            if !standard.scope.matches(organization, space_id, object_type) {
                continue;
            }
            // 同一条款可能在多个冲突对内被豁免：取最近一次豁免裁决
            let exemption = self
                .adjudications
                .iter()
                .filter(|a| matches!(&a.outcome, Adjudication::Exempt { clause: c, .. } if c == &clause.clause_id))
                .max_by_key(|a| a.at_ms);
            if let Some(adj) = exemption {
                let Adjudication::Exempt { reason, valid_until_ms, .. } = &adj.outcome else {
                    unreachable!("过滤条件保证是豁免裁决");
                };
                if *valid_until_ms > now {
                    out.push(ClauseApplicability {
                        clause_id: clause.clause_id.clone(),
                        standard: skey,
                        topic: clause.topic.clone(),
                        status: ClauseCompliance::Exempted {
                            reason: reason.clone(),
                            approved_by: adj.adjudicator.clone(),
                            valid_until_ms: *valid_until_ms,
                        },
                        basis: format!("豁免依据: {}（例外期限 {} > 现在 {}）", adj.basis, valid_until_ms, now),
                    });
                    continue;
                }
                // 过期豁免不豁免：恢复适用，依据注明豁免已过期
                out.push(ClauseApplicability {
                    clause_id: clause.clause_id.clone(),
                    standard: skey.clone(),
                    topic: clause.topic.clone(),
                    status: ClauseCompliance::Applied,
                    basis: format!(
                        "标准 {skey} 受控（类别 {}）且适用范围匹配；豁免已过期（截止 {} ≤ 现在 {}，恢复适用），原豁免依据: {}",
                        standard.category.as_label(),
                        valid_until_ms,
                        now,
                        adj.basis
                    ),
                });
                continue;
            }
            out.push(ClauseApplicability {
                clause_id: clause.clause_id.clone(),
                standard: skey.clone(),
                topic: clause.topic.clone(),
                status: ClauseCompliance::Applied,
                basis: format!(
                    "标准 {skey} 受控（类别 {}）且适用范围匹配（组织/空间/对象类型）",
                    standard.category.as_label()
                ),
            });
        }
        out
    }

    /// 438C 导出模板登记（未授权态）：键已存在拒绝。
    pub fn register_template(&mut self, template: ExportTemplate) -> Result<(), String> {
        template.validate()?;
        let key = Self::key(&template.template_id, &template.version);
        if self.templates.contains_key(&key) {
            return Err(format!("导出模板已存在，拒绝重复登记: {key}"));
        }
        self.templates.insert(key, template);
        Ok(())
    }

    /// 438C 导出模板授权（授权模板才可导出）：已授权拒绝重复授权。
    pub fn authorize_template(
        &mut self,
        template_id: &str,
        version: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<ExportTemplate, String> {
        if by.trim().is_empty() {
            return Err(format!("导出模板 {template_id}@{version} 的授权人不能为空"));
        }
        let key = Self::key(template_id, version);
        let template = self
            .templates
            .get_mut(&key)
            .ok_or_else(|| format!("导出模板不存在: {key}"))?;
        if let Some(auth) = &template.authorized {
            return Err(format!("导出模板 {key} 已授权（授权人 {}），拒绝重复授权", auth.by));
        }
        template.authorized = Some(TemplateAuthorization { by: by.to_string(), at_ms });
        Ok(template.clone())
    }

    /// 438C 受控导出（6.13）：授权模板才可导出；导出物由输入确定性重建（正文复用
    /// `gjb438c_outline`；缺项逐项列出——输入缺失 + 适用条款缺签署）；导出 ID 已存在
    /// 拒绝。生成与 WAL 重放共用（`at_ms` 即核查基准时刻，重放同源）。
    #[allow(clippy::too_many_arguments)]
    pub fn create_export(
        &mut self,
        export_id: &str,
        template_id: &str,
        template_version: &str,
        organization: &str,
        space_id: &str,
        object_type: &str,
        artifact_digest: &str,
        input: &SrsInput,
        references: &[String],
        by: &str,
        at_ms: u64,
    ) -> Result<Gjb438cExport, String> {
        if !is_safe_id(export_id, MAX_QUALITY_ID_BYTES) {
            return Err(format!("导出 ID 非法: {export_id:?}"));
        }
        if by.trim().is_empty() {
            return Err(format!("导出 {export_id} 的生成人不能为空"));
        }
        if !is_safe_id(organization, MAX_SCOPE_VALUE_BYTES) || !is_safe_id(space_id, MAX_SCOPE_VALUE_BYTES) {
            return Err(format!("导出 {export_id} 的组织/空间 ID 非法"));
        }
        if !is_safe_id(object_type, MAX_SCOPE_VALUE_BYTES) {
            return Err(format!("导出 {export_id} 的对象类型非法: {object_type:?}"));
        }
        if artifact_digest.is_empty() || artifact_digest.len() > MAX_QUALITY_DIGEST_BYTES {
            return Err(format!("导出 {export_id} 缺制品摘要或摘要超长"));
        }
        if input.space_id != space_id {
            return Err(format!(
                "导出 {export_id} 的输入空间 {} 与导出绑定空间 {space_id} 不一致（导出绑定空间）",
                input.space_id
            ));
        }
        if !is_safe_id(&input.work_item_id, MAX_QUALITY_ID_BYTES) {
            return Err(format!("导出 {export_id} 的工单 ID 非法: {:?}", input.work_item_id));
        }
        if input.title.trim().is_empty() || input.title.len() > MAX_SRS_TITLE_BYTES {
            return Err(format!("导出 {export_id} 的文档标题为空或超过 {MAX_SRS_TITLE_BYTES} 字节"));
        }
        if input.description.trim().is_empty() || input.description.len() > MAX_SRS_DESCRIPTION_BYTES {
            return Err(format!("导出 {export_id} 的描述为空或超过 {MAX_SRS_DESCRIPTION_BYTES} 字节"));
        }
        if input.interfaces.len() > MAX_SRS_ITEMS
            || input.interfaces.iter().any(|i| i.trim().is_empty() || i.len() > MAX_SRS_INTERFACE_BYTES)
        {
            return Err(format!("导出 {export_id} 的接口清单超限（≤{MAX_SRS_ITEMS} 条、每条 ≤{MAX_SRS_INTERFACE_BYTES} 字节且非空）"));
        }
        if input.acceptance_criteria.len() > MAX_SRS_ITEMS
            || input
                .acceptance_criteria
                .iter()
                .any(|c| c.trim().is_empty() || c.len() > MAX_SRS_ACCEPTANCE_BYTES)
        {
            return Err(format!("导出 {export_id} 的验收判据超限（≤{MAX_SRS_ITEMS} 条、每条 ≤{MAX_SRS_ACCEPTANCE_BYTES} 字节且非空）"));
        }
        if references.len() > MAX_REFERENCES_PER_EXPORT || references.iter().any(|r| r.trim().is_empty()) {
            return Err(format!(
                "导出 {export_id} 的引用清单超限（≤{MAX_REFERENCES_PER_EXPORT} 条且非空）"
            ));
        }
        let tkey = Self::key(template_id, template_version);
        let template = self
            .templates
            .get(&tkey)
            .ok_or_else(|| format!("导出模板不存在: {tkey}"))?;
        if template.authorized.is_none() {
            return Err(format!("导出模板 {tkey} 未授权，拒绝导出（授权模板才可导出）"));
        }
        if self.exports.contains_key(export_id) {
            return Err(format!("导出已存在，拒绝重复生成: {export_id}"));
        }
        // 可审计缺项清单：输入缺失逐项 + 适用条款缺有效签署逐项（确定性：基准 = at_ms）
        let mut missing = Vec::new();
        if input.interfaces.is_empty() {
            missing.push(ExportGap {
                requirement: "interfaces".into(),
                detail: "外部与内部接口清单缺失（GJB438C 3.1 功能与接口需求）".into(),
            });
        }
        if input.acceptance_criteria.is_empty() {
            missing.push(ExportGap {
                requirement: "acceptance_criteria".into(),
                detail: "可量化合格性检验判据缺失（GJB438C 4. 合格性规定）".into(),
            });
        }
        let listing = self.applicability(organization, space_id, object_type, at_ms);
        let applied: Vec<&ClauseApplicability> = listing
            .iter()
            .filter(|a| matches!(a.status, ClauseCompliance::Applied))
            .collect();
        for entry in &applied {
            let proved = self.signoffs.iter().any(|s| {
                s.clause_id == entry.clause_id && s.digest == artifact_digest && s.valid_until_ms > at_ms
            });
            if !proved {
                missing.push(ExportGap {
                    requirement: format!("clause:{}", entry.clause_id),
                    detail: format!(
                        "适用条款 {}（{}，主题 {}）缺少有效签署（核查摘要 {artifact_digest}，技术资料齐备性）",
                        entry.clause_id, entry.standard, entry.topic
                    ),
                });
            }
        }
        missing.sort_by(|a, b| a.requirement.cmp(&b.requirement));
        // 引用清单：按字典序升序去重（确定性形态）
        let mut references: Vec<String> = references.to_vec();
        references.sort();
        references.dedup();
        let export = Gjb438cExport {
            export_id: export_id.to_string(),
            template_id: template_id.to_string(),
            template_version: template_version.to_string(),
            organization: organization.to_string(),
            space_id: space_id.to_string(),
            object_type: object_type.to_string(),
            artifact_digest: artifact_digest.to_string(),
            body: gjb438c_outline(input),
            references,
            missing,
            by: by.to_string(),
            at_ms,
        };
        self.exports.insert(export_id.to_string(), export.clone());
        Ok(export)
    }

    /// 5000B 证据记录登记：记录 ID 唯一；登记时已过期拒绝（`expired`，不允许把
    /// 死证据放进台账冒充在档）。
    pub fn register_evidence(&mut self, record: EvidenceRecord) -> Result<(), String> {
        record.validate()?;
        if record.expires_at_ms <= record.at_ms {
            return Err(format!(
                "expired: 证据 {} 登记时已过期（截止 {} ≤ 登记 {}），拒绝登记",
                record.record_id, record.expires_at_ms, record.at_ms
            ));
        }
        if self.evidence.contains_key(&record.record_id) {
            return Err(format!("证据记录已存在，拒绝重复登记: {}", record.record_id));
        }
        self.evidence.insert(record.record_id.clone(), record);
        Ok(())
    }

    /// 技术资料齐备性核查（6.12 的 P0 闸门）：
    /// - 六布尔从登记证据推导（组织 + 空间 + 制品摘要过滤，未过期且摘要匹配）；
    /// - 适用条款逐条过 `clause_check::supported`（条款签署摘要与制品摘要一致且
    ///   未过期）；无适用条款时条款面视为空缺齐备（核查面退化为证据面）；
    /// - 适用范围内未裁决冲突清零。
    /// 输出注明：技术资料齐备性核查，不授予合规认证。
    pub fn readiness(
        &self,
        organization: &str,
        space_id: &str,
        object_type: &str,
        artifact_digest: &str,
        now: u64,
    ) -> ReadinessReport {
        let scoped: Vec<EvidenceRecord> = self
            .evidence
            .values()
            .filter(|r| r.organization == organization && r.space_id == space_id)
            .cloned()
            .collect();
        let evidence = derive_gjb5000b_evidence(&scoped, artifact_digest, now);
        let report = gjb5000b_audit(&evidence);
        let applied: Vec<String> = self
            .applicability(organization, space_id, object_type, now)
            .iter()
            .filter(|a| matches!(a.status, ClauseCompliance::Applied))
            .map(|a| a.clause_id.clone())
            .collect();
        // 条款签署核查（clause_check::supported 接线）：proof = （条款, 摘要, 截止）
        let proofs: Vec<(&str, &str, u64)> = self
            .signoffs
            .iter()
            .map(|s| (s.clause_id.as_str(), s.digest.as_str(), s.valid_until_ms))
            .collect();
        let clause_refs: Vec<&str> = applied.iter().map(String::as_str).collect();
        let clauses_ready =
            applied.is_empty() || clause_check::supported(&clause_refs, artifact_digest, now, &proofs);
        let missing_clause_proofs = applied
            .iter()
            .filter(|cid| {
                !self
                    .signoffs
                    .iter()
                    .any(|s| s.clause_id == **cid && s.digest == artifact_digest && s.valid_until_ms > now)
            })
            .cloned()
            .collect();
        let open_conflicts: Vec<ConflictPair> = self
            .open_conflicts()
            .into_iter()
            .filter(|p| applied.contains(&p.left) && applied.contains(&p.right))
            .collect();
        let evidence_passed = report.passed;
        let conflicts_clear = open_conflicts.is_empty();
        ReadinessReport {
            evidence,
            report,
            clauses: applied,
            missing_clause_proofs,
            open_conflicts,
            passed: evidence_passed && clauses_ready && conflicts_clear,
            note: READINESS_NOTE.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(orgs: &[&str], spaces: &[&str], objects: &[&str]) -> StandardScope {
        StandardScope {
            organizations: orgs.iter().map(|s| s.to_string()).collect(),
            spaces: spaces.iter().map(|s| s.to_string()).collect(),
            object_types: objects.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn standard(id: &str, version: &str, category: StandardCategory, scope: StandardScope) -> StandardRecord {
        StandardRecord {
            standard_id: id.into(),
            category,
            version: version.into(),
            status: StandardStatus::Draft,
            scope,
            source: "src-formal".into(),
            registered_by: "alice".into(),
            at_ms: 1_000,
        }
    }

    fn clause(id: &str, std: &str, version: &str, topic: &str) -> Clause {
        Clause {
            clause_id: id.into(),
            standard_id: std.into(),
            standard_version: version.into(),
            topic: topic.into(),
            anchor: "p3#7".into(),
            rule_version: "r1".into(),
        }
    }

    fn srs_input() -> SrsInput {
        SrsInput {
            work_item_id: "req-a-0001".into(),
            space_id: "proj-a".into(),
            title: "边缘网关".into(),
            description: "支持离线推理".into(),
            interfaces: vec!["sensor.read@1".into()],
            acceptance_criteria: vec!["断网冷启成功".into()],
        }
    }

    fn evidence(id: &str, kind: EvidenceKind, digest: &str, at: u64, until: u64) -> EvidenceRecord {
        EvidenceRecord {
            record_id: id.into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            kind,
            tool_identity: "tool-ci".into(),
            build_id: "build-7".into(),
            artifact_digest: digest.into(),
            at_ms: at,
            expires_at_ms: until,
            source_ref: "wf-a".into(),
        }
    }

    const D: &str = "digest-a";
    const ALL_KINDS: [EvidenceKind; 6] = [
        EvidenceKind::ReqReview,
        EvidenceKind::DesignReview,
        EvidenceKind::TestsPassed,
        EvidenceKind::SecretScanClean,
        EvidenceKind::SbomGenerated,
        EvidenceKind::RollbackVerified,
    ];

    /// 9.02 多标准并存：六类标准可同时登记并受控，同 ID 多版本共存；逐条适用清单
    /// 按组织/空间/对象类型过滤；草稿标准不参与核查。
    #[test]
    fn multi_standard_coexistence_and_applicability_listing() {
        let mut store = StandardsStore::default();
        // 三个标准同时生效：国标（组织级）、国军标（空间级）、开发标准（对象级）
        store
            .register_standard(standard("gb-1", "v1", StandardCategory::National, scope(&["alpha"], &[], &[])))
            .unwrap();
        store
            .register_standard(standard("gjb-1", "2024", StandardCategory::Gjb, scope(&[], &["proj-a"], &[])))
            .unwrap();
        store
            .register_standard(standard("dev-1", "1.0", StandardCategory::Dev, scope(&[], &[], &["srs"])))
            .unwrap();
        // 同 ID 多版本共存
        store
            .register_standard(standard("gb-1", "v2", StandardCategory::National, scope(&["alpha"], &[], &[])))
            .unwrap();
        assert_eq!(store.standards.len(), 4, "同 ID 多版本共存");
        assert!(store.register_standard(standard("gb-1", "v1", StandardCategory::National, scope(&["alpha"], &[], &[]))).is_err());

        for (id, ver) in [("gb-1", "v1"), ("gjb-1", "2024"), ("dev-1", "1.0")] {
            store.control_standard(id, ver, "carol", 1_100).unwrap();
        }
        // 重复批准拒绝；不存在的标准拒绝
        assert!(store.control_standard("gb-1", "v1", "carol", 1_200).is_err());
        assert!(store.control_standard("nope", "v1", "carol", 1_200).is_err());

        // 草稿版本 v2 的条款不参与核查；受控版本各挂一条条款
        store.register_clause(clause("gb-1-v1-c1", "gb-1", "v1", "crypto")).unwrap();
        store.register_clause(clause("gjb-1-c1", "gjb-1", "2024", "retention")).unwrap();
        store.register_clause(clause("dev-1-c1", "dev-1", "1.0", "doc")).unwrap();
        store.register_clause(clause("gb-1-v2-c1", "gb-1", "v2", "crypto")).unwrap();
        let controlled: Vec<&str> = store.controlled_clauses().iter().map(|c| c.clause_id.as_str()).collect();
        assert_eq!(controlled, vec!["dev-1-c1", "gb-1-v1-c1", "gjb-1-c1"], "草稿标准条款不进受控面");

        // 逐条适用清单：组织过滤（beta 不见 alpha 的国标）、空间过滤（proj-b 不见
        // 国军标）、对象类型过滤（release 不见开发标准）
        let in_proj_a_srs = store.applicability("alpha", "proj-a", "srs", 2_000);
        assert_eq!(
            in_proj_a_srs.iter().map(|a| a.clause_id.as_str()).collect::<Vec<_>>(),
            vec!["dev-1-c1", "gb-1-v1-c1", "gjb-1-c1"]
        );
        assert!(in_proj_a_srs.iter().all(|a| matches!(a.status, ClauseCompliance::Applied)));
        assert!(store.applicability("beta", "proj-a", "srs", 2_000).iter().map(|a| a.clause_id.as_str()).eq(["dev-1-c1", "gjb-1-c1"]));
        assert!(store.applicability("alpha", "proj-b", "srs", 2_000).iter().map(|a| a.clause_id.as_str()).eq(["dev-1-c1", "gb-1-v1-c1"]));
        assert!(store.applicability("alpha", "proj-a", "release", 2_000).iter().map(|a| a.clause_id.as_str()).eq(["gb-1-v1-c1", "gjb-1-c1"]));
        assert!(in_proj_a_srs.iter().any(|a| a.basis.contains("gjb-1@2024")), "依据带标准版本: {:?}", in_proj_a_srs);
    }

    /// 9.02 冲突检测与裁决：跨标准同主题且范围重叠 → 冲突对；裁决（采纳/并存/豁免）
    /// 后不再阻塞；豁免过期恢复适用；非冲突对不予裁决、同一对不重复裁决。
    #[test]
    fn conflict_detection_adjudication_unblocks_and_exemption_expires() {
        let mut store = StandardsStore::default();
        store
            .register_standard(standard("gb-1", "v1", StandardCategory::National, scope(&["alpha"], &[], &[])))
            .unwrap();
        store
            .register_standard(standard("gjb-1", "2024", StandardCategory::Gjb, scope(&["alpha"], &["proj-a"], &[])))
            .unwrap();
        store
            .register_standard(standard("ind-1", "v3", StandardCategory::Industry, scope(&["beta"], &[], &[])))
            .unwrap();
        store.control_standard("gb-1", "v1", "carol", 1_100).unwrap();
        store.control_standard("gjb-1", "2024", "carol", 1_100).unwrap();
        store.control_standard("ind-1", "v3", "carol", 1_100).unwrap();

        // 同主题跨标准（范围重叠）→ 冲突；同标准同主题不算；范围不重叠不算
        store.register_clause(clause("gb-c1", "gb-1", "v1", "crypto")).unwrap();
        store.register_clause(clause("gjb-c1", "gjb-1", "2024", "crypto")).unwrap();
        store.register_clause(clause("gb-c2", "gb-1", "v1", "retention")).unwrap();
        store.register_clause(clause("gjb-c2", "gjb-1", "2024", "retention")).unwrap();
        store.register_clause(clause("ind-c1", "ind-1", "v3", "crypto")).unwrap();
        let conflicts = store.detect_conflicts();
        assert_eq!(
            conflicts.iter().map(|p| (p.left.as_str(), p.right.as_str(), p.topic.as_str())).collect::<Vec<_>>(),
            vec![("gb-c1", "gjb-c1", "crypto"), ("gb-c2", "gjb-c2", "retention")],
            "同标准不算、范围不重叠（alpha 与 beta）不算: {conflicts:?}"
        );
        assert_eq!(store.open_conflicts(), conflicts);

        // 未裁决冲突阻塞齐备性核查（crypto 与 retention 两对都在适用范围内）
        let report = store.readiness("alpha", "proj-a", "release", D, 2_000);
        assert_eq!(report.open_conflicts.len(), 2);
        assert!(!report.passed);

        // 非冲突对/未受控条款对不予裁决；裁决引用对外条款拒绝
        assert!(store
            .adjudicate("gb-c1", "gb-c2", Adjudication::Adopt { winner: "gb-c1".into() }, "carol", "依据", 2_100)
            .is_err());
        assert!(store
            .adjudicate("gb-c1", "gjb-c1", Adjudication::Adopt { winner: "ind-c1".into() }, "carol", "依据", 2_100)
            .is_err());

        // 裁决一：采纳 gb-c1 → crypto 对不再阻塞
        let adopted = store
            .adjudicate("gjb-c1", "gb-c1", Adjudication::Adopt { winner: "gb-c1".into() }, "carol", "国标优先", 2_100)
            .unwrap();
        assert_eq!((adopted.left.as_str(), adopted.right.as_str()), ("gb-c1", "gjb-c1"), "裁决记录按字典序规范化");
        assert!(store.open_conflicts().iter().all(|p| p.topic != "crypto"));

        // 同一对不重复裁决
        assert!(store
            .adjudicate("gb-c1", "gjb-c1", Adjudication::Adopt { winner: "gjb-c1".into() }, "carol", "再裁", 2_200)
            .is_err());

        // 裁决二：豁免 gjb-c2 至 3_000（依据 + 批准人 + 期限）
        store
            .adjudicate(
                "gb-c2",
                "gjb-c2",
                Adjudication::Exempt { clause: "gjb-c2".into(), reason: "集团基线已覆盖".into(), valid_until_ms: 3_000 },
                "carol",
                "豁免依据文本",
                2_300,
            )
            .unwrap();
        // 有效豁免：清单标 Exempted（带原因/批准人/期限），不进适用条款
        let listed = store.applicability("alpha", "proj-a", "release", 2_500);
        let gjb_c2 = listed.iter().find(|a| a.clause_id == "gjb-c2").unwrap();
        assert!(matches!(&gjb_c2.status, ClauseCompliance::Exempted { reason, approved_by, valid_until_ms }
            if reason == "集团基线已覆盖" && approved_by == "carol" && *valid_until_ms == 3_000));
        // 过期豁免不豁免（3_000 > now 严格大于）：恢复适用，依据注明过期
        let expired = store.applicability("alpha", "proj-a", "release", 3_000);
        let gjb_c2 = expired.iter().find(|a| a.clause_id == "gjb-c2").unwrap();
        assert!(matches!(gjb_c2.status, ClauseCompliance::Applied), "过期豁免恢复适用");
        assert!(gjb_c2.basis.contains("过期"), "依据注明豁免过期: {}", gjb_c2.basis);

        // 并存裁决（优先序）：登记第二组同主题冲突验证 Coexist
        store
            .register_standard(standard("grp-1", "v1", StandardCategory::Group, scope(&[], &[], &[])))
            .unwrap();
        store.control_standard("grp-1", "v1", "carol", 2_400).unwrap();
        store.register_clause(clause("grp-c1", "grp-1", "v1", "doc")).unwrap();
        store.register_clause(clause("gb-c3", "gb-1", "v1", "doc")).unwrap();
        let coexist = store
            .adjudicate(
                "gb-c3",
                "grp-c1",
                Adjudication::Coexist { first: "grp-c1".into(), second: "gb-c3".into() },
                "carol",
                "集团与国标并存",
                2_500,
            )
            .unwrap();
        assert!(matches!(&coexist.outcome, Adjudication::Coexist { first, second } if first == "grp-c1" && second == "gb-c3"));
        assert!(store.open_conflicts().is_empty(), "裁决后冲突对不再阻塞");

        // 豁免裁决的截止须晚于裁决时刻（登记已死的豁免没有意义）
        store
            .register_standard(standard("grp-2", "v1", StandardCategory::Group, scope(&[], &[], &[])))
            .unwrap();
        store.control_standard("grp-2", "v1", "carol", 2_600).unwrap();
        store.register_clause(clause("grp2-c1", "grp-2", "v1", "audit")).unwrap();
        store.register_clause(clause("gb-c4", "gb-1", "v1", "audit")).unwrap();
        assert!(store
            .adjudicate(
                "gb-c4",
                "grp2-c1",
                Adjudication::Exempt { clause: "grp2-c1".into(), reason: "x".into(), valid_until_ms: 2_600 },
                "carol",
                "过期豁免",
                2_600,
            )
            .is_err());
    }

    /// 6.13 438C 受控导出：授权模板才可导出；缺项清单逐项列出（输入缺失 + 适用条款
    /// 缺签署）；同输入同导出（确定性重建）；导出 ID 幂等。
    #[test]
    fn gjb438c_export_authorization_gaps_and_deterministic_rebuild() {
        let mut store = StandardsStore::default();
        store
            .register_standard(standard("gjb-1", "2024", StandardCategory::Gjb, scope(&["alpha"], &["proj-a"], &["srs"])))
            .unwrap();
        store.control_standard("gjb-1", "2024", "carol", 1_100).unwrap();
        store.register_clause(clause("gjb-doc-c1", "gjb-1", "2024", "doc")).unwrap();

        store.register_template(ExportTemplate { template_id: "srs-t".into(), version: "1.0".into(), authorized: None }).unwrap();
        assert!(store.register_template(ExportTemplate { template_id: "srs-t".into(), version: "1.0".into(), authorized: None }).is_err());

        // 未授权模板拒绝导出
        assert!(store.create_export("exp-1", "srs-t", "1.0", "alpha", "proj-a", "srs", D, &srs_input(), &[], "erin", 2_000).is_err());
        store.authorize_template("srs-t", "1.0", "carol", 1_500).unwrap();
        assert!(store.authorize_template("srs-t", "1.0", "carol", 1_600).is_err(), "已授权拒绝重复授权");

        // 完整输入 + 条款已签署：无缺项
        store
            .register_signoff(ClauseSignoff {
                clause_id: "gjb-doc-c1".into(),
                digest: D.into(),
                valid_until_ms: 9_000,
                signed_by: "carol".into(),
                at_ms: 1_700,
            })
            .unwrap();
        let full = store
            .create_export("exp-1", "srs-t", "1.0", "alpha", "proj-a", "srs", D, &srs_input(), &["req-a-0002".to_string(), "req-a-0001".to_string()], "erin", 2_000)
            .unwrap();
        assert!(full.missing.is_empty(), "完整输入 + 已签署条款不得有缺项: {:?}", full.missing);
        assert!(full.body.contains("GJB438C") && full.body.contains("sensor.read@1"), "正文复用 gjb438c_outline 语义");
        assert_eq!(full.references, vec!["req-a-0001".to_string(), "req-a-0002".to_string()], "引用清单按字典序去重");

        // 导出 ID 幂等：已存在拒绝
        assert!(store.create_export("exp-1", "srs-t", "1.0", "alpha", "proj-a", "srs", D, &srs_input(), &[], "erin", 2_100).is_err());

        // 缺项清单：接口/验收缺失 + 条款缺签署（摘要不一致）逐项列出
        let mut partial_input = srs_input();
        partial_input.interfaces = vec![];
        partial_input.acceptance_criteria = vec![];
        let gapped = store
            .create_export("exp-2", "srs-t", "1.0", "alpha", "proj-a", "srs", "digest-b", &partial_input, &[], "erin", 2_200)
            .unwrap();
        let requirements: Vec<&str> = gapped.missing.iter().map(|g| g.requirement.as_str()).collect();
        assert_eq!(requirements, vec!["acceptance_criteria", "clause:gjb-doc-c1", "interfaces"], "缺项逐项列出: {:?}", gapped.missing);
        assert!(gapped.missing.iter().any(|g| g.requirement == "clause:gjb-doc-c1" && g.detail.contains("digest-b")), "条款缺签署注明核查摘要");

        // 确定性重建：同输入（含核查时刻）同导出——正文/引用/缺项逐字节一致
        let rebuilt = store
            .create_export("exp-3", "srs-t", "1.0", "alpha", "proj-a", "srs", "digest-b", &partial_input, &[], "erin", 2_200)
            .unwrap();
        assert_eq!((rebuilt.body, rebuilt.references, rebuilt.missing), (gapped.body.clone(), gapped.references.clone(), gapped.missing.clone()));

        // 输入与 SrsInput.space_id 不一致拒绝（导出绑定空间）
        let mut foreign = srs_input();
        foreign.space_id = "proj-b".into();
        assert!(store.create_export("exp-4", "srs-t", "1.0", "alpha", "proj-a", "srs", D, &foreign, &[], "erin", 2_300).is_err());
    }

    /// 6.12 六布尔推导：证据缺失/过期/摘要不匹配各路径 → false；有效（严格大于截止）
    /// → true。
    #[test]
    fn six_booleans_derive_from_registered_evidence() {
        let now = 5_000u64;
        let all: Vec<EvidenceRecord> = ALL_KINDS
            .iter()
            .enumerate()
            .map(|(idx, kind)| evidence(&format!("ev-{idx}"), *kind, D, 4_000, 6_000))
            .collect();
        let derived = derive_gjb5000b_evidence(&all, D, now);
        assert_eq!(
            (derived.req_reviewed, derived.design_reviewed, derived.tests_passed, derived.secret_scan_clean, derived.sbom_generated, derived.rollback_verified),
            (true, true, true, true, true, true)
        );

        // 缺失：少一类 → 该位 false（其余不受影响）
        let missing_one: Vec<EvidenceRecord> = all.iter().filter(|r| r.kind != EvidenceKind::SbomGenerated).cloned().collect();
        let derived = derive_gjb5000b_evidence(&missing_one, D, now);
        assert!(!derived.sbom_generated && derived.req_reviewed);

        // 过期：expires_at_ms == now（非严格大于）与 < now 都无效
        let expired: Vec<EvidenceRecord> = ALL_KINDS
            .iter()
            .enumerate()
            .map(|(idx, kind)| evidence(&format!("ev-x-{idx}"), *kind, D, 4_000, now))
            .collect();
        assert!(!derive_gjb5000b_evidence(&expired, D, now).req_reviewed, "截止等于现在即过期（严格大于）");

        // 摘要不匹配：不同制品的证据不得交叉准出
        let wrong_digest: Vec<EvidenceRecord> = ALL_KINDS
            .iter()
            .enumerate()
            .map(|(idx, kind)| evidence(&format!("ev-w-{idx}"), *kind, "digest-other", 4_000, 6_000))
            .collect();
        let derived = derive_gjb5000b_evidence(&wrong_digest, D, now);
        assert_eq!(derived, Gjb5000bEvidence::default(), "摘要不匹配一律 false");

        // 证据记录登记：登记时已过期拒绝（expired）；记录 ID 幂等
        let mut store = StandardsStore::default();
        store.register_evidence(evidence("ev-1", EvidenceKind::ReqReview, D, 4_000, 5_000)).unwrap();
        assert!(store.register_evidence(evidence("ev-1", EvidenceKind::ReqReview, D, 4_100, 6_000)).is_err(), "记录 ID 重复拒绝");
        assert!(store.register_evidence(evidence("ev-2", EvidenceKind::ReqReview, D, 5_000, 5_000)).is_err(), "登记时已过期拒绝");
        let err = store.register_evidence(evidence("ev-2", EvidenceKind::ReqReview, D, 6_000, 5_000)).unwrap_err();
        assert!(err.starts_with("expired"), "过期拒绝错误以 expired 开头: {err}");
    }

    /// 6.12 技术齐备性核查：适用条款签署过 `clause_check::supported`（过期签署拒绝），
    /// 六项证据 + 条款 + 冲突三面齐备才 passed；报告注明不授予合规认证。
    #[test]
    fn readiness_check_requires_clause_proofs_and_notes_no_certification() {
        let mut store = StandardsStore::default();
        store
            .register_standard(standard("gjb-1", "2024", StandardCategory::Gjb, scope(&["alpha"], &["proj-a"], &[])))
            .unwrap();
        store.control_standard("gjb-1", "2024", "carol", 1_100).unwrap();
        store.register_clause(clause("sec-c1", "gjb-1", "2024", "secret")).unwrap();
        store.register_clause(clause("sec-c2", "gjb-1", "2024", "audit")).unwrap();

        // 只有部分证据：passed=false，缺项进报告
        store.register_evidence(evidence("ev-1", EvidenceKind::ReqReview, D, 4_000, 9_000)).unwrap();
        let partial = vec![evidence("ev-1", EvidenceKind::ReqReview, D, 4_000, 9_000)];
        let report = store.readiness("alpha", "proj-a", "release", D, 5_000);
        assert_eq!(report.evidence, derive_gjb5000b_evidence(&partial, D, 5_000));
        assert!(!report.report.passed && report.report.score_pct == 16, "1/6 证据");
        assert_eq!(report.missing_clause_proofs, vec!["sec-c1".to_string(), "sec-c2".to_string()], "适用条款缺签署进缺项");
        assert!(!report.passed);
        assert_eq!(report.note, READINESS_NOTE);

        // 签署一条（摘要不一致）不改缺项；一致且未过期才消缺
        store
            .register_signoff(ClauseSignoff { clause_id: "sec-c1".into(), digest: "other".into(), valid_until_ms: 9_000, signed_by: "carol".into(), at_ms: 4_500 })
            .unwrap();
        assert_eq!(store.readiness("alpha", "proj-a", "release", D, 5_000).missing_clause_proofs.len(), 2);
        store
            .register_signoff(ClauseSignoff { clause_id: "sec-c1".into(), digest: D.into(), valid_until_ms: 9_000, signed_by: "carol".into(), at_ms: 4_600 })
            .unwrap();
        // 过期签署（截止 == now）不消缺：supported 的严格大于语义
        store
            .register_signoff(ClauseSignoff { clause_id: "sec-c2".into(), digest: D.into(), valid_until_ms: 5_000, signed_by: "dave".into(), at_ms: 4_700 })
            .unwrap();
        assert_eq!(
            store.readiness("alpha", "proj-a", "release", D, 5_000).missing_clause_proofs,
            vec!["sec-c2".to_string()],
            "截止等于核查时刻的签署无效（严格大于）"
        );
        // 补一条远期签署：sec-c2 消缺；时刻推进到 5_001 双双仍有效
        store
            .register_signoff(ClauseSignoff { clause_id: "sec-c2".into(), digest: D.into(), valid_until_ms: 9_000, signed_by: "dave".into(), at_ms: 4_800 })
            .unwrap();
        let report = store.readiness("alpha", "proj-a", "release", D, 5_001);
        assert!(report.missing_clause_proofs.is_empty());
        assert!(report.passed == (report.report.passed && report.missing_clause_proofs.is_empty() && report.open_conflicts.is_empty()));

        // 签署登记校验：条款必须受控、截止须晚于签署、完全重复拒绝
        assert!(store
            .register_signoff(ClauseSignoff { clause_id: "nope".into(), digest: D.into(), valid_until_ms: 9_000, signed_by: "carol".into(), at_ms: 5_000 })
            .is_err());
        assert!(store
            .register_signoff(ClauseSignoff { clause_id: "sec-c1".into(), digest: D.into(), valid_until_ms: 4_000, signed_by: "carol".into(), at_ms: 5_000 })
            .is_err());
        assert!(store
            .register_signoff(ClauseSignoff { clause_id: "sec-c1".into(), digest: D.into(), valid_until_ms: 9_000, signed_by: "carol".into(), at_ms: 5_100 })
            .is_err());

        // 无适用条款的范围：条款面空缺齐备，核查退化为证据面
        let bare = store.readiness("beta", "proj-b", "release", D, 6_000);
        assert!(bare.clauses.is_empty() && bare.missing_clause_proofs.is_empty());
        assert_eq!(bare.passed, bare.report.passed);

        // 证据按组织/空间过滤：他组织的有效证据不得交叉准出（ev-1 属 alpha 且在
        // 有效期内，beta 的设计评审证据不得让 alpha 的对应布尔翻真）
        let mut foreign = evidence("ev-f", EvidenceKind::DesignReview, D, 4_000, 9_000);
        foreign.organization = "beta".into();
        foreign.space_id = "proj-b".into();
        store.register_evidence(foreign).unwrap();
        let derived = store.readiness("alpha", "proj-a", "release", D, 6_000).evidence;
        assert_eq!(derived, derive_gjb5000b_evidence(&partial, D, 6_000));
        assert!(!derived.design_reviewed, "他组织的有效证据不得交叉准出");
    }
}
