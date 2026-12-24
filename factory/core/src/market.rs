//! 10.1 构件市场：版本 / 摘要 / 授权维度、旧资产补录、六类依赖与晋升报告闸门
//! （分册 10 产品接入第一步）。
//!
//! 领域：
//! - **版本化构件登记**：构件 ID + 版本（同 ID 多版本并存）、所属（组织, 属主空间）、六类
//!   类别（业务 / 集成 / 算法 / 规则 / 数据集 / 解决方案）、制品摘要、接口（`name@major`）、
//!   输入输出、属性引用、行为入口、六类依赖、许可证 / 来源 / 质量证据、状态（草稿 / 受控 /
//!   已撤回）、登记人与时刻；历史追加留存。旧 ID 查询入口（`assets::AssetCatalog`）原样保留。
//! - **旧资产补录**：遗留 `AssetRegister` 登记的资产须显式补质量、许可证和来源（质量项
//!   必须引用真实构建与报告，摘要一致）后才允许晋升；「一键封装」把既有项目封装为构件
//!   版本并留下封装记录。
//! - **数据集与解决方案不可执行**：不得携带行为入口（登记即拒），不得作为可执行构件
//!   被消费或进入组装（显式拒绝并点名）；仅可作为数据依赖被引用。
//! - **授权、验收与使用记录**：授权按组织授予被授权空间、目标为（构件 ID+版本）或摘要、
//!   带有效期；消费时锁定（版本, 摘要）并留使用记录；验收记录留证据引用；授权过期与
//!   版本撤回都阻止新增消费并逐项列出受影响项目 / 蓝图 / 发布。
//! - **晋升报告闸门**：晋升为受控（已验证）只走 `release::report_gate`（组织, 属主空间,
//!   版本摘要）——缺报告 `missing-report`、摘要不符点名两个摘要；遗留资产晋升走同一闸门。
//!
//! 边界：不做真实市场 UI / 存储 / 许可证全文 / 外部授权系统对接——均为记录面与闸门口径；
//! 不改既有 05–09 语义（`assets.rs` / `dsl.rs` / `lines.rs` / `assembler.rs` 只做加性扩展）。

use crate::assets::{AssetCatalog, AssetKind};
use crate::build::BuildStore;
use crate::design::DesignStore;
use crate::dsl::{is_valid_interface, ComponentDsl, DslInterfaces};
use crate::ids::{is_safe_id, is_safe_rel_path, is_safe_version};
use crate::provenance::ToolIdentity;
use crate::release::{report_gate, AUDIT_LABEL_RELEASE_MISSING_REPORT};
use crate::requirements::RequirementStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 10.1 归档标签（查询/写路径）：版本登记。
pub const AUDIT_LABEL_MARKET_VERSION: &str = "market-version";
/// 10.1 归档标签（写路径）：补录（市场版本或旧资产）。
pub const AUDIT_LABEL_MARKET_SUPPLEMENT: &str = "market-supplement";
/// 10.1 归档标签（写路径）：一键封装。
pub const AUDIT_LABEL_MARKET_ENCAPSULATION: &str = "market-encapsulation";
/// 10.1 归档标签（写路径）：授权登记。
pub const AUDIT_LABEL_MARKET_GRANT: &str = "market-grant";
/// 10.1 归档标签（写路径）：消费锁定。
pub const AUDIT_LABEL_MARKET_CONSUMPTION: &str = "market-consumption";
/// 10.1 归档标签（写路径）：验收登记。
pub const AUDIT_LABEL_MARKET_ACCEPTANCE: &str = "market-acceptance";
/// 10.1 归档标签（写路径）：晋升。
pub const AUDIT_LABEL_MARKET_PROMOTION: &str = "market-promotion";
/// 10.1 归档标签（写路径）：撤回。
pub const AUDIT_LABEL_MARKET_REVOCATION: &str = "market-revocation";
/// 10.1 归档标签（查询路径）：目录清单。
pub const AUDIT_LABEL_MARKET_CATALOG: &str = "market-catalog";
/// 10.1 拒绝标签：未补录（缺质量 / 许可证 / 来源）。
pub const AUDIT_LABEL_MARKET_UNSUPPLEMENTED: &str = "unsupplemented";
/// 10.1 拒绝标签：数据集 / 解决方案不得作为可执行构件。
pub const AUDIT_LABEL_MARKET_NON_EXECUTABLE: &str = "non-executable";
/// 10.1 拒绝标签：版本已撤回。
pub const AUDIT_LABEL_MARKET_REVOKED: &str = "version-revoked";
/// 10.1 拒绝标签：授权已过期。
pub const AUDIT_LABEL_MARKET_GRANT_EXPIRED: &str = "grant-expired";
/// 10.1 拒绝标签：版本尚未受控（未验证）。
pub const AUDIT_LABEL_MARKET_UNVERIFIED: &str = "unverified-version";

/// 构件 ID 的字节上限（与 `assets` 同口径）。
pub const MAX_MARKET_ID_BYTES: usize = 64;
/// 组织 / 空间 / 记录 ID 的字节上限。
pub const MAX_MARKET_SCOPE_BYTES: usize = 48;
/// 构件版本的字节上限（与 `assets` 同口径）。
pub const MAX_MARKET_VERSION_BYTES: usize = 32;
/// 文本字段（名称 / 引用 / 原因）的字节上限。
pub const MAX_MARKET_TEXT_BYTES: usize = 1024;
/// 制品摘要的字节上限（与 08.2 / 08.3 同口径）。
pub const MAX_MARKET_DIGEST_BYTES: usize = 4096;

/// 构件类别（六类）：业务 / 集成 / 算法 / 规则 / 数据集 / 解决方案。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum ComponentCategory {
    Business,
    Integration,
    Algorithm,
    Rule,
    Dataset,
    Solution,
}

impl ComponentCategory {
    pub const ALL: [ComponentCategory; 6] = [
        ComponentCategory::Business,
        ComponentCategory::Integration,
        ComponentCategory::Algorithm,
        ComponentCategory::Rule,
        ComponentCategory::Dataset,
        ComponentCategory::Solution,
    ];

    pub fn as_label(self) -> &'static str {
        match self {
            ComponentCategory::Business => "business",
            ComponentCategory::Integration => "integration",
            ComponentCategory::Algorithm => "algorithm",
            ComponentCategory::Rule => "rule",
            ComponentCategory::Dataset => "dataset",
            ComponentCategory::Solution => "solution",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ComponentCategory::Business => "业务",
            ComponentCategory::Integration => "集成",
            ComponentCategory::Algorithm => "算法",
            ComponentCategory::Rule => "规则",
            ComponentCategory::Dataset => "数据集",
            ComponentCategory::Solution => "解决方案",
        }
    }

    /// 是否可作为可执行构件：数据集与解决方案不是可执行组件。
    pub fn executable(self) -> bool {
        !matches!(self, ComponentCategory::Dataset | ComponentCategory::Solution)
    }
}

/// 版本状态：草稿 / 受控（已验证）/ 已撤回。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum VersionStatus {
    #[default]
    Draft,
    Controlled,
    Revoked,
}

impl VersionStatus {
    pub fn as_label(self) -> &'static str {
        match self {
            VersionStatus::Draft => "draft",
            VersionStatus::Controlled => "controlled",
            VersionStatus::Revoked => "revoked",
        }
    }
}

/// 构件版本的历史事件（追加留存）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VersionEvent {
    /// `registered` / `supplemented` / `promoted` / `revoked`
    pub action: String,
    pub by: String,
    pub at_ms: u64,
    pub detail: String,
}

/// 许可证：许可证 ID + 文本或引用。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LicenseRef {
    pub license_id: String,
    pub text_ref: String,
}

/// 来源：源提交 + 构建工具身份（参照 09.2 `ToolIdentity`）+ 来源引用。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SourceRef {
    pub source_commit: String,
    pub tool: ToolIdentity,
    pub source_ref: String,
}

/// 质量证据引用：构建 ID + 报告 ID 列表。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct QualityRef {
    pub build_id: String,
    pub report_ids: Vec<String>,
}

/// 六类依赖引用：类别 + 构件 ID + 版本；数据集依赖须带授权 ID。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DependencyRef {
    pub category: ComponentCategory,
    pub component_id: String,
    pub version: String,
    #[serde(default)]
    pub grant_id: Option<String>,
}

/// 版本化构件记录（键：`构件 ID@版本`）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ComponentVersion {
    pub component_id: String,
    pub version: String,
    pub organization: String,
    /// 属主空间
    pub space_id: String,
    pub category: ComponentCategory,
    pub name: String,
    /// 制品摘要（opaque）
    pub artifact_digest: String,
    #[serde(default)]
    pub interfaces: DslInterfaces,
    /// 输入（接口标识 `name@major`）
    #[serde(default)]
    pub inputs: Vec<String>,
    /// 输出（接口标识 `name@major`）
    #[serde(default)]
    pub outputs: Vec<String>,
    /// 属性引用（相对路径）
    #[serde(default)]
    pub properties: Vec<String>,
    /// 行为入口（相对路径）；数据集与解决方案不得携带
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub dependencies: Vec<DependencyRef>,
    #[serde(default)]
    pub license: Option<LicenseRef>,
    #[serde(default)]
    pub source: Option<SourceRef>,
    #[serde(default)]
    pub quality: Option<QualityRef>,
    pub status: VersionStatus,
    pub registered_by: String,
    pub at_ms: u64,
    #[serde(default)]
    pub history: Vec<VersionEvent>,
}

/// 旧资产补录记录（按资产 ID 保存）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LegacySupplement {
    pub asset_id: String,
    pub organization: String,
    /// 属主空间（补录时显式绑定）
    pub space_id: String,
    pub artifact_digest: String,
    pub license: LicenseRef,
    pub source: SourceRef,
    pub quality: QualityRef,
    pub by: String,
    pub at_ms: u64,
}

/// 一键封装输入（来源项目 / 空间、提交、摘要、构件声明——输入显式）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EncapsulationInput {
    pub organization: String,
    pub space_id: String,
    pub component_id: String,
    pub version: String,
    pub name: String,
    pub source_project_id: String,
    pub source_commit: String,
    pub artifact_digest: String,
    pub category: ComponentCategory,
    /// 构件声明（可执行类别必填；数据集 / 解决方案不得携带行为声明）
    #[serde(default)]
    pub declaration: Option<ComponentDsl>,
    #[serde(default)]
    pub dependencies: Vec<DependencyRef>,
    pub by: String,
    pub at_ms: u64,
}

/// 封装记录（按 `构件 ID@版本` 保存；数据面记录）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EncapsulationRecord {
    pub component_id: String,
    pub version: String,
    pub organization: String,
    pub space_id: String,
    pub source_project_id: String,
    pub source_commit: String,
    pub artifact_digest: String,
    #[serde(default)]
    pub declaration: Option<ComponentDsl>,
    pub by: String,
    pub at_ms: u64,
}

/// 封装结果：登记出的构件版本 + 封装记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EncapsulationOutcome {
    pub version: ComponentVersion,
    pub record: EncapsulationRecord,
}

/// 授权目标：构件 ID+版本，或摘要。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum GrantTarget {
    Version { component_id: String, version: String },
    Digest { artifact_digest: String },
}

/// 授权记录：授权 ID、组织、签发空间、被授权空间列表、目标、有效期截止、授权人、时刻。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GrantRecord {
    pub grant_id: String,
    pub organization: String,
    /// 签发空间（= 目标版本的属主空间）
    pub space_id: String,
    pub grantee_spaces: Vec<String>,
    pub target: GrantTarget,
    pub valid_until_ms: u64,
    pub granted_by: String,
    pub at_ms: u64,
}

/// 消费（锁定）输入：消费方（空间 / 项目 / 蓝图 / 发布）、被用（构件 ID+版本+摘要）、授权。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ConsumptionInput {
    pub usage_id: String,
    pub organization: String,
    pub consumer_space_id: String,
    pub consumer_project_id: String,
    #[serde(default)]
    pub blueprint_id: String,
    #[serde(default)]
    pub release_id: String,
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    /// 跨空间消费必填；属主空间自身消费可为空
    #[serde(default)]
    pub grant_id: Option<String>,
    /// 是否作为可执行构件消费（数据集 / 解决方案为真时拒绝）
    pub executable: bool,
    pub by: String,
    pub at_ms: u64,
}

/// 使用记录（消费锁定：版本 + 摘要）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UsageRecord {
    pub usage_id: String,
    pub organization: String,
    pub consumer_space_id: String,
    pub consumer_project_id: String,
    #[serde(default)]
    pub blueprint_id: String,
    #[serde(default)]
    pub release_id: String,
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    #[serde(default)]
    pub grant_id: Option<String>,
    pub executable: bool,
    pub locked_by: String,
    pub at_ms: u64,
}

/// 验收记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AcceptanceRecord {
    pub acceptance_id: String,
    pub organization: String,
    pub space_id: String,
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    pub evidence_ref: String,
    pub by: String,
    pub at_ms: u64,
}

/// 晋升结果：闸门认定的构建、归档标签与报告。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PromotionOutcome {
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    pub build_id: String,
    pub label: String,
    pub report_ids: Vec<String>,
    pub by: String,
    pub at_ms: u64,
}

/// 遗留资产晋升结果。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LegacyPromotionOutcome {
    pub asset_id: String,
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    pub build_id: String,
    pub label: String,
    pub report_ids: Vec<String>,
    pub by: String,
    pub at_ms: u64,
}

/// 目录条目：旧资产（未补录）/ 已补录 / 已验证（受控）三态显式区分。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum AssetLineage {
    /// 旧资产（未补录）
    Unsupplemented,
    /// 已补录
    Supplemented,
    /// 已验证（受控）
    Verified,
}

impl AssetLineage {
    pub fn as_label(self) -> &'static str {
        match self {
            AssetLineage::Unsupplemented => "legacy-unsupplemented",
            AssetLineage::Supplemented => "supplemented",
            AssetLineage::Verified => "verified",
        }
    }
}

/// 目录清单条目。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MarketEntry {
    /// `legacy`（旧 ID 入口）或 `market`（版本记录）
    pub origin: String,
    pub component_id: String,
    pub version: String,
    pub category: String,
    pub artifact_digest: String,
    pub organization: String,
    pub space_id: String,
    pub status: String,
    pub lineage: AssetLineage,
}

/// 受影响清单（撤回 / 过期授权）：逐项列出项目 / 蓝图 / 发布与全部使用记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AffectedReport {
    pub component_id: String,
    pub version: String,
    pub status: VersionStatus,
    pub projects: Vec<String>,
    pub blueprints: Vec<String>,
    pub releases: Vec<String>,
    pub usages: Vec<UsageRecord>,
}

/// 授权现状：是否过期 + 该授权下的既有使用与受影响项目 / 蓝图 / 发布。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GrantStatus {
    pub grant: GrantRecord,
    pub expired: bool,
    pub projects: Vec<String>,
    pub blueprints: Vec<String>,
    pub releases: Vec<String>,
    pub usages: Vec<UsageRecord>,
}

/// 构件市场台账。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct MarketStore {
    /// 构件版本（按 `构件 ID@版本` 保存）
    pub versions: BTreeMap<String, ComponentVersion>,
    /// 授权（按授权 ID 保存）
    pub grants: BTreeMap<String, GrantRecord>,
    /// 使用记录（按使用 ID 保存；历史留存）
    pub usages: BTreeMap<String, UsageRecord>,
    /// 验收记录（按验收 ID 保存）
    pub acceptances: BTreeMap<String, AcceptanceRecord>,
    /// 旧资产补录（按资产 ID 保存）
    pub legacy_supplements: BTreeMap<String, LegacySupplement>,
    /// 封装记录（按 `构件 ID@版本` 保存）
    pub encapsulations: BTreeMap<String, EncapsulationRecord>,
}

fn check_id(what: &str, value: &str, max: usize) -> Result<(), String> {
    if !is_safe_id(value, max) {
        return Err(format!(
            "{what}非法（须为小写字母数字与 . _ -，≤{max} 字节）: {value:?}"
        ));
    }
    Ok(())
}

fn check_text(what: &str, value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{what}不能为空"));
    }
    if value.len() > max {
        return Err(format!("{what}超过 {max} 字节上限"));
    }
    Ok(())
}

fn check_digest(what: &str, value: &str) -> Result<(), String> {
    check_text(what, value, MAX_MARKET_DIGEST_BYTES)
}

impl LicenseRef {
    pub fn validate(&self) -> Result<(), String> {
        check_id("许可证 ID", &self.license_id, MAX_MARKET_ID_BYTES)?;
        check_text("许可证文本/引用", &self.text_ref, MAX_MARKET_TEXT_BYTES)
    }
}

impl SourceRef {
    pub fn validate(&self) -> Result<(), String> {
        check_text("来源的源提交", &self.source_commit, MAX_MARKET_TEXT_BYTES)?;
        self.tool
            .validate()
            .map_err(|e| format!("来源的构建工具身份非法: {e}"))?;
        check_text("来源引用", &self.source_ref, MAX_MARKET_TEXT_BYTES)
    }
}

impl QualityRef {
    pub fn validate(&self) -> Result<(), String> {
        check_id("质量证据的构建 ID", &self.build_id, MAX_MARKET_SCOPE_BYTES)?;
        if self.report_ids.is_empty() {
            return Err("质量证据须至少引用一份报告".into());
        }
        let mut seen = BTreeSet::new();
        for report_id in &self.report_ids {
            check_id("质量证据的报告 ID", report_id, MAX_MARKET_SCOPE_BYTES)?;
            if !seen.insert(report_id.as_str()) {
                return Err(format!("质量证据的报告 ID 重复: {report_id}"));
            }
        }
        Ok(())
    }
}

impl DependencyRef {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("依赖 {}@{}", self.component_id, self.version);
        check_id("依赖构件 ID", &self.component_id, MAX_MARKET_ID_BYTES)?;
        if !is_safe_version(&self.version, MAX_MARKET_VERSION_BYTES) {
            return Err(format!("{who}: 依赖版本非法: {:?}", self.version));
        }
        match (&self.grant_id, self.category) {
            (None, ComponentCategory::Dataset) => {
                Err(format!("{who}: 数据集依赖须带授权 ID（数据集授权）"))
            }
            (Some(grant_id), _) => check_id("依赖的授权 ID", grant_id, MAX_MARKET_SCOPE_BYTES),
            (None, _) => Ok(()),
        }
    }
}

impl ComponentVersion {
    /// 结构自洽校验（登记与 WAL 重放共用）：标识白名单、接口 / 输入输出 `name@major`、
    /// 属性与入口相对路径、六类依赖、数据集 / 解决方案不得携带行为入口、登记态必须是草稿。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("构件 {}@{}", self.component_id, self.version);
        check_id("构件 ID", &self.component_id, MAX_MARKET_ID_BYTES)?;
        if !is_safe_version(&self.version, MAX_MARKET_VERSION_BYTES) {
            return Err(format!("{who}: 构件版本非法: {:?}", self.version));
        }
        check_id("构件所属组织", &self.organization, MAX_MARKET_SCOPE_BYTES)?;
        check_id("构件属主空间", &self.space_id, MAX_MARKET_SCOPE_BYTES)?;
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(format!("{who}: 构件名称不能为空且不得超过 128 字节"));
        }
        check_digest("制品摘要", &self.artifact_digest)?;
        for iface in self
            .interfaces
            .provides
            .iter()
            .chain(&self.interfaces.requires)
            .chain(&self.inputs)
            .chain(&self.outputs)
        {
            if !is_valid_interface(iface) {
                return Err(format!("{who}: 非法接口标识(应为 name@major): {iface:?}"));
            }
        }
        for property in &self.properties {
            if !is_safe_rel_path(property, 6) {
                return Err(format!("{who}: 非法属性引用相对路径: {property:?}"));
            }
        }
        match (&self.entrypoint, self.category.executable()) {
            (Some(_), false) => {
                return Err(format!(
                    "{AUDIT_LABEL_MARKET_NON_EXECUTABLE}: {who} 类别为{}，不得携带行为入口",
                    self.category.name()
                ))
            }
            (None, true) => {
                return Err(format!("{who}: 类别为{}，须声明行为入口", self.category.name()))
            }
            (Some(entrypoint), true) => {
                if !is_safe_rel_path(entrypoint, 4) {
                    return Err(format!("{who}: 非法 entrypoint 相对路径: {entrypoint:?}"));
                }
            }
            (None, false) => {}
        }
        for dependency in &self.dependencies {
            dependency.validate().map_err(|e| format!("{who}: {e}"))?;
        }
        if let Some(license) = &self.license {
            license.validate().map_err(|e| format!("{who}: {e}"))?;
        }
        if let Some(source) = &self.source {
            source.validate().map_err(|e| format!("{who}: {e}"))?;
        }
        if let Some(quality) = &self.quality {
            quality.validate().map_err(|e| format!("{who}: {e}"))?;
        }
        check_text("登记人", &self.registered_by, MAX_MARKET_TEXT_BYTES)?;
        if self.status != VersionStatus::Draft {
            return Err(format!("{who}: 登记时状态须为草稿，不得自封受控或已撤回"));
        }
        if !self.history.is_empty() {
            return Err(format!("{who}: 登记时不得携带历史"));
        }
        Ok(())
    }
}

impl GrantRecord {
    /// 授权是否覆盖某构件版本（目标为 ID+版本或摘要）。
    pub fn covers(&self, component_id: &str, version: &str, artifact_digest: &str) -> bool {
        match &self.target {
            GrantTarget::Version { component_id: id, version: ver } => {
                id == component_id && ver == version
            }
            GrantTarget::Digest { artifact_digest: digest } => digest == artifact_digest,
        }
    }
}

/// 质量证据必须引用真实证据：构建存在、属同一（组织, 空间）、构建制品摘要与登记摘要一致、
/// 所列报告存在且属于该构建。缺报告类拒绝沿用 08.3 `missing-report` 前缀；摘要不符点名两个摘要。
fn check_quality_evidence(
    builds: &BuildStore,
    organization: &str,
    space_id: &str,
    artifact_digest: &str,
    quality: &QualityRef,
) -> Result<(), String> {
    quality.validate()?;
    let Some(build) = builds.builds.get(&quality.build_id) else {
        return Err(format!(
            "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 缺报告：质量证据引用的构建 {} 不存在——质量项必须引用真实证据，不得凭空声明",
            quality.build_id
        ));
    };
    if build.organization != organization || build.space_id != space_id {
        return Err(format!(
            "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 缺报告：质量证据引用的构建 {} 不在组织 {organization} 空间 {space_id} 内（实际组织 {} 空间 {}）",
            build.build_id, build.organization, build.space_id
        ));
    }
    if build.artifact_digest != artifact_digest {
        return Err(format!(
            "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 摘要错配：登记摘要 {artifact_digest} 与构建 {} 的制品摘要 {} 不一致——报告须与被晋升制品为同一制品",
            build.build_id, build.artifact_digest
        ));
    }
    for report_id in &quality.report_ids {
        match builds.reports.get(report_id) {
            None => {
                return Err(format!(
                    "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 缺报告：质量证据引用的报告 {report_id} 不存在"
                ))
            }
            Some(report) if report.build_id != quality.build_id => {
                return Err(format!(
                    "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 缺报告：报告 {report_id} 属于构建 {}，不属于质量证据引用的构建 {}",
                    report.build_id, quality.build_id
                ))
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// 版本键：`构件 ID@版本`。
pub fn version_key(component_id: &str, version: &str) -> String {
    format!("{component_id}@{version}")
}

impl MarketStore {
    /// 版本登记：同（构件 ID, 版本）只登记一次；登记态一律草稿，历史追加一条 `registered`。
    pub fn register_version(&mut self, record: ComponentVersion) -> Result<(), String> {
        record.validate()?;
        let key = version_key(&record.component_id, &record.version);
        if self.versions.contains_key(&key) {
            return Err(format!("构件版本已存在，拒绝重复登记: {key}"));
        }
        let mut stored = record;
        stored.history.push(VersionEvent {
            action: "registered".into(),
            by: stored.registered_by.clone(),
            at_ms: stored.at_ms,
            detail: format!(
                "登记为草稿（类别 {}，摘要 {}）",
                stored.category.as_label(),
                stored.artifact_digest
            ),
        });
        self.versions.insert(key, stored);
        Ok(())
    }

    /// 补录（市场版本）：显式补质量、许可证和来源；质量项必须引用真实证据（构建 + 报告，
    /// 摘要与版本一致）。补录人、时刻进历史。
    #[allow(clippy::too_many_arguments)]
    pub fn supplement_version(
        &mut self,
        builds: &BuildStore,
        component_id: &str,
        version: &str,
        license: LicenseRef,
        source: SourceRef,
        quality: QualityRef,
        by: &str,
        at_ms: u64,
    ) -> Result<ComponentVersion, String> {
        check_text("补录人", by, MAX_MARKET_TEXT_BYTES)?;
        let key = version_key(component_id, version);
        let record = self
            .versions
            .get(&key)
            .ok_or_else(|| format!("构件版本不存在: {key}"))?;
        if record.status == VersionStatus::Revoked {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_REVOKED}: 构件 {key} 已撤回，不得补录"
            ));
        }
        let (organization, space_id, digest) = (
            record.organization.clone(),
            record.space_id.clone(),
            record.artifact_digest.clone(),
        );
        license.validate().map_err(|e| format!("{key}: {e}"))?;
        source.validate().map_err(|e| format!("{key}: {e}"))?;
        check_quality_evidence(builds, &organization, &space_id, &digest, &quality)
            .map_err(|e| format!("{e}（构件 {key}）"))?;
        let stored = self
            .versions
            .get_mut(&key)
            .ok_or_else(|| format!("构件版本不存在: {key}"))?;
        stored.license = Some(license);
        stored.source = Some(source);
        stored.quality = Some(quality);
        stored.history.push(VersionEvent {
            action: "supplemented".into(),
            by: by.into(),
            at_ms,
            detail: "补质量、许可证和来源".into(),
        });
        Ok(stored.clone())
    }

    /// 旧资产补录（4.06）：显式动作，记录补录人、时刻与三项内容；质量项必须引用真实证据。
    pub fn supplement_legacy(
        &mut self,
        builds: &BuildStore,
        record: LegacySupplement,
    ) -> Result<LegacySupplement, String> {
        let who = format!("旧资产 {}", record.asset_id);
        check_id("资产 ID", &record.asset_id, MAX_MARKET_ID_BYTES)?;
        check_id("补录所属组织", &record.organization, MAX_MARKET_SCOPE_BYTES)?;
        check_id("补录属主空间", &record.space_id, MAX_MARKET_SCOPE_BYTES)?;
        check_digest("补录制品摘要", &record.artifact_digest)?;
        check_text("补录人", &record.by, MAX_MARKET_TEXT_BYTES)?;
        record.license.validate().map_err(|e| format!("{who}: {e}"))?;
        record.source.validate().map_err(|e| format!("{who}: {e}"))?;
        check_quality_evidence(
            builds,
            &record.organization,
            &record.space_id,
            &record.artifact_digest,
            &record.quality,
        )
        .map_err(|e| format!("{e}（{who}）"))?;
        self.legacy_supplements
            .insert(record.asset_id.clone(), record.clone());
        Ok(record)
    }

    /// 一键封装（4.06）：把既有项目封装为构件版本——来源项目 / 空间、提交、摘要与构件声明
    /// 全部显式输入；可执行类别须带通过校验的构件声明，数据集 / 解决方案不得携带行为声明。
    pub fn encapsulate(&mut self, input: EncapsulationInput) -> Result<EncapsulationOutcome, String> {
        check_id("封装所属组织", &input.organization, MAX_MARKET_SCOPE_BYTES)?;
        check_id("封装属主空间", &input.space_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("封装构件 ID", &input.component_id, MAX_MARKET_ID_BYTES)?;
        if !is_safe_version(&input.version, MAX_MARKET_VERSION_BYTES) {
            return Err(format!("封装构件版本非法: {:?}", input.version));
        }
        check_id("来源项目 ID", &input.source_project_id, MAX_MARKET_SCOPE_BYTES)?;
        check_text("来源提交", &input.source_commit, MAX_MARKET_TEXT_BYTES)?;
        check_digest("封装制品摘要", &input.artifact_digest)?;
        check_text("封装人", &input.by, MAX_MARKET_TEXT_BYTES)?;
        let (interfaces, properties, entrypoint) =
            match (&input.declaration, input.category.executable()) {
                (Some(dsl), true) => {
                    dsl.validate()?;
                    if dsl.metadata.id != input.component_id || dsl.metadata.version != input.version {
                        return Err(format!(
                            "构件声明的 metadata（{}@{}）与封装输入（{}@{}）不一致",
                            dsl.metadata.id,
                            dsl.metadata.version,
                            input.component_id,
                            input.version
                        ));
                    }
                    (
                        dsl.interfaces.clone(),
                        dsl.properties.config_schema.clone().into_iter().collect(),
                        Some(dsl.behaviors.entrypoint.clone()),
                    )
                }
                (Some(_), false) => {
                    return Err(format!(
                        "{AUDIT_LABEL_MARKET_NON_EXECUTABLE}: 类别为{}的封装不得携带构件行为声明（构件 {}@{}）",
                        input.category.name(),
                        input.component_id,
                        input.version
                    ))
                }
                (None, true) => {
                    return Err(format!(
                        "类别为{}的封装须携带构件声明（构件 {}@{}）",
                        input.category.name(),
                        input.component_id,
                        input.version
                    ))
                }
                (None, false) => (DslInterfaces::default(), Vec::new(), None),
            };
        let key = version_key(&input.component_id, &input.version);
        let record = ComponentVersion {
            component_id: input.component_id.clone(),
            version: input.version.clone(),
            organization: input.organization.clone(),
            space_id: input.space_id.clone(),
            category: input.category,
            name: input.name.clone(),
            artifact_digest: input.artifact_digest.clone(),
            interfaces,
            inputs: Vec::new(),
            outputs: Vec::new(),
            properties,
            entrypoint,
            dependencies: input.dependencies.clone(),
            license: None,
            source: None,
            quality: None,
            status: VersionStatus::Draft,
            registered_by: input.by.clone(),
            at_ms: input.at_ms,
            history: Vec::new(),
        };
        self.register_version(record)?;
        let encapsulation = EncapsulationRecord {
            component_id: input.component_id.clone(),
            version: input.version.clone(),
            organization: input.organization.clone(),
            space_id: input.space_id.clone(),
            source_project_id: input.source_project_id.clone(),
            source_commit: input.source_commit.clone(),
            artifact_digest: input.artifact_digest.clone(),
            declaration: input.declaration.clone(),
            by: input.by.clone(),
            at_ms: input.at_ms,
        };
        self.encapsulations.insert(key.clone(), encapsulation.clone());
        let stored = self
            .versions
            .get(&key)
            .cloned()
            .ok_or_else(|| format!("封装后读取构件版本失败: {key}"))?;
        Ok(EncapsulationOutcome { version: stored, record: encapsulation })
    }

    /// 授权登记：目标（构件 ID+版本 或 摘要）必须存在、属同一组织、未撤回；签发空间必须是
    /// 目标版本的属主空间；登记时已过期的授权拒绝。
    pub fn register_grant(&mut self, record: GrantRecord) -> Result<(), String> {
        let who = format!("授权 {}", record.grant_id);
        check_id("授权 ID", &record.grant_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("授权所属组织", &record.organization, MAX_MARKET_SCOPE_BYTES)?;
        check_id("授权签发空间", &record.space_id, MAX_MARKET_SCOPE_BYTES)?;
        check_text("授权人", &record.granted_by, MAX_MARKET_TEXT_BYTES)?;
        if record.grantee_spaces.is_empty() {
            return Err(format!("{who} 的被授权空间列表不能为空"));
        }
        let mut seen = BTreeSet::new();
        for space in &record.grantee_spaces {
            check_id("被授权空间", space, MAX_MARKET_SCOPE_BYTES)?;
            if !seen.insert(space.as_str()) {
                return Err(format!("{who} 的被授权空间重复: {space}"));
            }
        }
        if record.valid_until_ms <= record.at_ms {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_GRANT_EXPIRED}: {who} 登记时已过期（截止 {}，登记时刻 {}）",
                record.valid_until_ms, record.at_ms
            ));
        }
        if self.grants.contains_key(&record.grant_id) {
            return Err(format!("授权 ID 已存在，拒绝重复登记: {}", record.grant_id));
        }
        match &record.target {
            GrantTarget::Version { component_id, version } => {
                let key = version_key(component_id, version);
                let target = self
                    .versions
                    .get(&key)
                    .ok_or_else(|| format!("{who} 的目标构件版本不存在: {key}"))?;
                if target.organization != record.organization {
                    return Err(format!(
                        "{who} 的目标 {key} 不属于组织 {}（实际 {}）",
                        record.organization, target.organization
                    ));
                }
                if target.status == VersionStatus::Revoked {
                    return Err(format!(
                        "{AUDIT_LABEL_MARKET_REVOKED}: {who} 的目标 {key} 已撤回，不得新增授权"
                    ));
                }
                if target.space_id != record.space_id {
                    return Err(format!(
                        "{who} 的签发空间 {} 必须是目标 {key} 的属主空间 {}",
                        record.space_id, target.space_id
                    ));
                }
            }
            GrantTarget::Digest { artifact_digest } => {
                check_digest("授权目标摘要", artifact_digest)?;
                let matched: Vec<&ComponentVersion> = self
                    .versions
                    .values()
                    .filter(|v| {
                        v.organization == record.organization && v.artifact_digest == *artifact_digest
                    })
                    .collect();
                if matched.is_empty() {
                    return Err(format!(
                        "{who} 的目标摘要 {artifact_digest} 在组织 {} 内没有已登记的构件版本",
                        record.organization
                    ));
                }
                if let Some(revoked) = matched.iter().find(|v| v.status == VersionStatus::Revoked) {
                    return Err(format!(
                        "{AUDIT_LABEL_MARKET_REVOKED}: {who} 的目标摘要 {artifact_digest} 命中的构件 {}@{} 已撤回，不得新增授权",
                        revoked.component_id, revoked.version
                    ));
                }
                let spaces: BTreeSet<&str> = matched.iter().map(|v| v.space_id.as_str()).collect();
                if spaces.len() != 1 || !spaces.contains(record.space_id.as_str()) {
                    return Err(format!(
                        "{who} 的目标摘要 {artifact_digest} 命中的属主空间为 {spaces:?}，签发空间 {} 无法唯一确定",
                        record.space_id
                    ));
                }
            }
        }
        self.grants.insert(record.grant_id.clone(), record);
        Ok(())
    }

    /// 消费锁定：只接受已验证（受控）且未撤回的版本；锁定（版本, 摘要）并留使用记录；
    /// 跨空间消费须有覆盖该空间、目标匹配且未过期的授权；数据集 / 解决方案不得作为可执行
    /// 构件消费（仅可作为数据依赖被引用）。
    pub fn consume(&mut self, input: ConsumptionInput) -> Result<UsageRecord, String> {
        check_id("使用记录 ID", &input.usage_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("消费所属组织", &input.organization, MAX_MARKET_SCOPE_BYTES)?;
        check_id("消费方空间", &input.consumer_space_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("消费方项目", &input.consumer_project_id, MAX_MARKET_SCOPE_BYTES)?;
        if !input.blueprint_id.is_empty() {
            check_id("消费方蓝图 ID", &input.blueprint_id, MAX_MARKET_SCOPE_BYTES)?;
        }
        if !input.release_id.is_empty() {
            check_id("消费方发布 ID", &input.release_id, MAX_MARKET_SCOPE_BYTES)?;
        }
        check_text("锁定人", &input.by, MAX_MARKET_TEXT_BYTES)?;
        check_digest("锁定的制品摘要", &input.artifact_digest)?;
        if self.usages.contains_key(&input.usage_id) {
            return Err(format!("使用记录 ID 已存在，拒绝重复消费: {}", input.usage_id));
        }
        let key = version_key(&input.component_id, &input.version);
        let record = self
            .versions
            .get(&key)
            .ok_or_else(|| format!("构件版本不存在: {key}"))?;
        if record.organization != input.organization {
            return Err(format!(
                "构件 {key} 不属于组织 {}（实际 {}）",
                input.organization, record.organization
            ));
        }
        if record.status == VersionStatus::Revoked {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_REVOKED}: 构件 {key} 已撤回，阻止新增消费"
            ));
        }
        if record.status != VersionStatus::Controlled {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_UNVERIFIED}: 构件 {key} 尚未受控（未验证），正式产线只接受已验证版本，不得消费"
            ));
        }
        if record.artifact_digest != input.artifact_digest {
            return Err(format!(
                "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 摘要错配：构件 {key} 登记摘要 {} 与请求锁定的摘要 {} 不一致——消费须锁定版本登记的摘要",
                record.artifact_digest, input.artifact_digest
            ));
        }
        if input.executable && !record.category.executable() {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_NON_EXECUTABLE}: 构件 {key} 类别为{}，不得作为可执行构件消费；仅可作为数据依赖被引用",
                record.category.name()
            ));
        }
        if input.consumer_space_id != record.space_id {
            let Some(grant_id) = input.grant_id.as_deref() else {
                return Err(format!(
                    "{}: 空间 {} 消费构件 {key} 须有有效授权（属主空间 {}）——跨空间复用须按组织授权并锁定摘要",
                    AUDIT_LABEL_MARKET_GRANT, input.consumer_space_id, record.space_id
                ));
            };
            let grant = self
                .grants
                .get(grant_id)
                .ok_or_else(|| format!("授权不存在: {grant_id}"))?;
            if grant.organization != input.organization {
                return Err(format!(
                    "授权 {grant_id} 不属于组织 {}（实际 {}）",
                    input.organization, grant.organization
                ));
            }
            if !grant.grantee_spaces.iter().any(|s| *s == input.consumer_space_id) {
                return Err(format!(
                    "授权 {grant_id} 的被授权空间 {:?} 不含 {}",
                    grant.grantee_spaces, input.consumer_space_id
                ));
            }
            if !grant.covers(&input.component_id, &input.version, &input.artifact_digest) {
                return Err(format!(
                    "授权 {grant_id} 的目标与构件 {key}（摘要 {}）不匹配",
                    input.artifact_digest
                ));
            }
            if input.at_ms > grant.valid_until_ms {
                return Err(format!(
                    "{AUDIT_LABEL_MARKET_GRANT_EXPIRED}: 授权 {grant_id} 已于 {} 过期（当前 {}），阻止新项目使用构件 {key}",
                    grant.valid_until_ms, input.at_ms
                ));
            }
        } else if let Some(grant_id) = input.grant_id.as_deref() {
            let grant = self
                .grants
                .get(grant_id)
                .ok_or_else(|| format!("授权不存在: {}", grant_id))?;
            if input.at_ms > grant.valid_until_ms {
                return Err(format!(
                    "{AUDIT_LABEL_MARKET_GRANT_EXPIRED}: 授权 {grant_id} 已于 {} 过期（当前 {}），阻止新项目使用构件 {key}",
                    grant.valid_until_ms, input.at_ms
                ));
            }
        }
        let usage = UsageRecord {
            usage_id: input.usage_id.clone(),
            organization: input.organization.clone(),
            consumer_space_id: input.consumer_space_id.clone(),
            consumer_project_id: input.consumer_project_id.clone(),
            blueprint_id: input.blueprint_id.clone(),
            release_id: input.release_id.clone(),
            component_id: input.component_id.clone(),
            version: input.version.clone(),
            artifact_digest: input.artifact_digest.clone(),
            grant_id: input.grant_id.clone(),
            executable: input.executable,
            locked_by: input.by.clone(),
            at_ms: input.at_ms,
        };
        self.usages.insert(usage.usage_id.clone(), usage.clone());
        Ok(usage)
    }

    /// 验收登记：验收人 = 认证调用方；须绑定版本登记的摘要（不符点名两个摘要）。
    pub fn register_acceptance(&mut self, record: AcceptanceRecord) -> Result<(), String> {
        let who = format!("验收 {}", record.acceptance_id);
        check_id("验收 ID", &record.acceptance_id, MAX_MARKET_SCOPE_BYTES)?;
        check_text("验收人", &record.by, MAX_MARKET_TEXT_BYTES)?;
        check_text("验收证据引用", &record.evidence_ref, MAX_MARKET_TEXT_BYTES)?;
        if self.acceptances.contains_key(&record.acceptance_id) {
            return Err(format!("验收 ID 已存在，拒绝重复登记: {}", record.acceptance_id));
        }
        let key = version_key(&record.component_id, &record.version);
        let version = self
            .versions
            .get(&key)
            .ok_or_else(|| format!("构件版本不存在: {key}"))?;
        if version.organization != record.organization || version.space_id != record.space_id {
            return Err(format!(
                "{who} 的组织/空间（{} / {}）与构件 {key}（{} / {}）不一致",
                record.organization, record.space_id, version.organization, version.space_id
            ));
        }
        if version.status == VersionStatus::Revoked {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_REVOKED}: 构件 {key} 已撤回，不得新增验收"
            ));
        }
        if version.artifact_digest != record.artifact_digest {
            return Err(format!(
                "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 摘要错配：构件 {key} 登记摘要 {} 与{who} 引用的摘要 {} 不一致",
                version.artifact_digest, record.artifact_digest
            ));
        }
        self.acceptances.insert(record.acceptance_id.clone(), record);
        Ok(())
    }

    /// 晋升为受控（已验证）：只走 `release::report_gate`（组织, 属主空间, 版本摘要）。
    /// 未补录（缺质量 / 许可证 / 来源）拒绝；摘要不符点名两个摘要；缺报告沿用 `missing-report`。
    pub fn promote_version(
        &mut self,
        builds: &BuildStore,
        designs: &DesignStore,
        requirements: &RequirementStore,
        component_id: &str,
        version: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<PromotionOutcome, String> {
        check_text("晋升人", by, MAX_MARKET_TEXT_BYTES)?;
        let key = version_key(component_id, version);
        let record = self
            .versions
            .get(&key)
            .ok_or_else(|| format!("构件版本不存在: {key}"))?
            .clone();
        match record.status {
            VersionStatus::Controlled => {
                return Err(format!("构件 {key} 已受控（已验证），不得重复晋升"))
            }
            VersionStatus::Revoked => {
                return Err(format!(
                    "{AUDIT_LABEL_MARKET_REVOKED}: 构件 {key} 已撤回，不得晋升"
                ))
            }
            VersionStatus::Draft => {}
        }
        let missing: Vec<&str> = [
            ("质量", record.quality.is_none()),
            ("许可证", record.license.is_none()),
            ("来源", record.source.is_none()),
        ]
        .into_iter()
        .filter(|(_, absent)| *absent)
        .map(|(name, _)| name)
        .collect();
        if !missing.is_empty() {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_UNSUPPLEMENTED}: 构件 {key} 未补录，缺{}——须补质量、许可证和来源后才允许晋升",
                missing.join("、")
            ));
        }
        if let Some(quality) = &record.quality {
            check_quality_evidence(
                builds,
                &record.organization,
                &record.space_id,
                &record.artifact_digest,
                quality,
            )
            .map_err(|e| format!("{e}（构件 {key}）"))?;
        }
        for usage in self.usages_of(component_id, version) {
            if usage.artifact_digest != record.artifact_digest {
                return Err(format!(
                    "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 摘要错配：构件 {key} 登记摘要 {} 与使用记录 {} 锁定的摘要 {} 不一致",
                    record.artifact_digest, usage.usage_id, usage.artifact_digest
                ));
            }
        }
        let gate = report_gate(
            builds,
            designs,
            requirements,
            &record.organization,
            &record.space_id,
            &record.artifact_digest,
        )
        .map_err(|e| format!("{e}（构件 {key}）"))?;
        let report_ids: Vec<String> = gate.reports.iter().map(|r| r.report_id.clone()).collect();
        let stored = self
            .versions
            .get_mut(&key)
            .ok_or_else(|| format!("构件版本不存在: {key}"))?;
        stored.status = VersionStatus::Controlled;
        stored.history.push(VersionEvent {
            action: "promoted".into(),
            by: by.into(),
            at_ms,
            detail: format!("报告闸门通过（构建 {}，标签 {}）", gate.build_id, gate.label),
        });
        Ok(PromotionOutcome {
            component_id: component_id.into(),
            version: version.into(),
            artifact_digest: record.artifact_digest.clone(),
            build_id: gate.build_id.clone(),
            label: gate.label.clone(),
            report_ids,
            by: by.into(),
            at_ms,
        })
    }

    /// 遗留资产晋升（`AssetPromote` 的唯一路径）：须先补录（质量 + 许可证 + 来源），再走
    /// 与市场版本同一套 `release::report_gate`（组织, 属主空间, 补录摘要）。未补录的旧资产
    /// 不得晋升（点名缺项）；缺报告沿用 `missing-report`。
    pub fn promote_legacy_asset(
        &mut self,
        assets: &mut AssetCatalog,
        builds: &BuildStore,
        designs: &DesignStore,
        requirements: &RequirementStore,
        asset_id: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<LegacyPromotionOutcome, String> {
        check_text("晋升人", by, MAX_MARKET_TEXT_BYTES)?;
        let asset = assets
            .assets
            .get(asset_id)
            .ok_or_else(|| format!("资产不存在: {asset_id}"))?
            .clone();
        if asset.shared_verified {
            return Err(format!("资产 {asset_id} 已晋升，不得重复晋升"));
        }
        let Some(supplement) = self.legacy_supplements.get(asset_id).cloned() else {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_UNSUPPLEMENTED}: 旧资产 {asset_id} 未补录，缺质量、许可证、来源——须先补质量、许可证和来源后才允许晋升"
            ));
        };
        if !asset.space_id.is_empty() && asset.space_id != supplement.space_id {
            return Err(format!(
                "旧资产 {asset_id} 归属空间 {} 与补录属主空间 {} 不一致",
                asset.space_id, supplement.space_id
            ));
        }
        check_quality_evidence(
            builds,
            &supplement.organization,
            &supplement.space_id,
            &supplement.artifact_digest,
            &supplement.quality,
        )
        .map_err(|e| format!("{e}（旧资产 {asset_id}）"))?;
        let gate = report_gate(
            builds,
            designs,
            requirements,
            &supplement.organization,
            &supplement.space_id,
            &supplement.artifact_digest,
        )
        .map_err(|e| format!("{e}（旧资产 {asset_id}）"))?;
        let report_ids: Vec<String> = gate.reports.iter().map(|r| r.report_id.clone()).collect();
        let stored = assets
            .assets
            .get_mut(asset_id)
            .ok_or_else(|| format!("资产不存在: {asset_id}"))?;
        stored.shared_verified = true;
        Ok(LegacyPromotionOutcome {
            asset_id: asset_id.into(),
            organization: supplement.organization.clone(),
            space_id: supplement.space_id.clone(),
            artifact_digest: supplement.artifact_digest.clone(),
            build_id: gate.build_id.clone(),
            label: gate.label.clone(),
            report_ids,
            by: by.into(),
            at_ms,
        })
    }

    /// 撤回版本（显式动作）：撤回后阻止新增消费 / 新组装 / 新授权；撤回人、原因、时刻进历史；
    /// 历史使用记录与构建证据原样保留。
    pub fn revoke_version(
        &mut self,
        component_id: &str,
        version: &str,
        reason: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<ComponentVersion, String> {
        check_text("撤回原因", reason, MAX_MARKET_TEXT_BYTES)?;
        check_text("撤回人", by, MAX_MARKET_TEXT_BYTES)?;
        let key = version_key(component_id, version);
        let stored = self
            .versions
            .get_mut(&key)
            .ok_or_else(|| format!("构件版本不存在: {key}"))?;
        if stored.status == VersionStatus::Revoked {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_REVOKED}: 构件 {key} 已撤回，不得重复撤回"
            ));
        }
        stored.status = VersionStatus::Revoked;
        stored.history.push(VersionEvent {
            action: "revoked".into(),
            by: by.into(),
            at_ms,
            detail: reason.into(),
        });
        Ok(stored.clone())
    }

    pub fn version(&self, component_id: &str, version: &str) -> Option<&ComponentVersion> {
        self.versions.get(&version_key(component_id, version))
    }

    pub fn versions_of(&self, component_id: &str) -> Vec<&ComponentVersion> {
        self.versions
            .values()
            .filter(|v| v.component_id == component_id)
            .collect()
    }

    pub fn versions_by_digest(&self, artifact_digest: &str) -> Vec<&ComponentVersion> {
        self.versions
            .values()
            .filter(|v| v.artifact_digest == artifact_digest)
            .collect()
    }

    pub fn versions_by_category(&self, category: ComponentCategory) -> Vec<&ComponentVersion> {
        self.versions.values().filter(|v| v.category == category).collect()
    }

    pub fn dependencies_by_category(
        &self,
        component_id: &str,
        version: &str,
        category: ComponentCategory,
    ) -> Vec<&DependencyRef> {
        self.version(component_id, version)
            .map(|v| v.dependencies.iter().filter(|d| d.category == category).collect())
            .unwrap_or_default()
    }

    pub fn usages_of(&self, component_id: &str, version: &str) -> Vec<&UsageRecord> {
        self.usages
            .values()
            .filter(|u| u.component_id == component_id && u.version == version)
            .collect()
    }

    pub fn usage(&self, usage_id: &str) -> Option<&UsageRecord> {
        self.usages.get(usage_id)
    }

    pub fn all_usages(&self) -> Vec<&UsageRecord> {
        self.usages.values().collect()
    }

    pub fn acceptances_of(&self, component_id: &str, version: &str) -> Vec<&AcceptanceRecord> {
        self.acceptances
            .values()
            .filter(|a| a.component_id == component_id && a.version == version)
            .collect()
    }

    pub fn lineage_of_version(&self, version: &ComponentVersion) -> AssetLineage {
        if version.status == VersionStatus::Controlled {
            return AssetLineage::Verified;
        }
        if version.license.is_some() && version.source.is_some() && version.quality.is_some() {
            AssetLineage::Supplemented
        } else {
            AssetLineage::Unsupplemented
        }
    }

    pub fn lineage_of_legacy(&self, assets: &AssetCatalog, asset_id: &str) -> Option<AssetLineage> {
        let asset = assets.assets.get(asset_id)?;
        if asset.shared_verified {
            return Some(AssetLineage::Verified);
        }
        if self.legacy_supplements.contains_key(asset_id) {
            return Some(AssetLineage::Supplemented);
        }
        Some(AssetLineage::Unsupplemented)
    }

    pub fn listing(&self, assets: &AssetCatalog) -> Vec<MarketEntry> {
        let mut entries: Vec<MarketEntry> = self
            .versions
            .values()
            .map(|v| MarketEntry {
                origin: "market".into(),
                component_id: v.component_id.clone(),
                version: v.version.clone(),
                category: v.category.as_label().into(),
                artifact_digest: v.artifact_digest.clone(),
                organization: v.organization.clone(),
                space_id: v.space_id.clone(),
                status: v.status.as_label().into(),
                lineage: self.lineage_of_version(v),
            })
            .collect();
        for asset in assets.assets.values() {
            let lineage = self
                .lineage_of_legacy(assets, &asset.id)
                .unwrap_or(AssetLineage::Unsupplemented);
            let supplement = self.legacy_supplements.get(&asset.id);
            entries.push(MarketEntry {
                origin: "legacy".into(),
                component_id: asset.id.clone(),
                version: asset.version.clone(),
                category: asset.kind.as_label().into(),
                artifact_digest: supplement.map(|s| s.artifact_digest.clone()).unwrap_or_default(),
                organization: supplement.map(|s| s.organization.clone()).unwrap_or_default(),
                space_id: supplement
                    .map(|s| s.space_id.clone())
                    .unwrap_or_else(|| asset.space_id.clone()),
                status: if asset.shared_verified { "controlled".into() } else { "legacy".into() },
                lineage,
            });
        }
        entries
    }

    pub fn affected(&self, component_id: &str, version: &str) -> AffectedReport {
        let usages: Vec<UsageRecord> = self.usages_of(component_id, version).into_iter().cloned().collect();
        let (projects, blueprints, releases) = summarize_usages(&usages);
        AffectedReport {
            component_id: component_id.into(),
            version: version.into(),
            status: self
                .version(component_id, version)
                .map(|v| v.status)
                .unwrap_or(VersionStatus::Draft),
            projects,
            blueprints,
            releases,
            usages,
        }
    }

    pub fn grant_status(&self, grant_id: &str, now_ms: u64) -> Option<GrantStatus> {
        let grant = self.grants.get(grant_id)?.clone();
        let usages: Vec<UsageRecord> = self
            .usages
            .values()
            .filter(|u| u.grant_id.as_deref() == Some(grant_id))
            .cloned()
            .collect();
        let (projects, blueprints, releases) = summarize_usages(&usages);
        Some(GrantStatus {
            expired: now_ms > grant.valid_until_ms,
            grant,
            projects,
            blueprints,
            releases,
            usages,
        })
    }
}

impl AssetKind {
    /// 资产类别标签（目录清单用；加性扩展，不改既有语义）。
    pub fn as_label(self) -> &'static str {
        match self {
            AssetKind::Toolkit => "toolkit",
            AssetKind::Component => "component",
            AssetKind::CodeRepo => "code-repo",
            AssetKind::Knowledge => "knowledge",
            AssetKind::Dataset => "dataset",
        }
    }
}

fn summarize_usages(usages: &[UsageRecord]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let collect = |pick: fn(&UsageRecord) -> &str| -> Vec<String> {
        usages
            .iter()
            .map(pick)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    (
        collect(|u| u.consumer_project_id.as_str()),
        collect(|u| u.blueprint_id.as_str()),
        collect(|u| u.release_id.as_str()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::AssetRecord;
    use crate::build::{
        BuildContext, CaseInput, CaseResult, CodeChange, ContextDispatch, ContextSource,
        IsolatedBuildInput, LifecycleStatus, PerfMetric, ProjectRecord, RunInput, RunKind,
        RunOutcome, WorkRef,
    };
    use crate::design::{
        CandidateStatus, DesignCandidate, InterfaceDirection, InterfaceRecord, InterfaceRef,
        InterfaceStatus, Tradeoff, ViewElement, ViewKind,
    };
    use crate::lines::{AssemblyPlan, DeployTarget, LineKind};
    use crate::requirements::{build_requirement_set, ItemPlan};
    use crate::workflow::WorkflowStore;

    const ORG: &str = "alpha";
    const SPACE: &str = "proj-a";
    const OTHER: &str = "proj-b";
    const D: &str = "sha256:artifact-a";
    const D2: &str = "sha256:artifact-b";

    // —— 08.2 前置链夹具（与 release.rs 测试同口径） ——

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

    fn interface_named(interface_id: &str, version: &str, digest: &str) -> InterfaceRecord {
        InterfaceRecord {
            interface_id: interface_id.into(),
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

    fn ifref(interface_id: &str, version: &str) -> InterfaceRef {
        InterfaceRef {
            candidate_id: "cand-a".into(),
            interface_id: interface_id.into(),
            version: version.into(),
        }
    }

    fn designs() -> DesignStore {
        let reqs = requirements();
        let mut store = DesignStore::default();
        store.register_candidate(&reqs, candidate("cand-a", &["set-a-0001"])).unwrap();
        store.register_element(element("el-app")).unwrap();
        store.register_interface(interface_named("ifc-a", "v1", "d-a1")).unwrap();
        store.control_interface(ORG, "cand-a", "ifc-a", "v1", "carol", 2_300).unwrap();
        store
    }

    fn context_record() -> BuildContext {
        BuildContext {
            context_id: "ctx-a".into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            work: WorkRef::RequirementItem { item_id: "set-a-0001".into() },
            source_commit: "c1".into(),
            commit_digest: "d1".into(),
            version: 1,
            status: LifecycleStatus::Active,
            dispatches: vec![ContextDispatch { by: "alice".into(), source: ContextSource::Ide, at_ms: 1_000 }],
            history: Vec::new(),
            events: Vec::new(),
            created_by: "alice".into(),
            at_ms: 1_000,
        }
    }

    fn change_record(items: &[&str], at: u64) -> CodeChange {
        CodeChange {
            change_id: "chg-a".into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            context_id: "ctx-a".into(),
            context_version: 1,
            requirement_items: items.iter().map(|s| s.to_string()).collect(),
            candidate_id: Some("cand-a".into()),
            baseline_commit: "base-1".into(),
            proposed_commit: "p1".into(),
            commit_digest: "cd-p1".into(),
            patch_digest: "pd-p1".into(),
            patch: "patch of p1".into(),
            version: 1,
            status: LifecycleStatus::Active,
            history: Vec::new(),
            events: Vec::new(),
            author: "alice".into(),
            at_ms: at,
        }
    }

    fn chain(items: &[&str]) -> BuildStore {
        let reqs = requirements();
        let designs = designs();
        let wfs = WorkflowStore::default();
        let mut store = BuildStore::default();
        store.register_context(&reqs, &wfs, context_record()).unwrap();
        store.register_change(&reqs, &designs, change_record(items, 2_000)).unwrap();
        store
            .register_diff(ORG, "diff-a", "chg-a", 1, vec!["src/a.rs".into()], "差异摘要", "alice", 2_100)
            .unwrap();
        store
            .confirm_diff(ORG, "cfm-a", "chg-a", "diff-a", 1, true, "人工确认", "bob", 2_200)
            .unwrap();
        store
            .register_project(ProjectRecord {
                project_id: "proj-1".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                owner: "alice".into(),
                name: "应用".into(),
                binding: "repo#a".into(),
                at_ms: 2_500,
            })
            .unwrap();
        store
    }

    fn register_case(store: &mut BuildStore, designs: &mut DesignStore, reqs: &RequirementStore) {
        store
            .register_case(
                designs,
                reqs,
                CaseInput {
                    case_id: "case-1".into(),
                    organization: ORG.into(),
                    space_id: SPACE.into(),
                    project_id: Some("proj-1".into()),
                    candidate_id: Some("cand-a".into()),
                    requirement_item_id: "set-a-0001".into(),
                    acceptance: None,
                    expected: "预期结果".into(),
                    steps: "步骤摘要".into(),
                    interfaces: vec![ifref("ifc-a", "v1")],
                    by: "alice".into(),
                    at_ms: 3_000,
                },
            )
            .unwrap();
    }

    fn build_input(build_id: &str, digest: &str, at: u64) -> IsolatedBuildInput {
        IsolatedBuildInput {
            organization: ORG.into(),
            build_id: build_id.into(),
            project_id: "proj-1".into(),
            change_id: "chg-a".into(),
            diff_id: "diff-a".into(),
            confirmation_id: "cfm-a".into(),
            context_version: 1,
            isolation_id: format!("iso-{build_id}"),
            isolation_digest: format!("env-{build_id}"),
            commit_id: "p1".into(),
            artifact_digest: digest.into(),
            interfaces: vec![ifref("ifc-a", "v1")],
            by: "alice".into(),
            at_ms: at,
        }
    }

    fn run_input(
        run_id: &str,
        build_id: &str,
        kind: RunKind,
        outcome: RunOutcome,
        report_id: &str,
        cases: &[(&str, bool)],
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
                .map(|(case_id, passed)| CaseResult {
                    case_id: (*case_id).to_string(),
                    passed: *passed,
                    reason: if *passed { String::new() } else { "断言失败".into() },
                })
                .collect(),
            metrics: if kind == RunKind::PerformanceTest {
                vec![PerfMetric { name: "latency_p95".into(), value: 100, unit: "ms".into() }]
            } else {
                Vec::new()
            },
            by: by.into(),
            at_ms: at,
        }
    }

    fn four_passing_runs(store: &mut BuildStore, build_id: &str, cases: &[(&str, bool)], at: u64) {
        for (idx, kind) in [
            RunKind::RuleCheck,
            RunKind::UnitTest,
            RunKind::IntegrationTest,
            RunKind::PerformanceTest,
        ]
        .into_iter()
        .enumerate()
        {
            let case_results: &[(&str, bool)] = if kind == RunKind::UnitTest { cases } else { &[] };
            store
                .record_run(run_input(
                    &format!("{build_id}-run-{idx}"),
                    build_id,
                    kind,
                    RunOutcome::Passed,
                    &format!("{build_id}-rep-{idx}"),
                    case_results,
                    "alice",
                    at + idx as u64,
                ))
                .unwrap();
        }
    }

    /// 已执行、四类报告齐备但尚未过闸门的构建（用于「缺报告」之外的分步断言）。
    fn executed_build(
        store: &mut BuildStore,
        designs: &mut DesignStore,
        reqs: &RequirementStore,
        build_id: &str,
        digest: &str,
        at: u64,
    ) {
        if !store.cases.contains_key("case-1") {
            register_case(store, designs, reqs);
        }
        store.create_build(designs, build_input(build_id, digest, at)).unwrap();
        store.execute_build(ORG, build_id, "alice", at + 1).unwrap();
    }

    /// 登记用例 case-1（set-a-0001）并建一条通过的四类报告齐备构建（制品摘要 = digest）。
    fn covered_build(
        store: &mut BuildStore,
        designs: &mut DesignStore,
        reqs: &RequirementStore,
        build_id: &str,
        digest: &str,
        at: u64,
    ) {
        executed_build(store, designs, reqs, build_id, digest, at);
        four_passing_runs(store, build_id, &[("case-1", true)], at + 2);
        store.pass_build(designs, ORG, build_id, "alice", at + 20).unwrap();
    }

    struct Fixture {
        builds: BuildStore,
        designs: DesignStore,
        reqs: RequirementStore,
    }

    /// 需求 / 设计 / 构建链 + 一条当前有效通过构建 bld-1（制品摘要 D）。
    fn fixture() -> Fixture {
        let reqs = requirements();
        let mut designs = designs();
        let mut builds = chain(&["set-a-0001"]);
        covered_build(&mut builds, &mut designs, &reqs, "bld-1", D, 4_000);
        Fixture { builds, designs, reqs }
    }

    // —— 市场记录夹具 ——

    fn version(id: &str, ver: &str, category: ComponentCategory, digest: &str) -> ComponentVersion {
        ComponentVersion {
            component_id: id.into(),
            version: ver.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            category,
            name: format!("{id} 构件"),
            artifact_digest: digest.into(),
            interfaces: DslInterfaces { provides: vec!["sensor.read@1".into()], requires: vec![] },
            inputs: vec!["sensor.raw@1".into()],
            outputs: vec!["sensor.read@1".into()],
            properties: vec!["schema/config.json".into()],
            entrypoint: if category.executable() { Some("hook.sh".into()) } else { None },
            dependencies: Vec::new(),
            license: None,
            source: None,
            quality: None,
            status: VersionStatus::Draft,
            registered_by: "alice".into(),
            at_ms: 5_000,
            history: Vec::new(),
        }
    }

    fn license() -> LicenseRef {
        LicenseRef { license_id: "lic-apache-2".into(), text_ref: "licenses/apache-2.0.txt".into() }
    }

    fn source() -> SourceRef {
        SourceRef {
            source_commit: "c0ffee".into(),
            tool: ToolIdentity { vendor: "vendor-x".into(), tool_id: "builder".into(), version: "1.0".into() },
            source_ref: "repo#a".into(),
        }
    }

    fn quality_of(build_id: &str) -> QualityRef {
        QualityRef {
            build_id: build_id.into(),
            report_ids: (0..4).map(|idx| format!("{build_id}-rep-{idx}")).collect(),
        }
    }

    fn legacy_asset(id: &str, ver: &str) -> AssetRecord {
        AssetRecord {
            id: id.into(),
            kind: AssetKind::Component,
            name: id.into(),
            version: ver.into(),
            rel_path: format!("components/{id}"),
            source_line: "component".into(),
            space_id: String::new(),
            shared_verified: false,
            tags: vec![],
        }
    }

    fn legacy_supplement(asset_id: &str, digest: &str, build_id: &str) -> LegacySupplement {
        LegacySupplement {
            asset_id: asset_id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            artifact_digest: digest.into(),
            license: license(),
            source: source(),
            quality: quality_of(build_id),
            by: "alice".into(),
            at_ms: 6_000,
        }
    }

    fn grant(id: &str, grantee: &str, component_id: &str, ver: &str, until: u64) -> GrantRecord {
        GrantRecord {
            grant_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            grantee_spaces: vec![grantee.into()],
            target: GrantTarget::Version { component_id: component_id.into(), version: ver.into() },
            valid_until_ms: until,
            granted_by: "alice".into(),
            at_ms: 7_000,
        }
    }

    fn consumption(usage_id: &str, component_id: &str, ver: &str, digest: &str) -> ConsumptionInput {
        ConsumptionInput {
            usage_id: usage_id.into(),
            organization: ORG.into(),
            consumer_space_id: OTHER.into(),
            consumer_project_id: "proj-consumer".into(),
            blueprint_id: "bp-1".into(),
            release_id: "rel-1".into(),
            component_id: component_id.into(),
            version: ver.into(),
            artifact_digest: digest.into(),
            grant_id: Some("g-1".into()),
            executable: true,
            by: "bob".into(),
            at_ms: 8_000,
        }
    }

    /// 登记 → 补录 → 晋升为受控的市场版本。
    fn controlled_version(fx: &Fixture, market: &mut MarketStore, id: &str, ver: &str, digest: &str) {
        market.register_version(version(id, ver, ComponentCategory::Business, digest)).unwrap();
        market
            .supplement_version(&fx.builds, id, ver, license(), source(), quality_of("bld-1"), "alice", 6_000)
            .unwrap();
        market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, id, ver, "alice", 6_500)
            .unwrap();
    }

    // —— 测试 ——

    #[test]
    fn versions_coexist_and_query_by_id_version_digest_and_category() {
        let mut market = MarketStore::default();
        market.register_version(version("biz-sensor", "1.0.0", ComponentCategory::Business, D)).unwrap();
        market.register_version(version("biz-sensor", "2.0.0", ComponentCategory::Business, D2)).unwrap();
        market.register_version(version("algo-det", "1.0.0", ComponentCategory::Algorithm, D)).unwrap();

        // 同 ID 多版本并存
        let all = market.versions_of("biz-sensor");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].version, "1.0.0");
        assert_eq!(all[1].version, "2.0.0");
        assert_eq!(market.version("biz-sensor", "2.0.0").unwrap().artifact_digest, D2);
        assert!(market.version("biz-sensor", "3.0.0").is_none());

        // 按摘要 / 按类别
        assert_eq!(market.versions_by_digest(D).len(), 2);
        assert_eq!(market.versions_by_digest(D2).len(), 1);
        assert_eq!(market.versions_by_category(ComponentCategory::Algorithm).len(), 1);
        assert_eq!(market.versions_by_category(ComponentCategory::Business).len(), 2);

        // 同（ID, 版本）重复登记被拒；被拒的记录不入库
        let dup = market.register_version(version("biz-sensor", "1.0.0", ComponentCategory::Business, D));
        assert!(dup.is_err(), "同 ID 同版本必须被拒");
        assert_eq!(market.versions.len(), 3);

        // 旧 ID 查询入口不回归：AssetCatalog 仍按裸 ID 检索
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("biz-sensor", "1.0.0")).unwrap();
        let found = catalog.search(Some(AssetKind::Component), Some("sensor"), false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "biz-sensor");
    }

    #[test]
    fn registration_validates_identifiers_interfaces_entrypoint_and_dependencies() {
        let mut market = MarketStore::default();
        let mut bad_interface = |iface: &str| {
            let mut v = version("biz-a", "1.0.0", ComponentCategory::Business, D);
            v.interfaces.provides = vec![iface.into()];
            market.register_version(v)
        };
        assert!(bad_interface("sensor.read").is_err(), "接口须为 name@major");
        assert!(bad_interface("sensor read@1").is_err());
        assert!(bad_interface("sensor.read@x").is_err());
        assert!(market.versions.is_empty(), "被拒的记录不得入库");

        let mut bad_path = version("biz-a", "1.0.0", ComponentCategory::Business, D);
        bad_path.entrypoint = Some("../evil.sh".into());
        assert!(market.register_version(bad_path).is_err());

        let mut bad_input = version("biz-a", "1.0.0", ComponentCategory::Business, D);
        bad_input.inputs = vec!["raw".into()];
        assert!(market.register_version(bad_input).is_err());

        let mut bad_digest = version("biz-a", "1.0.0", ComponentCategory::Business, D);
        bad_digest.artifact_digest = String::new();
        assert!(market.register_version(bad_digest).is_err());

        let mut self_promoted = version("biz-a", "1.0.0", ComponentCategory::Business, D);
        self_promoted.status = VersionStatus::Controlled;
        assert!(market.register_version(self_promoted).is_err(), "登记不得自封受控");

        // 数据集依赖须带授权 ID；可执行类别须有行为入口
        let mut dep = version("biz-a", "1.0.0", ComponentCategory::Business, D);
        dep.dependencies = vec![DependencyRef {
            category: ComponentCategory::Dataset,
            component_id: "ds-1".into(),
            version: "1.0.0".into(),
            grant_id: None,
        }];
        assert!(market.register_version(dep.clone()).is_err(), "数据集依赖缺授权 ID 必须被拒");
        dep.dependencies[0].grant_id = Some("g-ds".into());
        market.register_version(dep).unwrap();

        let mut no_entry = version("biz-b", "1.0.0", ComponentCategory::Business, D);
        no_entry.entrypoint = None;
        assert!(market.register_version(no_entry).is_err(), "可执行类别缺行为入口必须被拒");
    }

    #[test]
    fn six_categories_register_separately_and_datasets_solutions_are_not_executable() {
        let mut market = MarketStore::default();
        for (idx, category) in ComponentCategory::ALL.into_iter().enumerate() {
            let mut v = version(&format!("comp-{idx}"), "1.0.0", category, D);
            v.dependencies = vec![DependencyRef {
                category,
                component_id: format!("dep-{idx}"),
                version: "1.0.0".into(),
                grant_id: if category == ComponentCategory::Dataset { Some("g-ds".into()) } else { None },
            }];
            market.register_version(v).unwrap();
        }
        // 六类各自可查
        for (idx, category) in ComponentCategory::ALL.into_iter().enumerate() {
            let listed = market.versions_by_category(category);
            assert_eq!(listed.len(), 1, "类别 {} 应各有一条", category.as_label());
            assert_eq!(listed[0].component_id, format!("comp-{idx}"));
            let deps = market.dependencies_by_category(&format!("comp-{idx}"), "1.0.0", category);
            assert_eq!(deps.len(), 1, "六类依赖各自登记并可分别查询");
            assert_eq!(deps[0].component_id, format!("dep-{idx}"));
        }
        assert_eq!(ComponentCategory::ALL.iter().filter(|c| c.executable()).count(), 4);

        // 数据集 / 解决方案带行为入口：登记即拒
        for category in [ComponentCategory::Dataset, ComponentCategory::Solution] {
            let mut with_entry = version("ds-x", "1.0.0", category, D);
            with_entry.entrypoint = Some("hook.sh".into());
            let err = market.register_version(with_entry).unwrap_err();
            assert!(err.starts_with(AUDIT_LABEL_MARKET_NON_EXECUTABLE), "{err}");
            assert!(err.contains("ds-x"), "{err}");
        }
        assert!(market.versions_of("ds-x").is_empty(), "被拒的记录不得入库");
    }

    #[test]
    fn legacy_assets_need_quality_license_and_source_before_promotion() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-a", "1.0.0")).unwrap();

        // 未补录：晋升被拒并点名缺质量 / 许可证 / 来源
        let err = market
            .promote_legacy_asset(&mut catalog, &fx.builds, &fx.designs, &fx.reqs, "comp-a", "alice", 9_000)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_UNSUPPLEMENTED), "{err}");
        for missing in ["质量", "许可证", "来源"] {
            assert!(err.contains(missing), "{err}");
        }
        assert!(!catalog.assets["comp-a"].shared_verified, "被拒的晋升不得改状态");

        // 补录缺许可证：补录本身被拒（不得凭空声明）
        let mut no_license = legacy_supplement("comp-a", D, "bld-1");
        no_license.license.license_id = String::new();
        assert!(market.supplement_legacy(&fx.builds, no_license).is_err());

        // 质量证据不真实：构建不存在 / 报告不属于该构建 / 摘要不一致
        let ghost = legacy_supplement("comp-a", D, "bld-ghost");
        assert!(market.supplement_legacy(&fx.builds, ghost).is_err(), "不存在的构建不得作为质量证据");
        let mut wrong_report = legacy_supplement("comp-a", D, "bld-1");
        wrong_report.quality.report_ids = vec!["bld-x-rep-0".into()];
        assert!(market.supplement_legacy(&fx.builds, wrong_report).is_err());
        let mismatched = legacy_supplement("comp-a", D2, "bld-1");
        let err = market.supplement_legacy(&fx.builds, mismatched).unwrap_err();
        assert!(err.contains(D2) && err.contains(D), "摘要不符须点名两个摘要: {err}");

        // 三要件齐备且证据真实：补录成功；晋升走报告闸门
        market.supplement_legacy(&fx.builds, legacy_supplement("comp-a", D, "bld-1")).unwrap();
        let outcome = market
            .promote_legacy_asset(&mut catalog, &fx.builds, &fx.designs, &fx.reqs, "comp-a", "alice", 9_000)
            .unwrap();
        assert_eq!(outcome.build_id, "bld-1");
        assert_eq!(outcome.report_ids.len(), 4);
        assert!(catalog.assets["comp-a"].shared_verified);
        assert_eq!(catalog.search(None, None, true).len(), 1, "旧 ID 查询入口语义不变");

        // 重复晋升被拒
        assert!(market
            .promote_legacy_asset(&mut catalog, &fx.builds, &fx.designs, &fx.reqs, "comp-a", "alice", 9_100)
            .is_err());
    }

    #[test]
    fn legacy_promotion_without_reports_is_rejected_with_missing_report() {
        let reqs = requirements();
        let mut designs = designs();
        let mut builds = chain(&["set-a-0001"]);
        // 已执行、四类报告齐备但尚未通过报告闸门（构建未进入「已通过」）
        executed_build(&mut builds, &mut designs, &reqs, "bld-1", D, 4_000);
        four_passing_runs(&mut builds, "bld-1", &[("case-1", true)], 4_002);
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-a", "1.0.0")).unwrap();
        market.supplement_legacy(&builds, legacy_supplement("comp-a", D, "bld-1")).unwrap();

        let err = market
            .promote_legacy_asset(&mut catalog, &builds, &designs, &reqs, "comp-a", "alice", 9_000)
            .unwrap_err();
        assert!(err.starts_with("missing-report"), "{err}");
        assert!(!catalog.assets["comp-a"].shared_verified);
    }

    #[test]
    fn promotion_gate_requires_reports_and_matching_digest_then_allows_cross_space_reuse() {
        let mut fx = fixture();
        let mut market = MarketStore::default();
        market.register_version(version("biz-sensor", "1.0.0", ComponentCategory::Business, D)).unwrap();

        // 未补录：晋升被拒
        let err = market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "biz-sensor", "1.0.0", "alice", 6_000)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_UNSUPPLEMENTED), "{err}");
        assert_eq!(market.version("biz-sensor", "1.0.0").unwrap().status, VersionStatus::Draft);

        // 摘要不符：版本登记摘要 ≠ 绑定构建的制品摘要，点名两个摘要
        let original = market.version("biz-sensor", "1.0.0").unwrap().clone();
        let mut mismatched = original.clone();
        mismatched.artifact_digest = D2.into();
        mismatched.license = Some(license());
        mismatched.source = Some(source());
        mismatched.quality = Some(quality_of("bld-1"));
        market.versions.insert(version_key("biz-sensor", "1.0.0"), mismatched);
        let err = market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "biz-sensor", "1.0.0", "alice", 6_000)
            .unwrap_err();
        assert!(err.contains(D2) && err.contains(D), "摘要不符须点名两个摘要: {err}");
        // 恢复原记录
        market.versions.insert(version_key("biz-sensor", "1.0.0"), original);

        // 缺报告：补录证据真实（构建已执行、四类报告在），但报告闸门拒绝（missing-report 前缀）
        executed_build(&mut fx.builds, &mut fx.designs, &fx.reqs, "bld-2", D2, 4_100);
        four_passing_runs(&mut fx.builds, "bld-2", &[("case-1", true)], 4_102);
        market.register_version(version("biz-sensor", "2.0.0", ComponentCategory::Business, D2)).unwrap();
        market
            .supplement_version(&fx.builds, "biz-sensor", "2.0.0", license(), source(), quality_of("bld-2"), "alice", 6_080)
            .unwrap();
        let err = market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "biz-sensor", "2.0.0", "alice", 6_100)
            .unwrap_err();
        assert!(err.starts_with("missing-report"), "{err}");
        assert_eq!(market.version("biz-sensor", "2.0.0").unwrap().status, VersionStatus::Draft);

        // 补齐三要件 + 四类通过报告：通过，状态转受控，历史追加
        market
            .supplement_version(&fx.builds, "biz-sensor", "1.0.0", license(), source(), quality_of("bld-1"), "alice", 6_100)
            .unwrap();
        let outcome = market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "biz-sensor", "1.0.0", "alice", 6_500)
            .unwrap();
        assert_eq!(outcome.build_id, "bld-1");
        assert_eq!(outcome.label, "covered");
        let stored = market.version("biz-sensor", "1.0.0").unwrap();
        assert_eq!(stored.status, VersionStatus::Controlled);
        assert_eq!(stored.history.len(), 3, "登记 / 补录 / 晋升各留一条历史");
        assert_eq!(market.lineage_of_version(stored), AssetLineage::Verified);

        // 重复晋升被拒
        assert!(market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "biz-sensor", "1.0.0", "alice", 6_600)
            .is_err());

        // 通过后另一项目按版本复用：另一空间须有有效授权 + 锁定（版本, 摘要）
        let mut no_grant = consumption("u-0", "biz-sensor", "1.0.0", D);
        no_grant.grant_id = None;
        let err = market.consume(no_grant).unwrap_err();
        assert!(err.contains("授权"), "{err}");
        market.register_grant(grant("g-1", OTHER, "biz-sensor", "1.0.0", 100_000)).unwrap();
        let usage = market.consume(consumption("u-1", "biz-sensor", "1.0.0", D)).unwrap();
        assert_eq!((usage.version.as_str(), usage.artifact_digest.as_str()), ("1.0.0", D));
        assert_eq!(usage.consumer_space_id, OTHER);
        assert_eq!(market.usages_of("biz-sensor", "1.0.0").len(), 1, "追溯使用者");

        // 锁定的摘要与版本登记摘要不一致：拒绝并点名两个摘要
        let err = market.consume(consumption("u-2", "biz-sensor", "1.0.0", D2)).unwrap_err();
        assert!(err.contains(D) && err.contains(D2), "{err}");
        // 跨空间复用只引用属主空间记录：使用记录里没有证据副本
        assert_eq!(market.versions_by_digest(D).len(), 1);
    }

    #[test]
    fn unverified_versions_cannot_be_consumed_and_datasets_only_as_data_dependencies() {
        let fx = fixture();
        let mut market = MarketStore::default();
        market.register_version(version("biz-sensor", "1.0.0", ComponentCategory::Business, D)).unwrap();
        market.register_version(version("ds-train", "1.0.0", ComponentCategory::Dataset, D)).unwrap();
        // 数据集版本同样走补录 + 报告闸门成为受控（三类成果都有摘要/授权/验收/使用记录）
        market
            .supplement_version(&fx.builds, "ds-train", "1.0.0", license(), source(), quality_of("bld-1"), "alice", 6_000)
            .unwrap();
        market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "ds-train", "1.0.0", "alice", 6_500)
            .unwrap();
        market.register_grant(grant("g-1", OTHER, "biz-sensor", "1.0.0", 100_000)).unwrap();
        market
            .register_grant(GrantRecord {
                target: GrantTarget::Version { component_id: "ds-train".into(), version: "1.0.0".into() },
                ..grant("g-2", OTHER, "ds-train", "1.0.0", 100_000)
            })
            .unwrap();

        // 未验证（草稿）版本不得消费
        let err = market.consume(consumption("u-0", "biz-sensor", "1.0.0", D)).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_UNVERIFIED), "{err}");

        // 数据集不得作为可执行构件消费；作为数据依赖被引用可以
        let mut as_executable = consumption("u-1", "ds-train", "1.0.0", D);
        as_executable.grant_id = Some("g-2".into());
        let err = market.consume(as_executable).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_NON_EXECUTABLE), "{err}");
        assert!(err.contains("ds-train"), "{err}");

        let mut as_data = consumption("u-2", "ds-train", "1.0.0", D);
        as_data.grant_id = Some("g-2".into());
        as_data.executable = false;
        let usage = market.consume(as_data).unwrap();
        assert!(!usage.executable);
    }

    #[test]
    fn expired_grants_block_new_use_and_list_affected_projects_and_releases() {
        let fx = fixture();
        let mut market = MarketStore::default();
        controlled_version(&fx, &mut market, "biz-sensor", "1.0.0", D);
        market.register_grant(grant("g-1", OTHER, "biz-sensor", "1.0.0", 10_000)).unwrap();

        // 有效期内：消费成功并留使用记录
        let mut first = consumption("u-1", "biz-sensor", "1.0.0", D);
        first.at_ms = 9_000;
        market.consume(first).unwrap();

        // 登记时已过期的授权被拒
        let stale = grant("g-stale", OTHER, "biz-sensor", "1.0.0", 100);
        assert!(market.register_grant(stale).is_err());

        // 过期后：新项目使用被拒，点名授权 ID 与过期时刻
        let mut later = consumption("u-2", "biz-sensor", "1.0.0", D);
        later.at_ms = 10_001;
        let err = market.consume(later).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_GRANT_EXPIRED), "{err}");
        assert!(err.contains("g-1") && err.contains("10000"), "{err}");

        // 既有受影响发布 / 项目逐项列出
        let status = market.grant_status("g-1", 10_001).unwrap();
        assert!(status.expired);
        assert_eq!(status.projects, vec!["proj-consumer".to_string()]);
        assert_eq!(status.blueprints, vec!["bp-1".to_string()]);
        assert_eq!(status.releases, vec!["rel-1".to_string()]);
        assert_eq!(status.usages.len(), 1);
        assert_eq!(market.usages_of("biz-sensor", "1.0.0").len(), 1, "历史使用记录保留");
    }

    #[test]
    fn grants_by_digest_lock_one_digest_and_reject_revoked_or_foreign_targets() {
        let fx = fixture();
        let mut market = MarketStore::default();
        controlled_version(&fx, &mut market, "biz-sensor", "1.0.0", D);
        market
            .register_grant(GrantRecord {
                target: GrantTarget::Digest { artifact_digest: D.into() },
                ..grant("g-digest", OTHER, "biz-sensor", "1.0.0", 100_000)
            })
            .unwrap();
        // 摘要授权命中该摘要的版本
        let mut by_digest = consumption("u-1", "biz-sensor", "1.0.0", D);
        by_digest.grant_id = Some("g-digest".into());
        let usage = market.consume(by_digest).unwrap();
        assert_eq!(usage.artifact_digest, D);

        // 授权目标版本不存在 / 组织不符 / 被授权空间为空：登记即拒
        assert!(market.register_grant(grant("g-ghost", OTHER, "nope", "1.0.0", 100_000)).is_err());
        let mut foreign = grant("g-foreign", OTHER, "biz-sensor", "1.0.0", 100_000);
        foreign.organization = "beta".into();
        assert!(market.register_grant(foreign).is_err());
        let mut empty = grant("g-empty", OTHER, "biz-sensor", "1.0.0", 100_000);
        empty.grantee_spaces = Vec::new();
        assert!(market.register_grant(empty).is_err());
        // 被授权空间不在授权内：消费被拒
        let mut other_space = consumption("u-2", "biz-sensor", "1.0.0", D);
        other_space.grant_id = Some("g-digest".into());
        other_space.consumer_space_id = "proj-c".into();
        assert!(market.consume(other_space).is_err());
    }

    #[test]
    fn acceptance_records_bind_the_version_digest() {
        let fx = fixture();
        let mut market = MarketStore::default();
        controlled_version(&fx, &mut market, "biz-sensor", "1.0.0", D);
        let acceptance = |id: &str, digest: &str| AcceptanceRecord {
            acceptance_id: id.into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            component_id: "biz-sensor".into(),
            version: "1.0.0".into(),
            artifact_digest: digest.into(),
            evidence_ref: "evidence#1".into(),
            by: "carol".into(),
            at_ms: 9_500,
        };
        market.register_acceptance(acceptance("acc-1", D)).unwrap();
        let err = market.register_acceptance(acceptance("acc-2", D2)).unwrap_err();
        assert!(err.contains(D) && err.contains(D2), "{err}");
        assert!(market.register_acceptance(acceptance("acc-1", D)).is_err(), "验收 ID 唯一");
        assert_eq!(market.acceptances.len(), 1);
        assert_eq!(market.acceptances["acc-1"].by, "carol");
    }

    #[test]
    fn revocation_blocks_new_consumption_and_grants_and_lists_affected_keeping_history() {
        let fx = fixture();
        let mut market = MarketStore::default();
        controlled_version(&fx, &mut market, "biz-sensor", "1.0.0", D);
        market.register_grant(grant("g-1", OTHER, "biz-sensor", "1.0.0", 100_000)).unwrap();
        market.consume(consumption("u-1", "biz-sensor", "1.0.0", D)).unwrap();

        let revoked = market.revoke_version("biz-sensor", "1.0.0", "发现缺陷", "alice", 11_000).unwrap();
        assert_eq!(revoked.status, VersionStatus::Revoked);
        assert_eq!(revoked.history.last().unwrap().action, "revoked");

        // 新消费被拒并点名
        let err = market.consume(consumption("u-2", "biz-sensor", "1.0.0", D)).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_REVOKED), "{err}");
        assert!(err.contains("biz-sensor") && err.contains("1.0.0"), "{err}");
        // 新授权被拒
        assert!(market.register_grant(grant("g-2", OTHER, "biz-sensor", "1.0.0", 100_000)).is_err());
        // 重复撤回被拒
        assert!(market.revoke_version("biz-sensor", "1.0.0", "again", "alice", 11_100).is_err());

        // 受影响项目 / 蓝图 / 发布逐项列出；历史使用记录与构建证据保留
        let affected = market.affected("biz-sensor", "1.0.0");
        assert_eq!(affected.status, VersionStatus::Revoked);
        assert_eq!(affected.projects, vec!["proj-consumer".to_string()]);
        assert_eq!(affected.blueprints, vec!["bp-1".to_string()]);
        assert_eq!(affected.releases, vec!["rel-1".to_string()]);
        assert_eq!(affected.usages.len(), 1);
        assert_eq!(market.usages_of("biz-sensor", "1.0.0").len(), 1);
        assert!(fx.builds.builds.contains_key("bld-1"), "历史构建证据保留");
        assert!(fx.builds.reports.contains_key("bld-1-rep-0"));
    }

    #[test]
    fn encapsulation_records_source_and_rejects_illegal_declarations() {
        let mut market = MarketStore::default();
        let declaration = ComponentDsl::parse_toml(
            r#"
[metadata]
id = "biz-sensor"
name = "传感器业务构件"
version = "1.0.0"
source_line = "component"

[interfaces]
provides = ["sensor.read@1"]
requires = ["transport.mqtt@1"]

[properties]
config_schema = "schema/config.json"

[behaviors]
entrypoint = "hook.sh"

[dependencies]
assets = ["integ-mqtt"]
"#,
        )
        .unwrap();
        let input = EncapsulationInput {
            organization: ORG.into(),
            space_id: SPACE.into(),
            component_id: "biz-sensor".into(),
            version: "1.0.0".into(),
            name: "传感器业务构件".into(),
            source_project_id: "proj-1".into(),
            source_commit: "c0ffee".into(),
            artifact_digest: D.into(),
            category: ComponentCategory::Business,
            declaration: Some(declaration.clone()),
            dependencies: vec![DependencyRef {
                category: ComponentCategory::Integration,
                component_id: "integ-mqtt".into(),
                version: "1.0.0".into(),
                grant_id: None,
            }],
            by: "alice".into(),
            at_ms: 5_000,
        };
        let outcome = market.encapsulate(input.clone()).unwrap();
        assert_eq!(outcome.version.component_id, "biz-sensor");
        assert_eq!(outcome.version.version, "1.0.0");
        assert_eq!(outcome.version.entrypoint.as_deref(), Some("hook.sh"));
        assert_eq!(outcome.record.source_project_id, "proj-1");
        assert_eq!(outcome.record.source_commit, "c0ffee");
        assert_eq!(market.encapsulations.len(), 1);

        // 同一（ID, 版本）不得重复封装
        assert!(market.encapsulate(input.clone()).is_err());

        // 数据集封装不得携带行为声明
        let dataset = EncapsulationInput {
            category: ComponentCategory::Dataset,
            declaration: Some(declaration),
            ..input.clone()
        };
        let err = market.encapsulate(dataset).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_NON_EXECUTABLE), "{err}");

        // 可执行类别缺构件声明：拒绝
        let missing = EncapsulationInput {
            declaration: None,
            dependencies: Vec::new(),
            ..input
        };
        assert!(market.encapsulate(missing).is_err());
    }

    #[test]
    fn listing_distinguishes_legacy_unsupplemented_supplemented_and_verified() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("legacy-bare", "1.0.0")).unwrap();
        catalog.register(legacy_asset("legacy-supplemented", "1.0.0")).unwrap();
        catalog.register(legacy_asset("legacy-verified", "1.0.0")).unwrap();
        market
            .supplement_legacy(&fx.builds, legacy_supplement("legacy-supplemented", D, "bld-1"))
            .unwrap();
        market.supplement_legacy(&fx.builds, legacy_supplement("legacy-verified", D, "bld-1")).unwrap();
        market
            .promote_legacy_asset(&mut catalog, &fx.builds, &fx.designs, &fx.reqs, "legacy-verified", "alice", 9_000)
            .unwrap();
        market.register_version(version("biz-sensor", "1.0.0", ComponentCategory::Business, D)).unwrap();
        market
            .supplement_version(&fx.builds, "biz-sensor", "1.0.0", license(), source(), quality_of("bld-1"), "alice", 6_000)
            .unwrap();

        let listing = market.listing(&catalog);
        let lineage = |id: &str, origin: &str| {
            listing
                .iter()
                .find(|e| e.component_id == id && e.origin == origin)
                .map(|e| e.lineage)
                .unwrap()
        };
        assert_eq!(lineage("legacy-bare", "legacy"), AssetLineage::Unsupplemented);
        assert_eq!(lineage("legacy-supplemented", "legacy"), AssetLineage::Supplemented);
        assert_eq!(lineage("legacy-verified", "legacy"), AssetLineage::Verified);
        assert_eq!(lineage("biz-sensor", "market"), AssetLineage::Supplemented);
        assert_eq!(market.lineage_of_legacy(&catalog, "legacy-bare"), Some(AssetLineage::Unsupplemented));
    }

    #[test]
    fn market_aware_assembly_rejects_non_executable_revoked_and_ungranted_components() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("biz-sensor", "1.0.0")).unwrap();
        catalog.register(legacy_asset("ds-train", "1.0.0")).unwrap();
        let plan = |ids: &[&str], space: &str| AssemblyPlan {
            app_id: "edge-iot-hub".into(),
            space_id: space.into(),
            line: LineKind::Component,
            component_asset_ids: ids.iter().map(|s| s.to_string()).collect(),
            target: DeployTarget::EdgeArm64,
        };

        // 数据集市场版本：不得作为可执行构件进入组装，点名构件
        market.register_version(version("ds-train", "1.0.0", ComponentCategory::Dataset, D2)).unwrap();
        let err = plan(&["ds-train"], SPACE)
            .build_deployment_in_market(&catalog, &market, false, 8_000)
            .unwrap_err();
        assert!(err.to_string().contains("ds-train"), "{err}");
        assert!(err.to_string().contains("数据集"), "{err}");

        // 同 ID 多版本并存：数据集版本不拖累业务版本的组装（按资产自身版本匹配判定）
        catalog.register(legacy_asset("multi-comp", "2.0.0")).unwrap();
        market.register_version(version("multi-comp", "1.0.0", ComponentCategory::Dataset, D2)).unwrap();
        market.register_version(version("multi-comp", "2.0.0", ComponentCategory::Business, D)).unwrap();
        assert!(plan(&["multi-comp"], SPACE)
            .build_deployment_in_market(&catalog, &market, false, 8_000)
            .is_ok());

        // 正式产线（require_verified）只接受已验证（受控）版本：草稿版本市场记录即使资产目录已晋升也拒
        catalog.register(legacy_asset("biz-draft", "1.0.0")).unwrap();
        catalog.promote("biz-draft").unwrap();
        market.register_version(version("biz-draft", "1.0.0", ComponentCategory::Business, D)).unwrap();
        let err = plan(&["biz-draft"], SPACE)
            .build_deployment_in_market(&catalog, &market, true, 8_000)
            .unwrap_err();
        assert!(err.to_string().contains(AUDIT_LABEL_MARKET_UNVERIFIED), "{err}");
        assert!(err.to_string().contains("biz-draft@1.0.0"), "{err}");

        // 已撤回版本：阻止新组装
        controlled_version(&fx, &mut market, "biz-sensor", "1.0.0", D);
        market.revoke_version("biz-sensor", "1.0.0", "缺陷", "alice", 8_500).unwrap();
        let err = plan(&["biz-sensor"], SPACE)
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        assert!(err.to_string().contains("撤回"), "{err}");

        // 另一空间组装：须有有效授权；过期授权点名授权 ID 与过期时刻
        market.register_version(version("biz-other", "1.0.0", ComponentCategory::Business, D)).unwrap();
        catalog.register(legacy_asset("biz-other", "1.0.0")).unwrap();
        let err = plan(&["biz-other"], OTHER)
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        assert!(err.to_string().contains("授权"), "{err}");
        market.register_grant(grant("g-1", OTHER, "biz-other", "1.0.0", 9_500)).unwrap();
        assert!(plan(&["biz-other"], OTHER)
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .is_ok());
        let err = plan(&["biz-other"], OTHER)
            .build_deployment_in_market(&catalog, &market, false, 9_501)
            .unwrap_err();
        assert!(err.to_string().contains("g-1"), "{err}");

        // 属主空间自身组装不受跨空间授权约束
        assert!(plan(&["biz-other"], SPACE)
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .is_ok());
    }

    #[test]
    fn market_wal_replay_matches_direct_state_and_rejects_illegal_or_ungated_records() {
        use crate::dsl::{DslBehaviors, DslDependencies, DslMetadata, DslProperties};
        use crate::wal::{FactoryStateSnapshot, FactoryWal, FactoryWalOp};

        let fx = fixture();
        let mut base = FactoryStateSnapshot::default();
        base.requirements = fx.reqs.clone();
        base.designs = fx.designs.clone();
        base.builds = fx.builds.clone();
        base.assets.register(legacy_asset("comp-legacy", "1.0.0")).unwrap();

        let declaration = ComponentDsl {
            metadata: DslMetadata {
                id: "biz-enc".into(),
                name: "封装构件".into(),
                version: "1.0.0".into(),
                source_line: "component".into(),
                tags: vec![],
            },
            interfaces: DslInterfaces { provides: vec!["sensor.read@1".into()], requires: vec![] },
            properties: DslProperties { config_schema: Some("schema/config.json".into()) },
            behaviors: DslBehaviors { entrypoint: "hook.sh".into(), healthcheck_arg: "--healthcheck".into() },
            dependencies: DslDependencies::default(),
        };
        let ops = vec![
            FactoryWalOp::MarketVersionRegister(version(
                "biz-sensor",
                "1.0.0",
                ComponentCategory::Business,
                D,
            )),
            FactoryWalOp::MarketVersionSupplement {
                component_id: "biz-sensor".into(),
                version: "1.0.0".into(),
                license: license(),
                source: source(),
                quality: quality_of("bld-1"),
                by: "alice".into(),
                at_ms: 6_000,
            },
            FactoryWalOp::MarketVersionPromote {
                component_id: "biz-sensor".into(),
                version: "1.0.0".into(),
                by: "alice".into(),
                at_ms: 6_500,
            },
            FactoryWalOp::MarketGrantRegister(grant("g-1", OTHER, "biz-sensor", "1.0.0", 100_000)),
            FactoryWalOp::MarketConsume(consumption("u-1", "biz-sensor", "1.0.0", D)),
            FactoryWalOp::MarketAcceptanceRegister(AcceptanceRecord {
                acceptance_id: "acc-1".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                component_id: "biz-sensor".into(),
                version: "1.0.0".into(),
                artifact_digest: D.into(),
                evidence_ref: "evidence#1".into(),
                by: "carol".into(),
                at_ms: 9_500,
            }),
            FactoryWalOp::MarketEncapsulate(EncapsulationInput {
                organization: ORG.into(),
                space_id: SPACE.into(),
                component_id: "biz-enc".into(),
                version: "1.0.0".into(),
                name: "封装构件".into(),
                source_project_id: "proj-1".into(),
                source_commit: "c0ffee".into(),
                artifact_digest: D2.into(),
                category: ComponentCategory::Business,
                declaration: Some(declaration),
                dependencies: Vec::new(),
                by: "alice".into(),
                at_ms: 7_500,
            }),
            FactoryWalOp::MarketLegacySupplement(legacy_supplement("comp-legacy", D, "bld-1")),
            FactoryWalOp::AssetPromote {
                id: "comp-legacy".into(),
                by: "alice".into(),
                at_ms: 9_000,
            },
            FactoryWalOp::MarketVersionRevoke {
                component_id: "biz-sensor".into(),
                version: "1.0.0".into(),
                reason: "发现缺陷".into(),
                by: "alice".into(),
                at_ms: 11_000,
            },
        ];

        // 逐条序列化往返一致
        for op in &ops {
            let json = serde_json::to_string(op).unwrap();
            let back: FactoryWalOp = serde_json::from_str(&json).unwrap();
            assert_eq!(format!("{back:?}"), format!("{op:?}"), "WAL 记录往返必须稳定");
        }

        // 直接走 apply（与 WAL 重放同一实现）
        let mut direct = base.clone();
        for op in &ops {
            direct.apply(op).unwrap();
        }

        // 落盘基线快照 + WAL 行，load() 重放
        let dir = std::env::temp_dir().join(format!("rongos-fwal-market-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");
        std::fs::write(&snap_path, serde_json::to_string(&base).unwrap()).unwrap();
        let wal = FactoryWal::new(snap_path.clone(), 100);
        let mut lines = String::new();
        for op in &ops {
            lines.push_str(&serde_json::to_string(op).unwrap());
            lines.push('\n');
        }
        // 夹一条被当前校验拒绝的记录（数据集带行为入口）：重放跳过、不得入库
        let mut illegal = version("ds-bad", "1.0.0", ComponentCategory::Dataset, D);
        illegal.entrypoint = Some("hook.sh".into());
        lines.push_str(&serde_json::to_string(&FactoryWalOp::MarketVersionRegister(illegal)).unwrap());
        lines.push('\n');
        std::fs::write(wal.wal_path(), lines).unwrap();

        let recovered = FactoryWal::new(snap_path.clone(), 100).load().expect("加载应成功");
        assert_eq!(recovered.market, direct.market, "WAL 重放结果必须与直接落账一致");
        assert_eq!(recovered.market.versions.len(), 2);
        assert!(recovered.market.version("ds-bad", "1.0.0").is_none());
        let sensor = recovered.market.version("biz-sensor", "1.0.0").unwrap();
        assert_eq!(sensor.status, VersionStatus::Revoked);
        assert_eq!(sensor.history.len(), 4, "登记 / 补录 / 晋升 / 撤回");
        assert_eq!(recovered.market.usage("u-1").unwrap().artifact_digest, D);
        assert_eq!(recovered.market.grants.len(), 1);
        assert_eq!(recovered.market.acceptances.len(), 1);
        assert!(recovered.market.encapsulations.contains_key("biz-enc@1.0.0"));
        assert!(recovered.assets.assets["comp-legacy"].shared_verified, "旧资产经补录 + 闸门后晋升");

        // 10.1 之前写下的无闸门 `AssetPromote { id }` 记录缺 by/at_ms：重放必须被拒，不得复活
        let stale_op: FactoryWalOp =
            serde_json::from_str(r#"{"AssetPromote":{"id":"comp-legacy"}}"#).unwrap();
        let mut stale = base.clone();
        stale
            .market
            .supplement_legacy(&stale.builds, legacy_supplement("comp-legacy", D, "bld-1"))
            .unwrap();
        assert!(stale.apply(&stale_op).is_err(), "旧式 AssetPromote 不得旁路晋升");
        assert!(!stale.assets.assets["comp-legacy"].shared_verified);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
